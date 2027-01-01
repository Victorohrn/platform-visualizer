import { createHash, timingSafeEqual } from 'node:crypto';
import { EventEmitter } from 'node:events';
import type { DatabaseSync } from 'node:sqlite';
import type { Access } from '../shared/access.ts';
import type { AdvisorConfigInput, AnalyzeRequest } from '../shared/advisor.ts';
import type { CompliancePostureSummary, EeSecretHooks } from '../shared/ee.ts';
import type { ConnectorInfo, ConnectorSuggestion, ConnectorTypeInfo, Topology } from '../shared/model.ts';
import type {
  ApproveRemediationInput,
  AuditEvent,
  AuditOutcome,
  MonitoringConfigInput,
  NormalizedPlaybookInput,
  TriggerTroubleshootingInput,
} from '../shared/monitoring.ts';
import { Advisor, AdvisorError } from './advisor.ts';
import type { ActorContext, AuthConfig } from './auth.ts';
import { messageOf, snapshotSchema, type Config, type ConnectorDefinition, type Snapshot } from './connectors/contract.ts';
import {
  assertAllowedEnvSecretRef,
  hashPushToken,
  isDemoMode,
  isEncryptedSecret,
  isEnterpriseMode,
  isEnvReference,
  isHashedPushToken,
  redactUrlCredentials,
  secretStoragePolicy,
  verifyHashedPushToken,
  type EncryptionKeyRing,
} from './crypto.ts';
import { DEMO_READ_ONLY_ERROR } from './demo.ts';
import { isLocalHostAccessAllowed } from './egress.ts';
import type { K8sClientFactory } from './monitoring/agent.ts';
import {
  MonitorEngine,
  MonitoringConflictError,
  MonitoringForbiddenError,
  MonitoringInputError,
  MonitoringNotFoundError,
} from './monitoring/engine.ts';
import type { VerifyHealthOptions } from './monitoring/kubernetes.ts';
import { redactText } from './monitoring/redact.ts';
import { resolveSources, type Resolved } from './resolve.ts';
import {
  IncidentConflictError,
  RetentionPolicyError,
  type AuditIntegrityStatus,
  type ConnectorSettings,
  type ErasureResult,
  type KeyRotationResult,
  type RetentionPruneOptions,
  type RetentionPruneResult,
  type SecretReconciliationResult,
  type Store,
  type StoredConnector,
} from './store.ts';

const SYNC_TIMEOUT_MS = 5 * 60_000;
const SCHEDULER_TICK_MS = 15_000;
const AUDIT_VERIFY_INTERVAL_MS = 15 * 60_000;
const RETENTION_INTERVAL_MS = 6 * 60 * 60_000;
const TOPOLOGY_SYNC_DRAIN_MS = 5_000;
const SUGGESTIONS_CACHE_TTL_MS = 30_000;
const DETECT_TIMEOUT_MS = 800;

const ENDPOINT_FIELD_KEYS = new Set([
  'url',
  'endpoint',
  'location',
  'destination',
  'path',
  'server',
  'host',
  'context',
  'remediationContext',
  'tenant',
  'tenantId',
  'subscription',
  'subscriptions',
  'clientId',
  'roleArn',
  'regions',
  'accessKeyId',
  'profile',
  'source',
  'insecure',
  'project',
  'account',
  'tailnet',
]);

export interface ConnectorUpdateResult {
  connector: ConnectorInfo;
  changedFields: string[];
  secretsDropped: boolean;
  endpointChanges: Record<string, { before: string; after: string }>;
}

export class InputError extends Error {}
export class NotFoundError extends Error {}
export class ForbiddenError extends Error {}
export class ConflictError extends Error {}

export interface PlatformOptions {
  auth?: AuthConfig;
  demoMode?: boolean;
  advisorFetch?: typeof fetch;
  monitoring?: {
    fetch?: typeof fetch;
    k8sClientFactory?: K8sClientFactory;
    now?: () => Date;
    verifyOptions?: Pick<VerifyHealthOptions, 'timeoutMs' | 'pollIntervalMs'>;
  };
}

interface Run {
  abort: AbortController;
  done: Promise<void>;
}

export class Platform {
  readonly events = new EventEmitter();
  readonly demoMode: boolean;
  private readonly authMode: AuthConfig['mode'];
  private readonly runs = new Map<string, Run>();
  private readonly topologySyncedListeners = new Set<(topology: Topology, access: Access) => void | Promise<void>>();
  private readonly pendingTopologySyncs = new Set<Promise<void>>();
  private readonly store: Store;
  private readonly advisor: Advisor;
  private readonly monitor: MonitorEngine;
  private readonly types: Map<string, ConnectorDefinition>;
  private cached: Resolved | undefined;
  private cachedSuggestions: { at: number; items: ConnectorSuggestion[] } | undefined;
  private timer: NodeJS.Timeout | undefined;
  private auditTimer: NodeJS.Timeout | undefined;
  private retentionTimer: NodeJS.Timeout | undefined;
  private stopping = false;

  constructor(store: Store, types: Map<string, ConnectorDefinition>, options: PlatformOptions = {}) {
    this.store = store;
    this.types = types;
    this.demoMode = options.demoMode ?? isDemoMode();
    this.authMode = options.auth?.mode ?? (this.demoMode ? 'demo' : 'loopback');
    for (const [type, def] of types) {
      this.store.registerSecretKeys(
        type,
        new Set(def.fields.filter((f) => f.type === 'secret').map((f) => f.key)),
      );
    }
    this.advisor = new Advisor(store, this, options.advisorFetch);
    this.monitor = new MonitorEngine(
      store,
      {
        topology: () => this.topology(),
        connectors: () => this.store.list(),
        resolveConnectorConfig: (connector) =>
          withEnvironment(connector.config, this.secretKeys(connector.type), connector.type).config,
        triggerSync: (connectorId) => {
          if (this.stopping) return;
          void this.sync(connectorId);
        },
        onChange: () => {
          this.events.emit('change');
        },
      },
      {
        auth: options.auth,
        fetch: options.monitoring?.fetch ?? options.advisorFetch,
        k8sClientFactory: options.monitoring?.k8sClientFactory,
        now: options.monitoring?.now,
        verifyOptions: options.monitoring?.verifyOptions,
      },
    );
    this.events.setMaxListeners(0);
  }

  start() {
    this.stopping = false;
    if (this.demoMode) {
      return;
    }
    this.monitor.start();
    this.syncDue();
    this.timer = setInterval(() => this.syncDue(), SCHEDULER_TICK_MS);
    this.auditTimer = setInterval(() => {
      const status = this.store.auditIntegrityStatus();
      if (!status.valid || !status.denialsValid) {
        console.error(
          JSON.stringify({
            type: 'security_alert',
            alert: 'audit_chain_integrity_failure',
            ...status,
          }),
        );
      }
    }, AUDIT_VERIFY_INTERVAL_MS);
    this.auditTimer.unref();
    this.retentionTimer = setInterval(() => {
      try {
        this.store.pruneRetention();
      } catch (error) {
        console.error(`[retention] Periodic prune failed: ${messageOf(error)}`);
      }
    }, RETENTION_INTERVAL_MS);
    this.retentionTimer.unref();
  }

  async stop() {
    this.stopping = true;
    clearInterval(this.timer);
    clearInterval(this.auditTimer);
    clearInterval(this.retentionTimer);
    for (const run of this.runs.values()) run.abort.abort();
    await Promise.all([...this.runs.values()].map((r) => r.done));
    await this.monitor.stop();
    await this.drainTopologySyncs();
  }

  /** Listeners may be waiting on a slow webhook, so the wait has a limit. */
  private async drainTopologySyncs(): Promise<void> {
    if (this.pendingTopologySyncs.size === 0) return;
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([
      this.waitForTopologySyncIdle(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, TOPOLOGY_SYNC_DRAIN_MS);
      }),
    ]);
    clearTimeout(timer);
    if (this.pendingTopologySyncs.size > 0) {
      console.warn(`[platform] Stopped with ${this.pendingTopologySyncs.size} topology sync listener(s) still running`);
      this.pendingTopologySyncs.clear();
    }
  }

  private resolved(): Resolved {
    return (this.cached ??= resolveSources(this.store.snapshots()));
  }

  topology(): Topology {
    return this.resolved().topology;
  }

  access(): Access {
    return this.resolved().access;
  }

  advisorConfig() {
    return this.advisor.getConfig();
  }

  saveAdvisorConfig(input: AdvisorConfigInput) {
    return this.advisor.saveConfig(input);
  }

  saveAdvisorConfigWithDiff(input: AdvisorConfigInput) {
    return this.advisor.saveConfigWithDiff(input);
  }

  advisorReport() {
    return this.advisor.getReport();
  }

  clearAdvisorReport() {
    this.advisor.clearReport();
  }

  async analyzeWithAdvisor(request: AnalyzeRequest) {
    if (this.demoMode) throw new ForbiddenError(DEMO_READ_ONLY_ERROR);
    try {
      return await this.advisor.analyze(request);
    } catch (error) {
      if (error instanceof AdvisorError) throw new InputError(error.message);
      throw error;
    }
  }

  monitoringConfig() {
    return this.monitor.getConfig();
  }

  saveMonitoringConfig(input: MonitoringConfigInput, actor?: ActorContext) {
    try {
      return this.monitor.saveConfig(input, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  playbooks() {
    return this.monitor.listPlaybooks();
  }

  playbook(id: string) {
    return this.monitor.getPlaybook(id);
  }

  createPlaybook(input: NormalizedPlaybookInput, actor?: ActorContext) {
    return this.monitor.createPlaybook(input, actor);
  }

  updatePlaybook(id: string, input: NormalizedPlaybookInput, actor?: ActorContext) {
    return this.monitor.updatePlaybook(id, input, actor);
  }

  deletePlaybook(id: string, actor?: ActorContext) {
    return this.monitor.deletePlaybook(id, actor);
  }

  incidents(limit?: number) {
    return this.monitor.listIncidents(limit);
  }

  incident(id: string) {
    return this.monitor.getIncident(id);
  }

  async deleteIncident(id: string, actor?: ActorContext) {
    try {
      return await this.monitor.deleteIncident(id, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  async resolveIncident(id: string, actor?: ActorContext) {
    try {
      return await this.monitor.resolveIncident(id, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  entityChanges(options?: { entityId?: string; limit?: number }) {
    return this.monitor.listChanges(options);
  }

  auditEvents(limit?: number, outcome?: AuditOutcome): AuditEvent[] {
    return this.monitor.listAuditEvents(limit, outcome);
  }

  auditIntegrityStatus(): AuditIntegrityStatus {
    return this.store.auditIntegrityStatus();
  }

  eeStorage(): {
    db: DatabaseSync;
    encryptionKeys: EncryptionKeyRing | undefined;
    registerSecretHooks: (hooks: EeSecretHooks) => void;
  } {
    return {
      db: this.store.eeDatabase(),
      encryptionKeys: this.store.eeEncryptionKeys(),
      registerSecretHooks: (hooks) => this.store.registerEeSecretHooks(hooks),
    };
  }

  onTopologySynced(listener: (topology: Topology, access: Access) => void | Promise<void>): () => void {
    this.topologySyncedListeners.add(listener);
    return () => {
      this.topologySyncedListeners.delete(listener);
    };
  }

  securityPosture(): CompliancePostureSummary {
    return {
      enterpriseMode: isEnterpriseMode(),
      authMode: this.authMode,
      encryptionAtRest: Boolean(this.store.eeEncryptionKeys()),
      auditHmacKeyed: this.store.auditIntegrityStatus().keyed,
      demoMode: this.demoMode,
      connectorCount: this.store.list().length,
      accessCoverageCount: this.access().sources.length,
    };
  }

  rotateEncryptionKey(): KeyRotationResult {
    return this.store.rotateEncryptionKey();
  }

  pruneRetention(options?: RetentionPruneOptions): RetentionPruneResult {
    try {
      return this.store.pruneRetention(options);
    } catch (error) {
      if (error instanceof RetentionPolicyError) throw new InputError(error.message);
      throw error;
    }
  }

  reconcileSecretsForPolicy(): SecretReconciliationResult {
    return this.store.reconcileSecretsForPolicy(hashPushToken);
  }

  eraseIdentityData(identifier: string): ErasureResult {
    const result = this.store.eraseIdentityData(identifier);
    this.changed();
    return result;
  }

  recordMonitoringAccessDenied(
    actor: ActorContext,
    action: string,
    targetType: string,
    targetId: string,
    detail: string,
  ): void {
    this.monitor.recordAudit(actor, action, targetType, targetId, 'denied', detail);
  }

  auditExternalAction(
    actor: ActorContext,
    action: string,
    targetType: string,
    targetId: string,
    outcome: AuditOutcome,
    detail: string,
    metadata?: Record<string, unknown>,
  ): void {
    this.monitor.recordAudit(actor, action, targetType, targetId, outcome, detail, metadata);
  }

  async scanMonitoring(actor?: ActorContext) {
    if (this.demoMode) throw new ForbiddenError(DEMO_READ_ONLY_ERROR);
    try {
      return await this.monitor.scan(actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  waitForMonitoringIdle() {
    return this.monitor.waitForIdle();
  }

  async waitForTopologySyncIdle(): Promise<void> {
    while (this.pendingTopologySyncs.size > 0) {
      await Promise.allSettled([...this.pendingTopologySyncs]);
    }
  }

  async triggerTroubleshooting(input: TriggerTroubleshootingInput, actor?: ActorContext) {
    if (this.demoMode) throw new ForbiddenError(DEMO_READ_ONLY_ERROR);
    try {
      return await this.monitor.triggerTroubleshooting(input, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  async approveRemediation(incidentId: string, input: ApproveRemediationInput, actor?: ActorContext) {
    if (this.demoMode) throw new ForbiddenError(DEMO_READ_ONLY_ERROR);
    try {
      return await this.monitor.approveRemediation(incidentId, input, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  private rethrowMonitoringError(error: unknown): never {
    if (error instanceof MonitoringNotFoundError) throw new NotFoundError(error.message);
    if (error instanceof MonitoringInputError) throw new InputError(error.message);
    if (error instanceof MonitoringForbiddenError) throw new ForbiddenError(error.message);
    if (error instanceof MonitoringConflictError || error instanceof IncidentConflictError) {
      throw new ConflictError(error.message);
    }
    throw error;
  }

  connectorTypes(): ConnectorTypeInfo[] {
    return [...this.types.values()].map(({ type, name, category, summary, access, fields }) => ({ type, name, category, summary, access, fields }));
  }

  connectors(options?: { includeConfig?: boolean }): ConnectorInfo[] {
    return this.store.list().map((c) => this.describe(c, options));
  }

  private describe(connector: StoredConnector, options?: { includeConfig?: boolean }): ConnectorInfo {
    const includeConfig = options?.includeConfig ?? true;
    const fields = this.types.get(connector.type)?.fields ?? [];
    const settings = (secret: boolean) => fields.filter((f) => (f.type === 'secret') === secret && connector.config[f.key] !== undefined).map((f) => f.key);
    const size = this.store.snapshotSize(connector.id);
    const sanitizedConfig = includeConfig
      ? Object.fromEntries(
          settings(false).map((key) => {
            const raw = connector.config[key]!;
            return [key, typeof raw === 'string' ? redactUrlCredentials(raw) : raw];
          }),
        )
      : {};
    return {
      id: connector.id,
      type: connector.type,
      name: connector.name,
      enabled: connector.enabled,
      intervalMinutes: connector.intervalMinutes,
      config: sanitizedConfig,
      secretsSet: settings(true).filter((key) => connector.config[key] !== ''),
      state: this.runs.has(connector.id) ? 'running' : connector.lastError ? 'error' : connector.lastSuccessAt ? 'ok' : 'never',
      lastError: includeConfig && connector.lastError ? redactText(connector.lastError) : undefined,
      lastSuccessAt: connector.lastSuccessAt,
      warnings: includeConfig ? connector.warnings.map((w) => redactText(w)) : [],
      entityCount: size.entities,
      linkCount: size.links,
    };
  }

  private secretKeys(type: string) {
    return new Set(this.types.get(type)?.fields.filter((f) => f.type === 'secret').map((f) => f.key));
  }

  async suggestions(): Promise<ConnectorSuggestion[]> {
    if (this.demoMode || !isLocalHostAccessAllowed()) {
      return [];
    }
    const now = Date.now();
    if (this.cachedSuggestions && now - this.cachedSuggestions.at < SUGGESTIONS_CACHE_TTL_MS) {
      return this.cachedSuggestions.items;
    }
    const existing = this.store.list();
    const found = await Promise.all(
      [...this.types.values()].map(async (definition) => {
        const late = new Promise<undefined>((resolve) => setTimeout(resolve, DETECT_TIMEOUT_MS));
        const suggestion = await Promise.race([definition.detect?.().catch(() => undefined), late]);
        if (!suggestion) return [];
        const primary = definition.fields[0]!.key;
        const connected = existing.some((c) => c.type === definition.type && (c.config[primary] ?? '') === (suggestion.config[primary] ?? ''));
        return connected ? [] : [{ type: definition.type, ...suggestion }];
      }),
    );
    const items = found.flat();
    this.cachedSuggestions = { at: now, items };
    return items;
  }

  create(settings: ConnectorSettings): ConnectorInfo {
    const checked = this.checkConfig(settings.type, settings.config);
    const storedConfig = prepareStoredConnectorConfig(settings.type, checked);
    let id: string;
    try {
      id = this.store.create({ ...settings, config: storedConfig });
    } catch (error) {
      throw new InputError(messageOf(error));
    }
    this.cachedSuggestions = undefined;
    this.changed();
    void this.sync(id);
    return this.describe(this.store.get(id)!);
  }

  updateWithDiff(id: string, changes: Partial<Omit<ConnectorSettings, 'type'>>): ConnectorUpdateResult | undefined {
    const current = this.store.get(id);
    if (!current) return undefined;
    const secrets = this.secretKeys(current.type);
    const endpointChanges: Record<string, { before: string; after: string }> = {};
    const changedFields: string[] = [];

    if (changes.name !== undefined && changes.name !== current.name) changedFields.push('name');
    if (changes.enabled !== undefined && changes.enabled !== current.enabled) changedFields.push('enabled');
    if (changes.intervalMinutes !== undefined && changes.intervalMinutes !== current.intervalMinutes) {
      changedFields.push('intervalMinutes');
    }

    let endpointChanged = false;
    if (changes.config) {
      for (const [key, nextVal] of Object.entries(changes.config)) {
        const prevVal = current.config[key];
        if (nextVal !== prevVal) {
          changedFields.push(`config.${key}`);
          if (!secrets.has(key) && ENDPOINT_FIELD_KEYS.has(key)) {
            endpointChanged = true;
            endpointChanges[key] = {
              before: redactUrlCredentials(String(prevVal ?? '')),
              after: redactUrlCredentials(String(nextVal ?? '')),
            };
          }
        }
      }
    }

    const kept = endpointChanged
      ? {}
      : Object.fromEntries(Object.entries(current.config).filter(([key]) => secrets.has(key)));
    const secretsDropped = endpointChanged && Object.keys(current.config).some((key) => secrets.has(key) && current.config[key] !== '');
    const preservedHashedPushToken =
      !endpointChanged &&
      current.type === 'push' &&
      changes.config !== undefined &&
      changes.config.token === undefined &&
      typeof kept.token === 'string' &&
      isHashedPushToken(kept.token);
    const checked = changes.config
      ? this.checkConfig(current.type, { ...kept, ...changes.config }, { allowPreservedPushHash: preservedHashedPushToken })
      : current.config;
    const config = changes.config ? prepareStoredConnectorConfig(current.type, checked) : current.config;
    try {
      this.store.update(id, {
        name: changes.name ?? current.name,
        enabled: changes.enabled ?? current.enabled,
        intervalMinutes: changes.intervalMinutes ?? current.intervalMinutes,
        config,
      });
    } catch (error) {
      throw new InputError(messageOf(error));
    }
    this.cachedSuggestions = undefined;
    this.changed();
    if (changes.config || (changes.enabled && !current.enabled)) {
      this.runs.get(id)?.abort.abort();
      void (this.runs.get(id)?.done ?? Promise.resolve()).then(() => this.sync(id));
    }
    return {
      connector: this.describe(this.store.get(id)!),
      changedFields,
      secretsDropped,
      endpointChanges,
    };
  }

  update(id: string, changes: Partial<Omit<ConnectorSettings, 'type'>>): ConnectorInfo | undefined {
    return this.updateWithDiff(id, changes)?.connector;
  }

  delete(id: string): boolean {
    if (!this.store.get(id)) return false;
    this.runs.get(id)?.abort.abort();
    this.store.delete(id);
    this.changed();
    return true;
  }

  private checkConfig(type: string, config: Config, options?: { allowPreservedPushHash?: boolean }): Config {
    const definition = this.types.get(type);
    if (!definition) throw new InputError(`There is no connector type "${type}"`);
    const checked: Config = {};
    const targetHost = extractTargetHost(config);
    for (const field of definition.fields) {
      const value = config[field.key] ?? (field.type === 'boolean' ? false : '');
      if (typeof value !== (field.type === 'boolean' ? 'boolean' : 'string')) throw new InputError(`"${field.label}" has the wrong type`);
      if (field.required && String(value).trim() === '') throw new InputError(`"${field.label}" is required`);
      if (field.options && value !== '' && !field.options.some((o) => o.value === value)) throw new InputError(`"${field.label}" is not one of its options`);
      if (typeof value === 'string' && field.type === 'secret' && value !== '') {
        if (isEncryptedSecret(value)) {
          throw new InputError(`"${field.label}" cannot accept raw encrypted storage envelopes (enc:v1:).`);
        }
        if (isHashedPushToken(value) && !(type === 'push' && field.key === 'token' && options?.allowPreservedPushHash)) {
          throw new InputError(`"${field.label}" cannot accept raw hashed token envelopes (scrypt:v1:).`);
        }
      }
      if (typeof value === 'string' && ENV_REF_PATTERN.test(value.trim())) {
        if (field.type !== 'secret') {
          throw new InputError(`Environment variable references (env:*) are only permitted in secret fields, not "${field.label}".`);
        }
        parseAllowedConnectorEnvRef(value, { connectorType: type, targetHost });
      }
      checked[field.key] = value;
    }
    if (type === 'push') {
      try {
        readPushToken(checked);
      } catch (error) {
        throw new InputError(messageOf(error));
      }
    }
    return checked;
  }

  private syncDue() {
    if (this.stopping) return;
    for (const connector of this.store.list()) {
      const last = connector.lastAttemptAt ? Date.parse(connector.lastAttemptAt) : 0;
      if (connector.enabled && Date.now() - last >= connector.intervalMinutes * 60_000) void this.sync(connector.id);
    }
  }

  sync(id: string): Promise<void> {
    if (this.stopping || this.demoMode) return Promise.resolve();
    const running = this.runs.get(id);
    if (running) return running.done;
    const connector = this.store.get(id);
    const definition = connector && this.types.get(connector.type);
    if (!connector?.enabled || (definition && !definition.collect)) return Promise.resolve();

    const abort = new AbortController();
    const done = this.collect(connector, definition, abort.signal).finally(() => {
      this.runs.delete(id);
      this.changed();
    });
    this.runs.set(id, { abort, done });
    this.changed();
    return done;
  }

  private async collect(connector: StoredConnector, definition: ConnectorDefinition | undefined, cancelled: AbortSignal) {
    const timeout = AbortSignal.timeout(SYNC_TIMEOUT_MS);
    const warnings = new Set<string>();
    const secretKeys = this.secretKeys(connector.type);
    let resolvedSecrets: string[] = [];
    try {
      if (!definition?.collect) throw new Error(`The connector type "${connector.type}" is not installed`);
      const resolved = withEnvironment(connector.config, secretKeys, connector.type);
      resolvedSecrets = resolved.resolvedSecrets;
      const found = await definition.collect({
        config: resolved.config,
        signal: AbortSignal.any([cancelled, timeout]),
        warn: (message) => warnings.add(maskResolvedSecrets(message, resolvedSecrets)),
      });
      const snapshot = snapshotSchema.parse(found);
      if (!cancelled.aborted && !this.stopping) {
        this.store.recordSuccess(connector.id, snapshot, [...warnings]);
        this.cached = undefined;
        void this.monitor.onTopologyChanged();
        this.notifyTopologySynced();
      }
    } catch (error) {
      if (cancelled.aborted || this.stopping) return;
      const rawMessage = timeout.aborted ? `Gave up after ${SYNC_TIMEOUT_MS / 60_000} minutes` : messageOf(error);
      this.store.recordFailure(connector.id, maskResolvedSecrets(rawMessage, resolvedSecrets));
    }
  }

  receive(id: string, snapshot: Snapshot) {
    this.store.recordSuccess(id, snapshot, []);
    this.changed();
    if (!this.stopping) {
      void this.monitor.onTopologyChanged();
      this.notifyTopologySynced();
    }
  }

  private notifyTopologySynced(): void {
    if (this.stopping || this.demoMode || this.topologySyncedListeners.size === 0) return;
    const resolved = this.resolved();
    for (const listener of [...this.topologySyncedListeners]) {
      try {
        const result = listener(resolved.topology, resolved.access);
        if (result && typeof result.then === 'function') {
          const tracked = Promise.resolve(result)
            .catch((error) => {
              // stop() gave up on this one. It now fails because the store is closed.
              if (!this.pendingTopologySyncs.has(tracked)) return;
              console.error(`[platform] Topology sync listener failed: ${redactText(messageOf(error))}`);
            })
            .finally(() => {
              this.pendingTopologySyncs.delete(tracked);
            });
          this.pendingTopologySyncs.add(tracked);
        }
      } catch (error) {
        console.error(`[platform] Topology sync listener failed: ${redactText(messageOf(error))}`);
      }
    }
  }

  verifyPushToken(id: string, candidate: string): boolean {
    if (!candidate) return false;
    const connector = this.store.get(id);
    if (connector?.type !== 'push' || !connector.enabled) return false;
    const stored = String(connector.config.token ?? '').trim();
    if (!stored) return false;
    if (isHashedPushToken(stored)) {
      return verifyHashedPushToken(stored, candidate);
    }
    try {
      const expected = readPushToken(connector.config);
      const digest = (v: string) => createHash('sha256').update(v).digest();
      const matched = timingSafeEqual(digest(expected), digest(candidate));
      // Transparently upgrade legacy plaintext push tokens to salted scrypt hashes.
      if (matched && !isEnvReference(stored)) {
        this.store.update(id, {
          name: connector.name,
          enabled: connector.enabled,
          intervalMinutes: connector.intervalMinutes,
          config: { ...connector.config, token: hashPushToken(expected) },
        });
      }
      return matched;
    } catch (error) {
      console.error(`${connector.name}: ${messageOf(error)}`);
      return false;
    }
  }

  private changed() {
    this.cached = undefined;
    this.events.emit('change');
  }
}

function prepareStoredConnectorConfig(type: string, checked: Config): Config {
  if (type !== 'push') return checked;
  const raw = String(checked.token ?? '').trim();
  if (!raw || isEnvReference(raw)) return checked;
  if (secretStoragePolicy() === 'managed_only') {
    throw new InputError(
      'Inline push token is rejected by PV_REQUIRE_MANAGED_SECRETS=true. Reference an env:PV_* variable instead.',
    );
  }
  if (isHashedPushToken(raw)) return checked;
  return { ...checked, token: hashPushToken(raw) };
}

function readPushToken(config: Config): string {
  const raw = String(config.token ?? '').trim();
  if (isHashedPushToken(raw)) return raw;
  const token = String(withEnvironment(config, new Set(['token']), 'push').config.token).trim();
  if (token.length < 16) throw new Error('The token needs at least 16 characters');
  return token;
}

const ENV_REF_PATTERN = /^env:([A-Za-z_][A-Za-z0-9_]*)$/;
const ALLOWED_CONNECTOR_ENV_VAR = /^PV_[A-Z0-9_]+$/;

function extractTargetHost(config: Config): string | undefined {
  for (const key of ['url', 'endpoint', 'server', 'host', 'destination', 'location']) {
    const raw = config[key];
    if (typeof raw !== 'string' || !raw.trim()) continue;
    const trimmed = raw.trim();
    try {
      return new URL(trimmed).hostname.toLowerCase();
    } catch {
      const hostPart = trimmed.replace(/^[^@]+@/, '').split(/[/:]/)[0]?.trim();
      if (hostPart) return hostPart.toLowerCase();
    }
  }
  return undefined;
}

function parseAllowedConnectorEnvRef(
  value: unknown,
  context?: { connectorType?: string; targetHost?: string },
): string | undefined {
  if (typeof value !== 'string') return undefined;
  const name = ENV_REF_PATTERN.exec(value.trim())?.[1];
  if (!name) return undefined;
  if (!ALLOWED_CONNECTOR_ENV_VAR.test(name)) {
    throw new InputError(
      `Environment variable ${name} cannot be referenced by connector config. Only PV_* environment variables are allowed.`,
    );
  }
  try {
    assertAllowedEnvSecretRef(name, {
      scope: 'connector',
      connectorType: context?.connectorType,
      targetHost: context?.targetHost,
    });
  } catch (error) {
    throw new InputError(messageOf(error));
  }
  return name;
}

function maskResolvedSecrets(input: string, resolvedSecrets: readonly string[]): string {
  let output = input;
  for (const secret of resolvedSecrets) {
    if (secret.length < 6) continue;
    if (output.includes(secret)) {
      output = output.split(secret).join('[REDACTED]');
    }
  }
  return redactText(output);
}

function withEnvironment(
  config: Config,
  secretKeys: ReadonlySet<string>,
  connectorType?: string,
): { config: Config; resolvedSecrets: string[] } {
  const targetHost = extractTargetHost(config);
  const resolvedSecrets: string[] = [];
  const resolvedConfig = Object.fromEntries(
    Object.entries(config).map(([key, value]) => {
      if (!secretKeys.has(key)) return [key, value];
      const name = parseAllowedConnectorEnvRef(value, { connectorType, targetHost });
      if (!name) {
        if (typeof value === 'string' && value.length >= 6) resolvedSecrets.push(value);
        return [key, value];
      }
      const fromEnvironment = process.env[name];
      if (!fromEnvironment) throw new Error(`The environment variable ${name} is not set`);
      if (fromEnvironment.length >= 6) resolvedSecrets.push(fromEnvironment);
      return [key, fromEnvironment];
    }),
  );
  return { config: resolvedConfig, resolvedSecrets };
}
