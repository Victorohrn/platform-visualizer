import { EventEmitter } from 'node:events';
import type { Access } from '../shared/access.ts';
import type { AdvisorConfigInput, AnalyzeRequest } from '../shared/advisor.ts';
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
import type { K8sClientFactory } from './monitoring/agent.ts';
import {
  MonitorEngine,
  MonitoringConflictError,
  MonitoringForbiddenError,
  MonitoringInputError,
  MonitoringNotFoundError,
} from './monitoring/engine.ts';
import type { VerifyHealthOptions } from './monitoring/kubernetes.ts';
import { resolveSources, type Resolved } from './resolve.ts';
import { IncidentConflictError, type ConnectorSettings, type Store, type StoredConnector } from './store.ts';

const SYNC_TIMEOUT_MS = 5 * 60_000;
const SCHEDULER_TICK_MS = 15_000;
const DETECT_TIMEOUT_MS = 800;

export class InputError extends Error {}
export class NotFoundError extends Error {}
export class ForbiddenError extends Error {}
export class ConflictError extends Error {}

export interface PlatformOptions {
  auth?: AuthConfig;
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
  private readonly runs = new Map<string, Run>();
  private readonly store: Store;
  private readonly advisor: Advisor;
  private readonly monitor: MonitorEngine;
  private readonly types: Map<string, ConnectorDefinition>;
  private cached: Resolved | undefined;
  private timer: NodeJS.Timeout | undefined;
  private stopping = false;

  constructor(store: Store, types: Map<string, ConnectorDefinition>, options: PlatformOptions = {}) {
    this.store = store;
    this.types = types;
    this.advisor = new Advisor(store, this, options.advisorFetch);
    this.monitor = new MonitorEngine(
      store,
      {
        topology: () => this.topology(),
        connectors: () => this.store.list(),
        resolveConnectorConfig: (connector) => withEnvironment(connector.config),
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
    this.monitor.start();
    this.syncDue();
    this.timer = setInterval(() => this.syncDue(), SCHEDULER_TICK_MS);
  }

  async stop() {
    this.stopping = true;
    clearInterval(this.timer);
    for (const run of this.runs.values()) run.abort.abort();
    await Promise.all([...this.runs.values()].map((r) => r.done));
    await this.monitor.stop();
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

  advisorReport() {
    return this.advisor.getReport();
  }

  clearAdvisorReport() {
    this.advisor.clearReport();
  }

  async analyzeWithAdvisor(request: AnalyzeRequest) {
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
    try {
      return await this.monitor.scan(actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  waitForMonitoringIdle() {
    return this.monitor.waitForIdle();
  }

  async triggerTroubleshooting(input: TriggerTroubleshootingInput, actor?: ActorContext) {
    try {
      return await this.monitor.triggerTroubleshooting(input, actor);
    } catch (error) {
      this.rethrowMonitoringError(error);
    }
  }

  async approveRemediation(incidentId: string, input: ApproveRemediationInput, actor?: ActorContext) {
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

  connectors(): ConnectorInfo[] {
    return this.store.list().map((c) => this.describe(c));
  }

  private describe(connector: StoredConnector): ConnectorInfo {
    const fields = this.types.get(connector.type)?.fields ?? [];
    const settings = (secret: boolean) => fields.filter((f) => (f.type === 'secret') === secret && connector.config[f.key] !== undefined).map((f) => f.key);
    const size = this.store.snapshotSize(connector.id);
    return {
      id: connector.id,
      type: connector.type,
      name: connector.name,
      enabled: connector.enabled,
      intervalMinutes: connector.intervalMinutes,
      config: Object.fromEntries(settings(false).map((key) => [key, connector.config[key]!])),
      secretsSet: settings(true).filter((key) => connector.config[key] !== ''),
      state: this.runs.has(connector.id) ? 'running' : connector.lastError ? 'error' : connector.lastSuccessAt ? 'ok' : 'never',
      lastError: connector.lastError,
      lastSuccessAt: connector.lastSuccessAt,
      warnings: connector.warnings,
      entityCount: size.entities,
      linkCount: size.links,
    };
  }

  private secretKeys(type: string) {
    return new Set(this.types.get(type)?.fields.filter((f) => f.type === 'secret').map((f) => f.key));
  }

  async suggestions(): Promise<ConnectorSuggestion[]> {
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
    return found.flat();
  }

  create(settings: ConnectorSettings): ConnectorInfo {
    const id = this.store.create({ ...settings, config: this.checkConfig(settings.type, settings.config) });
    this.changed();
    void this.sync(id);
    return this.describe(this.store.get(id)!);
  }

  update(id: string, changes: Partial<Omit<ConnectorSettings, 'type'>>): ConnectorInfo | undefined {
    const current = this.store.get(id);
    if (!current) return undefined;
    const kept = Object.fromEntries(Object.entries(current.config).filter(([key]) => this.secretKeys(current.type).has(key)));
    const config = changes.config ? this.checkConfig(current.type, { ...kept, ...changes.config }) : current.config;
    this.store.update(id, { name: changes.name ?? current.name, enabled: changes.enabled ?? current.enabled, intervalMinutes: changes.intervalMinutes ?? current.intervalMinutes, config });
    this.changed();
    if (changes.config || (changes.enabled && !current.enabled)) {
      this.runs.get(id)?.abort.abort();
      void (this.runs.get(id)?.done ?? Promise.resolve()).then(() => this.sync(id));
    }
    return this.describe(this.store.get(id)!);
  }

  delete(id: string): boolean {
    if (!this.store.get(id)) return false;
    this.runs.get(id)?.abort.abort();
    this.store.delete(id);
    this.changed();
    return true;
  }

  private checkConfig(type: string, config: Config): Config {
    const definition = this.types.get(type);
    if (!definition) throw new InputError(`There is no connector type "${type}"`);
    const checked: Config = {};
    for (const field of definition.fields) {
      const value = config[field.key] ?? (field.type === 'boolean' ? false : '');
      if (typeof value !== (field.type === 'boolean' ? 'boolean' : 'string')) throw new InputError(`"${field.label}" has the wrong type`);
      if (field.required && String(value).trim() === '') throw new InputError(`"${field.label}" is required`);
      if (field.options && value !== '' && !field.options.some((o) => o.value === value)) throw new InputError(`"${field.label}" is not one of its options`);
      parseAllowedConnectorEnvRef(value);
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
    if (this.stopping) return Promise.resolve();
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
    try {
      if (!definition?.collect) throw new Error(`The connector type "${connector.type}" is not installed`);
      const found = await definition.collect({
        config: withEnvironment(connector.config),
        signal: AbortSignal.any([cancelled, timeout]),
        warn: (message) => warnings.add(message),
      });
      const snapshot = snapshotSchema.parse(found);
      if (!cancelled.aborted && !this.stopping) {
        this.store.recordSuccess(connector.id, snapshot, [...warnings]);
        this.cached = undefined;
        void this.monitor.onTopologyChanged();
      }
    } catch (error) {
      if (cancelled.aborted || this.stopping) return;
      this.store.recordFailure(connector.id, timeout.aborted ? `Gave up after ${SYNC_TIMEOUT_MS / 60_000} minutes` : messageOf(error));
    }
  }

  receive(id: string, snapshot: Snapshot) {
    this.store.recordSuccess(id, snapshot, []);
    this.changed();
    if (!this.stopping) {
      void this.monitor.onTopologyChanged();
    }
  }

  pushToken(id: string): string | undefined {
    const connector = this.store.get(id);
    if (connector?.type !== 'push' || !connector.enabled) return undefined;
    try {
      return readPushToken(connector.config);
    } catch (error) {
      console.error(`${connector.name}: ${messageOf(error)}`);
      return undefined;
    }
  }

  private changed() {
    this.cached = undefined;
    this.events.emit('change');
  }
}

function readPushToken(config: Config): string {
  const token = String(withEnvironment(config).token).trim();
  if (token.length < 16) throw new Error('The token needs at least 16 characters');
  return token;
}

const ENV_REF_PATTERN = /^env:([A-Za-z_][A-Za-z0-9_]*)$/;
const ALLOWED_CONNECTOR_ENV_VAR = /^PV_[A-Z0-9_]+$/;

function parseAllowedConnectorEnvRef(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const name = ENV_REF_PATTERN.exec(value.trim())?.[1];
  if (!name) return undefined;
  if (!ALLOWED_CONNECTOR_ENV_VAR.test(name)) {
    throw new InputError(
      `Environment variable ${name} cannot be referenced by connector config. Only PV_* environment variables are allowed.`,
    );
  }
  return name;
}

function withEnvironment(config: Config): Config {
  return Object.fromEntries(
    Object.entries(config).map(([key, value]) => {
      const name = parseAllowedConnectorEnvRef(value);
      if (!name) return [key, value];
      const fromEnvironment = process.env[name];
      if (!fromEnvironment) throw new Error(`The environment variable ${name} is not set`);
      return [key, fromEnvironment];
    }),
  );
}
