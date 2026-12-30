import { EventEmitter } from 'node:events';
import type { Access } from '../shared/access.ts';
import type { AdvisorConfigInput, AnalyzeRequest } from '../shared/advisor.ts';
import type { ConnectorInfo, ConnectorSuggestion, ConnectorTypeInfo, Topology } from '../shared/model.ts';
import type {
  ApproveRemediationInput,
  MonitoringConfigInput,
  NormalizedPlaybookInput,
  TriggerTroubleshootingInput,
} from '../shared/monitoring.ts';
import { Advisor, AdvisorError } from './advisor.ts';
import { messageOf, snapshotSchema, type Config, type ConnectorDefinition, type Snapshot } from './connectors/contract.ts';
import type { K8sClientFactory } from './monitoring/agent.ts';
import { MonitorEngine, MonitoringInputError, MonitoringNotFoundError } from './monitoring/engine.ts';
import { resolveSources, type Resolved } from './resolve.ts';
import type { ConnectorSettings, Store, StoredConnector } from './store.ts';

const SYNC_TIMEOUT_MS = 5 * 60_000;
const SCHEDULER_TICK_MS = 15_000;
const DETECT_TIMEOUT_MS = 800;

export class InputError extends Error {}
export class NotFoundError extends Error {}

export interface PlatformOptions {
  advisorFetch?: typeof fetch;
  monitoring?: {
    fetch?: typeof fetch;
    k8sClientFactory?: K8sClientFactory;
    now?: () => Date;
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
          void this.sync(connectorId);
        },
        onChange: () => {
          this.events.emit('change');
        },
      },
      {
        fetch: options.monitoring?.fetch ?? options.advisorFetch,
        k8sClientFactory: options.monitoring?.k8sClientFactory,
        now: options.monitoring?.now,
      },
    );
    this.events.setMaxListeners(0);
  }

  start() {
    this.monitor.start();
    this.syncDue();
    this.timer = setInterval(() => this.syncDue(), SCHEDULER_TICK_MS);
  }

  async stop() {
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

  saveMonitoringConfig(input: MonitoringConfigInput) {
    return this.monitor.saveConfig(input);
  }

  playbooks() {
    return this.monitor.listPlaybooks();
  }

  playbook(id: string) {
    return this.monitor.getPlaybook(id);
  }

  createPlaybook(input: NormalizedPlaybookInput) {
    return this.monitor.createPlaybook(input);
  }

  updatePlaybook(id: string, input: NormalizedPlaybookInput) {
    return this.monitor.updatePlaybook(id, input);
  }

  deletePlaybook(id: string) {
    return this.monitor.deletePlaybook(id);
  }

  incidents(limit?: number) {
    return this.monitor.listIncidents(limit);
  }

  incident(id: string) {
    return this.monitor.getIncident(id);
  }

  deleteIncident(id: string) {
    return this.monitor.deleteIncident(id);
  }

  resolveIncident(id: string) {
    return this.monitor.resolveIncident(id);
  }

  entityChanges(options?: { entityId?: string; limit?: number }) {
    return this.monitor.listChanges(options);
  }

  scanMonitoring() {
    return this.monitor.scan();
  }

  waitForMonitoringIdle() {
    return this.monitor.waitForIdle();
  }

  async triggerTroubleshooting(input: TriggerTroubleshootingInput) {
    try {
      return await this.monitor.triggerTroubleshooting(input);
    } catch (error) {
      if (error instanceof MonitoringNotFoundError) throw new NotFoundError(error.message);
      if (error instanceof MonitoringInputError) throw new InputError(error.message);
      throw error;
    }
  }

  async approveRemediation(incidentId: string, input: ApproveRemediationInput) {
    try {
      return await this.monitor.approveRemediation(incidentId, input);
    } catch (error) {
      if (error instanceof MonitoringNotFoundError) throw new NotFoundError(error.message);
      if (error instanceof MonitoringInputError) throw new InputError(error.message);
      throw error;
    }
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
    for (const connector of this.store.list()) {
      const last = connector.lastAttemptAt ? Date.parse(connector.lastAttemptAt) : 0;
      if (connector.enabled && Date.now() - last >= connector.intervalMinutes * 60_000) void this.sync(connector.id);
    }
  }

  sync(id: string): Promise<void> {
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
      if (!cancelled.aborted) {
        this.store.recordSuccess(connector.id, snapshot, [...warnings]);
        this.cached = undefined;
        void this.monitor.onTopologyChanged();
      }
    } catch (error) {
      if (cancelled.aborted) return;
      this.store.recordFailure(connector.id, timeout.aborted ? `Gave up after ${SYNC_TIMEOUT_MS / 60_000} minutes` : messageOf(error));
    }
  }

  receive(id: string, snapshot: Snapshot) {
    this.store.recordSuccess(id, snapshot, []);
    this.changed();
    void this.monitor.onTopologyChanged();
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

function withEnvironment(config: Config): Config {
  return Object.fromEntries(
    Object.entries(config).map(([key, value]) => {
      const name = typeof value === 'string' ? /^env:([A-Za-z_][A-Za-z0-9_]*)$/.exec(value.trim())?.[1] : undefined;
      if (!name) return [key, value];
      const fromEnvironment = process.env[name];
      if (!fromEnvironment) throw new Error(`The environment variable ${name} is not set`);
      return [key, fromEnvironment];
    }),
  );
}
