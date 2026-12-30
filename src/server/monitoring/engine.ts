import type { Entity, Topology } from '../../shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  canTransitionIncident,
  diffTopologyStates,
  isActiveIncidentStatus,
  matchPlaybook,
  mergePlaybooks,
  monitoringConfigSchema,
  type ApproveRemediationInput,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type MonitoringConfigInput,
  type NormalizedPlaybookInput,
  type Playbook,
  type PlaybookMode,
  type TriggerTroubleshootingInput,
} from '../../shared/monitoring.ts';
import { messageOf, type Config } from '../connectors/contract.ts';
import type { Store, StoredConnector } from '../store.ts';
import {
  assessIncidentSeverity,
  defaultK8sClientFactory,
  resumePlaybookAgent,
  runPlaybookAgent,
  type AgentDependencies,
  type K8sClientFactory,
} from './agent.ts';

export class MonitoringInputError extends Error {}
export class MonitoringNotFoundError extends Error {}

export interface MonitorEngineHost {
  topology(): Topology;
  connectors(): StoredConnector[];
  resolveConnectorConfig(connector: StoredConnector): Config;
  triggerSync?(connectorId: string): void;
  onChange(): void;
}

export interface MonitorEngineOptions {
  fetch?: typeof fetch;
  k8sClientFactory?: K8sClientFactory;
  now?: () => Date;
}

export interface ScanResult {
  changes: EntityChange[];
  opened: Incident[];
  resolved: Incident[];
}

const IN_PROGRESS_STATUSES = new Set<Incident['status']>(['open', 'investigating', 'remediating', 'verifying']);

export class MonitorEngine {
  private readonly store: Store;
  private readonly host: MonitorEngineHost;
  private readonly fetchImpl: typeof fetch;
  private readonly k8sClientFactory: K8sClientFactory;
  private readonly nowFn: () => Date;
  private readonly activeRuns = new Map<string, Promise<void>>();
  private abort = new AbortController();
  private stopped = false;

  constructor(store: Store, host: MonitorEngineHost, options: MonitorEngineOptions = {}) {
    this.store = store;
    this.host = host;
    this.fetchImpl = options.fetch ?? fetch;
    this.k8sClientFactory = options.k8sClientFactory ?? defaultK8sClientFactory;
    this.nowFn = options.now ?? (() => new Date());
  }

  start(): void {
    this.stopped = false;
    this.abort = new AbortController();
    this.reconcileInterruptedIncidents();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.abort.abort();
    await this.waitForIdle();
  }

  async waitForIdle(): Promise<void> {
    while (this.activeRuns.size > 0) {
      await Promise.all([...this.activeRuns.values()]);
    }
  }

  private reconcileInterruptedIncidents(): void {
    const now = this.nowFn().toISOString();
    let changed = false;
    for (const incident of this.store.listIncidents(500)) {
      if (!IN_PROGRESS_STATUSES.has(incident.status)) continue;
      if (!canTransitionIncident(incident.status, 'failed')) continue;
      incident.status = 'failed';
      incident.updatedAt = now;
      incident.lastError = 'Interrupted by server restart';
      incident.timeline.push({
        id: crypto.randomUUID(),
        timestamp: now,
        phase: 'resolution',
        status: 'warning',
        title: 'Recovered interrupted incident',
        detail: 'Server restarted while this playbook run was in progress; marked failed so monitoring can resume cleanly.',
      });
      this.store.saveIncident(incident);
      changed = true;
    }
    if (changed) this.host.onChange();
  }

  getConfig(): MonitoringConfig {
    return this.store.getMonitoringConfig();
  }

  saveConfig(input: MonitoringConfigInput): MonitoringConfig {
    const current = this.store.getMonitoringConfig();
    const definedUpdates = Object.fromEntries(
      Object.entries(input).filter(([, value]) => value !== undefined),
    );
    const saved = monitoringConfigSchema.parse({ ...current, ...definedUpdates });
    this.store.saveMonitoringConfig(saved);
    this.host.onChange();
    return saved;
  }

  listPlaybooks(): Playbook[] {
    return mergePlaybooks(this.store.listStoredPlaybooks());
  }

  getPlaybook(id: string): Playbook | undefined {
    return this.listPlaybooks().find((p) => p.id === id);
  }

  createPlaybook(input: NormalizedPlaybookInput): Playbook {
    const now = this.nowFn().toISOString();
    const playbook: Playbook = {
      id: `pb-${crypto.randomUUID().slice(0, 8)}`,
      ...input,
      builtin: false,
      updatedAt: now,
    };
    this.store.savePlaybook(playbook);
    this.host.onChange();
    return playbook;
  }

  updatePlaybook(id: string, input: NormalizedPlaybookInput): Playbook | undefined {
    const isBuiltin = BUILTIN_PLAYBOOKS.some((b) => b.id === id);
    if (!isBuiltin && !this.store.getStoredPlaybook(id)) {
      return undefined;
    }
    const now = this.nowFn().toISOString();
    const updated: Playbook = {
      id,
      ...input,
      builtin: isBuiltin,
      updatedAt: now,
    };
    this.store.savePlaybook(updated);
    this.host.onChange();
    return updated;
  }

  deletePlaybook(id: string): boolean {
    const deleted = this.store.deletePlaybook(id);
    if (deleted) this.host.onChange();
    return deleted;
  }

  listIncidents(limit = 100): Incident[] {
    return this.store.listIncidents(limit);
  }

  getIncident(id: string): Incident | undefined {
    return this.store.getIncident(id);
  }

  deleteIncident(id: string): boolean {
    const deleted = this.store.deleteIncident(id);
    if (deleted) this.host.onChange();
    return deleted;
  }

  resolveIncident(id: string): Incident | undefined {
    const incident = this.store.getIncident(id);
    if (!incident) return undefined;
    if (!isActiveIncidentStatus(incident.status)) return incident;

    const now = this.nowFn().toISOString();
    for (const rem of incident.plannedRemediations) {
      if (rem.status === 'pending_approval') {
        rem.status = 'skipped';
        rem.result = 'Resolved manually by operator';
      }
    }
    incident.status = 'resolved';
    incident.updatedAt = now;
    incident.resolvedAt = now;
    incident.timeline.push({
      id: crypto.randomUUID(),
      timestamp: now,
      phase: 'resolution',
      status: 'ok',
      title: 'Resolved by operator',
      detail: 'Incident was manually marked resolved.',
    });
    this.store.saveIncident(incident);
    this.host.onChange();
    return incident;
  }

  listChanges(options?: { entityId?: string; limit?: number }): EntityChange[] {
    return this.store.listEntityChanges(options);
  }

  async onTopologyChanged(): Promise<void> {
    if (this.stopped) return;
    try {
      await this.scan();
    } catch (error) {
      console.error(`Monitoring scan error: ${messageOf(error)}`);
    }
  }

  async scan(): Promise<ScanResult> {
    const nowDate = this.nowFn();
    const now = nowDate.toISOString();
    const connectors = this.host.connectors();
    const connectorTypeById = new Map(connectors.map((c) => [c.id, c.type]));
    const topology = this.host.topology();

    const previous = this.store.getEntityStates();
    const { next, changes } = diffTopologyStates(previous, topology, connectorTypeById, now);
    this.store.saveEntityStates(next);
    this.store.recordEntityChanges(changes);

    const config = this.store.getMonitoringConfig();
    const resolved: Incident[] = [];
    const opened: Incident[] = [];

    if (config.autoResolveOnRecovery) {
      const entityById = new Map(topology.entities.map((e) => [e.id, e]));
      for (const incident of this.store.listIncidents(200)) {
        if (!isActiveIncidentStatus(incident.status)) continue;
        if (this.activeRuns.has(incident.entityId)) continue;
        const entity = entityById.get(incident.entityId);
        if (!entity || entity.status !== 'up') continue;
        if (!canTransitionIncident(incident.status, 'resolved')) continue;

        for (const rem of incident.plannedRemediations) {
          if (rem.status === 'pending_approval') {
            rem.status = 'skipped';
            rem.result = 'Entity recovered before remediation';
          }
        }
        incident.status = 'resolved';
        incident.restored = true;
        incident.updatedAt = now;
        incident.resolvedAt = now;
        incident.timeline.push({
          id: crypto.randomUUID(),
          timestamp: now,
          phase: 'resolution',
          status: 'ok',
          title: 'Recovered automatically',
          detail: `${entity.name} returned to healthy (up) status in topology.`,
        });
        this.store.saveIncident(incident);
        resolved.push(incident);
      }
    }

    if (config.enabled) {
      const playbooks = this.listPlaybooks();
      const changeByEntity = new Map<string, EntityChange>();
      for (const change of changes) {
        if (change.changeType === 'status_changed' && !changeByEntity.has(change.entityId)) {
          changeByEntity.set(change.entityId, change);
        }
      }

      for (const entity of topology.entities) {
        if (this.activeRuns.has(entity.id)) continue;
        const connectorTypes = next[entity.id]?.connectorTypes ?? [];
        const playbook = matchPlaybook(playbooks, entity, connectorTypes);
        if (!playbook) continue;

        if (this.store.getActiveIncidentForEntity(entity.id)) continue;

        if (config.cooldownMinutes > 0) {
          const latest = this.store.getLatestIncidentForEntity(entity.id);
          if (latest) {
            const elapsedMs = nowDate.getTime() - Date.parse(latest.openedAt);
            if (Number.isFinite(elapsedMs) && elapsedMs < config.cooldownMinutes * 60_000) {
              continue;
            }
          }
        }

        const triggerReason =
          changeByEntity.get(entity.id)?.summary ?? `${entity.name} detected as ${entity.status}`;
        const incident = this.createIncident(entity, playbook, playbook.mode, triggerReason, topology, connectors, now);
        this.store.saveIncident(incident);
        opened.push(incident);

        void this.runSerialized(entity.id, () => this.executeAgentSafe(incident, playbook));
      }
    }

    if (changes.length > 0 || opened.length > 0 || resolved.length > 0) {
      this.host.onChange();
    }

    return { changes, opened, resolved };
  }

  async triggerTroubleshooting(input: TriggerTroubleshootingInput): Promise<Incident> {
    const topology = this.host.topology();
    const entity = topology.entities.find((e) => e.id === input.entityId);
    if (!entity) {
      throw new MonitoringNotFoundError(`Entity "${input.entityId}" was not found in the current topology.`);
    }

    const connectors = this.host.connectors();
    const connectorTypeById = new Map(connectors.map((c) => [c.id, c.type]));
    const connectorTypes = [
      ...new Set(
        entity.sources
          .map((sourceId) => connectorTypeById.get(sourceId))
          .filter((type): type is string => Boolean(type)),
      ),
    ];

    let playbook: Playbook | undefined;
    if (input.playbookId) {
      playbook = this.getPlaybook(input.playbookId);
      if (!playbook) {
        throw new MonitoringInputError(`Playbook "${input.playbookId}" does not exist.`);
      }
    } else {
      const playbooks = this.listPlaybooks();
      const syntheticEntity: Entity = entity.status === 'up' ? { ...entity, status: 'down' } : entity;
      playbook =
        matchPlaybook(playbooks, syntheticEntity, connectorTypes) ??
        this.getPlaybook('builtin-generic-outage-rca') ??
        playbooks[0];
    }

    if (!playbook) {
      throw new MonitoringInputError('No troubleshooting playbooks are available.');
    }

    const mode = input.mode ?? playbook.mode;
    const now = this.nowFn().toISOString();
    const incident = this.createIncident(
      entity,
      playbook,
      mode,
      `Manual troubleshooting triggered for ${entity.name}`,
      topology,
      connectors,
      now,
    );
    this.store.saveIncident(incident);
    this.host.onChange();

    return this.runSerialized(entity.id, () => this.executeAgentSafe(incident, playbook));
  }

  async approveRemediation(incidentId: string, input: ApproveRemediationInput): Promise<Incident> {
    const existing = this.store.getIncident(incidentId);
    if (!existing) {
      throw new MonitoringNotFoundError(`Incident "${incidentId}" was not found.`);
    }
    if (existing.status !== 'awaiting_approval') {
      throw new MonitoringInputError(
        `Incident "${incidentId}" is not awaiting approval (current status: ${existing.status}).`,
      );
    }

    const playbook =
      this.getPlaybook(existing.playbookId) ??
      this.getPlaybook('builtin-generic-outage-rca') ??
      BUILTIN_PLAYBOOKS[BUILTIN_PLAYBOOKS.length - 1]!;

    return this.runSerialized(existing.entityId, async () => {
      const fresh = this.store.getIncident(incidentId);
      if (!fresh) throw new MonitoringNotFoundError(`Incident "${incidentId}" was not found.`);
      if (fresh.status !== 'awaiting_approval') {
        throw new MonitoringInputError(
          `Incident "${incidentId}" is not awaiting approval (current status: ${fresh.status}).`,
        );
      }
      try {
        return await resumePlaybookAgent(fresh, playbook, input, this.agentDeps());
      } catch (error) {
        return this.failIncident(fresh, error);
      }
    });
  }

  private createIncident(
    entity: Entity,
    playbook: Playbook,
    mode: PlaybookMode,
    triggerReason: string,
    topology: Topology,
    connectors: StoredConnector[],
    now: string,
  ): Incident {
    const matchingConnector =
      connectors.find((c) => c.type === 'kubernetes' && entity.sources.includes(c.id)) ??
      connectors.find((c) => entity.sources.includes(c.id));

    return {
      id: `inc-${crypto.randomUUID().slice(0, 8)}`,
      version: 1,
      entityId: entity.id,
      correlatedEntityIds: [],
      entityName: entity.name,
      entityKind: entity.kind,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      ...(matchingConnector ? { connectorId: matchingConnector.id, connectorType: matchingConnector.type } : {}),
      playbookId: playbook.id,
      playbookName: playbook.name,
      mode,
      status: 'open',
      severity: assessIncidentSeverity(entity, topology),
      triggerReason,
      attemptCount: 0,
      openedAt: now,
      updatedAt: now,
      restored: false,
      timeline: [
        {
          id: crypto.randomUUID(),
          timestamp: now,
          phase: 'detection',
          status: entity.status === 'down' ? 'error' : 'info',
          title: 'Incident opened',
          detail: `${triggerReason} (playbook: ${playbook.name}, mode: ${mode})`,
        },
      ],
      plannedRemediations: [],
    };
  }

  private agentDeps(): AgentDependencies {
    return {
      store: this.store,
      topology: () => this.host.topology(),
      connectors: () => this.host.connectors(),
      resolveConnectorConfig: (connector) => this.host.resolveConnectorConfig(connector),
      k8sClientFactory: this.k8sClientFactory,
      fetchImpl: this.fetchImpl,
      onPersist: (incident) => {
        this.store.saveIncident(incident);
        this.host.onChange();
      },
      triggerSync: this.host.triggerSync,
      now: this.nowFn,
      signal: this.abort.signal,
    };
  }

  private async executeAgentSafe(incident: Incident, playbook: Playbook): Promise<Incident> {
    try {
      return await runPlaybookAgent(incident, playbook, this.agentDeps());
    } catch (error) {
      return this.failIncident(incident, error);
    }
  }

  private failIncident(incident: Incident, error: unknown): Incident {
    const errMsg = messageOf(error);
    const now = this.nowFn().toISOString();
    incident.lastError = errMsg;
    incident.updatedAt = now;
    if (canTransitionIncident(incident.status, 'failed')) {
      incident.status = 'failed';
    }
    incident.timeline.push({
      id: crypto.randomUUID(),
      timestamp: now,
      phase: 'resolution',
      status: 'error',
      title: 'Playbook execution failed',
      detail: errMsg,
    });
    this.store.saveIncident(incident);
    this.host.onChange();
    return incident;
  }

  private runSerialized<T>(entityId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.activeRuns.get(entityId) ?? Promise.resolve();
    const resultPromise = previous.catch(() => {}).then(fn);
    const tracked = resultPromise.then(
      () => undefined,
      () => undefined,
    );
    this.activeRuns.set(entityId, tracked);
    void tracked.finally(() => {
      if (this.activeRuns.get(entityId) === tracked) {
        this.activeRuns.delete(entityId);
      }
    });
    return resultPromise;
  }
}
