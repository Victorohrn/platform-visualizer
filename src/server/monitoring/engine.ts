import type { Entity, Topology } from '../../shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  canTransitionIncident,
  diffTopologyStates,
  isActiveIncidentStatus,
  isModeEscalation,
  matchPlaybook,
  mergePlaybooks,
  monitoringConfigSchema,
  type ApproveRemediationInput,
  type AuditEvent,
  type AuditOutcome,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type MonitoringConfigInput,
  type NormalizedPlaybookInput,
  type Playbook,
  type PlaybookMode,
  type ScanResponse,
  type TriggerTroubleshootingInput,
} from '../../shared/monitoring.ts';
import type { ActorContext } from '../auth.ts';
import { messageOf, type Config } from '../connectors/contract.ts';
import { IncidentConflictError, type Store, type StoredConnector } from '../store.ts';
import {
  MonitoringConflictError,
  MonitoringForbiddenError,
  MonitoringInputError,
  MonitoringNotFoundError,
  assessIncidentSeverity,
  computeCanonicalTargetKey,
  defaultK8sClientFactory,
  resumePlaybookAgent,
  runPlaybookAgent,
  type AgentDependencies,
  type K8sClientFactory,
} from './agent.ts';
import type { VerifyHealthOptions } from './kubernetes.ts';
import { redactText } from './redact.ts';

export {
  MonitoringConflictError,
  MonitoringForbiddenError,
  MonitoringInputError,
  MonitoringNotFoundError,
};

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
  verifyOptions?: Pick<VerifyHealthOptions, 'timeoutMs' | 'pollIntervalMs'>;
}

const SYSTEM_ACTOR: ActorContext = { actor: 'system-monitor', role: 'admin', authMode: 'loopback', verifiedIdentity: true };
const LOCAL_ACTOR: ActorContext = { actor: 'local-operator', role: 'admin', authMode: 'loopback', verifiedIdentity: true };
const SHUTDOWN_DRAIN_MS = 10_000;

const KIND_PRIORITY: Record<string, number> = {
  server: 0,
  database: 1,
  workload: 2,
  load_balancer: 3,
  service: 4,
  ingress: 5,
};

function entityPriority(entity: Entity): number {
  return KIND_PRIORITY[entity.kind] ?? 6;
}

function streakOpenedKey(entityId: string): string {
  return `opened:${entityId}`;
}

function streakSinceKey(entityId: string): string {
  return `since:${entityId}`;
}

export class MonitorEngine {
  private readonly store: Store;
  private readonly host: MonitorEngineHost;
  private readonly fetchImpl: typeof fetch;
  private readonly k8sClientFactory: K8sClientFactory;
  private readonly nowFn: () => Date;
  private readonly verifyOptions?: Pick<VerifyHealthOptions, 'timeoutMs' | 'pollIntervalMs'>;
  private readonly targetQueues = new Map<string, Promise<void>>();
  private readonly incidentAborts = new Map<string, AbortController>();
  private readonly waiters: (() => void)[] = [];
  private activeGlobalRuns = 0;
  private abort = new AbortController();
  private stopped = false;

  constructor(store: Store, host: MonitorEngineHost, options: MonitorEngineOptions = {}) {
    this.store = store;
    this.host = host;
    this.fetchImpl = options.fetch ?? fetch;
    this.k8sClientFactory = options.k8sClientFactory ?? defaultK8sClientFactory;
    this.nowFn = options.now ?? (() => new Date());
    this.verifyOptions = options.verifyOptions;
  }

  start(): void {
    this.stopped = false;
    this.abort = new AbortController();
    this.reconcileInterruptedIncidents();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.abort.abort();
    for (const controller of this.incidentAborts.values()) {
      controller.abort();
    }
    // Wake any semaphore waiters so they see aborted/stopped state promptly.
    while (this.waiters.length > 0) {
      this.waiters.shift()?.();
    }
    let timer: NodeJS.Timeout | undefined;
    await Promise.race([
      this.waitForIdle(),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, SHUTDOWN_DRAIN_MS);
        timer.unref();
      }),
    ]);
    if (timer) clearTimeout(timer);
  }

  async waitForIdle(): Promise<void> {
    while (this.targetQueues.size > 0) {
      await Promise.all([...this.targetQueues.values()]);
    }
  }

  recordAudit(
    actor: ActorContext,
    action: string,
    targetType: string,
    targetId: string,
    outcome: AuditOutcome,
    detail: string,
    metadata?: Record<string, unknown>,
  ): void {
    this.store.appendAuditEvent({
      id: crypto.randomUUID(),
      timestamp: this.nowFn().toISOString(),
      actor: actor.actor,
      role: actor.role,
      action,
      targetType,
      targetId,
      outcome,
      detail: redactText(detail),
      ...(metadata ? { metadata } : {}),
    });
  }

  listAuditEvents(limit = 200): AuditEvent[] {
    return this.store.listAuditEvents(limit);
  }

  private reconcileInterruptedIncidents(): void {
    const now = this.nowFn().toISOString();
    let changed = false;
    for (const incident of this.store.listActiveIncidents()) {
      if (incident.status === 'awaiting_approval' || incident.status === 'remediated_unverified') {
        continue;
      }

      const executingRemediations = incident.plannedRemediations.filter((r) => r.status === 'executing');
      if (
        (incident.status === 'remediating' || incident.status === 'verifying') &&
        executingRemediations.length > 0 &&
        canTransitionIncident(incident.status, 'remediated_unverified')
      ) {
        const opIds = executingRemediations
          .map((r) => r.executionPlan?.operationId)
          .filter((id): id is string => Boolean(id));
        incident.status = 'remediated_unverified';
        incident.updatedAt = now;
        incident.lastError = 'Server restarted while remediation was executing; verify cluster state before retrying';
        incident.timeline.push({
          id: crypto.randomUUID(),
          timestamp: now,
          phase: 'resolution',
          status: 'warning',
          title: 'Remediation interrupted by restart',
          detail:
            opIds.length > 0
              ? `Server restarted while remediation operation(s) ${opIds.join(', ')} were executing. Marked remediated_unverified so cluster state is verified before any retry.`
              : 'Server restarted while remediation was executing. Marked remediated_unverified so cluster state is verified before any retry.',
        });
        this.store.saveIncident(incident, incident.version);
        changed = true;
        continue;
      }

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
      this.store.saveIncident(incident, incident.version);
      changed = true;
    }
    if (changed) this.host.onChange();
  }

  getConfig(): MonitoringConfig {
    return this.store.getMonitoringConfig();
  }

  saveConfig(input: MonitoringConfigInput, actor: ActorContext = LOCAL_ACTOR): MonitoringConfig {
    const current = this.store.getMonitoringConfig();
    const definedUpdates = Object.fromEntries(
      Object.entries(input).filter(([, value]) => value !== undefined),
    );
    const saved = monitoringConfigSchema.parse({ ...current, ...definedUpdates });
    this.store.saveMonitoringConfig(saved);
    this.recordAudit(
      actor,
      'monitoring.config.update',
      'monitoring_config',
      'default',
      'succeeded',
      `Updated monitoring config (enabled=${saved.enabled}, remediationEnabled=${saved.remediationEnabled}, emergencyStop=${saved.emergencyStop})`,
    );
    this.host.onChange();
    return saved;
  }

  listPlaybooks(): Playbook[] {
    return mergePlaybooks(this.store.listStoredPlaybooks());
  }

  getPlaybook(id: string): Playbook | undefined {
    return this.listPlaybooks().find((p) => p.id === id);
  }

  createPlaybook(input: NormalizedPlaybookInput, actor: ActorContext = LOCAL_ACTOR): Playbook {
    const now = this.nowFn().toISOString();
    const playbook: Playbook = {
      id: `pb-${crypto.randomUUID().slice(0, 8)}`,
      ...input,
      builtin: false,
      updatedAt: now,
    };
    this.store.savePlaybook(playbook);
    this.recordAudit(
      actor,
      'monitoring.playbook.create',
      'playbook',
      playbook.id,
      'succeeded',
      `Created playbook "${playbook.name}" (mode=${playbook.mode})`,
    );
    this.host.onChange();
    return playbook;
  }

  updatePlaybook(
    id: string,
    input: NormalizedPlaybookInput,
    actor: ActorContext = LOCAL_ACTOR,
  ): Playbook | undefined {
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
    this.recordAudit(
      actor,
      'monitoring.playbook.update',
      'playbook',
      id,
      'succeeded',
      `Updated playbook "${updated.name}" (mode=${updated.mode}, enabled=${updated.enabled})`,
    );
    this.host.onChange();
    return updated;
  }

  deletePlaybook(id: string, actor: ActorContext = LOCAL_ACTOR): boolean {
    const deleted = this.store.deletePlaybook(id);
    if (deleted) {
      this.recordAudit(
        actor,
        'monitoring.playbook.delete',
        'playbook',
        id,
        'succeeded',
        `Deleted playbook or override "${id}"`,
      );
      this.host.onChange();
    }
    return deleted;
  }

  listIncidents(limit = 100): Incident[] {
    return this.store.listIncidents(limit);
  }

  getIncident(id: string): Incident | undefined {
    return this.store.getIncident(id);
  }

  async deleteIncident(id: string, actor: ActorContext = LOCAL_ACTOR): Promise<boolean> {
    const existing = this.store.getIncident(id);
    if (!existing) return false;

    const targetKey = existing.canonicalTargetKey ?? `entity:${existing.entityId}`;
    return this.runSerialized(targetKey, async () => {
      const fresh = this.store.getIncident(id);
      if (!fresh) return false;

      if (isActiveIncidentStatus(fresh.status)) {
        this.recordAudit(
          actor,
          'monitoring.incident.delete',
          'incident',
          id,
          'denied',
          `Refused to delete active incident ${id} (status=${fresh.status})`,
        );
        throw new MonitoringConflictError(
          `Cannot delete active incident "${id}" (status: ${fresh.status}); resolve it first.`,
        );
      }

      const hasExecutedRemediation = fresh.plannedRemediations.some(
        (r) => r.status === 'executed' || r.status === 'executing',
      );
      if (hasExecutedRemediation) {
        this.recordAudit(
          actor,
          'monitoring.incident.delete',
          'incident',
          id,
          'denied',
          `Refused to delete incident ${id} with executed remediation for audit preservation`,
        );
        throw new MonitoringConflictError(
          `Cannot delete incident "${id}" because it contains executed remediation actions (preserved for audit trail).`,
        );
      }

      const deleted = this.store.deleteIncident(id);
      if (deleted) {
        this.recordAudit(
          actor,
          'monitoring.incident.delete',
          'incident',
          id,
          'succeeded',
          `Deleted incident ${id} (${fresh.entityName})`,
        );
        this.host.onChange();
      }
      return deleted;
    });
  }

  async resolveIncident(id: string, actor: ActorContext = LOCAL_ACTOR): Promise<Incident | undefined> {
    const existing = this.store.getIncident(id);
    if (!existing) return undefined;

    // Abort any active playbook run for this incident immediately so it cannot overwrite our resolution.
    this.incidentAborts.get(id)?.abort();

    const targetKey = existing.canonicalTargetKey ?? `entity:${existing.entityId}`;
    return this.runSerialized(targetKey, async () => {
      const fresh = this.store.getIncident(id);
      if (!fresh) return undefined;
      if (!isActiveIncidentStatus(fresh.status)) return fresh;

      const now = this.nowFn().toISOString();
      for (const rem of fresh.plannedRemediations) {
        if (rem.status === 'pending_approval' || rem.status === 'approved') {
          rem.status = 'skipped';
          rem.result = `Resolved manually by ${actor.actor}`;
        }
      }
      fresh.status = 'resolved';
      fresh.resolvedBy = actor.actor;
      fresh.updatedAt = now;
      fresh.resolvedAt = now;
      fresh.timeline.push({
        id: crypto.randomUUID(),
        timestamp: now,
        phase: 'resolution',
        status: 'ok',
        title: 'Resolved by operator',
        detail: `Incident was manually marked resolved by ${actor.actor}.`,
      });
      const saved = this.store.saveIncident(fresh, fresh.version);
      this.recordAudit(
        actor,
        'monitoring.incident.resolve',
        'incident',
        id,
        'succeeded',
        `Resolved incident ${id} (${fresh.entityName})`,
      );
      this.host.onChange();
      return saved;
    });
  }

  listChanges(options?: { entityId?: string; limit?: number }): EntityChange[] {
    return this.store.listEntityChanges(options);
  }

  async onTopologyChanged(): Promise<void> {
    if (this.stopped) return;
    try {
      await this.scan(SYSTEM_ACTOR);
    } catch (error) {
      console.error(`Monitoring scan error: ${messageOf(error)}`);
    }
  }

  async scan(actor: ActorContext = SYSTEM_ACTOR): Promise<ScanResponse> {
    if (this.stopped) {
      throw new MonitoringConflictError('Monitoring engine is stopping; scan rejected.');
    }

    const nowDate = this.nowFn();
    const now = nowDate.toISOString();
    const connectors = this.host.connectors();
    const connectorTypeById = new Map(connectors.map((c) => [c.id, c.type]));
    const topology = this.host.topology();

    const previous = this.store.getEntityStates();
    const { next, changes } = diffTopologyStates(previous, topology, connectorTypeById, now);

    const prevStreaks = this.store.getFailureStreaks();
    const nextStreaks: Record<string, number> = {};
    const entityById = new Map(topology.entities.map((e) => [e.id, e]));

    for (const entity of topology.entities) {
      if (entity.status === 'down' || entity.status === 'unknown') {
        nextStreaks[entity.id] = (prevStreaks[entity.id] ?? 0) + 1;
        const prevOpened = prevStreaks[streakOpenedKey(entity.id)];
        if (prevOpened) nextStreaks[streakOpenedKey(entity.id)] = prevOpened;
        const prevSince = prevStreaks[streakSinceKey(entity.id)];
        nextStreaks[streakSinceKey(entity.id)] =
          prevSince && prevSince > 0 ? prevSince : Math.floor(nowDate.getTime() / 1000);
      }
      // Entities in 'up' status have their streaks and outage-opened flags cleared.
    }

    const config = this.store.getMonitoringConfig();
    const resolved: Incident[] = [];
    const opened: Incident[] = [];

    if (config.autoResolveOnRecovery) {
      for (const incident of this.store.listActiveIncidents()) {
        const targetKey = incident.canonicalTargetKey ?? `entity:${incident.entityId}`;
        if (this.targetQueues.has(targetKey)) continue;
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
        incident.recoveredAt = now;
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
        const saved = this.store.saveIncident(incident, incident.version);
        resolved.push(saved);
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

      // Sort entities primary-first: server, database, workload BEFORE load_balancer, service, ingress.
      const sortedEntities = [...topology.entities].sort(
        (a, b) => entityPriority(a) - entityPriority(b) || a.id.localeCompare(b.id),
      );

      interface OpenCandidate {
        entity: Entity;
        playbook: Playbook;
        targetKey: string;
        triggerReason: string;
        failureObservedAt: string;
        correlatedEntities: Entity[];
      }

      const candidatesByTarget = new Map<string, OpenCandidate>();

      for (const entity of sortedEntities) {
        const connectorTypes = next[entity.id]?.connectorTypes ?? [];
        const playbook = matchPlaybook(playbooks, entity, connectorTypes);
        if (!playbook) continue;

        const targetKey = computeCanonicalTargetKey(entity, topology, connectors);
        if (this.targetQueues.has(targetKey)) continue;

        // Deduplicate against an already-active incident on the same canonicalTargetKey.
        const existingActive = this.store.getActiveIncidentByTargetKey(targetKey);
        if (existingActive) {
          if (entity.id !== existingActive.entityId && !existingActive.correlatedEntityIds.includes(entity.id)) {
            existingActive.correlatedEntityIds.push(entity.id);
            existingActive.updatedAt = now;
            existingActive.timeline.push({
              id: crypto.randomUUID(),
              timestamp: now,
              phase: 'detection',
              status: 'info',
              title: 'Correlated downstream symptom',
              detail: `${entity.kind} ${entity.name} (${entity.id}) is also ${entity.status} on the same target ${targetKey}; linked instead of opening a duplicate incident.`,
            });
            this.store.saveIncident(existingActive, existingActive.version);
          }
          nextStreaks[streakOpenedKey(entity.id)] = 1;
          continue;
        }

        // Deduplicate against another candidate already selected in this scan for the same canonicalTargetKey.
        const pendingCandidate = candidatesByTarget.get(targetKey);
        if (pendingCandidate) {
          if (entity.id !== pendingCandidate.entity.id) {
            pendingCandidate.correlatedEntities.push(entity);
          }
          continue;
        }

        // Debounce: require N consecutive failing observations before opening an automatic incident.
        const streakCount = nextStreaks[entity.id] ?? 0;
        if (streakCount < config.consecutiveFailuresBeforeOpen) {
          continue;
        }

        // Edge-triggered outage tracking: do not reopen for a continuous outage while still down.
        if (nextStreaks[streakOpenedKey(entity.id)]) {
          continue;
        }

        if (config.cooldownMinutes > 0) {
          const latest = this.store.getLatestIncidentForEntity(entity.id);
          if (latest) {
            const elapsedMs = nowDate.getTime() - Date.parse(latest.openedAt);
            if (Number.isFinite(elapsedMs) && elapsedMs < config.cooldownMinutes * 60_000) {
              continue;
            }
          }
        }

        const sinceSec = nextStreaks[streakSinceKey(entity.id)];
        const failureObservedAt = sinceSec ? new Date(sinceSec * 1000).toISOString() : now;
        const triggerReason =
          changeByEntity.get(entity.id)?.summary ?? `${entity.name} detected as ${entity.status}`;

        candidatesByTarget.set(targetKey, {
          entity,
          playbook,
          targetKey,
          triggerReason,
          failureObservedAt,
          correlatedEntities: [],
        });
      }

      const candidates = [...candidatesByTarget.values()];
      const massOutageTriggered = candidates.length >= config.massOutageThreshold;
      if (massOutageTriggered) {
        this.recordAudit(
          actor,
          'monitoring.circuit_breaker.mass_outage',
          'cluster',
          'mass-outage',
          'allowed',
          `Mass outage circuit breaker tripped: ${candidates.length} targets failing simultaneously (threshold=${config.massOutageThreshold}); forcing dry_run diagnostic-only mode.`,
          { failingTargets: candidates.length, threshold: config.massOutageThreshold },
        );
      }

      for (const candidate of candidates) {
        const effectiveMode: PlaybookMode = massOutageTriggered ? 'dry_run' : candidate.playbook.mode;
        const incident = this.createIncident(
          candidate.entity,
          candidate.playbook,
          effectiveMode,
          candidate.triggerReason,
          topology,
          connectors,
          now,
          {
            canonicalTargetKey: candidate.targetKey,
            failureObservedAt: candidate.failureObservedAt,
            triggeredBy: actor.actor,
            correlatedEntityIds: candidate.correlatedEntities.map((e) => e.id),
          },
        );
        if (massOutageTriggered) {
          incident.timeline.push({
            id: crypto.randomUUID(),
            timestamp: now,
            phase: 'decision',
            status: 'warning',
            title: 'Mass outage circuit breaker active',
            detail: `${candidates.length} targets failed simultaneously (threshold ${config.massOutageThreshold}); suppressing automatic mutations in dry-run mode.`,
          });
        }
        for (const symptom of candidate.correlatedEntities) {
          incident.timeline.push({
            id: crypto.randomUUID(),
            timestamp: now,
            phase: 'detection',
            status: 'info',
            title: 'Correlated downstream symptom',
            detail: `${symptom.kind} ${symptom.name} (${symptom.id}) failed on the same backing target ${candidate.targetKey}.`,
          });
        }

        const saved = this.store.saveIncident(incident);
        opened.push(saved);

        nextStreaks[streakOpenedKey(candidate.entity.id)] = 1;
        for (const symptom of candidate.correlatedEntities) {
          nextStreaks[streakOpenedKey(symptom.id)] = 1;
        }

        void this.runSerialized(candidate.targetKey, () =>
          this.withConcurrencySlot(() => this.executeAgentSafe(saved, candidate.playbook, actor)),
        );
      }
    }

    this.store.commitTopologyObservation(next, changes, nextStreaks);

    if (actor.actor !== SYSTEM_ACTOR.actor || opened.length > 0 || resolved.length > 0) {
      this.recordAudit(
        actor,
        'monitoring.scan',
        'topology',
        'scan',
        'succeeded',
        `Scanned ${topology.entities.length} entities (${changes.length} changes, ${opened.length} opened, ${resolved.length} resolved)`,
      );
    }

    if (changes.length > 0 || opened.length > 0 || resolved.length > 0) {
      this.host.onChange();
    }

    return {
      scanned: topology.entities.length,
      changesDetected: changes.length,
      incidentsOpened: opened.length,
      incidentsResolved: resolved.length,
      changes,
      opened,
      resolved,
    };
  }

  async triggerTroubleshooting(
    input: TriggerTroubleshootingInput,
    actor: ActorContext = LOCAL_ACTOR,
  ): Promise<Incident> {
    if (this.stopped) {
      throw new MonitoringConflictError('Monitoring engine is stopping; cannot trigger troubleshooting.');
    }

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
      if (!playbook.enabled) {
        throw new MonitoringInputError(`Playbook "${playbook.name}" is disabled.`);
      }
    } else {
      const playbooks = this.listPlaybooks();
      const syntheticEntity: Entity = entity.status === 'up' ? { ...entity, status: 'down' } : entity;
      playbook =
        matchPlaybook(playbooks, syntheticEntity, connectorTypes) ??
        this.getPlaybook('builtin-generic-outage-rca') ??
        playbooks.find((p) => p.enabled);
    }

    if (!playbook) {
      throw new MonitoringInputError('No enabled troubleshooting playbooks are available.');
    }

    const mode = input.mode ?? playbook.mode;
    if (isModeEscalation(playbook.mode, mode)) {
      this.recordAudit(
        actor,
        'monitoring.troubleshoot.trigger',
        'playbook',
        playbook.id,
        'denied',
        `Denied mode escalation from "${playbook.mode}" to "${mode}" on playbook "${playbook.name}"`,
      );
      throw new MonitoringForbiddenError(
        `Cannot escalate playbook "${playbook.name}" from mode "${playbook.mode}" to "${mode}".`,
      );
    }

    const targetKey = computeCanonicalTargetKey(entity, topology, connectors);
    const existingActive = this.store.getActiveIncidentByTargetKey(targetKey);
    if (existingActive) {
      throw new MonitoringConflictError(
        `An active incident (${existingActive.id}) is already open for target ${targetKey}.`,
      );
    }

    const now = this.nowFn().toISOString();
    const incident = this.createIncident(
      entity,
      playbook,
      mode,
      `Manual troubleshooting triggered for ${entity.name}`,
      topology,
      connectors,
      now,
      {
        canonicalTargetKey: targetKey,
        failureObservedAt: now,
        triggeredBy: actor.actor,
      },
    );
    const saved = this.store.saveIncident(incident);
    this.recordAudit(
      actor,
      'monitoring.troubleshoot.trigger',
      'incident',
      saved.id,
      'allowed',
      `Triggered troubleshooting for ${entity.name} using playbook "${playbook.name}" (mode=${mode})`,
    );
    this.host.onChange();

    return this.runSerialized(targetKey, () =>
      this.withConcurrencySlot(() => this.executeAgentSafe(saved, playbook, actor)),
    );
  }

  async approveRemediation(
    incidentId: string,
    input: ApproveRemediationInput,
    actor: ActorContext = LOCAL_ACTOR,
  ): Promise<Incident> {
    if (this.stopped) {
      throw new MonitoringConflictError('Monitoring engine is stopping; cannot process approval.');
    }

    const existing = this.store.getIncident(incidentId);
    if (!existing) {
      throw new MonitoringNotFoundError(`Incident "${incidentId}" was not found.`);
    }
    if (existing.status !== 'awaiting_approval') {
      throw new MonitoringInputError(
        `Incident "${incidentId}" is not awaiting approval (current status: ${existing.status}).`,
      );
    }

    if (
      input.decision === 'approve' &&
      process.env.MONITORING_REQUIRE_SEPARATE_APPROVER === 'true' &&
      existing.triggeredBy &&
      existing.triggeredBy === actor.actor
    ) {
      this.recordAudit(
        actor,
        'monitoring.incident.approve',
        'incident',
        incidentId,
        'denied',
        `Rejected self-approval by ${actor.actor} because MONITORING_REQUIRE_SEPARATE_APPROVER=true`,
      );
      throw new MonitoringForbiddenError(
        'MONITORING_REQUIRE_SEPARATE_APPROVER is enabled: the approver must differ from the operator who triggered the incident.',
      );
    }

    const playbook =
      this.getPlaybook(existing.playbookId) ??
      this.getPlaybook('builtin-generic-outage-rca') ??
      BUILTIN_PLAYBOOKS[BUILTIN_PLAYBOOKS.length - 1]!;

    const targetKey = existing.canonicalTargetKey ?? `entity:${existing.entityId}`;
    return this.runSerialized(targetKey, () =>
      this.withConcurrencySlot(async () => {
        const fresh = this.store.getIncident(incidentId);
        if (!fresh) throw new MonitoringNotFoundError(`Incident "${incidentId}" was not found.`);
        if (fresh.status !== 'awaiting_approval') {
          throw new MonitoringInputError(
            `Incident "${incidentId}" is not awaiting approval (current status: ${fresh.status}).`,
          );
        }

        this.recordAudit(
          actor,
          `monitoring.incident.${input.decision}`,
          'incident',
          incidentId,
          'allowed',
          `${actor.actor} submitted decision "${input.decision}" for incident ${incidentId}`,
        );

        const runAbort = new AbortController();
        this.incidentAborts.set(fresh.id, runAbort);
        const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);
        try {
          const result = await resumePlaybookAgent(fresh, playbook, input, this.agentDeps(signal, actor));
          this.recordAudit(
            actor,
            `monitoring.incident.${input.decision}.outcome`,
            'incident',
            incidentId,
            result.status === 'failed' ? 'failed' : 'succeeded',
            `Incident ${incidentId} finished decision "${input.decision}" with status "${result.status}" (restored=${result.restored})`,
          );
          return result;
        } catch (error) {
          if (error instanceof MonitoringConflictError) {
            this.recordAudit(
              actor,
              `monitoring.incident.${input.decision}.outcome`,
              'incident',
              incidentId,
              'failed',
              `Remediation conflict on ${incidentId}: ${messageOf(error)}`,
            );
            throw error;
          }
          if (runAbort.signal.aborted || error instanceof IncidentConflictError) {
            return this.store.getIncident(fresh.id) ?? fresh;
          }
          const failed = this.failIncident(fresh, error);
          this.recordAudit(
            actor,
            `monitoring.incident.${input.decision}.outcome`,
            'incident',
            incidentId,
            'failed',
            `Incident ${incidentId} failed during approval execution: ${messageOf(error)}`,
          );
          return failed;
        } finally {
          if (this.incidentAborts.get(fresh.id) === runAbort) {
            this.incidentAborts.delete(fresh.id);
          }
        }
      }),
    );
  }

  private createIncident(
    entity: Entity,
    playbook: Playbook,
    mode: PlaybookMode,
    triggerReason: string,
    topology: Topology,
    connectors: StoredConnector[],
    now: string,
    extras: {
      canonicalTargetKey: string;
      failureObservedAt: string;
      triggeredBy: string;
      correlatedEntityIds?: string[];
    },
  ): Incident {
    const matchingConnector =
      connectors.find((c) => c.type === 'kubernetes' && c.enabled && entity.sources.includes(c.id)) ??
      connectors.find((c) => c.enabled && entity.sources.includes(c.id)) ??
      connectors.find((c) => entity.sources.includes(c.id));

    return {
      id: `inc-${crypto.randomUUID().slice(0, 8)}`,
      version: 1,
      entityId: entity.id,
      canonicalTargetKey: extras.canonicalTargetKey,
      correlatedEntityIds: extras.correlatedEntityIds ?? [],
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
      triggeredBy: extras.triggeredBy,
      attemptCount: 0,
      openedAt: now,
      updatedAt: now,
      failureObservedAt: extras.failureObservedAt,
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

  private agentDeps(signal: AbortSignal, actor: ActorContext): AgentDependencies {
    return {
      store: this.store,
      topology: () => this.host.topology(),
      connectors: () => this.host.connectors(),
      resolveConnectorConfig: (connector) => this.host.resolveConnectorConfig(connector),
      k8sClientFactory: this.k8sClientFactory,
      fetchImpl: this.fetchImpl,
      onPersist: (incident) => {
        const saved = this.store.saveIncident(incident, incident.version);
        this.host.onChange();
        return saved;
      },
      triggerSync: this.host.triggerSync,
      now: this.nowFn,
      signal,
      actor,
      ...(this.verifyOptions ? { verifyOptions: this.verifyOptions } : {}),
    };
  }

  private async executeAgentSafe(
    incident: Incident,
    playbook: Playbook,
    actor: ActorContext,
  ): Promise<Incident> {
    const runAbort = new AbortController();
    this.incidentAborts.set(incident.id, runAbort);
    const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);
    try {
      return await runPlaybookAgent(incident, playbook, this.agentDeps(signal, actor));
    } catch (error) {
      // If manually resolved / aborted or superseded by optimistic lock, never overwrite the newer incident state.
      if (runAbort.signal.aborted || error instanceof IncidentConflictError) {
        return this.store.getIncident(incident.id) ?? incident;
      }
      if (error instanceof MonitoringConflictError) {
        return this.failIncident(incident, error);
      }
      return this.failIncident(incident, error);
    } finally {
      if (this.incidentAborts.get(incident.id) === runAbort) {
        this.incidentAborts.delete(incident.id);
      }
    }
  }

  private failIncident(incident: Incident, error: unknown): Incident {
    const fresh = this.store.getIncident(incident.id) ?? incident;
    if (!isActiveIncidentStatus(fresh.status)) {
      return fresh;
    }
    const errMsg = redactText(messageOf(error));
    const now = this.nowFn().toISOString();
    fresh.lastError = errMsg;
    fresh.updatedAt = now;
    if (canTransitionIncident(fresh.status, 'failed')) {
      fresh.status = 'failed';
    }
    fresh.timeline.push({
      id: crypto.randomUUID(),
      timestamp: now,
      phase: 'resolution',
      status: 'error',
      title: 'Playbook execution failed',
      detail: errMsg,
    });
    const saved = this.store.saveIncident(fresh, fresh.version);
    this.host.onChange();
    return saved;
  }

  private async withConcurrencySlot<T>(fn: () => Promise<T>): Promise<T> {
    const limit = Math.max(1, this.store.getMonitoringConfig().maxConcurrentRuns);
    while (this.activeGlobalRuns >= limit && !this.stopped) {
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
    this.activeGlobalRuns += 1;
    try {
      return await fn();
    } finally {
      this.activeGlobalRuns -= 1;
      this.waiters.shift()?.();
    }
  }

  private runSerialized<T>(targetKey: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.targetQueues.get(targetKey) ?? Promise.resolve();
    const resultPromise = previous.catch(() => {}).then(fn);
    const tracked = resultPromise.then(
      () => undefined,
      () => undefined,
    );
    this.targetQueues.set(targetKey, tracked);
    void tracked.finally(() => {
      if (this.targetQueues.get(targetKey) === tracked) {
        this.targetQueues.delete(targetKey);
      }
    });
    return resultPromise;
  }
}
