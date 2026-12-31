import { layerOf, type Entity, type Topology } from '../../shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  STEP_ACTION_META,
  canTransitionIncident,
  diffTopologyStates,
  isActiveIncidentStatus,
  isModeEscalation,
  matchPlaybook,
  mergePlaybooks,
  monitoringConfigSchema,
  playbookMatchesTarget,
  type ApproveRemediationInput,
  type AuditEvent,
  type AuditOutcome,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type MonitoringConfigInput,
  type NormalizedPlaybookInput,
  type ObservedEntityState,
  type PlannedRemediation,
  type Playbook,
  type PlaybookMode,
  type RemediationLedgerEntry,
  type ScanResponse,
  type TriggerTroubleshootingInput,
} from '../../shared/monitoring.ts';
import {
  actorCanApproveRemediation,
  actorHasRole,
  isSeparateApproverRequired,
  remediationAuthPolicyError,
  type ActorContext,
  type AuthConfig,
} from '../auth.ts';
import { messageOf, type Config, type Snapshot } from '../connectors/contract.ts';
import { normalizeAddress } from '../net.ts';
import { resolveSources } from '../resolve.ts';
import {
  IncidentConflictError,
  type FailureStreakEntry,
  type Store,
  type StoredConnector,
} from '../store.ts';
import {
  MonitoringConflictError,
  MonitoringForbiddenError,
  MonitoringInputError,
  MonitoringNotFoundError,
  assessIncidentSeverity,
  captureInitialInspectedTarget,
  computeCanonicalTargetKey,
  computeClusterKey,
  computeConnectorConfigHash,
  defaultK8sClientFactory,
  entityMatchesCanonicalTargetKey,
  extractClusterUidFromSnapshot,
  liveNodeIdentityMatches,
  pinnedRawTargetStillHealthy,
  resolveK8sTarget,
  resumePlaybookAgent,
  runPlaybookAgent,
  snapshotClusterUidMatches,
  snapshotNodeIdentityMatches,
  snapshotWorkloadUidMatches,
  sourceRoutesToPlanTarget,
  type AgentDependencies,
  type K8sClientFactory,
  type SnapshotResolutionCache,
} from './agent.ts';
import type { VerifyHealthOptions } from './kubernetes.ts';
import { redactRecord, redactText } from './redact.ts';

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
  auth?: AuthConfig;
  fetch?: typeof fetch;
  k8sClientFactory?: K8sClientFactory;
  now?: () => Date;
  verifyOptions?: Pick<VerifyHealthOptions, 'timeoutMs' | 'pollIntervalMs'>;
}

const SYSTEM_ACTOR: ActorContext = { actor: 'system-monitor', role: 'admin', authMode: 'loopback', verifiedIdentity: true };
const LOCAL_ACTOR: ActorContext = { actor: 'local-operator', role: 'admin', authMode: 'loopback', verifiedIdentity: true };
const SHUTDOWN_DRAIN_MS = 10_000;
export const MASS_OUTAGE_RECENCY_MS = 24 * 60 * 60_000;
const RECOVERY_VERIFY_TIMEOUT_MS = 2_000;
const RECOVERY_VERIFY_POLL_MS = 500;
const RECOVERY_VERIFY_CONCURRENCY = 8;

async function runWithConcurrencyLimit<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, limit), items.length);
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIndex < items.length) {
        const currentIndex = nextIndex++;
        results[currentIndex] = await worker(items[currentIndex]!);
      }
    }),
  );
  return results;
}

interface StoredSnapshotEntry {
  connectorId: string;
  snapshot: Snapshot;
  stale?: boolean;
}

function extractClusterUidKeyFromSnapshots(
  sourceIds: ReadonlySet<string>,
  snapshots?: readonly StoredSnapshotEntry[],
): string | undefined {
  if (!snapshots || snapshots.length === 0) return undefined;
  for (const entry of snapshots) {
    if (!sourceIds.has(entry.connectorId)) continue;
    for (const found of entry.snapshot.entities) {
      if (found.kind !== 'cluster') continue;
      const uidKey = found.keys?.find((key) => key.startsWith('k8s-cluster:') && key.length > 'k8s-cluster:'.length);
      if (uidKey) return uidKey;
    }
  }
  return undefined;
}

export function computeFailureScopeKey(
  entity: Entity,
  topology: Topology,
  connectors: StoredConnector[],
  snapshots?: readonly StoredSnapshotEntry[],
  store?: Store,
  cache?: SnapshotResolutionCache,
): string {
  const k8sConnectorIds = new Set(connectors.filter((c) => c.type === 'kubernetes').map((c) => c.id));
  const k8sTarget = resolveK8sTarget(entity, topology, store, connectors, cache);
  const primary = k8sTarget?.entity ?? entity;
  const entityK8sSources = new Set(
    [...primary.sources, ...entity.sources].filter((id) => k8sConnectorIds.has(id)),
  );

  if (entityK8sSources.size > 0) {
    const entitiesById = new Map(topology.entities.map((e) => [e.id, e]));
    let clusterEntity: Entity | undefined;
    for (const link of topology.links) {
      if (link.from === primary.id && link.relation === 'part_of') {
        const candidate = entitiesById.get(link.to);
        if (candidate?.kind === 'cluster') {
          clusterEntity = candidate;
          break;
        }
      }
      if (link.to === primary.id && link.relation === 'runs_on') {
        const candidate = entitiesById.get(link.from);
        if (candidate?.kind === 'cluster') {
          clusterEntity = candidate;
          break;
        }
      }
    }
    if (!clusterEntity) {
      clusterEntity = topology.entities.find(
        (e) => e.kind === 'cluster' && e.sources.some((s) => entityK8sSources.has(s)),
      );
    }

    const clusterSources = new Set<string>([
      ...entityK8sSources,
      ...(clusterEntity?.sources ?? []),
    ]);
    const uidKey = extractClusterUidKeyFromSnapshots(clusterSources, snapshots);
    if (uidKey) {
      return uidKey;
    }
    return computeClusterKey(entity, k8sTarget, topology, connectors);
  }

  const primaryConnectorId =
    entity.sources[0] ?? connectors.find((c) => entity.sources.includes(c.id))?.id;
  if (primaryConnectorId) {
    return `connector:${primaryConnectorId}`;
  }
  return `entity:${entity.id}`;
}

function isRecentFailure(
  entityId: string,
  nowMs: number,
  streaks: Readonly<Record<string, FailureStreakEntry>>,
  entityStates?: Readonly<Record<string, ObservedEntityState>>,
): boolean {
  const streakFirstDown = streaks[entityId]?.firstDownAt;
  const stateEntry = entityStates?.[entityId];
  const stateDownSince =
    stateEntry && (stateEntry.status === 'down' || stateEntry.status === 'unknown')
      ? stateEntry.lastChangedAt
      : undefined;
  const downSince = streakFirstDown ?? stateDownSince;
  if (!downSince) return true;
  const downSinceMs = Date.parse(downSince);
  if (!Number.isFinite(downSinceMs)) return true;
  return nowMs - downSinceMs <= MASS_OUTAGE_RECENCY_MS;
}

function findFailingSourceIds(
  entity: Entity,
  snapshotByConnectorId: ReadonlyMap<string, StoredSnapshotEntry>,
): string[] {
  const sep = entity.id.indexOf(':');
  const rootConnectorId = sep > 0 ? entity.id.slice(0, sep) : undefined;
  const rootLocalId = sep > 0 ? entity.id.slice(sep + 1) : undefined;
  const rootFound =
    rootConnectorId && rootLocalId
      ? snapshotByConnectorId
          .get(rootConnectorId)
          ?.snapshot.entities.find((f) => f.id === rootLocalId)
      : undefined;
  const rootKeys = new Set(rootFound?.keys ?? []);
  const entityAddresses = new Set(entity.addresses.map((addr) => normalizeAddress(addr)));
  const entityLayer = layerOf(entity.kind);
  const entityNameLower = entity.name.toLowerCase();
  const entityGroup = entity.group ?? '';

  const strictDownSources: string[] = [];
  const failingSources: string[] = [];

  for (const sourceId of entity.sources) {
    const entry = snapshotByConnectorId.get(sourceId);
    if (!entry || entry.stale) continue;
    const matched = entry.snapshot.entities.filter((found) => {
      if (`${sourceId}:${found.id}` === entity.id) return true;
      if (rootKeys.size > 0 && found.keys?.some((k) => rootKeys.has(k))) return true;
      if (
        found.kind === entity.kind &&
        found.name.toLowerCase() === entityNameLower &&
        (found.group ?? '') === entityGroup
      ) {
        return true;
      }
      if (
        entityAddresses.size > 0 &&
        layerOf(found.kind) === entityLayer &&
        found.addresses?.some((addr) => entityAddresses.has(normalizeAddress(addr)))
      ) {
        return true;
      }
      return false;
    });
    if (matched.length === 0) continue;

    if (entity.status === 'down') {
      if (matched.some((f) => f.status === 'down')) {
        strictDownSources.push(sourceId);
      }
      if (matched.some((f) => f.status === 'down' || f.status === 'unknown')) {
        failingSources.push(sourceId);
      }
    } else if (entity.status === 'unknown') {
      if (matched.some((f) => f.status === 'unknown' || f.status === undefined)) {
        failingSources.push(sourceId);
      }
    }
  }

  if (entity.status === 'down' && strictDownSources.length > 0) {
    return strictDownSources;
  }
  return failingSources;
}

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

function parseLegacySourceStamps(stamp: string | undefined): Record<string, string> {
  if (!stamp || stamp === 'unobserved') return {};
  const parsed: Record<string, string> = {};
  for (const part of stamp.split('|')) {
    const eq = part.indexOf('=');
    if (eq > 0 && eq < part.length - 1) {
      parsed[part.slice(0, eq)] = part.slice(eq + 1);
    }
  }
  return parsed;
}

function isStrictlyNewerTimestamp(candidate: string, baseline: string): boolean {
  const candidateMs = Date.parse(candidate);
  const baselineMs = Date.parse(baseline);
  if (Number.isFinite(candidateMs) && Number.isFinite(baselineMs)) {
    return candidateMs > baselineMs;
  }
  return candidate > baseline;
}

function latestTimestampOf(stamps: Readonly<Record<string, string>>): string | undefined {
  let latest: string | undefined;
  for (const ts of Object.values(stamps)) {
    if (!latest || isStrictlyNewerTimestamp(ts, latest)) {
      latest = ts;
    }
  }
  return latest;
}

export class MonitorEngine {
  private readonly store: Store;
  private readonly host: MonitorEngineHost;
  private readonly auth: AuthConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly k8sClientFactory: K8sClientFactory;
  private readonly nowFn: () => Date;
  private readonly verifyOptions?: Pick<VerifyHealthOptions, 'timeoutMs' | 'pollIntervalMs'>;
  private readonly targetQueues = new Map<string, Promise<void>>();
  private readonly clusterLocks = new Map<string, Promise<void>>();
  private readonly incidentAborts = new Map<string, AbortController>();
  private readonly cancelledIncidents = new Set<string>();
  private readonly waiters: (() => void)[] = [];
  private activeGlobalRuns = 0;
  private activeRecoveryVerifications = 0;
  private recoveryVerifyWaiters: (() => void)[] = [];
  private readonly activeRecoveryIncidentIds = new Set<string>();
  private abort = new AbortController();
  private stopped = false;
  private recoveryCacheKey: string | undefined;
  private recoveryResolutionCache: SnapshotResolutionCache | undefined;

  constructor(store: Store, host: MonitorEngineHost, options: MonitorEngineOptions = {}) {
    this.store = store;
    this.host = host;
    this.auth = options.auth ?? { mode: 'loopback' };
    this.fetchImpl = options.fetch ?? fetch;
    this.k8sClientFactory = options.k8sClientFactory ?? defaultK8sClientFactory;
    this.nowFn = options.now ?? (() => new Date());
    this.verifyOptions = options.verifyOptions;
  }

  private computeResolutionCacheKey(connectors: readonly StoredConnector[]): string {
    const connectorStamps = connectors
      .map(
        (c) =>
          `${c.id}|${c.enabled ? '1' : '0'}|${c.lastSuccessAt ?? ''}|${c.lastAttemptAt ?? ''}|${c.lastError ?? ''}`,
      )
      .join(',');
    return `${this.store.snapshotVersion()}::${connectorStamps}`;
  }

  private getFreshResolutionCache(connectors: readonly StoredConnector[]): SnapshotResolutionCache {
    const key = this.computeResolutionCacheKey(connectors);
    if (this.recoveryCacheKey === key && this.recoveryResolutionCache) {
      return this.recoveryResolutionCache;
    }
    const snapshots = this.store.snapshots();
    const snapshotByConnectorId = new Map<string, StoredSnapshotEntry>(
      snapshots.map((entry) => [entry.connectorId, entry]),
    );
    const cache: SnapshotResolutionCache = {
      snapshotByConnectorId,
      entityMembers: resolveSources([...snapshots]).entityMembers,
    };
    this.recoveryCacheKey = key;
    this.recoveryResolutionCache = cache;
    return cache;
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
    while (this.recoveryVerifyWaiters.length > 0) {
      this.recoveryVerifyWaiters.shift()?.();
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
    while (this.targetQueues.size > 0 || this.clusterLocks.size > 0) {
      await Promise.all([...this.targetQueues.values(), ...this.clusterLocks.values()]);
    }
  }

  withClusterLock<T>(clusterKey: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.clusterLocks.get(clusterKey) ?? Promise.resolve();
    const resultPromise = previous.catch(() => {}).then(fn);
    const tracked = resultPromise.then(
      () => undefined,
      () => undefined,
    );
    this.clusterLocks.set(clusterKey, tracked);
    void tracked.finally(() => {
      if (this.clusterLocks.get(clusterKey) === tracked) {
        this.clusterLocks.delete(clusterKey);
      }
    });
    return resultPromise;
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
      ...(actor.authMode ? { authMode: actor.authMode } : {}),
      ...(actor.clientIp ? { clientIp: actor.clientIp } : {}),
      ...(actor.requestId ? { requestId: actor.requestId } : {}),
      ...(actor.userAgent ? { userAgent: actor.userAgent } : {}),
      action,
      targetType,
      targetId,
      outcome,
      detail: redactText(detail),
      ...(metadata ? { metadata: redactRecord(metadata) as Record<string, unknown> } : {}),
    });
  }

  listAuditEvents(limit = 200, outcome?: AuditOutcome): AuditEvent[] {
    return this.store.listAuditEvents(limit, outcome ? { outcome } : undefined);
  }

  private reconcileInterruptedIncidents(): void {
    const now = this.nowFn().toISOString();
    let changed = false;

    const buildRestartOutcomeEntries = (
      incident: Incident,
      interruptedRemediations: readonly PlannedRemediation[],
      reason: string,
    ) =>
      interruptedRemediations.map((rem) => {
        const plan = rem.executionPlan;
        const targetType = plan ? plan.resourceKind.toLowerCase() : incident.entityKind;
        const targetId = plan
          ? (plan.namespace ? `${plan.namespace}/${plan.resourceName}` : plan.resourceName)
          : rem.target;
        const detail =
          rem.result ?? 'Interrupted by server restart while PATCH was executing.';
        const auditEvent: AuditEvent = {
          id: crypto.randomUUID(),
          timestamp: now,
          actor: SYSTEM_ACTOR.actor,
          role: SYSTEM_ACTOR.role,
          action: 'monitoring.remediation.outcome',
          targetType,
          targetId,
          outcome: 'failed',
          detail: redactText(detail),
          metadata: {
            remediationStatus: 'uncertain',
            uncertain: true,
            operationId: plan?.operationId ?? null,
            incidentId: incident.id,
            action: rem.action,
            mode: incident.mode,
            clusterUid: plan?.clusterUid ?? null,
            resourceUid: plan?.resourceUid ?? null,
            reason,
            detail: redactText(detail),
          },
        };
        return {
          operationId: plan?.operationId ?? '',
          ledgerOutcome: 'uncertain' as const,
          auditEvent,
          onlyIfLedgerExecuting: true,
        };
      });

    for (const incident of this.store.listActiveIncidents()) {
      if (
        incident.status === 'remediated_unverified' ||
        incident.status === 'investigated'
      ) {
        continue;
      }

      if (incident.status === 'awaiting_approval') {
        const ledgerOutcomes = new Map<string, RemediationLedgerEntry['outcome'] | undefined>();
        for (const rem of incident.plannedRemediations) {
          const opId = rem.executionPlan?.operationId;
          if (opId) {
            ledgerOutcomes.set(opId, this.store.getRemediationLedgerOutcome(opId));
          }
        }
        const startedOrExecuted = incident.plannedRemediations.filter((rem) => {
          if (rem.status === 'executing') return true;
          const opId = rem.executionPlan?.operationId;
          const outcome = opId ? ledgerOutcomes.get(opId) : undefined;
          return outcome === 'executing' || outcome === 'uncertain' || outcome === 'executed';
        });

        if (startedOrExecuted.length > 0) {
          const interruptedRemediations: PlannedRemediation[] = [];
          const opIds: string[] = [];
          for (const rem of startedOrExecuted) {
            const opId = rem.executionPlan?.operationId;
            const outcome = opId ? ledgerOutcomes.get(opId) : undefined;
            if (opId) opIds.push(opId);
            if (outcome === 'executed') {
              rem.status = 'executed';
              rem.result =
                rem.result ??
                'Remediation completed before server restart; approval transition was interrupted.';
            } else {
              rem.status = 'uncertain';
              rem.result =
                'Interrupted by server restart while approved remediation was recorded; verify cluster state before retrying.';
              interruptedRemediations.push(rem);
            }
          }
          incident.status = 'remediated_unverified';
          incident.restored = false;
          incident.recoveredAt = undefined;
          incident.resolvedAt = undefined;
          incident.updatedAt = now;
          incident.lastError =
            'Server restarted while approved remediation execution was recorded; verify cluster state before retrying';
          incident.timeline.push({
            id: crypto.randomUUID(),
            timestamp: now,
            phase: 'resolution',
            status: 'warning',
            title: 'Interrupted approval remediation recovered',
            detail:
              opIds.length > 0
                ? `Server restarted while remediation operation(s) ${opIds.join(', ')} were already executing or recorded in ledger. Marked remediated_unverified to prevent replay.`
                : 'Server restarted while an approved remediation was executing. Marked remediated_unverified to prevent replay.',
          });

          if (interruptedRemediations.length > 0) {
            const [first, ...rest] = buildRestartOutcomeEntries(
              incident,
              interruptedRemediations,
              'interrupted_approval_server_restart',
            );
            this.store.commitRemediationOutcome({
              incident,
              expectedVersion: incident.version,
              operationId: first!.operationId,
              ledgerOutcome: first!.ledgerOutcome,
              auditEvent: first!.auditEvent,
              onlyIfLedgerExecuting: first!.onlyIfLedgerExecuting,
              ...(rest.length > 0 ? { additionalOutcomes: rest } : {}),
            });
          } else {
            this.store.saveIncident(incident, incident.version);
          }
          changed = true;
          continue;
        }

        let current = incident;
        let revertedApproved = false;
        for (const rem of current.plannedRemediations) {
          if (rem.status === 'approved') {
            rem.status = 'pending_approval';
            revertedApproved = true;
          }
        }
        if (revertedApproved) {
          current.approvedBy = undefined;
          current.updatedAt = now;
          current.timeline.push({
            id: crypto.randomUUID(),
            timestamp: now,
            phase: 'approval',
            status: 'warning',
            title: 'Reverted interrupted approval',
            detail:
              'Server restarted before approved remediation began execution; reverted remediation status back to pending_approval.',
          });
          current = this.store.saveIncident(current, current.version);
          changed = true;
        }

        const pendingK8s = current.plannedRemediations.filter(
          (rem) => rem.status === 'pending_approval' && rem.executionPlan !== undefined,
        );
        if (pendingK8s.length > 0 && !current.reconciledBudgetKey) {
          const allVerified = pendingK8s.every((rem) => {
            const p = rem.executionPlan;
            return Boolean(
              p?.clusterUid && p.resourceUid && p.connectorConfigHash && p.playbookFingerprint,
            );
          });
          if (allVerified) {
            const primaryPlan = pendingK8s[0]!.executionPlan!;
            const backfillKey = `k8s:${primaryPlan.clusterUid}:${primaryPlan.resourceKind.toLowerCase()}:${primaryPlan.resourceUid}`;
            const claim = this.store.claimReconciledTargetOnIncident(
              current,
              current.version,
              backfillKey,
            );
            if (claim.ok) {
              changed = true;
            } else {
              const reason = `Invalidated on startup: target UID already claimed by active incident ${claim.conflictingIncidentId}`;
              for (const rem of current.plannedRemediations) {
                if (rem.status === 'pending_approval') {
                  rem.status = 'stale';
                  rem.result = reason;
                }
              }
              current.status = 'failed';
              current.updatedAt = now;
              current.lastError = reason;
              current.timeline.push({
                id: crypto.randomUUID(),
                timestamp: now,
                phase: 'approval',
                status: 'warning',
                title: 'Duplicate pending approval invalidated on startup',
                detail: reason,
              });
              this.store.saveIncident(current, current.version);
              changed = true;
            }
          } else {
            const reason =
              'Invalidated on startup: pending approval plan lacks verified target UID or integrity fingerprints';
            for (const rem of current.plannedRemediations) {
              if (rem.status === 'pending_approval') {
                rem.status = 'stale';
                rem.result = reason;
              }
            }
            current.status = 'failed';
            current.updatedAt = now;
            current.lastError = reason;
            current.timeline.push({
              id: crypto.randomUUID(),
              timestamp: now,
              phase: 'approval',
              status: 'warning',
              title: 'Unverified pending approval invalidated on startup',
              detail: reason,
            });
            this.store.saveIncident(current, current.version);
            changed = true;
          }
        }
        continue;
      }

      const affectedRemediations = incident.plannedRemediations.filter(
        (r) => r.status === 'executing' || r.status === 'executed' || r.status === 'uncertain',
      );
      if (
        (incident.status === 'remediating' || incident.status === 'verifying') &&
        affectedRemediations.length > 0 &&
        canTransitionIncident(incident.status, 'remediated_unverified')
      ) {
        const interruptedRemediations: PlannedRemediation[] = [];
        for (const rem of incident.plannedRemediations) {
          if (rem.status === 'executing') {
            const opId = rem.executionPlan?.operationId;
            const ledgerOutcome = opId ? this.store.getRemediationLedgerOutcome(opId) : undefined;
            if (ledgerOutcome === 'executed') {
              rem.status = 'executed';
              rem.result =
                rem.result ??
                'Remediation completed before server restart; post-remediation verification was interrupted.';
            } else {
              rem.status = 'uncertain';
              rem.result =
                'Interrupted by server restart while PATCH was executing; verify cluster state before retrying.';
              interruptedRemediations.push(rem);
            }
          }
        }
        const opIds = affectedRemediations
          .map((r) => r.executionPlan?.operationId)
          .filter((id): id is string => Boolean(id));
        incident.status = 'remediated_unverified';
        incident.restored = false;
        incident.recoveredAt = undefined;
        incident.resolvedAt = undefined;
        incident.updatedAt = now;
        incident.lastError =
          'Server restarted while remediation or post-remediation verification was in progress; verify cluster state before retrying';
        incident.timeline.push({
          id: crypto.randomUUID(),
          timestamp: now,
          phase: 'resolution',
          status: 'warning',
          title: 'Remediation interrupted by restart',
          detail:
            opIds.length > 0
              ? `Server restarted while remediation operation(s) ${opIds.join(', ')} were executing or verifying. Marked remediated_unverified so cluster state is verified before any retry.`
              : 'Server restarted while remediation or verification was in progress. Marked remediated_unverified so cluster state is verified before any retry.',
        });

        if (interruptedRemediations.length > 0) {
          const [first, ...rest] = buildRestartOutcomeEntries(
            incident,
            interruptedRemediations,
            'server_restart',
          );
          this.store.commitRemediationOutcome({
            incident,
            expectedVersion: incident.version,
            operationId: first!.operationId,
            ledgerOutcome: first!.ledgerOutcome,
            auditEvent: first!.auditEvent,
            onlyIfLedgerExecuting: first!.onlyIfLedgerExecuting,
            ...(rest.length > 0 ? { additionalOutcomes: rest } : {}),
          });
        } else {
          this.store.saveIncident(incident, incident.version);
        }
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
    const reconciledOrphans = this.store.reconcileOrphanedExecutingLedgerEntries((row) => ({
      id: crypto.randomUUID(),
      timestamp: now,
      actor: SYSTEM_ACTOR.actor,
      role: SYSTEM_ACTOR.role,
      action: 'monitoring.remediation.outcome',
      targetType: 'remediation',
      targetId: row.canonicalTargetKey,
      outcome: 'failed',
      detail: redactText(
        `Orphaned executing remediation ${row.operationId} (${row.action}) marked uncertain on server restart.`,
      ),
      metadata: {
        remediationStatus: 'uncertain',
        uncertain: true,
        operationId: row.operationId,
        incidentId: row.incidentId,
        action: row.action,
        entityId: row.entityId,
        canonicalTargetKey: row.canonicalTargetKey,
        reason: 'orphaned_ledger_server_restart',
      },
    }));
    if (changed || reconciledOrphans > 0) this.host.onChange();
  }

  getConfig(): MonitoringConfig {
    return this.store.getMonitoringConfig();
  }

  saveConfig(input: MonitoringConfigInput, actor: ActorContext = LOCAL_ACTOR): MonitoringConfig {
    if (input.remediationEnabled === true) {
      const policyError =
        remediationAuthPolicyError(this.auth) ??
        (actor.authMode === 'proxy' && (!actor.verifiedIdentity || actor.roleUnconfigured)
          ? 'Cannot enable automated remediation in proxy mode without AUTH_PROXY_HEADER and explicit RBAC configuration (AUTH_PROXY_ROLE_HEADER or MONITORING_*_USERS).'
          : undefined);
      if (policyError) {
        this.recordAudit(
          actor,
          'monitoring.config.update',
          'monitoring_config',
          'default',
          'denied',
          policyError,
        );
        throw new MonitoringForbiddenError(policyError);
      }
    }

    const current = this.store.getMonitoringConfig();
    const definedUpdates = Object.fromEntries(
      Object.entries(input).filter(([, value]) => value !== undefined),
    );
    const saved = monitoringConfigSchema.parse({
      ...current,
      ...definedUpdates,
      updatedBy: actor.actor,
    });
    const changedFields = Object.keys(definedUpdates).filter(
      (key) => JSON.stringify(current[key as keyof MonitoringConfig]) !== JSON.stringify(saved[key as keyof MonitoringConfig]),
    );
    this.store.saveMonitoringConfig(saved);
    this.recordAudit(
      actor,
      'monitoring.config.update',
      'monitoring_config',
      'default',
      'succeeded',
      `Updated monitoring config (enabled=${saved.enabled}, remediationEnabled=${saved.remediationEnabled}, emergencyStop=${saved.emergencyStop})`,
      {
        changedFields,
        remediationEnabled: saved.remediationEnabled,
        emergencyStop: saved.emergencyStop,
        allowedNamespaces: saved.allowedNamespaces,
        deniedNamespaces: saved.deniedNamespaces,
      },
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
      id: `pb-${crypto.randomUUID()}`,
      ...input,
      builtin: false,
      updatedAt: now,
      updatedBy: actor.actor,
    };
    this.store.createPlaybook(playbook);
    this.recordAudit(
      actor,
      'monitoring.playbook.create',
      'playbook',
      playbook.id,
      'succeeded',
      `Created playbook "${playbook.name}" (mode=${playbook.mode})`,
      {
        mode: playbook.mode,
        enabled: playbook.enabled,
        mutatingSteps: playbook.steps.filter((s) => STEP_ACTION_META[s.action].mutating).map((s) => s.action),
      },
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
    const previous = this.getPlaybook(id);
    if (!isBuiltin && !this.store.getStoredPlaybook(id)) {
      return undefined;
    }
    const now = this.nowFn().toISOString();
    const updated: Playbook = {
      id,
      ...input,
      builtin: isBuiltin,
      updatedAt: now,
      updatedBy: actor.actor,
    };
    this.store.savePlaybook(updated);
    this.recordAudit(
      actor,
      'monitoring.playbook.update',
      'playbook',
      id,
      'succeeded',
      `Updated playbook "${updated.name}" (mode=${updated.mode}, enabled=${updated.enabled})`,
      {
        previousMode: previous?.mode,
        mode: updated.mode,
        previousEnabled: previous?.enabled,
        enabled: updated.enabled,
        mutatingSteps: updated.steps.filter((s) => STEP_ACTION_META[s.action].mutating).map((s) => s.action),
      },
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

      const hasProtected = fresh.plannedRemediations.some(
        (r) => r.status === 'executed' || r.status === 'executing' || r.status === 'uncertain',
      );
      if (hasProtected) {
        this.recordAudit(
          actor,
          'monitoring.incident.delete',
          'incident',
          id,
          'denied',
          `Refused to delete incident ${id} with executed or uncertain remediation for audit preservation`,
        );
        throw new MonitoringConflictError(
          `Cannot delete incident "${id}" because it contains executed or uncertain remediation actions (preserved for audit trail).`,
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

    // Mark cancelled & abort BEFORE entering target queue so queued runs bail out immediately without dispatching!
    this.cancelledIncidents.add(id);
    this.incidentAborts.get(id)?.abort();

    const targetKey = existing.canonicalTargetKey ?? `entity:${existing.entityId}`;
    return this.runSerialized(targetKey, async () => {
      try {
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
        fresh.cancelled = true;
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
      } finally {
        this.cancelledIncidents.delete(id);
      }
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
    const nowMs = nowDate.getTime();
    const now = nowDate.toISOString();
    const connectors = this.host.connectors();
    const connectorById = new Map(connectors.map((c) => [c.id, c]));
    const connectorTypeById = new Map(connectors.map((c) => [c.id, c.type]));
    const snapshots = this.store.snapshots();
    const snapshotByConnectorId = new Map<string, StoredSnapshotEntry>(
      snapshots.map((entry) => [entry.connectorId, entry]),
    );
    const scanResolutionCacheKey = this.computeResolutionCacheKey(connectors);
    let cachedResolution: SnapshotResolutionCache | undefined;
    const getResolutionCache = (): SnapshotResolutionCache => {
      if (!cachedResolution) {
        if (this.recoveryCacheKey === scanResolutionCacheKey && this.recoveryResolutionCache) {
          cachedResolution = this.recoveryResolutionCache;
        } else {
          cachedResolution = {
            snapshotByConnectorId,
            entityMembers: resolveSources([...snapshots]).entityMembers,
          };
          this.recoveryCacheKey = scanResolutionCacheKey;
          this.recoveryResolutionCache = cachedResolution;
        }
      }
      return cachedResolution;
    };
    const topology = this.host.topology();

    const entityObservation = (
      entity: Entity,
    ): { stamp: string; latestAt?: string; failingSourceStamps: Record<string, string> } => {
      let sourceIds = entity.sources;
      if (entity.status === 'down' || entity.status === 'unknown') {
        const failing = findFailingSourceIds(entity, snapshotByConnectorId);
        if (failing.length > 0) {
          sourceIds = failing;
        }
      }
      const pairs = sourceIds
        .map((id) => {
          const ts = connectorById.get(id)?.lastSuccessAt;
          return ts ? { id, ts } : undefined;
        })
        .filter((item): item is { id: string; ts: string } => Boolean(item));
      if (pairs.length === 0) return { stamp: 'unobserved', failingSourceStamps: {} };
      const failingSourceStamps: Record<string, string> = {};
      for (const item of pairs) {
        failingSourceStamps[item.id] = item.ts;
      }
      const stamp = pairs
        .map((item) => `${item.id}=${item.ts}`)
        .sort()
        .join('|');
      const timestamps = pairs.map((item) => item.ts).sort();
      return { stamp, latestAt: timestamps[timestamps.length - 1], failingSourceStamps };
    };

    const previous = this.store.getEntityStates();
    const { next, changes } = diffTopologyStates(previous, topology, connectorTypeById, now);

    const prevStreaks = this.store.getFailureStreakEntries();
    const nextStreaks: Record<string, FailureStreakEntry> = {};
    const entityById = new Map(topology.entities.map((e) => [e.id, e]));

    for (const entity of topology.entities) {
      if (entity.status === 'down' || entity.status === 'unknown') {
        const obs = entityObservation(entity);
        const prior = prevStreaks[entity.id];
        const prevState = previous?.[entity.id];
        const priorDownSince =
          prior?.firstDownAt ??
          (prevState && (prevState.status === 'down' || prevState.status === 'unknown')
            ? (prevState.lastChangedAt ?? prevState.lastSeenAt)
            : now);
        if (!prior) {
          nextStreaks[entity.id] = {
            count: 1,
            lastObservationAt: obs.stamp,
            failingSourceStamps: obs.failingSourceStamps,
            incidentOpened: false,
            lastStatus: entity.status,
            firstDownAt: priorDownSince,
          };
        } else {
          const priorStamps = prior.failingSourceStamps ?? parseLegacySourceStamps(prior.lastObservationAt);
          const obsEntries = Object.entries(obs.failingSourceStamps);
          const priorEntriesCount = Object.keys(priorStamps).length;

          let hasFresherObservation = false;
          if (obsEntries.length === 0 && priorEntriesCount === 0) {
            hasFresherObservation = obs.stamp !== prior.lastObservationAt;
          } else {
            const maxPriorStamp = latestTimestampOf(priorStamps);
            for (const [sourceId, newStamp] of obsEntries) {
              const prevStamp = priorStamps[sourceId];
              if (prevStamp !== undefined) {
                if (isStrictlyNewerTimestamp(newStamp, prevStamp)) {
                  hasFresherObservation = true;
                  break;
                }
              } else if (!maxPriorStamp || isStrictlyNewerTimestamp(newStamp, maxPriorStamp)) {
                hasFresherObservation = true;
                break;
              }
            }
          }

          const mergedStamps: Record<string, string> = { ...priorStamps };
          for (const [sourceId, ts] of obsEntries) {
            const existing = mergedStamps[sourceId];
            if (!existing || isStrictlyNewerTimestamp(ts, existing)) {
              mergedStamps[sourceId] = ts;
            }
          }

          if (hasFresherObservation) {
            nextStreaks[entity.id] = {
              count: prior.count + 1,
              lastObservationAt: obs.stamp,
              failingSourceStamps: mergedStamps,
              incidentOpened: prior.incidentOpened,
              lastStatus: entity.status,
              firstDownAt: priorDownSince,
            };
          } else {
            // Re-scanning stale failing snapshots (or losing a recovering source without a fresher failing poll) NEVER advances the debounce streak.
            nextStreaks[entity.id] = {
              ...prior,
              failingSourceStamps: mergedStamps,
              lastStatus: entity.status,
              firstDownAt: priorDownSince,
            };
          }
        }
      }
      // Entities in 'up' status have their streaks and outage-opened flags cleared.
    }

    const config = this.store.getMonitoringConfig();
    const activeIncidents = this.store.listActiveIncidents();
    const updatedById = new Map<string, Incident>();
    const resolvedIds = new Set<string>();
    const remediatedVerifyQueue: { incident: Incident; targetKey: string; entityName: string }[] = [];
    const activeByTargetKey = new Map<string, Incident>();

    for (const incident of activeIncidents) {
      const targetKey = incident.canonicalTargetKey ?? `entity:${incident.entityId}`;
      if (!activeByTargetKey.has(targetKey)) {
        activeByTargetKey.set(targetKey, incident);
      }
      if (incident.reconciledBudgetKey && !activeByTargetKey.has(incident.reconciledBudgetKey)) {
        activeByTargetKey.set(incident.reconciledBudgetKey, incident);
      }
    }

    const expiredIds = new Set<string>();
    for (const incident of activeIncidents) {
      if (incident.status !== 'awaiting_approval') continue;
      const targetKey = incident.canonicalTargetKey ?? `entity:${incident.entityId}`;
      if (this.targetQueues.has(targetKey)) continue;
      if (incident.reconciledBudgetKey && this.targetQueues.has(incident.reconciledBudgetKey)) {
        continue;
      }

      const expiryCandidates: number[] = [];
      if (incident.approvalExpiresAt) {
        const parsed = Date.parse(incident.approvalExpiresAt);
        if (Number.isFinite(parsed)) expiryCandidates.push(parsed);
      }
      for (const rem of incident.plannedRemediations) {
        if (rem.status === 'pending_approval' && rem.executionPlan?.expiresAt) {
          const parsed = Date.parse(rem.executionPlan.expiresAt);
          if (Number.isFinite(parsed)) expiryCandidates.push(parsed);
        }
      }
      if (expiryCandidates.length === 0) continue;
      const expiresMs = Math.min(...expiryCandidates);
      if (!Number.isFinite(expiresMs) || expiresMs > nowMs) continue;
      if (!canTransitionIncident(incident.status, 'failed')) continue;

      for (const rem of incident.plannedRemediations) {
        if (rem.status === 'pending_approval') {
          rem.status = 'expired';
          rem.result = 'Approval plan expired before operator decision';
        }
      }
      incident.status = 'failed';
      incident.updatedAt = now;
      incident.lastError = 'Approval plan expired';
      incident.timeline.push({
        id: crypto.randomUUID(),
        timestamp: now,
        phase: 'approval',
        status: 'warning',
        title: 'Approval plan expired',
        detail: 'Approval plan expired before operator decision; released target claim.',
      });
      updatedById.set(incident.id, incident);
      expiredIds.add(incident.id);
      if (activeByTargetKey.get(targetKey)?.id === incident.id) {
        activeByTargetKey.delete(targetKey);
      }
      if (
        incident.reconciledBudgetKey &&
        activeByTargetKey.get(incident.reconciledBudgetKey)?.id === incident.id
      ) {
        activeByTargetKey.delete(incident.reconciledBudgetKey);
      }
    }

    if (config.autoResolveOnRecovery) {
      const hasFailedSourceSync = (target: Entity): boolean => {
        for (const sourceId of target.sources) {
          const conn = connectorById.get(sourceId);
          if (!conn?.lastError) continue;
          if (!conn.lastAttemptAt) return true;
          const attemptMs = Date.parse(conn.lastAttemptAt);
          const successMs = conn.lastSuccessAt ? Date.parse(conn.lastSuccessAt) : Number.NaN;
          if (!Number.isFinite(successMs) || !Number.isFinite(attemptMs) || attemptMs >= successMs) {
            return true;
          }
        }
        return false;
      };

      for (const incident of activeIncidents) {
        if (updatedById.has(incident.id)) continue;
        const targetKey = incident.canonicalTargetKey ?? `entity:${incident.entityId}`;
        if (this.targetQueues.has(targetKey)) continue;
        const entity = entityById.get(incident.entityId);
        if (!entity || entity.status !== 'up') continue;
        if (!canTransitionIncident(incident.status, 'resolved')) continue;

        // Never auto-resolve remediated_unverified, awaiting_approval, or investigated from stale cached snapshots.
        if (
          incident.status === 'remediated_unverified' ||
          incident.status === 'awaiting_approval' ||
          incident.status === 'investigated'
        ) {
          const obs = entityObservation(entity);
          const latestMs = obs.latestAt ? Date.parse(obs.latestAt) : Number.NaN;
          const updatedMs = Date.parse(incident.updatedAt);
          const evidenceMs = incident.evidenceCapturedAt ? Date.parse(incident.evidenceCapturedAt) : Number.NaN;
          const referenceMs = Math.max(
            Number.isFinite(updatedMs) ? updatedMs : 0,
            Number.isFinite(evidenceMs) ? evidenceMs : 0,
          );
          if (!Number.isFinite(latestMs) || referenceMs <= 0 || latestMs <= referenceMs) {
            continue;
          }

          if (incident.status === 'remediated_unverified') {
            remediatedVerifyQueue.push({ incident, targetKey, entityName: entity.name });
            continue;
          }

          if (incident.status === 'investigated') {
            if (hasFailedSourceSync(entity)) {
              continue;
            }
            const requiresK8sLiveVerify =
              Boolean(incident.inspectedTarget?.resourceKind) ||
              incident.plannedRemediations.some((r) => r.executionPlan !== undefined);
            if (requiresK8sLiveVerify) {
              const inspected = incident.inspectedTarget;
              const hasNonSkippedRemediation = incident.plannedRemediations.some(
                (r) => r.status !== 'skipped',
              );
              if (
                !inspected ||
                !inspected.resourceKind ||
                !inspected.connectorId ||
                !inspected.connectorConfigHash ||
                !inspected.resourceName ||
                (inspected.resourceKind !== 'Node' && !inspected.namespace)
              ) {
                continue;
              }
              if (inspected.clusterUidUnverifiedAtOpen) {
                if (hasNonSkippedRemediation) {
                  continue;
                }
                const hasPinnedResourceIdentity =
                  inspected.resourceKind === 'Node'
                    ? Boolean(inspected.resourceUid || inspected.pinnedNodeIdentityKeys?.length)
                    : Boolean(inspected.resourceUid);
                if (!hasPinnedResourceIdentity) {
                  continue;
                }
              }
              if (inspected.resourceKind !== 'Node') {
                if (!inspected.resourceUid) {
                  continue;
                }
                if (!inspected.clusterUid && hasNonSkippedRemediation) {
                  continue;
                }
              } else if ((!inspected.clusterUid || !inspected.resourceUid) && hasNonSkippedRemediation) {
                continue;
              }
              const liveTarget = entityById.get(inspected.entityId);
              if (!liveTarget || liveTarget.status !== 'up' || hasFailedSourceSync(liveTarget)) {
                continue;
              }
              const liveTargetObs = entityObservation(liveTarget);
              const liveTargetLatestMs = liveTargetObs.latestAt
                ? Date.parse(liveTargetObs.latestAt)
                : Number.NaN;
              if (!Number.isFinite(liveTargetLatestMs) || liveTargetLatestMs <= referenceMs) {
                continue;
              }
              const inspectedConn = connectorById.get(inspected.connectorId);
              if (
                !inspectedConn ||
                inspectedConn.type !== 'kubernetes' ||
                !inspectedConn.enabled ||
                Boolean(inspectedConn.lastError) ||
                computeConnectorConfigHash(inspectedConn) !== inspected.connectorConfigHash
              ) {
                continue;
              }
              const connSuccessMs = inspectedConn.lastSuccessAt
                ? Date.parse(inspectedConn.lastSuccessAt)
                : Number.NaN;
              if (!Number.isFinite(connSuccessMs) || connSuccessMs <= referenceMs) {
                continue;
              }
              const snapEntry = snapshotByConnectorId.get(inspectedConn.id);
              if (!snapEntry || snapEntry.stale) {
                continue;
              }
              const snap = snapEntry.snapshot;
              if (inspected.clusterUidUnverifiedAtOpen) {
                const freshSnapClusterUid = extractClusterUidFromSnapshot(snap);
                if (!freshSnapClusterUid) {
                  continue;
                }
              }
              if (
                inspected.clusterUid &&
                !snapshotClusterUidMatches(snap, inspected.clusterUid)
              ) {
                continue;
              }
              if (inspected.resourceKind === 'Node') {
                const rawNode = snap.entities.find((e) => e.id === `node:${inspected.resourceName}`);
                if (!rawNode || rawNode.status !== 'up') {
                  continue;
                }
                if (
                  !snapshotNodeIdentityMatches(
                    this.store,
                    inspectedConn.id,
                    inspected.resourceName,
                    inspected.resourceUid,
                    inspected.pinnedNodeIdentityKeys,
                    getResolutionCache(),
                  )
                ) {
                  continue;
                }
              } else {
                const rawWl = snap.entities.find((e) => e.id === `workload:${inspected.resourceUid}`);
                if (!rawWl || rawWl.status !== 'up') {
                  continue;
                }
              }
              remediatedVerifyQueue.push({ incident, targetKey, entityName: entity.name });
              continue;
            }

            if (incident.inspectedTarget) {
              const resolvedMembersByEntity = getResolutionCache().entityMembers;
              if (incident.inspectedTarget.clusterUidUnverifiedAtOpen) {
                const hasNonSkippedRemediation = incident.plannedRemediations.some(
                  (r) => r.status !== 'skipped',
                );
                if (hasNonSkippedRemediation) {
                  continue;
                }
                const pinnedSnapEntry = incident.inspectedTarget.connectorId
                  ? snapshotByConnectorId.get(incident.inspectedTarget.connectorId)
                  : undefined;
                const freshSnapClusterUid =
                  pinnedSnapEntry && !pinnedSnapEntry.stale
                    ? extractClusterUidFromSnapshot(pinnedSnapEntry.snapshot)
                    : undefined;
                if (
                  !freshSnapClusterUid ||
                  !pinnedRawTargetStillHealthy(
                    entity,
                    incident.inspectedTarget,
                    connectors,
                    this.store,
                    {
                      referenceMs,
                      snapshots,
                      snapshotByConnectorId,
                      resolvedMembersByEntity,
                      verifiedClusterUid: freshSnapClusterUid,
                    },
                  )
                ) {
                  continue;
                }
                remediatedVerifyQueue.push({ incident, targetKey, entityName: entity.name });
                continue;
              }
              if (
                !pinnedRawTargetStillHealthy(
                  entity,
                  incident.inspectedTarget,
                  connectors,
                  this.store,
                  {
                    referenceMs,
                    snapshots,
                    snapshotByConnectorId,
                    resolvedMembersByEntity,
                  },
                )
              ) {
                continue;
              }
            }

            const k8sSourceIds = entity.sources.filter(
              (s) => connectorById.get(s)?.type === 'kubernetes',
            );
            if (k8sSourceIds.length > 0) {
              const resolvedMembersByEntity = getResolutionCache().entityMembers;
              let allK8sSourcesHealthy = true;
              for (const connId of k8sSourceIds) {
                const conn = connectorById.get(connId);
                if (!conn || conn.type !== 'kubernetes' || !conn.enabled || Boolean(conn.lastError)) {
                  allK8sSourcesHealthy = false;
                  break;
                }
                const connSuccessMs = conn.lastSuccessAt ? Date.parse(conn.lastSuccessAt) : Number.NaN;
                if (!Number.isFinite(connSuccessMs) || connSuccessMs <= referenceMs) {
                  allK8sSourcesHealthy = false;
                  break;
                }
                const snapEntry = snapshotByConnectorId.get(connId);
                if (!snapEntry || snapEntry.stale) {
                  allK8sSourcesHealthy = false;
                  break;
                }
                const members = resolvedMembersByEntity.get(entity.id);
                let rawRecordsUp = false;
                if (members !== undefined) {
                  const connMembers = members.filter((m) => m.connectorId === connId);
                  if (connMembers.length > 0) {
                    rawRecordsUp = connMembers.every((m) => {
                      const raw = snapEntry.snapshot.entities.find((e) => e.id === m.foundId);
                      return Boolean(raw && raw.status === 'up');
                    });
                  }
                } else if (entity.id.startsWith(`${connId}:`)) {
                  const rawId = entity.id.slice(connId.length + 1);
                  const raw = snapEntry.snapshot.entities.find((e) => e.id === rawId);
                  rawRecordsUp = Boolean(raw && raw.status === 'up');
                }
                if (!rawRecordsUp) {
                  allK8sSourcesHealthy = false;
                  break;
                }
              }
              if (!allK8sSourcesHealthy) {
                continue;
              }
            }
          }

          // Never blindly auto-resolve pending Kubernetes approvals from topology 'up'; require live action-specific K8s health verification.
          if (incident.status === 'awaiting_approval') {
            const hasPendingK8sApproval = incident.plannedRemediations.some(
              (r) => r.status === 'pending_approval' && r.executionPlan !== undefined,
            );
            if (hasPendingK8sApproval) {
              remediatedVerifyQueue.push({ incident, targetKey, entityName: entity.name });
              continue;
            }
          }
        }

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
        updatedById.set(incident.id, incident);
        resolvedIds.add(incident.id);
        activeByTargetKey.delete(targetKey);
        if (incident.reconciledBudgetKey) {
          activeByTargetKey.delete(incident.reconciledBudgetKey);
        }
      }
    }

    const newIncidents: Incident[] = [];
    const dispatchQueue: { incident: Incident; playbook: Playbook; targetKey: string }[] = [];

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

      // Group RECENT failing canonical targets by failure scope (cluster or connector) so unrelated connectors
      // and long-down (>24h) entities never falsely trip another cluster's mass-outage breaker.
      const { countsByScope } = this.collectFailingTargetsByScope(
        sortedEntities,
        topology,
        connectors,
        snapshots,
        playbooks,
        new Set(activeByTargetKey.keys()),
        nextStreaks,
        next,
        nowMs,
        getResolutionCache,
      );

      interface OpenCandidate {
        entity: Entity;
        playbook: Playbook;
        targetKey: string;
        scopeKey: string;
        triggerReason: string;
        failureObservedAt: string;
        correlatedEntities: Entity[];
      }

      const candidatesByTarget = new Map<string, OpenCandidate>();

      for (const entity of sortedEntities) {
        const connectorTypes = next[entity.id]?.connectorTypes ?? [];
        const playbook = matchPlaybook(playbooks, entity, connectorTypes);
        if (!playbook) continue;

        const resolutionCache = getResolutionCache();
        const targetKey = computeCanonicalTargetKey(
          entity,
          topology,
          connectors,
          this.store,
          resolutionCache,
        );
        if (this.targetQueues.has(targetKey)) continue;

        // Deduplicate against an already-active incident on the same canonicalTargetKey.
        const existingActive = activeByTargetKey.get(targetKey);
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
            updatedById.set(existingActive.id, existingActive);
          }
          if (nextStreaks[entity.id]) {
            nextStreaks[entity.id]!.incidentOpened = true;
          }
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

        // Debounce: require N consecutive DISTINCT failing observations before opening an automatic incident.
        const streakEntry = nextStreaks[entity.id];
        if (!streakEntry || streakEntry.count < config.consecutiveFailuresBeforeOpen) {
          continue;
        }

        // Edge-triggered outage tracking: do not reopen for a continuous outage while still down.
        if (streakEntry.incidentOpened) {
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

        const failureObservedAt = previous?.[entity.id]?.status === entity.status
          ? (previous[entity.id]?.lastChangedAt ?? previous[entity.id]?.lastSeenAt ?? now)
          : now;
        const triggerReason =
          changeByEntity.get(entity.id)?.summary ?? `${entity.name} detected as ${entity.status}`;
        const scopeKey = computeFailureScopeKey(
          entity,
          topology,
          connectors,
          snapshots,
          this.store,
          resolutionCache,
        );

        candidatesByTarget.set(targetKey, {
          entity,
          playbook,
          targetKey,
          scopeKey,
          triggerReason,
          failureObservedAt,
          correlatedEntities: [],
        });
      }

      const candidates = [...candidatesByTarget.values()];
      const auditedMassOutageScopes = new Set<string>();

      for (const candidate of candidates) {
        const scopeFailingCount = countsByScope.get(candidate.scopeKey)?.size ?? 0;
        const massOutageTriggered = scopeFailingCount >= config.massOutageThreshold;
        if (massOutageTriggered && !auditedMassOutageScopes.has(candidate.scopeKey)) {
          auditedMassOutageScopes.add(candidate.scopeKey);
          this.recordAudit(
            actor,
            'monitoring.circuit_breaker.mass_outage',
            'cluster',
            candidate.scopeKey,
            'allowed',
            `Mass outage circuit breaker tripped for scope ${candidate.scopeKey}: ${scopeFailingCount} recent targets failing (threshold=${config.massOutageThreshold}); forcing dry_run diagnostic-only mode.`,
            {
              scopeKey: candidate.scopeKey,
              failingTargets: scopeFailingCount,
              threshold: config.massOutageThreshold,
            },
          );
        }

        const candidateHasMutatingStep = candidate.playbook.steps.some((s) => STEP_ACTION_META[s.action].mutating);
        const effectiveMode: PlaybookMode = massOutageTriggered
          ? 'dry_run'
          : isSeparateApproverRequired() && candidateHasMutatingStep && candidate.playbook.mode === 'autonomous'
            ? 'approval_required'
            : candidate.playbook.mode;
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
          getResolutionCache(),
        );
        if (massOutageTriggered) {
          incident.timeline.push({
            id: crypto.randomUUID(),
            timestamp: now,
            phase: 'decision',
            status: 'warning',
            title: 'Mass outage circuit breaker active',
            detail: `${scopeFailingCount} recent targets are failing in scope ${candidate.scopeKey} (threshold ${config.massOutageThreshold}); suppressing automatic mutations in dry-run mode.`,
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

        newIncidents.push(incident);
        dispatchQueue.push({ incident, playbook: candidate.playbook, targetKey: candidate.targetKey });

        if (nextStreaks[candidate.entity.id]) {
          nextStreaks[candidate.entity.id]!.incidentOpened = true;
        }
        for (const symptom of candidate.correlatedEntities) {
          if (nextStreaks[symptom.id]) {
            nextStreaks[symptom.id]!.incidentOpened = true;
          }
        }
      }
    }

    // Commit observations, streaks, newly opened incidents, and correlated/resolved updates ATOMICALLY before dispatching agents!
    const { created, updated } = this.store.commitDetectionAtomic(
      next,
      changes,
      nextStreaks,
      newIncidents,
      [...updatedById.values()],
    );

    const createdById = new Map(created.map((inc) => [inc.id, inc]));
    for (const item of dispatchQueue) {
      const saved = createdById.get(item.incident.id) ?? item.incident;
      const runAbort = new AbortController();
      this.incidentAborts.set(saved.id, runAbort);
      const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);
      void this.runSerialized(item.targetKey, () =>
        this.withConcurrencySlot(() => this.executeAgentSafe(saved, item.playbook, actor, runAbort), signal).finally(
          () => {
            if (this.incidentAborts.get(saved.id) === runAbort) {
              this.incidentAborts.delete(saved.id);
            }
          },
        ),
      );
    }

    const verifiedResolved: Incident[] = [];
    if (remediatedVerifyQueue.length > 0) {
      const uniqueVerifyQueue: typeof remediatedVerifyQueue = [];
      for (const item of remediatedVerifyQueue) {
        if (this.activeRecoveryIncidentIds.has(item.incident.id)) continue;
        this.activeRecoveryIncidentIds.add(item.incident.id);
        uniqueVerifyQueue.push(item);
      }
      if (uniqueVerifyQueue.length > 0) {
        try {
          const results = await runWithConcurrencyLimit(
            uniqueVerifyQueue,
            RECOVERY_VERIFY_CONCURRENCY,
            (item) =>
              this.runSerialized(item.targetKey, () =>
                this.withRecoveryVerifySlot(() =>
                  this.verifyUnverifiedIncidentRecovery(item.incident.id, item.entityName),
                ),
              ).finally(() => {
                this.activeRecoveryIncidentIds.delete(item.incident.id);
              }),
          );
          for (const resolvedInc of results) {
            if (resolvedInc) {
              verifiedResolved.push(resolvedInc);
            }
          }
        } finally {
          for (const item of uniqueVerifyQueue) {
            this.activeRecoveryIncidentIds.delete(item.incident.id);
          }
        }
      }
    }

    const resolved = [...updated.filter((inc) => resolvedIds.has(inc.id)), ...verifiedResolved];
    const opened = created;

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

    if (changes.length > 0 || opened.length > 0 || resolved.length > 0 || expiredIds.size > 0) {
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
      if (!playbookMatchesTarget(playbook, entity, connectorTypes, { ignoreStatus: true })) {
        this.recordAudit(
          actor,
          'monitoring.troubleshoot.trigger',
          'playbook',
          playbook.id,
          'denied',
          `Playbook "${playbook.name}" scope does not match target "${entity.name}" (${entity.kind}, group=${entity.group ?? 'none'})`,
        );
        throw new MonitoringInputError(
          `Playbook "${playbook.name}" does not match target "${entity.name}" (kind: ${entity.kind}, group: ${entity.group ?? 'none'}).`,
        );
      }
    } else {
      const playbooks = this.listPlaybooks();
      const syntheticEntity: Entity = entity.status === 'up' ? { ...entity, status: 'down' } : entity;
      const genericFallback = playbooks.find(
        (p) =>
          p.id === 'builtin-generic-outage-rca' &&
          p.enabled &&
          playbookMatchesTarget(p, entity, connectorTypes, { ignoreStatus: true }),
      );
      playbook = matchPlaybook(playbooks, syntheticEntity, connectorTypes) ?? genericFallback;
    }

    if (!playbook) {
      throw new MonitoringInputError(
        `No enabled troubleshooting playbook matches target "${entity.name}" (kind: ${entity.kind}, group: ${entity.group ?? 'none'}).`,
      );
    }

    let mode: PlaybookMode = input.mode ?? playbook.mode;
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

    const hasMutatingStep = playbook.steps.some((s) => STEP_ACTION_META[s.action].mutating);
    if (isSeparateApproverRequired() && hasMutatingStep && mode === 'autonomous') {
      if (input.mode === 'autonomous') {
        this.recordAudit(
          actor,
          'monitoring.troubleshoot.trigger',
          'playbook',
          playbook.id,
          'denied',
          `Denied autonomous execution of mutating playbook "${playbook.name}" because separate-approver dual control is enforced.`,
        );
        throw new MonitoringForbiddenError(
          `Autonomous execution of mutating playbook "${playbook.name}" is prohibited when separate-approver dual control is enforced.`,
        );
      }
      mode = 'approval_required';
    }
    if (!actorHasRole(actor, 'approver') && hasMutatingStep) {
      if (input.mode === 'autonomous') {
        this.recordAudit(
          actor,
          'monitoring.troubleshoot.trigger',
          'playbook',
          playbook.id,
          'denied',
          `Denied autonomous execution of mutating playbook "${playbook.name}" by role "${actor.role}" (requires "approver")`,
        );
        throw new MonitoringForbiddenError(
          `Role "${actor.role}" cannot run mutating playbook "${playbook.name}" in autonomous mode; requires "approver" or higher.`,
        );
      }
      if (mode === 'autonomous') {
        mode = 'approval_required';
      }
    }

    const targetKey = computeCanonicalTargetKey(entity, topology, connectors, this.store);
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
    const saved = this.store.createIncident(incident);
    this.recordAudit(
      actor,
      'monitoring.troubleshoot.trigger',
      'incident',
      saved.id,
      'allowed',
      `Triggered troubleshooting for ${entity.name} using playbook "${playbook.name}" (mode=${mode})`,
    );
    this.host.onChange();

    const runAbort = new AbortController();
    this.incidentAborts.set(saved.id, runAbort);
    const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);
    return this.runSerialized(targetKey, async () => {
      try {
        const result = await this.withConcurrencySlot(
          () => this.executeAgentSafe(saved, playbook, actor, runAbort),
          signal,
        );
        return result ?? this.store.getIncident(saved.id) ?? saved;
      } finally {
        if (this.incidentAborts.get(saved.id) === runAbort) {
          this.incidentAborts.delete(saved.id);
        }
      }
    });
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

    if (input.decision === 'approve') {
      const authPolicyError =
        remediationAuthPolicyError(this.auth) ??
        (actor.authMode === 'proxy' && (!actor.verifiedIdentity || actor.roleUnconfigured)
          ? 'Automated remediation cannot run in AUTH_MODE=proxy without AUTH_PROXY_HEADER and explicit RBAC configuration (AUTH_PROXY_ROLE_HEADER or MONITORING_*_USERS).'
          : undefined);
      if (authPolicyError) {
        this.recordAudit(
          actor,
          'monitoring.incident.approve',
          'incident',
          incidentId,
          'denied',
          authPolicyError,
        );
        throw new MonitoringForbiddenError(authPolicyError);
      }
    }

    const playbook =
      this.getPlaybook(existing.playbookId) ??
      this.getPlaybook('builtin-generic-outage-rca') ??
      BUILTIN_PLAYBOOKS[BUILTIN_PLAYBOOKS.length - 1]!;

    if (input.decision === 'approve' && isSeparateApproverRequired()) {
      const normalizedActor = actor.actor.trim().toLowerCase();
      const sameActor = (candidate: string | undefined): boolean =>
        Boolean(candidate && candidate.trim().toLowerCase() === normalizedActor);

      if (!actorCanApproveRemediation(actor)) {
        this.recordAudit(
          actor,
          'monitoring.incident.approve',
          'incident',
          incidentId,
          'denied',
          `Rejected approval by ${actor.actor} (role="${actor.role}"): separate-approver policy requires an explicit "approver" role rather than inherited "admin" privileges.`,
        );
        throw new MonitoringForbiddenError(
          'Separate-approver policy requires an explicit "approver" role; "admin" privileges alone cannot approve remediations.',
        );
      }
      const triggeredBy = existing.triggeredBy?.trim();
      if (!triggeredBy || triggeredBy.toLowerCase() === '[erased]') {
        this.recordAudit(
          actor,
          'monitoring.incident.approve',
          'incident',
          incidentId,
          'denied',
          `Rejected approval by ${actor.actor}: incident "${incidentId}" is missing a valid triggering actor identity.`,
        );
        throw new MonitoringForbiddenError(
          'Separate-approver policy cannot approve an incident whose triggering actor identity is missing or erased.',
        );
      }
      if (sameActor(triggeredBy)) {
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
      if (sameActor(existing.playbookUpdatedBy) || sameActor(playbook.updatedBy)) {
        this.recordAudit(
          actor,
          'monitoring.incident.approve',
          'incident',
          incidentId,
          'denied',
          `Rejected approval by ${actor.actor}: approver authored or last modified playbook "${playbook.id}".`,
        );
        throw new MonitoringForbiddenError(
          'Separate-approver policy prohibits approving remediation for a playbook you authored or last modified.',
        );
      }
      const currentConfig = this.getConfig();
      if (sameActor(existing.configUpdatedBy) || sameActor(currentConfig.updatedBy)) {
        this.recordAudit(
          actor,
          'monitoring.incident.approve',
          'incident',
          incidentId,
          'denied',
          `Rejected approval by ${actor.actor}: approver authored or last modified monitoring remediation configuration.`,
        );
        throw new MonitoringForbiddenError(
          'Separate-approver policy prohibits approving a remediation when you last modified monitoring remediation settings.',
        );
      }
    }

    const targetKey = existing.canonicalTargetKey ?? `entity:${existing.entityId}`;
    const runAbort = new AbortController();
    this.incidentAborts.set(existing.id, runAbort);
    const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);

    return this.runSerialized(targetKey, async () => {
      try {
        const res = await this.withConcurrencySlot(async () => {
          if (this.cancelledIncidents.has(incidentId) || runAbort.signal.aborted) {
            return this.store.getIncident(incidentId) ?? existing;
          }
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
            if (error instanceof MonitoringConflictError || error instanceof MonitoringForbiddenError) {
              this.recordAudit(
                actor,
                `monitoring.incident.${input.decision}.outcome`,
                'incident',
                incidentId,
                error instanceof MonitoringForbiddenError ? 'denied' : 'failed',
                `Remediation blocked on ${incidentId}: ${messageOf(error)}`,
              );
              throw error;
            }
            if (runAbort.signal.aborted || this.cancelledIncidents.has(incidentId) || error instanceof IncidentConflictError) {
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
          }
        }, signal);
        return res ?? this.store.getIncident(incidentId) ?? existing;
      } finally {
        if (this.incidentAborts.get(existing.id) === runAbort) {
          this.incidentAborts.delete(existing.id);
        }
        const current = this.store.getIncident(incidentId);
        if (!current || !isActiveIncidentStatus(current.status)) {
          this.cancelledIncidents.delete(incidentId);
        }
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
    extras: {
      canonicalTargetKey: string;
      failureObservedAt: string;
      triggeredBy: string;
      correlatedEntityIds?: string[];
    },
    resolutionCache?: SnapshotResolutionCache,
  ): Incident {
    const matchingConnector =
      connectors.find((c) => c.type === 'kubernetes' && c.enabled && entity.sources.includes(c.id)) ??
      connectors.find((c) => c.enabled && entity.sources.includes(c.id)) ??
      connectors.find((c) => entity.sources.includes(c.id));
    const initialInspectedTarget = captureInitialInspectedTarget(
      entity,
      topology,
      connectors,
      this.store,
      resolutionCache,
    );

    const currentConfig = this.getConfig();
    return {
      id: `inc-${crypto.randomUUID()}`,
      version: 1,
      entityId: entity.id,
      canonicalTargetKey: extras.canonicalTargetKey,
      correlatedEntityIds: extras.correlatedEntityIds ?? [],
      entityName: entity.name,
      entityKind: entity.kind,
      ...(entity.group !== undefined ? { group: entity.group } : {}),
      ...(matchingConnector ? { connectorId: matchingConnector.id, connectorType: matchingConnector.type } : {}),
      ...(initialInspectedTarget ? { inspectedTarget: initialInspectedTarget } : {}),
      playbookId: playbook.id,
      playbookName: playbook.name,
      mode,
      status: 'open',
      severity: assessIncidentSeverity(entity, topology),
      triggerReason,
      triggeredBy: extras.triggeredBy,
      ...(playbook.updatedBy ? { playbookUpdatedBy: playbook.updatedBy } : {}),
      ...(currentConfig.updatedBy ? { configUpdatedBy: currentConfig.updatedBy } : {}),
      attemptCount: 0,
      openedAt: now,
      updatedAt: now,
      failureObservedAt: extras.failureObservedAt,
      includeRca: playbook.steps.some((s) => s.action === 'generate_rca'),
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

  private collectFailingTargetsByScope(
    entities: readonly Entity[],
    topology: Topology,
    connectors: StoredConnector[],
    snapshots: readonly StoredSnapshotEntry[],
    playbooks: readonly Playbook[],
    activeTargetKeys: ReadonlySet<string>,
    streaks: Readonly<Record<string, FailureStreakEntry>>,
    entityStates: Readonly<Record<string, ObservedEntityState>> | undefined,
    nowMs: number,
    getResolutionCache?: () => SnapshotResolutionCache,
  ): {
    countsByScope: Map<string, Set<string>>;
    aliasesByScope: Map<string, Set<string>>;
  } {
    const connectorTypeById = new Map(connectors.map((c) => [c.id, c.type]));
    const k8sConnectorIds = new Set(connectors.filter((c) => c.type === 'kubernetes').map((c) => c.id));
    const countsByScope = new Map<string, Set<string>>();
    const aliasesByScope = new Map<string, Set<string>>();
    let localCache: SnapshotResolutionCache | undefined;
    const resolveCache = (): SnapshotResolutionCache => {
      if (getResolutionCache) return getResolutionCache();
      if (!localCache) {
        localCache = {
          snapshotByConnectorId: new Map(snapshots.map((entry) => [entry.connectorId, entry])),
          entityMembers: resolveSources([...snapshots]).entityMembers,
        };
      }
      return localCache;
    };

    const addAlias = (scopeKey: string, alias: string | undefined) => {
      if (!alias) return;
      let set = aliasesByScope.get(scopeKey);
      if (!set) {
        set = new Set();
        aliasesByScope.set(scopeKey, set);
      }
      set.add(alias);
    };

    for (const entity of entities) {
      if (entity.status !== 'down' && entity.status !== 'unknown') continue;
      if (!isRecentFailure(entity.id, nowMs, streaks, entityStates)) continue;

      const connectorTypes = [
        ...new Set(
          entity.sources
            .map((sourceId) => connectorTypeById.get(sourceId))
            .filter((type): type is string => Boolean(type)),
        ),
      ];
      const resolutionCache = resolveCache();
      const targetKey = computeCanonicalTargetKey(
        entity,
        topology,
        connectors,
        this.store,
        resolutionCache,
      );
      if (!matchPlaybook(playbooks, entity, connectorTypes) && !activeTargetKeys.has(targetKey)) {
        continue;
      }

      const scopeKey = computeFailureScopeKey(
        entity,
        topology,
        connectors,
        snapshots,
        this.store,
        resolutionCache,
      );
      let targets = countsByScope.get(scopeKey);
      if (!targets) {
        targets = new Set();
        countsByScope.set(scopeKey, targets);
      }
      targets.add(targetKey);

      addAlias(scopeKey, scopeKey);
      const k8sTarget = resolveK8sTarget(entity, topology, this.store, connectors, resolutionCache);
      const clusterKey = computeClusterKey(entity, k8sTarget, topology, connectors);
      addAlias(scopeKey, clusterKey);
      if (clusterKey.startsWith('api:')) {
        addAlias(scopeKey, `k8s-server:${clusterKey.slice('api:'.length)}`);
      }
      for (const sourceId of entity.sources) {
        if (k8sConnectorIds.has(sourceId)) {
          addAlias(scopeKey, `conn:${sourceId}`);
          addAlias(scopeKey, sourceId);
        } else {
          addAlias(scopeKey, `connector:${sourceId}`);
        }
      }
    }

    return { countsByScope, aliasesByScope };
  }

  private async verifyUnverifiedIncidentRecovery(
    incidentId: string,
    entityName: string,
  ): Promise<Incident | undefined> {
    if (this.stopped || this.abort.signal.aborted || this.cancelledIncidents.has(incidentId)) {
      return undefined;
    }
    const fresh = this.store.getIncident(incidentId);
    if (!fresh || fresh.cancelled) {
      return undefined;
    }
    const pendingK8sApprovals =
      fresh.status === 'awaiting_approval'
        ? fresh.plannedRemediations.filter(
            (r) => r.status === 'pending_approval' && r.executionPlan !== undefined,
          )
        : [];
    const hasPendingK8sApproval = pendingK8sApprovals.length > 0;
    const isInvestigatedK8s =
      fresh.status === 'investigated' && Boolean(fresh.inspectedTarget?.resourceKind);
    const hasNonSkippedRemediation = fresh.plannedRemediations.some(
      (r) => r.status !== 'skipped',
    );
    const isInvestigatedUnverifiedRaw =
      fresh.status === 'investigated' &&
      Boolean(
        fresh.inspectedTarget &&
          !fresh.inspectedTarget.resourceKind &&
          fresh.inspectedTarget.clusterUidUnverifiedAtOpen &&
          !hasNonSkippedRemediation,
      );
    if (
      fresh.status !== 'remediated_unverified' &&
      !hasPendingK8sApproval &&
      !isInvestigatedK8s &&
      !isInvestigatedUnverifiedRaw
    ) {
      return undefined;
    }
    const config = this.store.getMonitoringConfig();
    if (!config.autoResolveOnRecovery) return undefined;

    if (isInvestigatedUnverifiedRaw) {
      const pinned = fresh.inspectedTarget;
      if (
        !pinned ||
        !pinned.connectorId ||
        !pinned.connectorConfigHash ||
        !pinned.pinnedRawIds ||
        pinned.pinnedRawIds.length === 0
      ) {
        return undefined;
      }
      const connector = this.host
        .connectors()
        .find((c) => c.id === pinned.connectorId && c.type === 'kubernetes' && c.enabled);
      if (!connector || computeConnectorConfigHash(connector) !== pinned.connectorConfigHash) {
        return undefined;
      }

      const preVerifyVersion = fresh.version;
      const expectedStatus = fresh.status;
      const verifyTimeoutMs = Math.min(
        RECOVERY_VERIFY_TIMEOUT_MS,
        this.verifyOptions?.timeoutMs ?? RECOVERY_VERIFY_TIMEOUT_MS,
      );
      const verifySignal = AbortSignal.any([
        this.abort.signal,
        AbortSignal.timeout(Math.max(500, verifyTimeoutMs + 500)),
      ]);

      try {
        const resolvedConfig = this.host.resolveConnectorConfig(connector);
        const k8s = await this.k8sClientFactory(connector, resolvedConfig, verifySignal, 'read');
        if (!k8s.getClusterIdentity) {
          return undefined;
        }
        const preId = await k8s.getClusterIdentity(verifySignal, { forceFresh: true });
        if (!preId?.clusterUid) {
          return undefined;
        }
        const postId = await k8s.getClusterIdentity(verifySignal, { forceFresh: true });
        if (!postId?.clusterUid || postId.clusterUid !== preId.clusterUid) {
          return undefined;
        }

        if (this.stopped || this.abort.signal.aborted || this.cancelledIncidents.has(incidentId)) {
          return undefined;
        }
        if (!this.store.getMonitoringConfig().autoResolveOnRecovery) {
          return undefined;
        }
        const latestIncident = this.store.getIncident(incidentId);
        if (
          !latestIncident ||
          latestIncident.cancelled ||
          latestIncident.status !== expectedStatus ||
          latestIncident.version !== preVerifyVersion ||
          !canTransitionIncident(latestIncident.status, 'resolved') ||
          !latestIncident.inspectedTarget ||
          latestIncident.inspectedTarget.resourceKind ||
          !latestIncident.inspectedTarget.clusterUidUnverifiedAtOpen ||
          latestIncident.plannedRemediations.some((r) => r.status !== 'skipped')
        ) {
          return undefined;
        }

        const liveTopology = this.host.topology();
        const liveConnectors = this.host.connectors();
        const liveEntity = liveTopology.entities.find((e) => e.id === latestIncident.entityId);
        if (!liveEntity || liveEntity.status !== 'up') {
          return undefined;
        }

        const liveConnectorById = new Map(liveConnectors.map((c) => [c.id, c]));
        let liveObsLatestMs = Number.NaN;
        let failedSourceSync = false;
        for (const sourceId of liveEntity.sources) {
          const conn = liveConnectorById.get(sourceId);
          if (conn?.lastSuccessAt) {
            const parsedMs = Date.parse(conn.lastSuccessAt);
            if (
              Number.isFinite(parsedMs) &&
              (!Number.isFinite(liveObsLatestMs) || parsedMs > liveObsLatestMs)
            ) {
              liveObsLatestMs = parsedMs;
            }
          }
          if (conn?.lastError) {
            if (!conn.lastAttemptAt) {
              failedSourceSync = true;
            } else {
              const attemptMs = Date.parse(conn.lastAttemptAt);
              const successMs = conn.lastSuccessAt ? Date.parse(conn.lastSuccessAt) : Number.NaN;
              if (!Number.isFinite(successMs) || !Number.isFinite(attemptMs) || attemptMs >= successMs) {
                failedSourceSync = true;
              }
            }
          }
        }
        const updatedMs = Date.parse(latestIncident.updatedAt);
        const evidenceMs = latestIncident.evidenceCapturedAt
          ? Date.parse(latestIncident.evidenceCapturedAt)
          : Number.NaN;
        const referenceMs = Math.max(
          Number.isFinite(updatedMs) ? updatedMs : 0,
          Number.isFinite(evidenceMs) ? evidenceMs : 0,
        );
        if (
          !Number.isFinite(liveObsLatestMs) ||
          referenceMs <= 0 ||
          liveObsLatestMs <= referenceMs ||
          failedSourceSync
        ) {
          return undefined;
        }

        const postVerifyCache = this.getFreshResolutionCache(liveConnectors);
        const expectedTargetKey =
          latestIncident.canonicalTargetKey ?? `entity:${latestIncident.entityId}`;
        if (
          !entityMatchesCanonicalTargetKey(
            liveEntity,
            expectedTargetKey,
            liveTopology,
            liveConnectors,
            this.store,
            postVerifyCache,
          )
        ) {
          return undefined;
        }

        const liveSnapshots = [...postVerifyCache.snapshotByConnectorId.values()];
        if (
          !pinnedRawTargetStillHealthy(
            liveEntity,
            latestIncident.inspectedTarget,
            liveConnectors,
            this.store,
            {
              referenceMs,
              snapshots: liveSnapshots,
              snapshotByConnectorId: postVerifyCache.snapshotByConnectorId,
              resolvedMembersByEntity: postVerifyCache.entityMembers,
              verifiedClusterUid: preId.clusterUid,
            },
          )
        ) {
          return undefined;
        }

        for (const connId of liveEntity.sources) {
          const conn = liveConnectorById.get(connId);
          if (!conn || conn.type !== 'kubernetes') continue;
          if (!conn.enabled || Boolean(conn.lastError)) return undefined;
          const connSuccessMs = conn.lastSuccessAt ? Date.parse(conn.lastSuccessAt) : Number.NaN;
          if (!Number.isFinite(connSuccessMs) || connSuccessMs <= referenceMs) return undefined;
          const snapEntry = postVerifyCache.snapshotByConnectorId.get(connId);
          if (!snapEntry || snapEntry.stale) return undefined;
          const members = postVerifyCache.entityMembers.get(liveEntity.id);
          let rawRecordsUp = false;
          if (members !== undefined) {
            const connMembers = members.filter((m) => m.connectorId === connId);
            if (connMembers.length > 0) {
              rawRecordsUp = connMembers.every((m) => {
                const raw = snapEntry.snapshot.entities.find((e) => e.id === m.foundId);
                return Boolean(raw && raw.status === 'up');
              });
            }
          } else if (liveEntity.id.startsWith(`${connId}:`)) {
            const rawId = liveEntity.id.slice(connId.length + 1);
            const raw = snapEntry.snapshot.entities.find((e) => e.id === rawId);
            rawRecordsUp = Boolean(raw && raw.status === 'up');
          }
          if (!rawRecordsUp) return undefined;
        }

        const now = this.nowFn().toISOString();
        latestIncident.inspectedTarget.clusterUid = preId.clusterUid;
        delete latestIncident.inspectedTarget.clusterUidUnverifiedAtOpen;
        latestIncident.status = 'resolved';
        latestIncident.restored = true;
        latestIncident.recoveredAt = now;
        latestIncident.updatedAt = now;
        latestIncident.resolvedAt = now;
        latestIncident.timeline.push({
          id: crypto.randomUUID(),
          timestamp: now,
          phase: 'verification',
          status: 'ok',
          title: 'Live cluster identity verified',
          detail: `Verified live Kubernetes cluster identity (${preId.clusterUid}) for ${entityName} before auto-resolving.`,
        });
        const saved = this.store.saveIncident(latestIncident, latestIncident.version);
        this.recordAudit(
          SYSTEM_ACTOR,
          'monitoring.incident.auto_resolve',
          'incident',
          saved.id,
          'succeeded',
          `Auto-resolved ${expectedStatus} incident ${saved.id} (${entityName}) after live Kubernetes cluster identity verification succeeded`,
        );
        this.host.onChange();
        return saved;
      } catch {
        return undefined;
      }
    }

    interface VerificationTarget {
      connectorId: string;
      connectorConfigHash: string;
      clusterUid?: string;
      clusterUidUnverifiedAtOpen?: boolean;
      verifiedClusterUid?: string;
      verifiedNodeUid?: string;
      pinnedNodeIdentityKeys?: readonly string[];
      resourceKind: 'Deployment' | 'StatefulSet' | 'DaemonSet' | 'Node';
      resourceName: string;
      resourceUid?: string;
      namespace?: string;
      targetEntityId?: string;
      sourceEntityId?: string;
      requireSchedulableNode: boolean;
      expectedGeneration?: number;
    }

    if (fresh.inspectedTarget?.clusterUidUnverifiedAtOpen && !isInvestigatedK8s) {
      return undefined;
    }

    const verificationTargets: VerificationTarget[] = [];
    if (isInvestigatedK8s) {
      const inspected = fresh.inspectedTarget;
      const hasNonSkippedRemediation = fresh.plannedRemediations.some(
        (r) => r.status !== 'skipped',
      );
      if (
        !inspected ||
        !inspected.resourceKind ||
        !inspected.connectorId ||
        !inspected.connectorConfigHash ||
        !inspected.resourceName ||
        (inspected.resourceKind !== 'Node' && !inspected.namespace)
      ) {
        return undefined;
      }
      if (inspected.clusterUidUnverifiedAtOpen) {
        if (hasNonSkippedRemediation) {
          return undefined;
        }
        const hasPinnedResourceIdentity =
          inspected.resourceKind === 'Node'
            ? Boolean(inspected.resourceUid || inspected.pinnedNodeIdentityKeys?.length)
            : Boolean(inspected.resourceUid);
        if (!hasPinnedResourceIdentity) {
          return undefined;
        }
      }
      if (inspected.resourceKind !== 'Node') {
        if (!inspected.resourceUid) {
          return undefined;
        }
        if (!inspected.clusterUid && hasNonSkippedRemediation) {
          return undefined;
        }
      } else if ((!inspected.clusterUid || !inspected.resourceUid) && hasNonSkippedRemediation) {
        return undefined;
      }
      verificationTargets.push({
        connectorId: inspected.connectorId,
        connectorConfigHash: inspected.connectorConfigHash,
        ...(inspected.clusterUid ? { clusterUid: inspected.clusterUid } : {}),
        ...(inspected.clusterUidUnverifiedAtOpen ? { clusterUidUnverifiedAtOpen: true } : {}),
        ...(inspected.pinnedNodeIdentityKeys && inspected.pinnedNodeIdentityKeys.length > 0
          ? { pinnedNodeIdentityKeys: inspected.pinnedNodeIdentityKeys }
          : {}),
        resourceKind: inspected.resourceKind,
        resourceName: inspected.resourceName,
        ...(inspected.resourceUid ? { resourceUid: inspected.resourceUid } : {}),
        ...(inspected.namespace ? { namespace: inspected.namespace } : {}),
        targetEntityId: inspected.entityId,
        ...(inspected.sourceEntityId ? { sourceEntityId: inspected.sourceEntityId } : {}),
        requireSchedulableNode: true,
      });
    } else {
      const targetRemediations = hasPendingK8sApproval
        ? pendingK8sApprovals
        : [
            ...[...fresh.plannedRemediations]
              .reverse()
              .filter((r) => (r.status === 'executed' || r.status === 'uncertain') && r.executionPlan)
              .slice(0, 1),
          ];
      if (targetRemediations.length === 0) {
        return undefined;
      }
      for (const targetRem of targetRemediations) {
        const plan = targetRem.executionPlan;
        if (
          !plan ||
          !plan.clusterUid ||
          !plan.resourceUid ||
          !plan.connectorConfigHash ||
          (plan.resourceKind !== 'Node' && !plan.namespace)
        ) {
          return undefined;
        }
        const expectedGeneration =
          targetRem.status === 'executed' && plan.expectedGeneration !== undefined
            ? plan.expectedGeneration + 1
            : plan.expectedGeneration;
        verificationTargets.push({
          connectorId: plan.connectorId,
          connectorConfigHash: plan.connectorConfigHash,
          clusterUid: plan.clusterUid,
          ...(fresh.inspectedTarget?.pinnedNodeIdentityKeys &&
          fresh.inspectedTarget.pinnedNodeIdentityKeys.length > 0
            ? { pinnedNodeIdentityKeys: fresh.inspectedTarget.pinnedNodeIdentityKeys }
            : {}),
          resourceKind: plan.resourceKind,
          resourceName: plan.resourceName,
          resourceUid: plan.resourceUid,
          ...(plan.namespace ? { namespace: plan.namespace } : {}),
          ...(plan.targetEntityId ? { targetEntityId: plan.targetEntityId } : {}),
          ...(plan.sourceEntityId ? { sourceEntityId: plan.sourceEntityId } : {}),
          requireSchedulableNode: targetRem.action === 'k8s_uncordon_node',
          ...(expectedGeneration !== undefined ? { expectedGeneration } : {}),
        });
      }
    }

    const preVerifyVersion = fresh.version;
    const expectedStatus = fresh.status;

    const verifyTimeoutMs = Math.min(
      RECOVERY_VERIFY_TIMEOUT_MS,
      this.verifyOptions?.timeoutMs ?? RECOVERY_VERIFY_TIMEOUT_MS,
    );
    const verifyPollMs = Math.min(
      RECOVERY_VERIFY_POLL_MS,
      this.verifyOptions?.pollIntervalMs ?? RECOVERY_VERIFY_POLL_MS,
    );
    const verifySignal = AbortSignal.any([
      this.abort.signal,
      AbortSignal.timeout(Math.max(500, verifyTimeoutMs + 500)),
    ]);

    try {
      const summaries: string[] = [];
      let verifiedInvestigatedClusterUid: string | undefined;
      let verifiedInvestigatedNodeUid: string | undefined;

      for (const target of verificationTargets) {
        const connector = this.host
          .connectors()
          .find((c) => c.id === target.connectorId && c.type === 'kubernetes' && c.enabled);
        if (!connector || computeConnectorConfigHash(connector) !== target.connectorConfigHash) {
          return undefined;
        }

        const resolvedConfig = this.host.resolveConnectorConfig(connector);
        const k8s = await this.k8sClientFactory(connector, resolvedConfig, verifySignal, 'read');

        if (!k8s.getClusterIdentity) {
          return undefined;
        }
        const identity = await k8s.getClusterIdentity(verifySignal, { forceFresh: true });
        if (!identity?.clusterUid) {
          return undefined;
        }
        if (target.clusterUid && identity.clusterUid !== target.clusterUid) {
          return undefined;
        }
        const effectiveClusterUid = target.clusterUid ?? identity.clusterUid;
        target.verifiedClusterUid = effectiveClusterUid;

        let verifiedHealthy = false;
        let summary = '';

        if (target.resourceKind === 'Node') {
          const liveNode = await k8s.inspectNode(target.resourceName, verifySignal);
          if (!liveNode.uid) {
            return undefined;
          }
          if (target.resourceUid && liveNode.uid !== target.resourceUid) {
            return undefined;
          }
          if (!liveNode.clusterUid || liveNode.clusterUid !== effectiveClusterUid) {
            return undefined;
          }
          if (
            target.pinnedNodeIdentityKeys &&
            target.pinnedNodeIdentityKeys.length > 0 &&
            !liveNodeIdentityMatches(liveNode, target.pinnedNodeIdentityKeys)
          ) {
            return undefined;
          }
          target.verifiedNodeUid = liveNode.uid;
          verifiedHealthy = target.requireSchedulableNode
            ? liveNode.ready === true && liveNode.unschedulable === false
            : liveNode.ready === true;
          summary = liveNode.summary;
          if (verifiedHealthy && isInvestigatedK8s) {
            verifiedInvestigatedClusterUid = effectiveClusterUid;
            verifiedInvestigatedNodeUid = liveNode.uid;
          }
        } else if (target.namespace) {
          if (!target.resourceUid) {
            return undefined;
          }
          const verification = await k8s.verifyWorkloadHealth(
            target.namespace,
            target.resourceName,
            target.resourceKind,
            {
              timeoutMs: verifyTimeoutMs,
              pollIntervalMs: verifyPollMs,
              expectedUid: target.resourceUid,
              ...(target.expectedGeneration !== undefined
                ? { expectedGeneration: target.expectedGeneration }
                : {}),
              signal: verifySignal,
            },
          );
          if (
            verification.healthy !== true ||
            !verification.resourceUid ||
            verification.resourceUid !== target.resourceUid ||
            !verification.clusterUid ||
            verification.clusterUid !== effectiveClusterUid
          ) {
            return undefined;
          }
          verifiedHealthy = true;
          summary = verification.summary;
          if (isInvestigatedK8s) {
            verifiedInvestigatedClusterUid = effectiveClusterUid;
          }
        }

        if (!verifiedHealthy) {
          return undefined;
        }
        const postIdentity = await k8s.getClusterIdentity(verifySignal, { forceFresh: true });
        if (!postIdentity?.clusterUid || postIdentity.clusterUid !== effectiveClusterUid) {
          return undefined;
        }
        if (summary) {
          summaries.push(summary);
        }
      }

      const summary = summaries.join('; ');

      if (this.stopped || this.abort.signal.aborted || this.cancelledIncidents.has(incidentId)) {
        return undefined;
      }
      if (!this.store.getMonitoringConfig().autoResolveOnRecovery) {
        return undefined;
      }

      const latestIncident = this.store.getIncident(incidentId);
      if (
        !latestIncident ||
        latestIncident.cancelled ||
        latestIncident.status !== expectedStatus ||
        latestIncident.version !== preVerifyVersion
      ) {
        return undefined;
      }
      if (!canTransitionIncident(latestIncident.status, 'resolved')) {
        return undefined;
      }

      const liveTopology = this.host.topology();
      const liveConnectors = this.host.connectors();
      const liveEntity = liveTopology.entities.find((e) => e.id === latestIncident.entityId);
      if (!liveEntity || liveEntity.status !== 'up') {
        return undefined;
      }

      const liveConnectorById = new Map(liveConnectors.map((c) => [c.id, c]));
      const latestEntitySuccessMs = (entity: Entity): number => {
        let latestMs = Number.NaN;
        for (const sourceId of entity.sources) {
          const ts = liveConnectorById.get(sourceId)?.lastSuccessAt;
          if (!ts) continue;
          const parsedMs = Date.parse(ts);
          if (Number.isFinite(parsedMs) && (!Number.isFinite(latestMs) || parsedMs > latestMs)) {
            latestMs = parsedMs;
          }
        }
        return latestMs;
      };
      const hasFailedSourceSync = (entity: Entity): boolean => {
        for (const sourceId of entity.sources) {
          const conn = liveConnectorById.get(sourceId);
          if (!conn?.lastError) continue;
          if (!conn.lastAttemptAt) return true;
          const attemptMs = Date.parse(conn.lastAttemptAt);
          const successMs = conn.lastSuccessAt ? Date.parse(conn.lastSuccessAt) : Number.NaN;
          if (!Number.isFinite(successMs) || !Number.isFinite(attemptMs) || attemptMs >= successMs) {
            return true;
          }
        }
        return false;
      };

      const liveObsLatestMs = latestEntitySuccessMs(liveEntity);
      const updatedMs = Date.parse(latestIncident.updatedAt);
      const evidenceMs = latestIncident.evidenceCapturedAt
        ? Date.parse(latestIncident.evidenceCapturedAt)
        : Number.NaN;
      const referenceMs = Math.max(
        Number.isFinite(updatedMs) ? updatedMs : 0,
        Number.isFinite(evidenceMs) ? evidenceMs : 0,
      );
      if (
        !Number.isFinite(liveObsLatestMs) ||
        referenceMs <= 0 ||
        liveObsLatestMs <= referenceMs ||
        hasFailedSourceSync(liveEntity)
      ) {
        return undefined;
      }

      const postVerifyCache = this.getFreshResolutionCache(liveConnectors);
      const expectedTargetKey = latestIncident.canonicalTargetKey ?? `entity:${latestIncident.entityId}`;
      if (
        !entityMatchesCanonicalTargetKey(
          liveEntity,
          expectedTargetKey,
          liveTopology,
          liveConnectors,
          this.store,
          postVerifyCache,
        )
      ) {
        return undefined;
      }

      for (const target of verificationTargets) {
        const liveConnector = liveConnectorById.get(target.connectorId);
        if (
          !liveConnector ||
          liveConnector.type !== 'kubernetes' ||
          !liveConnector.enabled ||
          Boolean(liveConnector.lastError) ||
          computeConnectorConfigHash(liveConnector) !== target.connectorConfigHash
        ) {
          return undefined;
        }

        const planConnectorSuccessMs = liveConnector.lastSuccessAt
          ? Date.parse(liveConnector.lastSuccessAt)
          : Number.NaN;
        if (!Number.isFinite(planConnectorSuccessMs) || planConnectorSuccessMs <= referenceMs) {
          return undefined;
        }

        const planSnapEntry = postVerifyCache.snapshotByConnectorId.get(target.connectorId);
        if (!planSnapEntry || planSnapEntry.stale) {
          return undefined;
        }
        const planSnapshot = planSnapEntry.snapshot;
        if (target.clusterUidUnverifiedAtOpen) {
          if (
            !target.verifiedClusterUid ||
            extractClusterUidFromSnapshot(planSnapshot) !== target.verifiedClusterUid
          ) {
            return undefined;
          }
        }
        if (
          !snapshotClusterUidMatches(
            planSnapshot,
            target.verifiedClusterUid ?? target.clusterUid,
          )
        ) {
          return undefined;
        }
        if (target.resourceKind === 'Node') {
          const rawNode = planSnapshot.entities.find((e) => e.id === `node:${target.resourceName}`);
          if (!rawNode || rawNode.status !== 'up') {
            return undefined;
          }
          if (
            !snapshotNodeIdentityMatches(
              this.store,
              target.connectorId,
              target.resourceName,
              target.verifiedNodeUid ?? target.resourceUid,
              target.pinnedNodeIdentityKeys,
              postVerifyCache,
            )
          ) {
            return undefined;
          }
        } else {
          if (!target.resourceUid) {
            return undefined;
          }
          const rawWorkload = planSnapshot.entities.find(
            (e) => e.id === `workload:${target.resourceUid}`,
          );
          if (!rawWorkload || rawWorkload.status !== 'up') {
            return undefined;
          }
        }

        if (target.targetEntityId) {
          const liveTargetEntity = liveTopology.entities.find((e) => e.id === target.targetEntityId);
          if (!liveTargetEntity || liveTargetEntity.status !== 'up') {
            return undefined;
          }
          const targetObsLatestMs = latestEntitySuccessMs(liveTargetEntity);
          if (
            !Number.isFinite(targetObsLatestMs) ||
            targetObsLatestMs <= referenceMs ||
            hasFailedSourceSync(liveTargetEntity)
          ) {
            return undefined;
          }
        }

        const sourceEntity = target.sourceEntityId
          ? liveTopology.entities.find((e) => e.id === target.sourceEntityId)
          : liveEntity;
        if (!sourceEntity) return undefined;

        if (!sourceRoutesToPlanTarget(sourceEntity, target, liveTopology, this.store, postVerifyCache)) {
          return undefined;
        }
        if (
          target.resourceKind !== 'Node' &&
          (!target.namespace ||
            !target.resourceUid ||
            !snapshotWorkloadUidMatches(
              this.store,
              target.connectorId,
              target.namespace,
              target.resourceName,
              target.resourceUid,
              target.sourceEntityId ?? liveEntity.id,
              target.targetEntityId ?? liveEntity.id,
              postVerifyCache,
            ))
        ) {
          return undefined;
        }
      }

      const now = this.nowFn().toISOString();
      if (isInvestigatedK8s && latestIncident.inspectedTarget) {
        if (verifiedInvestigatedClusterUid && !latestIncident.inspectedTarget.clusterUid) {
          latestIncident.inspectedTarget.clusterUid = verifiedInvestigatedClusterUid;
        }
        if (
          latestIncident.inspectedTarget.clusterUidUnverifiedAtOpen &&
          latestIncident.inspectedTarget.clusterUid
        ) {
          delete latestIncident.inspectedTarget.clusterUidUnverifiedAtOpen;
        }
        if (
          latestIncident.inspectedTarget.resourceKind === 'Node' &&
          verifiedInvestigatedNodeUid &&
          !latestIncident.inspectedTarget.resourceUid &&
          !latestIncident.inspectedTarget.nodeIdentityUnverifiedAtOpen
        ) {
          latestIncident.inspectedTarget.resourceUid = verifiedInvestigatedNodeUid;
        }
      }
      if (latestIncident.status === 'awaiting_approval') {
        for (const rem of latestIncident.plannedRemediations) {
          if (rem.status === 'pending_approval') {
            rem.status = 'skipped';
            rem.result =
              rem.action === 'k8s_uncordon_node'
                ? 'Node is Ready and schedulable before remediation'
                : 'Target passed live Kubernetes health verification before remediation';
          }
        }
      }
      latestIncident.status = 'resolved';
      latestIncident.restored = true;
      latestIncident.recoveredAt = now;
      latestIncident.updatedAt = now;
      latestIncident.resolvedAt = now;
      latestIncident.timeline.push({
        id: crypto.randomUUID(),
        timestamp: now,
        phase: 'verification',
        status: 'ok',
        title: 'Live recovery verified',
        detail: summary || `${entityName} passed live Kubernetes health verification.`,
      });
      const saved = this.store.saveIncident(latestIncident, latestIncident.version);
      this.recordAudit(
        SYSTEM_ACTOR,
        'monitoring.incident.auto_resolve',
        'incident',
        saved.id,
        'succeeded',
        `Auto-resolved ${expectedStatus} incident ${saved.id} (${entityName}) after live Kubernetes verification succeeded`,
      );
      this.host.onChange();
      return saved;
    } catch {
      return undefined;
    }
  }

  private isMassOutageActive(scopeKey?: string, fallbackScopeKeys?: readonly string[]): boolean {
    const config = this.store.getMonitoringConfig();
    const topology = this.host.topology();
    const connectors = this.host.connectors();
    const snapshots = this.store.snapshots();
    const playbooks = this.listPlaybooks();
    const activeTargetKeys = new Set<string>();
    for (const incident of this.store.listActiveIncidents()) {
      activeTargetKeys.add(incident.canonicalTargetKey ?? `entity:${incident.entityId}`);
      if (incident.reconciledBudgetKey) {
        activeTargetKeys.add(incident.reconciledBudgetKey);
      }
    }
    const streaks = this.store.getFailureStreakEntries();
    const entityStates = this.store.getEntityStates();
    const nowMs = this.nowFn().getTime();

    const { countsByScope, aliasesByScope } = this.collectFailingTargetsByScope(
      topology.entities,
      topology,
      connectors,
      snapshots,
      playbooks,
      activeTargetKeys,
      streaks,
      entityStates,
      nowMs,
    );

    if (!scopeKey) {
      for (const targets of countsByScope.values()) {
        if (targets.size >= config.massOutageThreshold) {
          return true;
        }
      }
      return false;
    }

    const checkKey = (candidateKey: string): boolean | undefined => {
      if (countsByScope.has(candidateKey)) {
        return countsByScope.get(candidateKey)!.size >= config.massOutageThreshold;
      }
      let matchedAny = false;
      for (const [primaryScope, aliases] of aliasesByScope) {
        if (aliases.has(candidateKey)) {
          matchedAny = true;
          if ((countsByScope.get(primaryScope)?.size ?? 0) >= config.massOutageThreshold) {
            return true;
          }
        }
      }
      return matchedAny ? false : undefined;
    };

    const primaryResult = checkKey(scopeKey);
    if (primaryResult !== undefined) {
      return primaryResult;
    }

    if (fallbackScopeKeys) {
      for (const fallback of fallbackScopeKeys) {
        const result = checkKey(fallback);
        if (result !== undefined) {
          return result;
        }
      }
    }

    return false;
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
      beginRemediationExecution: ({ incident, reconciledBudgetKey, ledgerEntries, budgetOptions }) => {
        const res = this.store.beginRemediationExecution({
          incident,
          expectedVersion: incident.version,
          reconciledBudgetKey,
          ledgerEntries,
          budgetOptions,
        });
        if (res.ok) {
          this.host.onChange();
        }
        return res;
      },
      claimReconciledTargetOnIncident: (incident, reconciledBudgetKey) => {
        const res = this.store.claimReconciledTargetOnIncident(
          incident,
          incident.version,
          reconciledBudgetKey,
        );
        if (res.ok) {
          this.host.onChange();
        }
        return res;
      },
      commitRemediationOutcome: ({ incident, operationId, ledgerOutcome, auditEvent, onlyIfLedgerExecuting }) => {
        const res = this.store.commitRemediationOutcome({
          incident,
          expectedVersion: incident.version,
          operationId,
          ledgerOutcome,
          ...(auditEvent ? { auditEvent } : {}),
          ...(onlyIfLedgerExecuting !== undefined ? { onlyIfLedgerExecuting } : {}),
        });
        this.host.onChange();
        return res;
      },
      getPlaybook: (id) => this.getPlaybook(id),
      isCancelled: (id) => this.cancelledIncidents.has(id),
      isMassOutageActive: (scopeKey, fallbackScopeKeys) =>
        this.isMassOutageActive(scopeKey, fallbackScopeKeys),
      withClusterLock: (clusterKey, fn) => this.withClusterLock(clusterKey, fn),
      recordAudit: (action, targetType, targetId, outcome, detail, metadata) =>
        this.recordAudit(actor, action, targetType, targetId, outcome, detail, metadata),
      triggerSync: this.host.triggerSync,
      now: this.nowFn,
      signal,
      actor,
      auth: this.auth,
      ...(this.verifyOptions ? { verifyOptions: this.verifyOptions } : {}),
    };
  }

  private async executeAgentSafe(
    incident: Incident,
    playbook: Playbook,
    actor: ActorContext,
    runAbort: AbortController,
  ): Promise<Incident> {
    try {
      if (this.cancelledIncidents.has(incident.id) || runAbort.signal.aborted) {
        return this.store.getIncident(incident.id) ?? incident;
      }
      // Reload fresh incident state AFTER acquiring target lock & concurrency slot.
      const fresh = this.store.getIncident(incident.id);
      if (!fresh || !isActiveIncidentStatus(fresh.status) || fresh.cancelled) {
        return fresh ?? incident;
      }

      const signal = AbortSignal.any([this.abort.signal, runAbort.signal]);
      try {
        return await runPlaybookAgent(fresh, playbook, this.agentDeps(signal, actor));
      } catch (error) {
        // If manually resolved / aborted or superseded by optimistic lock, never overwrite the newer incident state.
        if (runAbort.signal.aborted || this.cancelledIncidents.has(fresh.id) || error instanceof IncidentConflictError) {
          return this.store.getIncident(fresh.id) ?? fresh;
        }
        if (error instanceof MonitoringConflictError) {
          return this.failIncident(fresh, error);
        }
        return this.failIncident(fresh, error);
      }
    } finally {
      const current = this.store.getIncident(incident.id);
      if (!current || !isActiveIncidentStatus(current.status)) {
        this.cancelledIncidents.delete(incident.id);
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

  private async withConcurrencySlot<T>(fn: () => Promise<T>, signal?: AbortSignal): Promise<T | undefined> {
    const limit = Math.max(1, this.store.getMonitoringConfig().maxConcurrentRuns);
    while (this.activeGlobalRuns >= limit && !this.stopped && !signal?.aborted) {
      await new Promise<void>((resolve) => {
        const wake = () => {
          signal?.removeEventListener('abort', onAbort);
          const idx = this.waiters.indexOf(wake);
          if (idx >= 0) this.waiters.splice(idx, 1);
          resolve();
        };
        const onAbort = () => wake();
        this.waiters.push(wake);
        signal?.addEventListener('abort', onAbort, { once: true });
      });
    }
    if (this.stopped || signal?.aborted) {
      return undefined;
    }
    this.activeGlobalRuns += 1;
    try {
      return await fn();
    } finally {
      this.activeGlobalRuns -= 1;
      this.waiters.shift()?.();
    }
  }

  private async withRecoveryVerifySlot<T>(fn: () => Promise<T>): Promise<T | undefined> {
    while (
      this.activeRecoveryVerifications >= RECOVERY_VERIFY_CONCURRENCY &&
      !this.stopped &&
      !this.abort.signal.aborted
    ) {
      await new Promise<void>((resolve) => this.recoveryVerifyWaiters.push(resolve));
    }
    if (this.stopped || this.abort.signal.aborted) {
      return undefined;
    }
    this.activeRecoveryVerifications += 1;
    try {
      return await fn();
    } finally {
      this.activeRecoveryVerifications -= 1;
      const next = this.recoveryVerifyWaiters.shift();
      if (next) next();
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
