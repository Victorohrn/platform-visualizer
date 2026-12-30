import { useEffect, useId, useRef, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  GitCommitHorizontal,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { KINDS, type Entity } from '../shared/model.ts';
import {
  RCA_CATEGORY_LABELS,
  STEP_ACTION_META,
  hasMonitoringRole,
  isActiveIncidentStatus,
  type ExecutionPlan,
  type Incident,
  type IncidentStatus,
  type MonitoringRole,
  type PlaybookMode,
  type RcaConfidence,
  type RcaReport,
  type RemediationStatus,
  type SuspectedChangeSource,
  type TimelinePhase,
  type TimelineStatus,
} from '../shared/monitoring.ts';
import { api } from './api.ts';
import { KIND_ICONS } from './icons.tsx';
import { mapHash, SeverityTag } from './parts.tsx';

const STATUS_META: Record<IncidentStatus, { label: string; tone: string }> = {
  open: { label: 'Open', tone: 'down' },
  investigating: { label: 'Investigating', tone: 'needs' },
  investigated: { label: 'Investigated · Active', tone: 'investigated' },
  awaiting_approval: { label: 'Awaiting approval', tone: 'at-risk' },
  remediating: { label: 'Remediating', tone: 'needs' },
  verifying: { label: 'Verifying', tone: 'needs' },
  remediated_unverified: { label: 'Unverified', tone: 'unverified' },
  resolved: { label: 'Resolved', tone: 'up' },
  failed: { label: 'Failed', tone: 'down' },
};

export const MODE_LABELS: Record<PlaybookMode, string> = {
  approval_required: 'Approval required',
  autonomous: 'Autonomous',
  dry_run: 'Dry run',
};

const CONFIDENCE_META: Record<RcaConfidence, { label: string; tone: string }> = {
  high: { label: 'High confidence', tone: 'up' },
  medium: { label: 'Medium confidence', tone: 'at-risk' },
  low: { label: 'Low confidence', tone: 'low' },
};

const SOURCE_LABELS: Record<SuspectedChangeSource, string> = {
  kubernetes_revision: 'Kubernetes revision',
  kubernetes_event: 'Kubernetes event',
  topology_history: 'Topology history',
  dependency: 'Upstream dependency',
};

const TIMELINE_PHASE_LABELS: Record<TimelinePhase, string> = {
  detection: 'Detection',
  diagnostic: 'Diagnostic',
  decision: 'Decision',
  approval: 'Approval',
  remediation: 'Remediation',
  verification: 'Verification',
  rca: 'RCA',
  resolution: 'Resolution',
};

const TIMELINE_STATUS_META: Record<TimelineStatus, { label: string; tone: string }> = {
  ok: { label: 'OK', tone: 'up' },
  warning: { label: 'Warning', tone: 'at-risk' },
  error: { label: 'Error', tone: 'down' },
  info: { label: 'Info', tone: 'needs' },
};

const REMEDIATION_META: Record<RemediationStatus, { label: string; tone: string }> = {
  pending_approval: { label: 'Pending approval', tone: 'at-risk' },
  approved: { label: 'Approved', tone: 'needs' },
  executing: { label: 'Executing', tone: 'needs' },
  executed: { label: 'Executed', tone: 'up' },
  uncertain: { label: 'Uncertain · Verify cluster', tone: 'uncertain' },
  skipped: { label: 'Skipped', tone: 'low' },
  failed: { label: 'Failed', tone: 'down' },
  expired: { label: 'Expired', tone: 'low' },
  stale: { label: 'Stale', tone: 'at-risk' },
};

export function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

function formatTimeOnly(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' }).format(date);
}

function formatDuration(seconds: number): string {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.round(seconds % 60);
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hours = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hours}h ${remMins}m` : `${hours}h`;
}

function formatRevisionTransition(plan: ExecutionPlan): string | undefined {
  if (plan.currentRevision !== undefined && plan.targetRevision !== undefined) {
    return `rev ${plan.currentRevision} -> rev ${plan.targetRevision}`;
  }
  if (plan.targetRevision !== undefined) {
    return `target rev ${plan.targetRevision}`;
  }
  if (plan.currentRevision !== undefined) {
    return `rev ${plan.currentRevision}`;
  }
  return undefined;
}

export interface IncidentCardProps {
  incident: Incident;
  entities: Map<string, Entity>;
  expanded: boolean;
  highlighted: boolean;
  actorRole: MonitoringRole;
  emergencyStop: boolean;
  onToggle(): void;
  onUpdated(incident: Incident, announcement?: string): void;
  onDeleted(id: string): void;
}

export function IncidentCard({
  incident,
  entities,
  expanded,
  highlighted,
  actorRole,
  emergencyStop,
  onToggle,
  onUpdated,
  onDeleted,
}: IncidentCardProps) {
  const cardRef = useRef<HTMLLIElement>(null);
  const confirmId = useId();
  const [note, setNote] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [busyAction, setBusyAction] = useState<'approve' | 'skip' | 'resolve' | 'delete'>();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [actionError, setActionError] = useState<string>();

  useEffect(() => {
    if (highlighted) {
      cardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [highlighted]);

  useEffect(() => {
    setConfirmed(false);
  }, [incident.id, incident.version]);

  const Icon = KIND_ICONS[incident.entityKind];
  const statusMeta = STATUS_META[incident.status];
  const isActive = isActiveIncidentStatus(incident.status);
  const awaitingApproval = incident.status === 'awaiting_approval';
  const pendingRemediations = incident.plannedRemediations.filter((r) => r.status === 'pending_approval');
  const hasRetainedRemediation = incident.plannedRemediations.some(
    (r) => r.status === 'executed' || r.status === 'executing' || r.status === 'uncertain',
  );

  const parsedIncidentExpiry = incident.approvalExpiresAt ? Date.parse(incident.approvalExpiresAt) : Number.NaN;
  const incidentApprovalExpired = Number.isFinite(parsedIncidentExpiry) && parsedIncidentExpiry <= now;
  const planExpiredByTime = incident.plannedRemediations.some((r) => {
    if (!r.executionPlan?.expiresAt) return false;
    const expiresAtMs = Date.parse(r.executionPlan.expiresAt);
    return Number.isFinite(expiresAtMs) && expiresAtMs <= now;
  });
  const hasExpiredRemediation = incident.plannedRemediations.some((r) => r.status === 'expired');
  const hasStaleRemediation = incident.plannedRemediations.some((r) => r.status === 'stale');
  const approvalExpired = hasExpiredRemediation || incidentApprovalExpired || planExpiredByTime;
  const approvalBlockedByPlan = approvalExpired || hasStaleRemediation;

  useEffect(() => {
    const currentNow = Date.now();
    setNow(currentNow);
    if (!awaitingApproval) return;
    const deadlines: number[] = [];
    if (incident.approvalExpiresAt) {
      const expiresAtMs = Date.parse(incident.approvalExpiresAt);
      if (Number.isFinite(expiresAtMs) && expiresAtMs > currentNow) deadlines.push(expiresAtMs);
    }
    for (const rem of incident.plannedRemediations) {
      if (!rem.executionPlan?.expiresAt) continue;
      const expiresAtMs = Date.parse(rem.executionPlan.expiresAt);
      if (Number.isFinite(expiresAtMs) && expiresAtMs > currentNow) deadlines.push(expiresAtMs);
    }
    if (deadlines.length === 0) return;
    const delay = Math.min(Math.max(Math.min(...deadlines) - currentNow + 50, 50), 2_147_483_647);
    const timer = window.setTimeout(() => setNow(Date.now()), delay);
    return () => window.clearTimeout(timer);
  }, [awaitingApproval, incident.approvalExpiresAt, incident.plannedRemediations, incident.version]);

  useEffect(() => {
    if (approvalBlockedByPlan) setConfirmed(false);
  }, [approvalBlockedByPlan]);

  const canApprove = hasMonitoringRole(actorRole, 'approver');
  const canDeleteRole = hasMonitoringRole(actorRole, 'admin');
  const deleteBlockedReason = hasRetainedRemediation
    ? 'Incidents with executed, executing, or uncertain remediations are retained for audit integrity'
    : isActive
      ? 'Active incidents must be resolved before they can be deleted'
      : !canDeleteRole
        ? 'Admin role required to delete incidents'
        : undefined;

  const decide = async (decision: 'approve' | 'skip') => {
    setBusyAction(decision);
    setActionError(undefined);
    try {
      const trimmedNote = note.trim();
      const updated = await api.monitoring.approveRemediation(incident.id, {
        decision,
        ...(trimmedNote ? { note: trimmedNote } : {}),
      });
      setNote('');
      setConfirmed(false);
      onUpdated(
        updated,
        decision === 'approve'
          ? `Approved remediation for ${incident.entityName}.`
          : `Skipped remediation and generated RCA for ${incident.entityName}.`,
      );
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusyAction(undefined);
    }
  };

  const resolve = async () => {
    setBusyAction('resolve');
    setActionError(undefined);
    try {
      const updated = await api.monitoring.resolveIncident(incident.id);
      onUpdated(updated, `Marked incident for ${incident.entityName} as resolved.`);
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusyAction(undefined);
    }
  };

  const remove = async () => {
    setBusyAction('delete');
    setActionError(undefined);
    try {
      await api.monitoring.deleteIncident(incident.id);
      onDeleted(incident.id);
    } catch (e) {
      setActionError((e as Error).message);
      setBusyAction(undefined);
    }
  };

  return (
    <li
      ref={cardRef}
      className={`monitor-incident${highlighted ? ' highlighted' : ''}${awaitingApproval ? ' awaiting' : ''}`}
    >
      <div className="monitor-incident-head">
        <button
          type="button"
          className="icon-button monitor-expand-btn"
          aria-expanded={expanded}
          aria-label={expanded ? `Collapse ${incident.entityName}` : `Expand ${incident.entityName}`}
          onClick={onToggle}
        >
          {expanded ? <ChevronDown size={17} aria-hidden /> : <ChevronRight size={17} aria-hidden />}
        </button>

        <div className="monitor-incident-main">
          <div className="monitor-incident-title-row">
            <span className={`tag ${statusMeta.tone}`}>{statusMeta.label}</span>
            <SeverityTag severity={incident.severity} />
            <a href={mapHash(incident.entityId)} className="monitor-entity-link">
              <Icon size={15} strokeWidth={1.75} aria-hidden />
              <strong>{incident.entityName}</strong>
            </a>
            {incident.restored && (
              <span className="tag up">
                <CheckCircle2 size={12} aria-hidden /> Restored
              </span>
            )}
          </div>

          <div className="monitor-incident-meta">
            <span>
              {KINDS[incident.entityKind].label}
              {incident.group ? ` in ${incident.group}` : ''}
            </span>
            <span>·</span>
            <span>{incident.playbookName}</span>
            <span className="tag">{MODE_LABELS[incident.mode]}</span>
            {incident.attemptCount > 0 && (
              <>
                <span>·</span>
                <span>
                  {incident.attemptCount} {incident.attemptCount === 1 ? 'attempt' : 'attempts'}
                </span>
              </>
            )}
            <span>·</span>
            <time dateTime={incident.openedAt} title={formatTimestamp(incident.openedAt)}>
              Opened {formatTimestamp(incident.openedAt)}
            </time>
            {incident.triggeredBy && (
              <>
                <span>·</span>
                <span>
                  Triggered by <strong>{incident.triggeredBy}</strong>
                </span>
              </>
            )}
            {incident.approvedBy && (
              <>
                <span>·</span>
                <span>
                  Approved by <strong>{incident.approvedBy}</strong>
                </span>
              </>
            )}
            {incident.resolvedBy && (
              <>
                <span>·</span>
                <span>
                  Resolved by <strong>{incident.resolvedBy}</strong>
                </span>
              </>
            )}
          </div>

          <p className="monitor-trigger-reason">{incident.triggerReason}</p>

          {incident.correlatedEntityIds.length > 0 && (
            <div className="monitor-correlated" aria-label="Correlated symptom entities">
              <span className="advisor-label">Correlated symptoms</span>
              <div className="advisor-refs">
                {incident.correlatedEntityIds.map((id) => {
                  const correlated = entities.get(id);
                  const CorrelatedIcon = correlated ? KIND_ICONS[correlated.kind] : undefined;
                  const title = correlated
                    ? `${KINDS[correlated.kind].label}${correlated.group ? ` in ${correlated.group}` : ''}`
                    : id;
                  return (
                    <a key={id} href={mapHash(id)} className="advisor-ref" title={title}>
                      {CorrelatedIcon && <CorrelatedIcon size={13} strokeWidth={1.75} aria-hidden />}
                      <span>{correlated?.name ?? id}</span>
                    </a>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {awaitingApproval && (
        <div className="monitor-approval-banner" role="region" aria-label="Remediation approval required">
          <div className="monitor-approval-head">
            <ShieldAlert size={17} aria-hidden />
            <div>
              <strong>Approval required before changing live infrastructure</strong>
              <p className="quiet">
                Review the immutable execution plan, target identity, and diff below before approving live recovery or
                skipping directly to RCA.
              </p>
              {incident.approvalExpiresAt && (
                <p className="monitor-approval-expiry">
                  Approval expires:{' '}
                  <time
                    dateTime={incident.approvalExpiresAt}
                    className={incidentApprovalExpired ? 'error' : undefined}
                  >
                    {formatTimestamp(incident.approvalExpiresAt)}
                    {incidentApprovalExpired ? ' (expired)' : ''}
                  </time>
                </p>
              )}
            </div>
          </div>

          <ul className="monitor-remediations">
            {(pendingRemediations.length > 0 && !hasStaleRemediation && !hasExpiredRemediation
              ? pendingRemediations
              : incident.plannedRemediations
            ).map((rem) => {
              const remMeta = REMEDIATION_META[rem.status];
              return (
                <li key={rem.stepId} className="monitor-remediation-item">
                  <div className="monitor-remediation-top">
                    <span className={`tag ${remMeta.tone}`}>{remMeta.label}</span>
                    <strong>{rem.title || STEP_ACTION_META[rem.action].label}</strong>
                    <code>{rem.target}</code>
                  </div>
                  {rem.rationale && <p className="quiet">{rem.rationale}</p>}
                  {rem.executionPlan && <ExecutionPlanDetails plan={rem.executionPlan} now={now} />}
                </li>
              );
            })}
          </ul>

          {approvalBlockedByPlan && (
            <p className="error monitor-approval-guard" role="alert">
              <AlertTriangle size={15} aria-hidden />
              {approvalExpired && hasStaleRemediation
                ? 'This remediation plan is stale and has expired. Re-run troubleshooting to capture a fresh execution plan, or skip remediation to generate RCA.'
                : approvalExpired
                  ? 'Approval window has expired. Re-run troubleshooting to capture a fresh execution plan, or skip remediation to generate RCA.'
                  : 'One or more planned remediations are stale because the live resource changed since diagnosis. Re-run troubleshooting to capture a fresh execution plan, or skip remediation to generate RCA.'}
            </p>
          )}

          {emergencyStop && (
            <p className="error monitor-approval-guard" role="alert">
              <AlertTriangle size={15} aria-hidden />
              Emergency stop is active. Disable Emergency Stop before approving live remediations.
            </p>
          )}

          {!canApprove && (
            <p className="warning monitor-approval-guard">
              Approver role required to approve or skip remediations (current role: {actorRole}).
            </p>
          )}

          <label className="check monitor-confirm-check" htmlFor={confirmId}>
            <input
              id={confirmId}
              type="checkbox"
              checked={confirmed}
              disabled={Boolean(busyAction) || !canApprove || emergencyStop || approvalBlockedByPlan}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            <span>I verified the cluster, resource target, and remediation diff above</span>
          </label>

          <div className="monitor-approval-controls">
            <input
              type="text"
              maxLength={500}
              aria-label="Approval note"
              placeholder="Optional approver note (recorded in timeline and audit log)…"
              value={note}
              disabled={Boolean(busyAction) || !canApprove}
              onChange={(e) => setNote(e.target.value)}
            />
            <div className="monitor-approval-buttons">
              <button
                type="button"
                className="button primary"
                disabled={Boolean(busyAction) || !confirmed || !canApprove || emergencyStop || approvalBlockedByPlan}
                title={
                  emergencyStop
                    ? 'Emergency stop is active'
                    : approvalExpired
                      ? 'Approval plan has expired'
                      : hasStaleRemediation
                        ? 'Execution plan is stale'
                        : !canApprove
                          ? 'Approver role required'
                          : !confirmed
                            ? 'Confirm the verification checkbox above first'
                            : undefined
                }
                onClick={() => void decide('approve')}
              >
                {busyAction === 'approve' ? (
                  <RefreshCw size={14} aria-hidden className="spinning" />
                ) : (
                  <CheckCircle2 size={14} aria-hidden />
                )}
                Approve &amp; Restore
              </button>
              <button
                type="button"
                className="button"
                disabled={Boolean(busyAction) || !canApprove}
                title={!canApprove ? 'Approver role required' : undefined}
                onClick={() => void decide('skip')}
              >
                {busyAction === 'skip' && <RefreshCw size={14} aria-hidden className="spinning" />}
                Skip Remediation &amp; Generate RCA
              </button>
            </div>
          </div>
        </div>
      )}

      {actionError && (
        <p className="error" role="alert">
          {actionError}
        </p>
      )}

      {incident.lastError && (
        <p className="error" role="alert">
          Last error: {incident.lastError}
        </p>
      )}

      {expanded && (
        <div className="monitor-incident-body">
          {incident.rca && <RcaSection rca={incident.rca} entities={entities} />}

          {!awaitingApproval && incident.plannedRemediations.length > 0 && (
            <div className="monitor-subblock">
              <span className="advisor-label">Planned remediations</span>
              <ul className="monitor-remediations">
                {incident.plannedRemediations.map((rem) => {
                  const meta = REMEDIATION_META[rem.status];
                  return (
                    <li key={rem.stepId} className="monitor-remediation-item">
                      <div className="monitor-remediation-top">
                        <span className={`tag ${meta.tone}`}>{meta.label}</span>
                        <strong>{rem.title || STEP_ACTION_META[rem.action].label}</strong>
                        <code>{rem.target}</code>
                      </div>
                      {rem.rationale && <p className="quiet">{rem.rationale}</p>}
                      {rem.result && <p className="monitor-remediation-result">{rem.result}</p>}
                      {rem.executionPlan && (
                        <details className="monitor-timeline-data">
                          <summary>Execution plan snapshot</summary>
                          <ExecutionPlanDetails plan={rem.executionPlan} now={now} />
                        </details>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          <div className="monitor-subblock">
            <span className="advisor-label">Agent execution timeline ({incident.timeline.length})</span>
            {incident.timeline.length === 0 ? (
              <p className="quiet">No timeline entries recorded yet.</p>
            ) : (
              <ol className="monitor-timeline">
                {incident.timeline.map((entry) => {
                  const hasData = entry.data && Object.keys(entry.data).length > 0;
                  const entryStatusMeta = TIMELINE_STATUS_META[entry.status];
                  return (
                    <li key={entry.id} className="monitor-timeline-entry">
                      <span className={`monitor-dot status-${entry.status}`} aria-hidden />
                      <div className="monitor-timeline-content">
                        <div className="monitor-timeline-head">
                          <span className={`tag monitor-timeline-status ${entryStatusMeta.tone}`}>
                            {entryStatusMeta.label}
                          </span>
                          <span className="tag">{TIMELINE_PHASE_LABELS[entry.phase]}</span>
                          <strong>{entry.title}</strong>
                          <time dateTime={entry.timestamp} title={formatTimestamp(entry.timestamp)}>
                            {formatTimeOnly(entry.timestamp)}
                          </time>
                        </div>
                        {entry.detail && <p className="monitor-timeline-detail">{entry.detail}</p>}
                        {hasData && (
                          <details className="monitor-timeline-data">
                            <summary>Structured output</summary>
                            <pre>{JSON.stringify(entry.data, null, 2)}</pre>
                          </details>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </div>

          <div className="monitor-incident-footer">
            {isActive && (
              <button
                type="button"
                className="button"
                disabled={Boolean(busyAction) || !canApprove}
                title={!canApprove ? 'Approver role required to resolve incidents' : undefined}
                onClick={() => void resolve()}
              >
                {busyAction === 'resolve' ? (
                  <RefreshCw size={14} aria-hidden className="spinning" />
                ) : (
                  <CheckCircle2 size={14} aria-hidden />
                )}
                Mark resolved
              </button>
            )}

            {confirmDelete && !deleteBlockedReason ? (
              <span className="monitor-confirm">
                <span>Delete this incident?</span>
                <button
                  type="button"
                  className="button danger"
                  disabled={Boolean(busyAction)}
                  onClick={() => void remove()}
                >
                  Delete
                </button>
                <button
                  type="button"
                  className="button"
                  disabled={Boolean(busyAction)}
                  onClick={() => setConfirmDelete(false)}
                >
                  Keep
                </button>
              </span>
            ) : (
              <button
                type="button"
                className="button"
                disabled={Boolean(busyAction) || Boolean(deleteBlockedReason)}
                title={deleteBlockedReason}
                onClick={() => setConfirmDelete(true)}
              >
                <Trash2 size={14} aria-hidden />
                Delete
              </button>
            )}
          </div>
        </div>
      )}
    </li>
  );
}

function ExecutionPlanDetails({ plan, now }: { plan: ExecutionPlan; now: number }) {
  const revisionTransition = formatRevisionTransition(plan);
  const expiresAtMs = Date.parse(plan.expiresAt);
  const expired = Number.isFinite(expiresAtMs) && expiresAtMs <= now;
  return (
    <div className="monitor-plan-details">
      <dl className="monitor-plan-grid">
        <div>
          <dt>Cluster</dt>
          <dd>
            <code>{plan.clusterName}</code>
          </dd>
        </div>
        {plan.namespace && (
          <div>
            <dt>Namespace</dt>
            <dd>
              <code>{plan.namespace}</code>
            </dd>
          </div>
        )}
        <div>
          <dt>Resource</dt>
          <dd>
            <code>
              {plan.resourceKind}/{plan.resourceName}
            </code>
          </dd>
        </div>
        <div>
          <dt>Resource UID</dt>
          <dd>
            <code>{plan.resourceUid}</code>
          </dd>
        </div>
        <div>
          <dt>Expected version</dt>
          <dd>
            <code>
              {plan.expectedGeneration !== undefined ? `gen ${plan.expectedGeneration} · ` : ''}rv{' '}
              {plan.expectedResourceVersion}
            </code>
          </dd>
        </div>
        {revisionTransition && (
          <div>
            <dt>Revision transition</dt>
            <dd>
              <code>{revisionTransition}</code>
            </dd>
          </div>
        )}
        {(plan.targetReplicaSet || plan.targetReplicaSetUid) && (
          <div>
            <dt>Target ReplicaSet</dt>
            <dd>
              <code>
                {plan.targetReplicaSet && plan.targetReplicaSetUid
                  ? `${plan.targetReplicaSet} (uid ${plan.targetReplicaSetUid})`
                  : plan.targetReplicaSet ?? `uid ${plan.targetReplicaSetUid}`}
              </code>
            </dd>
          </div>
        )}
        <div>
          <dt>Approval expiry</dt>
          <dd>
            <time dateTime={plan.expiresAt} className={expired ? 'error' : undefined}>
              {formatTimestamp(plan.expiresAt)}
              {expired ? ' (expired)' : ''}
            </time>
          </dd>
        </div>
      </dl>

      {plan.restoredImages.length > 0 && (
        <div className="monitor-plan-block">
          <span className="advisor-label">Restored images</span>
          <ul className="monitor-plan-images">
            {plan.restoredImages.map((image) => (
              <li key={image}>
                <code>{image}</code>
              </li>
            ))}
          </ul>
        </div>
      )}

      {plan.diffSummary.length > 0 && (
        <div className="monitor-plan-block">
          <span className="advisor-label">Template diff summary</span>
          <pre className="monitor-diff">{plan.diffSummary.join('\n')}</pre>
        </div>
      )}
    </div>
  );
}

function RcaSection({ rca, entities }: { rca: RcaReport; entities: Map<string, Entity> }) {
  const confidenceMeta = CONFIDENCE_META[rca.confidence];
  const { changeCorrelation, impact } = rca;
  const observedDown = impact.observedDown ?? [];
  const hasAnyImpact =
    impact.downstreamDown.length > 0 || impact.downstreamAtRisk.length > 0 || observedDown.length > 0;
  const competingHypotheses = rca.hypotheses && rca.hypotheses.length > 1 ? rca.hypotheses : [];

  const renderEntityChip = (id: string, tone: 'down' | 'at-risk') => {
    const entity = entities.get(id);
    const Icon = entity ? KIND_ICONS[entity.kind] : undefined;
    const label = entity?.name ?? id;
    const title = entity ? `${KINDS[entity.kind].label}${entity.group ? ` in ${entity.group}` : ''}` : id;
    return (
      <a key={id} href={mapHash(id)} className={`advisor-ref monitor-impact-ref ${tone}`} title={title}>
        {Icon && <Icon size={14} strokeWidth={1.75} aria-hidden />}
        <span>{label}</span>
      </a>
    );
  };

  return (
    <section className="monitor-rca" aria-label="Root cause analysis">
      <div className="monitor-rca-head">
        <h3>Root cause analysis</h3>
        <div className="advisor-tags">
          <span className="tag needs">{RCA_CATEGORY_LABELS[rca.rootCauseCategory]}</span>
          <span className={`tag ${confidenceMeta.tone}`}>{confidenceMeta.label}</span>
          <span className="tag">
            {rca.generatedBy === 'ai' ? (
              <>
                <Sparkles size={11} aria-hidden /> AI
              </>
            ) : (
              <>
                <Bot size={11} aria-hidden /> Rule-based
              </>
            )}
          </span>
        </div>
      </div>

      <p className="monitor-rca-summary">{rca.summary}</p>
      {rca.rootCause !== rca.summary && <p className="advisor-rationale">{rca.rootCause}</p>}

      {competingHypotheses.length > 0 && (
        <div className="monitor-hypotheses">
          <span className="advisor-label">Competing hypotheses ({competingHypotheses.length})</span>
          <ul className="monitor-hypotheses-list">
            {competingHypotheses.map((hypothesis, index) => {
              const hypConfidence = CONFIDENCE_META[hypothesis.confidence];
              return (
                <li key={`${hypothesis.category}-${index}`} className="monitor-hypothesis-item">
                  <div className="monitor-hypothesis-head">
                    <span className="tag needs">{RCA_CATEGORY_LABELS[hypothesis.category]}</span>
                    <span className={`tag ${hypConfidence.tone}`}>{hypConfidence.label}</span>
                  </div>
                  <p>{hypothesis.summary}</p>
                  {hypothesis.supportingEvidence.length > 0 && (
                    <ul className="monitor-bullet-list">
                      {hypothesis.supportingEvidence.map((item, evIdx) => (
                        <li key={evIdx}>{item}</li>
                      ))}
                    </ul>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      <div className={`monitor-change-callout${changeCorrelation.changeDetected ? ' detected' : ''}`}>
        <div className="monitor-change-callout-head">
          <GitCommitHorizontal size={16} aria-hidden />
          <span className={`tag ${changeCorrelation.changeDetected ? 'at-risk' : 'low'}`}>
            {changeCorrelation.changeDetected ? 'Change detected' : 'No direct change detected'}
          </span>
          <strong>{changeCorrelation.summary}</strong>
        </div>

        {changeCorrelation.suspectedChange && (
          <div className="monitor-suspected-change">
            <div className="monitor-suspected-meta">
              <span className="tag">{SOURCE_LABELS[changeCorrelation.suspectedChange.source]}</span>
              {changeCorrelation.suspectedChange.actor && (
                <span>
                  Actor: <code>{changeCorrelation.suspectedChange.actor}</code>
                </span>
              )}
              {changeCorrelation.suspectedChange.changedAt && (
                <time dateTime={changeCorrelation.suspectedChange.changedAt}>
                  {formatTimestamp(changeCorrelation.suspectedChange.changedAt)}
                </time>
              )}
            </div>
            <p>{changeCorrelation.suspectedChange.description}</p>
            {changeCorrelation.suspectedChange.diff && changeCorrelation.suspectedChange.diff.length > 0 && (
              <pre className="monitor-diff">{changeCorrelation.suspectedChange.diff.join('\n')}</pre>
            )}
          </div>
        )}
      </div>

      <div className="monitor-impact">
        <div className="monitor-impact-head">
          <span className="advisor-label">Blast radius &amp; impact</span>
          {impact.durationSeconds !== undefined && (
            <span className="tag">Observed outage duration: {formatDuration(impact.durationSeconds)}</span>
          )}
        </div>
        {!hasAnyImpact ? (
          <p className="quiet">No downstream or observed entities impacted.</p>
        ) : (
          <div className="monitor-impact-groups">
            {observedDown.length > 0 && (
              <div className="monitor-impact-group">
                <small>Observed down ({observedDown.length})</small>
                <div className="advisor-refs">{observedDown.map((id) => renderEntityChip(id, 'down'))}</div>
              </div>
            )}
            {impact.downstreamDown.length > 0 && (
              <div className="monitor-impact-group">
                <small>Downstream down ({impact.downstreamDown.length})</small>
                <div className="advisor-refs">
                  {impact.downstreamDown.map((id) => renderEntityChip(id, 'down'))}
                </div>
              </div>
            )}
            {impact.downstreamAtRisk.length > 0 && (
              <div className="monitor-impact-group">
                <small>Downstream at risk ({impact.downstreamAtRisk.length})</small>
                <div className="advisor-refs">
                  {impact.downstreamAtRisk.map((id) => renderEntityChip(id, 'at-risk'))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {(rca.evidence.length > 0 || rca.restorationActions.length > 0 || rca.preventiveActions.length > 0) && (
        <div className="monitor-rca-lists">
          {rca.evidence.length > 0 && (
            <div className="advisor-block">
              <span className="advisor-label">Evidence</span>
              <ul className="monitor-bullet-list">
                {rca.evidence.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}
          {rca.restorationActions.length > 0 && (
            <div className="advisor-block">
              <span className="advisor-label">Restoration actions</span>
              <ul className="monitor-bullet-list">
                {rca.restorationActions.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}
          {rca.preventiveActions.length > 0 && (
            <div className="advisor-block">
              <span className="advisor-label">Preventive follow-ups</span>
              <ul className="monitor-bullet-list">
                {rca.preventiveActions.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
