import { useEffect, useId, useState, type SubmitEvent } from 'react';
import { Award, History, RefreshCw, ScrollText, ShieldCheck, Sparkles } from 'lucide-react';
import type { LicenseState, LicenseStatus, LicenseTier } from '../shared/license.ts';
import type { Entity } from '../shared/model.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  type AuditEvent,
  type AuditOutcome,
  type EntityChange,
  type EntityChangeType,
  type MonitoringConfig,
  type MonitoringRole,
} from '../shared/monitoring.ts';
import { api } from './api.ts';
import { KIND_ICONS } from './icons.tsx';
import { formatTimestamp } from './IncidentCard.tsx';
import { advisorHash, mapHash } from './parts.tsx';

const CHANGE_TYPE_META: Record<EntityChangeType, { label: string; tone: string }> = {
  status_changed: { label: 'Status changed', tone: 'at-risk' },
  attributes_changed: { label: 'Attributes changed', tone: 'needs' },
  appeared: { label: 'Appeared', tone: 'up' },
  disappeared: { label: 'Disappeared', tone: 'down' },
};

const AUDIT_OUTCOME_META: Record<AuditOutcome, { label: string; tone: string }> = {
  allowed: { label: 'Allowed', tone: 'up' },
  succeeded: { label: 'Succeeded', tone: 'up' },
  denied: { label: 'Denied', tone: 'at-risk' },
  failed: { label: 'Failed', tone: 'down' },
};

const LICENSE_STATE_META: Record<LicenseState, { label: string; tone: string }> = {
  community: { label: 'Community', tone: '' },
  active: { label: 'Active', tone: 'up' },
  grace: { label: 'Grace period', tone: 'at-risk' },
  expired: { label: 'Expired', tone: 'down' },
  invalid: { label: 'Invalid', tone: 'down' },
};

const LICENSE_TIER_LABELS: Record<LicenseTier, string> = {
  community: 'Community',
  team: 'Team',
  enterprise: 'Enterprise',
  msp: 'MSP',
};

export function LicenseStatusCard({ license }: { license: LicenseStatus }) {
  const stateMeta = LICENSE_STATE_META[license.state];
  const editionLabel = license.edition === 'enterprise' ? 'Enterprise' : 'Community';

  return (
    <div className="monitor-settings-card license-card" aria-label="License and edition">
      <div className="monitor-settings-head">
        <h2>
          <Award size={16} aria-hidden /> Edition &amp; license
        </h2>
        <div className="advisor-tags">
          <span className={`tag ${license.edition === 'enterprise' ? 'up' : ''}`}>{editionLabel} edition</span>
          {license.state !== 'community' && <span className={`tag ${stateMeta.tone}`}>{stateMeta.label}</span>}
        </div>
      </div>

      {license.reason && (
        <p className={license.state === 'grace' ? 'warning' : 'error'} role="status">
          {license.reason}
        </p>
      )}

      <dl className="license-meta">
        <div>
          <dt>Tier</dt>
          <dd>{LICENSE_TIER_LABELS[license.tier]}</dd>
        </div>
        {license.org && (
          <div>
            <dt>Organization</dt>
            <dd>{license.org}</dd>
          </div>
        )}
        {license.licenseId && (
          <div>
            <dt>License ID</dt>
            <dd>
              <code>{license.licenseId}</code>
            </dd>
          </div>
        )}
        {license.expiresAt && (
          <div>
            <dt>Expires</dt>
            <dd>
              {formatTimestamp(license.expiresAt)}
              {license.daysRemaining !== undefined && license.state === 'active' && (
                <span className="quiet"> ({license.daysRemaining}d left)</span>
              )}
              {license.graceDaysRemaining !== undefined && license.state === 'grace' && (
                <span className="warning"> ({license.graceDaysRemaining}d grace left)</span>
              )}
            </dd>
          </div>
        )}
        {license.maxWorkspaces !== undefined && (
          <div>
            <dt>Max workspaces</dt>
            <dd>{license.maxWorkspaces}</dd>
          </div>
        )}
        <div>
          <dt>Commercial module</dt>
          <dd>{license.eeModuleLoaded ? 'Installed (ee/)' : 'Not included (MIT Community build)'}</dd>
        </div>
      </dl>

      <div className="advisor-block">
        <span className="advisor-label">Commercial features</span>
        <ul className="license-features">
          {license.catalog.map((feature) => (
            <li key={feature.key} className="license-feature-row">
              <div>
                <strong>{feature.label}</strong>
                <small>{feature.description}</small>
              </div>
              <div className="advisor-tags">
                <span className="tag low">{LICENSE_TIER_LABELS[feature.minTier]}+</span>
                <span className={`tag ${feature.enabled ? 'up' : ''}`}>
                  {feature.enabled ? 'Enabled' : 'Locked'}
                </span>
              </div>
            </li>
          ))}
        </ul>
      </div>

      <p className="quiet">
        Licenses are verified offline with Ed25519 via <code>PV_LICENSE_KEY</code> or <code>PV_LICENSE_FILE</code>{' '}
        (zero phone-home). Core topology, IAM access auditing, monitoring, and <code>PV_ENTERPRISE_MODE</code>{' '}
        security controls are always MIT-licensed.
      </p>
    </div>
  );
}

function formatDiffLines(change: EntityChange): string[] {
  const before = change.before ?? {};
  const after = change.after ?? {};
  if (change.changeType === 'status_changed') {
    const prev = before.status !== undefined ? String(before.status) : 'unknown';
    const next = after.status !== undefined ? String(after.status) : 'unknown';
    return [`status: ${prev} -> ${next}`];
  }
  if (change.changeType === 'attributes_changed') {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    return keys.map((key) => {
      const prev = before[key] === undefined ? '(unset)' : String(before[key]);
      const next = after[key] === undefined ? '(removed)' : String(after[key]);
      return `${key}: ${prev} -> ${next}`;
    });
  }
  if (change.changeType === 'appeared') {
    const status = after.status !== undefined ? `status: ${String(after.status)}` : 'appeared';
    return [status];
  }
  const status = before.status !== undefined ? `last status: ${String(before.status)}` : 'removed from topology';
  return [status];
}

function parseNamespaceList(value: string): string[] {
  const seen = new Set<string>();
  const list: string[] = [];
  for (const part of value.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    list.push(trimmed);
  }
  return list;
}

function clampInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.round(value)));
}

export function MonitoringSettingsCard({
  config,
  connectorsCount,
  canEdit,
  actorRole,
  demoMode = false,
  onSaved,
}: {
  config: MonitoringConfig;
  connectorsCount: number;
  canEdit: boolean;
  actorRole: MonitoringRole;
  demoMode?: boolean;
  onSaved(config: MonitoringConfig): void;
}) {
  const [enabled, setEnabled] = useState(config.enabled);
  const [autoResolveOnRecovery, setAutoResolveOnRecovery] = useState(config.autoResolveOnRecovery);
  const [consecutiveFailuresBeforeOpen, setConsecutiveFailuresBeforeOpen] = useState(
    config.consecutiveFailuresBeforeOpen,
  );
  const [cooldownMinutes, setCooldownMinutes] = useState(config.cooldownMinutes);

  const [remediationEnabled, setRemediationEnabled] = useState(config.remediationEnabled);
  const [emergencyStop, setEmergencyStop] = useState(config.emergencyStop);
  const [allowedNamespacesText, setAllowedNamespacesText] = useState(config.allowedNamespaces.join(', '));
  const [deniedNamespacesText, setDeniedNamespacesText] = useState(config.deniedNamespaces.join(', '));
  const [maxAttemptsPerEntity, setMaxAttemptsPerEntity] = useState(config.maxAttemptsPerEntity);
  const [maxMutationsPerHour, setMaxMutationsPerHour] = useState(config.maxMutationsPerHour);
  const [maxConcurrentRuns, setMaxConcurrentRuns] = useState(config.maxConcurrentRuns);
  const [massOutageThreshold, setMassOutageThreshold] = useState(config.massOutageThreshold);
  const [maxCordonedNodePercent, setMaxCordonedNodePercent] = useState(config.maxCordonedNodePercent);
  const [rolloutRecencyWindowMinutes, setRolloutRecencyWindowMinutes] = useState(config.rolloutRecencyWindowMinutes);
  const [approvalTtlMinutes, setApprovalTtlMinutes] = useState(config.approvalTtlMinutes);
  const [verifyTimeoutSeconds, setVerifyTimeoutSeconds] = useState(config.verifyTimeoutSeconds);

  const [collectPodLogs, setCollectPodLogs] = useState(config.collectPodLogs);
  const [sendTelemetryToAi, setSendTelemetryToAi] = useState(config.sendTelemetryToAi);

  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [error, setError] = useState<string>();

  const consecutiveId = useId();
  const cooldownId = useId();
  const allowedNsId = useId();
  const deniedNsId = useId();
  const maxAttemptsId = useId();
  const maxMutationsId = useId();
  const maxConcurrentId = useId();
  const massOutageId = useId();
  const maxCordonedId = useId();
  const rolloutRecencyId = useId();
  const approvalTtlId = useId();
  const verifyTimeoutId = useId();

  useEffect(() => {
    setEnabled(config.enabled);
    setAutoResolveOnRecovery(config.autoResolveOnRecovery);
    setConsecutiveFailuresBeforeOpen(config.consecutiveFailuresBeforeOpen);
    setCooldownMinutes(config.cooldownMinutes);
    setRemediationEnabled(config.remediationEnabled);
    setEmergencyStop(config.emergencyStop);
    setAllowedNamespacesText(config.allowedNamespaces.join(', '));
    setDeniedNamespacesText(config.deniedNamespaces.join(', '));
    setMaxAttemptsPerEntity(config.maxAttemptsPerEntity);
    setMaxMutationsPerHour(config.maxMutationsPerHour);
    setMaxConcurrentRuns(config.maxConcurrentRuns);
    setMassOutageThreshold(config.massOutageThreshold);
    setMaxCordonedNodePercent(config.maxCordonedNodePercent);
    setRolloutRecencyWindowMinutes(config.rolloutRecencyWindowMinutes);
    setApprovalTtlMinutes(config.approvalTtlMinutes);
    setVerifyTimeoutSeconds(config.verifyTimeoutSeconds);
    setCollectPodLogs(config.collectPodLogs);
    setSendTelemetryToAi(config.sendTelemetryToAi);
  }, [config]);

  const markDirty = () => setSavedNotice(false);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!canEdit) return;
    setSaving(true);
    setSavedNotice(false);
    setError(undefined);
    try {
      const updated = await api.monitoring.saveConfig({
        enabled,
        autoResolveOnRecovery,
        consecutiveFailuresBeforeOpen: clampInt(
          consecutiveFailuresBeforeOpen,
          1,
          10,
          DEFAULT_MONITORING_CONFIG.consecutiveFailuresBeforeOpen,
        ),
        cooldownMinutes: clampInt(cooldownMinutes, 1, 1440, DEFAULT_MONITORING_CONFIG.cooldownMinutes),
        remediationEnabled,
        emergencyStop,
        allowedNamespaces: parseNamespaceList(allowedNamespacesText),
        deniedNamespaces: parseNamespaceList(deniedNamespacesText),
        maxAttemptsPerEntity: clampInt(maxAttemptsPerEntity, 1, 10, DEFAULT_MONITORING_CONFIG.maxAttemptsPerEntity),
        maxMutationsPerHour: clampInt(maxMutationsPerHour, 1, 100, DEFAULT_MONITORING_CONFIG.maxMutationsPerHour),
        maxConcurrentRuns: clampInt(maxConcurrentRuns, 1, 20, DEFAULT_MONITORING_CONFIG.maxConcurrentRuns),
        massOutageThreshold: clampInt(massOutageThreshold, 2, 100, DEFAULT_MONITORING_CONFIG.massOutageThreshold),
        maxCordonedNodePercent: clampInt(
          maxCordonedNodePercent,
          1,
          50,
          DEFAULT_MONITORING_CONFIG.maxCordonedNodePercent,
        ),
        rolloutRecencyWindowMinutes: clampInt(
          rolloutRecencyWindowMinutes,
          5,
          1440,
          DEFAULT_MONITORING_CONFIG.rolloutRecencyWindowMinutes,
        ),
        approvalTtlMinutes: clampInt(approvalTtlMinutes, 5, 1440, DEFAULT_MONITORING_CONFIG.approvalTtlMinutes),
        verifyTimeoutSeconds: clampInt(verifyTimeoutSeconds, 5, 600, DEFAULT_MONITORING_CONFIG.verifyTimeoutSeconds),
        collectPodLogs,
        sendTelemetryToAi,
      });
      onSaved(updated);
      setSavedNotice(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form className="monitor-settings-card" onSubmit={submit}>
      <div className="monitor-settings-head">
        <h2>Monitoring &amp; enterprise safety settings</h2>
        <span className="quiet">
          Watching {connectorsCount} {connectorsCount === 1 ? 'connector' : 'connectors'}
        </span>
      </div>

      {!canEdit && (
        <p className="warning">
          {demoMode
            ? 'Read-only demo mode: monitoring and remediation settings are locked.'
            : `Admin role required to edit monitoring settings (current role: ${actorRole}). Showing read-only configuration.`}
        </p>
      )}

      <fieldset className="playbook-fieldset" disabled={!canEdit}>
        <legend>Monitoring &amp; Detection</legend>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={enabled}
            onChange={(e) => {
              setEnabled(e.target.checked);
              markDirty();
            }}
          />
          Enable automated outage detection and playbooks
        </label>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={autoResolveOnRecovery}
            onChange={(e) => {
              setAutoResolveOnRecovery(e.target.checked);
              markDirty();
            }}
          />
          Auto-resolve active incidents when an entity recovers
        </label>

        <div className="monitor-settings-grid">
          <div className="field">
            <label htmlFor={consecutiveId}>Consecutive failures before opening</label>
            <input
              id={consecutiveId}
              type="number"
              min={1}
              max={10}
              step={1}
              value={consecutiveFailuresBeforeOpen}
              onChange={(e) => {
                setConsecutiveFailuresBeforeOpen(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Consecutive failed scans required before opening an incident (1–10).</small>
          </div>

          <div className="field">
            <label htmlFor={cooldownId}>Incident cooldown (minutes)</label>
            <input
              id={cooldownId}
              type="number"
              min={1}
              max={1440}
              step={1}
              value={cooldownMinutes}
              onChange={(e) => {
                setCooldownMinutes(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Minimum minutes before opening another incident for the same entity (1–1440).</small>
          </div>
        </div>
      </fieldset>

      <fieldset className="playbook-fieldset" disabled={!canEdit}>
        <legend>Remediation Guardrails</legend>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={remediationEnabled}
            onChange={(e) => {
              setRemediationEnabled(e.target.checked);
              markDirty();
            }}
          />
          Enable live remediation actions (opt-in; OFF keeps Monitor in read-only diagnostics &amp; RCA mode)
        </label>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={emergencyStop}
            onChange={(e) => {
              setEmergencyStop(e.target.checked);
              markDirty();
            }}
          />
          Emergency stop kill switch (immediately blocks all live mutations across all playbooks and approvals)
        </label>

        <div className="monitor-settings-grid">
          <div className="field">
            <label htmlFor={allowedNsId}>
              Allowed namespaces<span className="optional">comma-separated allowlist</span>
            </label>
            <input
              id={allowedNsId}
              type="text"
              spellCheck={false}
              placeholder="Leave empty to allow all non-denied namespaces"
              value={allowedNamespacesText}
              onChange={(e) => {
                setAllowedNamespacesText(e.target.value);
                markDirty();
              }}
            />
            <small>When non-empty, live remediations are strictly restricted to these namespaces.</small>
          </div>

          <div className="field">
            <label htmlFor={deniedNsId}>
              Denied namespaces<span className="optional">comma-separated blocklist</span>
            </label>
            <input
              id={deniedNsId}
              type="text"
              spellCheck={false}
              placeholder="kube-system, kube-public, kube-node-lease"
              value={deniedNamespacesText}
              onChange={(e) => {
                setDeniedNamespacesText(e.target.value);
                markDirty();
              }}
            />
            <small>Protected namespaces where live mutations are always refused.</small>
          </div>

          <div className="field">
            <label htmlFor={maxAttemptsId}>Max attempts per entity</label>
            <input
              id={maxAttemptsId}
              type="number"
              min={1}
              max={10}
              step={1}
              value={maxAttemptsPerEntity}
              onChange={(e) => {
                setMaxAttemptsPerEntity(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Stop retrying remediations on one entity after this many attempts (1–10).</small>
          </div>

          <div className="field">
            <label htmlFor={maxMutationsId}>Max mutations per hour</label>
            <input
              id={maxMutationsId}
              type="number"
              min={1}
              max={100}
              step={1}
              value={maxMutationsPerHour}
              onChange={(e) => {
                setMaxMutationsPerHour(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Cluster-wide rolling 1-hour budget for live remediations (1–100).</small>
          </div>

          <div className="field">
            <label htmlFor={maxConcurrentId}>Max concurrent runs</label>
            <input
              id={maxConcurrentId}
              type="number"
              min={1}
              max={20}
              step={1}
              value={maxConcurrentRuns}
              onChange={(e) => {
                setMaxConcurrentRuns(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Maximum simultaneous playbook executions (1–20).</small>
          </div>

          <div className="field">
            <label htmlFor={massOutageId}>Mass outage threshold</label>
            <input
              id={massOutageId}
              type="number"
              min={2}
              max={100}
              step={1}
              value={massOutageThreshold}
              onChange={(e) => {
                setMassOutageThreshold(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Pause autonomous mutations when this many entities go down together (2–100).</small>
          </div>

          <div className="field">
            <label htmlFor={maxCordonedId}>Max cordoned node percent (%)</label>
            <input
              id={maxCordonedId}
              type="number"
              min={1}
              max={50}
              step={1}
              value={maxCordonedNodePercent}
              onChange={(e) => {
                setMaxCordonedNodePercent(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Refuse cordoning additional nodes once this share of cluster nodes is unschedulable (1–50%).</small>
          </div>

          <div className="field">
            <label htmlFor={rolloutRecencyId}>Rollout recency window (minutes)</label>
            <input
              id={rolloutRecencyId}
              type="number"
              min={5}
              max={1440}
              step={1}
              value={rolloutRecencyWindowMinutes}
              onChange={(e) => {
                setRolloutRecencyWindowMinutes(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Only propose Deployment rollbacks if the latest revision rolled out within this window (5–1440).</small>
          </div>

          <div className="field">
            <label htmlFor={approvalTtlId}>Approval TTL (minutes)</label>
            <input
              id={approvalTtlId}
              type="number"
              min={5}
              max={1440}
              step={1}
              value={approvalTtlMinutes}
              onChange={(e) => {
                setApprovalTtlMinutes(Number(e.target.value));
                markDirty();
              }}
            />
            <small>Pending approval plans expire after this many minutes to prevent stale execution (5–1440).</small>
          </div>

          <div className="field">
            <label htmlFor={verifyTimeoutId}>Rollout verification timeout (seconds)</label>
            <input
              id={verifyTimeoutId}
              type="number"
              min={5}
              max={600}
              step={1}
              value={verifyTimeoutSeconds}
              onChange={(e) => {
                setVerifyTimeoutSeconds(Number(e.target.value));
                markDirty();
              }}
            />
            <small>How long to poll Kubernetes rollout completion before marking a remediation unverified (5–600).</small>
          </div>
        </div>

        <p className="monitor-ai-note">
          <ShieldCheck size={15} aria-hidden />
          <span>
            Keep cluster discovery read-only by configuring a separate least-privilege{' '}
            <strong>Remediation kubeconfig</strong> on each Kubernetes connector in{' '}
            <a href="#connectors">Connectors</a>.
          </span>
        </p>
      </fieldset>

      <fieldset className="playbook-fieldset" disabled={!canEdit}>
        <legend>Privacy &amp; AI Telemetry</legend>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={collectPodLogs}
            onChange={(e) => {
              setCollectPodLogs(e.target.checked);
              markDirty();
            }}
          />
          Collect pod logs during Kubernetes diagnostics (default OFF; redacted before storage)
        </label>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={sendTelemetryToAi}
            onChange={(e) => {
              setSendTelemetryToAi(e.target.checked);
              markDirty();
            }}
          />
          Send redacted incident diagnostics to AI provider for RCA enrichment (default OFF)
        </label>

        <p className="monitor-ai-note">
          <Sparkles size={15} aria-hidden />
          <span>
            Rule-based root cause analysis always runs locally with no external calls. Both pod log collection and AI
            telemetry are opt-in and OFF by default.{' '}
            <a href={advisorHash()}>Configure an AI provider in Advisor</a> if you opt in to AI RCA enrichment.
          </span>
        </p>
      </fieldset>

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="monitor-settings-actions">
        <button
          type="submit"
          className="button primary"
          disabled={saving || !canEdit}
          title={!canEdit ? 'Admin role required to save settings' : undefined}
        >
          {saving ? 'Saving…' : 'Save settings'}
        </button>
        {savedNotice && (
          <span className="quiet" role="status">
            Settings saved.
          </span>
        )}
      </div>
    </form>
  );
}

export function AuditLogCard({
  events,
  onRefresh,
}: {
  events: AuditEvent[];
  onRefresh(): Promise<void>;
}) {
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="monitor-changes-card">
      <div className="monitor-settings-head">
        <h2>
          <ScrollText size={16} aria-hidden /> Tamper-evident audit log
        </h2>
        <button type="button" className="button" disabled={refreshing} onClick={() => void refresh()}>
          <RefreshCw size={14} aria-hidden className={refreshing ? 'spinning' : undefined} />
          Refresh
        </button>
      </div>

      {events.length === 0 ? (
        <p className="quiet">
          No audit events recorded yet. Config edits, playbook updates, approvals, and remediations are recorded here.
        </p>
      ) : (
        <div className="monitor-audit-wrap">
          <table className="monitor-audit-table">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Actor</th>
                <th scope="col">Action</th>
                <th scope="col">Target</th>
                <th scope="col">Outcome</th>
                <th scope="col">Detail</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => {
                const outcomeMeta = AUDIT_OUTCOME_META[event.outcome];
                return (
                  <tr key={event.id}>
                    <td className="monitor-audit-time">
                      <time dateTime={event.timestamp} title={formatTimestamp(event.timestamp)}>
                        {formatTimestamp(event.timestamp)}
                      </time>
                    </td>
                    <td>
                      <div className="monitor-audit-actor">
                        <strong>{event.actor}</strong>
                        <span className="tag">{event.role}</span>
                      </div>
                    </td>
                    <td>
                      <code>{event.action}</code>
                    </td>
                    <td>
                      <code>
                        {event.targetType}/{event.targetId}
                      </code>
                    </td>
                    <td>
                      <span className={`tag ${outcomeMeta.tone}`}>{outcomeMeta.label}</span>
                    </td>
                    <td>{event.detail}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function TopologyChangesCard({
  changes,
  entities,
  onRefresh,
}: {
  changes: EntityChange[];
  entities: Map<string, Entity>;
  onRefresh(): Promise<void>;
}) {
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="monitor-changes-card">
      <div className="monitor-settings-head">
        <h2>
          <History size={16} aria-hidden /> Recent topology changes
        </h2>
        <button type="button" className="button" disabled={refreshing} onClick={() => void refresh()}>
          <RefreshCw size={14} aria-hidden className={refreshing ? 'spinning' : undefined} />
          Refresh
        </button>
      </div>

      {changes.length === 0 ? (
        <p className="quiet">No topology changes recorded yet. Changes appear as connectors sync or after a scan.</p>
      ) : (
        <ul className="monitor-changes-list" aria-label="Topology changes">
          {changes.map((change) => {
            const typeMeta = CHANGE_TYPE_META[change.changeType];
            const entity = entities.get(change.entityId);
            const Icon = KIND_ICONS[change.entityKind];
            const diffLines = formatDiffLines(change);
            return (
              <li key={change.id} className="monitor-change-item">
                <div className="monitor-change-top">
                  <span className={`tag ${typeMeta.tone}`}>{typeMeta.label}</span>
                  <a href={mapHash(change.entityId)} className="monitor-entity-link">
                    <Icon size={14} strokeWidth={1.75} aria-hidden />
                    <strong>{entity?.name ?? change.entityName}</strong>
                  </a>
                  {change.group && <small>{change.group}</small>}
                  <time dateTime={change.timestamp} title={formatTimestamp(change.timestamp)}>
                    {formatTimestamp(change.timestamp)}
                  </time>
                </div>
                <p className="monitor-change-summary">{change.summary}</p>
                {diffLines.length > 0 && <pre className="monitor-diff">{diffLines.join('\n')}</pre>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
