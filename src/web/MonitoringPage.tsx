import { useCallback, useEffect, useId, useMemo, useRef, useState, type SubmitEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  GitCommitHorizontal,
  History,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Search as SearchIcon,
  ShieldAlert,
  Sparkles,
  Trash2,
  Wrench,
} from 'lucide-react';
import { KINDS, type ConnectorInfo, type Entity } from '../shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  DEFAULT_MONITORING_CONFIG,
  PLAYBOOK_MODES,
  RCA_CATEGORY_LABELS,
  STEP_ACTION_META,
  isActiveIncidentStatus,
  type EntityChange,
  type EntityChangeType,
  type Incident,
  type IncidentStatus,
  type MonitoringConfig,
  type Playbook,
  type PlaybookInput,
  type PlaybookMode,
  type RcaConfidence,
  type RcaReport,
  type RemediationStatus,
  type StepActionPhase,
  type SuspectedChangeSource,
  type TimelinePhase,
} from '../shared/monitoring.ts';
import { api, type MonitoringScanResult } from './api.ts';
import { KIND_ICONS } from './icons.tsx';
import { advisorHash, mapHash, monitorHash, SeverityTag } from './parts.tsx';
import { PlaybookDialog, type PlaybookDialogIntent } from './PlaybookDialog.tsx';

type MonitorTab = 'incidents' | 'playbooks' | 'settings';
type StatusFilter = 'all' | 'active' | 'awaiting_approval' | 'resolved' | 'failed';

const STATUS_META: Record<IncidentStatus, { label: string; tone: string }> = {
  open: { label: 'Open', tone: 'down' },
  investigating: { label: 'Investigating', tone: 'needs' },
  awaiting_approval: { label: 'Awaiting approval', tone: 'at-risk' },
  remediating: { label: 'Remediating', tone: 'needs' },
  verifying: { label: 'Verifying', tone: 'needs' },
  remediated_unverified: { label: 'Remediated (unverified)', tone: 'at-risk' },
  resolved: { label: 'Resolved', tone: 'up' },
  failed: { label: 'Failed', tone: 'down' },
};

const MODE_LABELS: Record<PlaybookMode, string> = {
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

const STEP_PHASE_TONES: Record<StepActionPhase, string> = {
  diagnostic: 'needs',
  remediation: 'at-risk',
  verification: 'up',
  rca: 'low',
};

const REMEDIATION_META: Record<RemediationStatus, { label: string; tone: string }> = {
  pending_approval: { label: 'Pending approval', tone: 'at-risk' },
  approved: { label: 'Approved', tone: 'needs' },
  executing: { label: 'Executing', tone: 'needs' },
  executed: { label: 'Executed', tone: 'up' },
  skipped: { label: 'Skipped', tone: 'low' },
  failed: { label: 'Failed', tone: 'down' },
  expired: { label: 'Expired', tone: 'low' },
  stale: { label: 'Stale', tone: 'at-risk' },
};

const CHANGE_TYPE_META: Record<EntityChangeType, { label: string; tone: string }> = {
  status_changed: { label: 'Status changed', tone: 'at-risk' },
  attributes_changed: { label: 'Attributes changed', tone: 'needs' },
  appeared: { label: 'Appeared', tone: 'up' },
  disappeared: { label: 'Disappeared', tone: 'down' },
};

const BUILTIN_BY_ID = new Map(BUILTIN_PLAYBOOKS.map((playbook) => [playbook.id, playbook]));

function formatTimestamp(iso: string): string {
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

function isBuiltinOverridden(playbook: Playbook): boolean {
  if (!playbook.builtin) return false;
  const baseline = BUILTIN_BY_ID.get(playbook.id);
  if (!baseline) return false;
  const normalize = (p: Playbook) =>
    JSON.stringify({
      name: p.name,
      description: p.description,
      instructions: p.instructions,
      enabled: p.enabled,
      mode: p.mode,
      match: {
        connectorTypes: p.match.connectorTypes,
        entityKinds: p.match.entityKinds,
        triggerStatus: p.match.triggerStatus,
        groupPattern: p.match.groupPattern ?? '',
        namePattern: p.match.namePattern ?? '',
      },
      steps: p.steps.map((s) => ({
        action: s.action,
        title: s.title,
        continueOnError: s.continueOnError,
      })),
    });
  return normalize(playbook) !== normalize(baseline);
}

function toPlaybookInput(playbook: Playbook, overrides?: Partial<PlaybookInput>): PlaybookInput {
  return {
    name: playbook.name,
    description: playbook.description,
    instructions: playbook.instructions,
    enabled: playbook.enabled,
    mode: playbook.mode,
    match: {
      connectorTypes: [...playbook.match.connectorTypes],
      entityKinds: [...playbook.match.entityKinds],
      triggerStatus: [...playbook.match.triggerStatus],
      ...(playbook.match.groupPattern ? { groupPattern: playbook.match.groupPattern } : {}),
      ...(playbook.match.namePattern ? { namePattern: playbook.match.namePattern } : {}),
    },
    steps: playbook.steps.map((step) => ({
      id: step.id,
      action: step.action,
      title: step.title,
      ...(step.description ? { description: step.description } : {}),
      continueOnError: step.continueOnError,
      ...(step.params ? { params: step.params } : {}),
    })),
    ...overrides,
  };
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

interface Props {
  incidents: Incident[];
  entities: Map<string, Entity>;
  connectors: ConnectorInfo[];
  selectedId?: string;
}

export function MonitoringPage({ incidents: propIncidents, entities, connectors, selectedId }: Props) {
  const [incidents, setIncidents] = useState<Incident[]>(propIncidents);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [config, setConfig] = useState<MonitoringConfig>(DEFAULT_MONITORING_CONFIG);
  const [changes, setChanges] = useState<EntityChange[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();

  const [tab, setTab] = useState<MonitorTab>('incidents');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [search, setSearch] = useState('');
  const [expandOverrides, setExpandOverrides] = useState<Record<string, boolean>>(() =>
    selectedId ? { [selectedId]: true } : {},
  );

  const [scanning, setScanning] = useState(false);
  const [scanNotice, setScanNotice] = useState<string>();
  const [troubleshootingEntityId, setTroubleshootingEntityId] = useState<string>();
  const [troubleshootOpen, setTroubleshootOpen] = useState(false);
  const [dialogState, setDialogState] = useState<{ intent: PlaybookDialogIntent; playbook?: Playbook }>();

  useEffect(() => {
    setIncidents(propIncidents);
  }, [propIncidents]);

  const loadSupportingData = useCallback(async () => {
    const [nextPlaybooks, nextConfig, nextChanges] = await Promise.all([
      api.monitoring.getPlaybooks(),
      api.monitoring.getConfig(),
      api.monitoring.getChanges({ limit: 100 }),
    ]);
    setPlaybooks(nextPlaybooks);
    setConfig(nextConfig);
    setChanges(nextChanges);
  }, []);

  useEffect(() => {
    let active = true;
    loadSupportingData()
      .then(() => {
        if (active) setError(undefined);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [loadSupportingData]);

  useEffect(() => {
    if (!selectedId) return;
    setTab('incidents');
    setExpandOverrides((current) => (current[selectedId] === true ? current : { ...current, [selectedId]: true }));
  }, [selectedId]);

  const upsertIncident = useCallback((updated: Incident) => {
    setIncidents((current) => {
      const exists = current.some((item) => item.id === updated.id);
      return exists ? current.map((item) => (item.id === updated.id ? updated : item)) : [updated, ...current];
    });
  }, []);

  const removeIncidentLocal = useCallback((id: string) => {
    setIncidents((current) => current.filter((item) => item.id !== id));
    if (selectedId === id) location.hash = monitorHash();
  }, [selectedId]);

  const runScan = async () => {
    setScanning(true);
    setError(undefined);
    try {
      const result: MonitoringScanResult = await api.monitoring.scan();
      const parts = [
        `Scanned ${result.scanned} ${result.scanned === 1 ? 'entity' : 'entities'}`,
        `${result.changesDetected} ${result.changesDetected === 1 ? 'change' : 'changes'}`,
        `${result.incidentsOpened} opened`,
        `${result.incidentsResolved} resolved`,
      ];
      setScanNotice(parts.join(' · '));
      const [nextIncidents, nextChanges] = await Promise.all([
        api.monitoring.getIncidents(),
        api.monitoring.getChanges({ limit: 100 }),
      ]);
      setIncidents(nextIncidents);
      setChanges(nextChanges);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setScanning(false);
    }
  };

  const quickTroubleshoot = async (entityId: string) => {
    setTroubleshootingEntityId(entityId);
    setError(undefined);
    try {
      const created = await api.monitoring.troubleshoot({ entityId });
      upsertIncident(created);
      setExpandOverrides((current) => ({ ...current, [created.id]: true }));
      setTab('incidents');
      location.hash = monitorHash(created.id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setTroubleshootingEntityId(undefined);
    }
  };

  const activeCount = useMemo(() => incidents.filter((i) => isActiveIncidentStatus(i.status)).length, [incidents]);
  const awaitingApprovalCount = useMemo(
    () => incidents.filter((i) => i.status === 'awaiting_approval').length,
    [incidents],
  );
  const restoredCount = useMemo(() => incidents.filter((i) => i.restored).length, [incidents]);
  const enabledPlaybooksCount = useMemo(() => playbooks.filter((p) => p.enabled).length, [playbooks]);

  const activeEntityIds = useMemo(
    () => new Set(incidents.filter((i) => isActiveIncidentStatus(i.status)).map((i) => i.entityId)),
    [incidents],
  );

  const unhandledDownEntities = useMemo(
    () =>
      [...entities.values()]
        .filter((e) => e.status === 'down' && !activeEntityIds.has(e.id))
        .toSorted((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })),
    [entities, activeEntityIds],
  );

  const sortedIncidents = useMemo(
    () =>
      incidents.toSorted((a, b) => {
        const aApproval = a.status === 'awaiting_approval' ? 0 : isActiveIncidentStatus(a.status) ? 1 : 2;
        const bApproval = b.status === 'awaiting_approval' ? 0 : isActiveIncidentStatus(b.status) ? 1 : 2;
        if (aApproval !== bApproval) return aApproval - bApproval;
        return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
      }),
    [incidents],
  );

  const filteredIncidents = useMemo(() => {
    const query = search.trim().toLowerCase();
    return sortedIncidents.filter((incident) => {
      if (statusFilter === 'active' && !isActiveIncidentStatus(incident.status)) return false;
      if (statusFilter === 'awaiting_approval' && incident.status !== 'awaiting_approval') return false;
      if (statusFilter === 'resolved' && incident.status !== 'resolved') return false;
      if (statusFilter === 'failed' && incident.status !== 'failed') return false;
      if (!query) return true;
      const haystack = [
        incident.entityName,
        incident.group ?? '',
        incident.playbookName,
        incident.triggerReason,
        incident.rca?.summary ?? '',
        incident.rca?.rootCause ?? '',
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [sortedIncidents, statusFilter, search]);

  const toggleExpanded = (id: string, currentExpanded: boolean) => {
    setExpandOverrides((current) => ({ ...current, [id]: !currentExpanded }));
  };

  const hasFilters = statusFilter !== 'all' || search.trim().length > 0;

  return (
    <main className="page monitor">
      <div className="advisor-head">
        <div>
          <h1>Monitor</h1>
          <p>Automated outage detection, playbook-driven recovery, and root cause analysis.</p>
        </div>
        <div className="advisor-actions">
          <button type="button" className="button" disabled={scanning} onClick={() => void runScan()}>
            <RefreshCw size={15} aria-hidden className={scanning ? 'spinning' : undefined} />
            {scanning ? 'Scanning' : 'Scan now'}
          </button>
          <button
            type="button"
            className="button primary"
            disabled={entities.size === 0}
            onClick={() => setTroubleshootOpen(true)}
          >
            <Wrench size={15} aria-hidden />
            Troubleshoot entity
          </button>
        </div>
      </div>

      <dl className="monitor-kpis" aria-label="Monitoring summary">
        <div className="monitor-kpi">
          <dt>Active incidents</dt>
          <dd className={activeCount > 0 ? 'tone-down' : undefined}>{activeCount}</dd>
        </div>
        <div className="monitor-kpi">
          <dt>Awaiting approval</dt>
          <dd className={awaitingApprovalCount > 0 ? 'tone-at-risk' : undefined}>{awaitingApprovalCount}</dd>
        </div>
        <div className="monitor-kpi">
          <dt>Restored</dt>
          <dd className={restoredCount > 0 ? 'tone-up' : undefined}>{restoredCount}</dd>
        </div>
        <div className="monitor-kpi">
          <dt>Enabled playbooks</dt>
          <dd>
            {enabledPlaybooksCount}
            <span className="monitor-kpi-sub"> / {playbooks.length}</span>
          </dd>
        </div>
        <div className="monitor-kpi">
          <dt>Auto-monitoring</dt>
          <dd>
            <button
              type="button"
              className="monitor-status-pill"
              onClick={() => setTab('settings')}
              title="Open monitoring settings"
            >
              <span className={`advisor-dot${config.enabled ? ' ready' : ''}`} aria-hidden />
              <span>{config.enabled ? 'Active' : 'Paused'}</span>
            </button>
          </dd>
        </div>
      </dl>

      {scanNotice && (
        <p className="monitor-notice" role="status">
          <Activity size={15} aria-hidden />
          <span>{scanNotice}</span>
          <button type="button" className="text-button" onClick={() => setScanNotice(undefined)}>
            Dismiss
          </button>
        </p>
      )}

      {error && (
        <p className="error advisor-error" role="alert">
          {error}
        </p>
      )}

      <div className="switch monitor-tabs" role="tablist" aria-label="Monitor views">
        <button
          type="button"
          role="tab"
          id="monitor-tab-incidents"
          aria-selected={tab === 'incidents'}
          aria-controls="monitor-panel-incidents"
          onClick={() => setTab('incidents')}
        >
          Incidents &amp; RCA
          {activeCount > 0 && <span className="badge">{activeCount}</span>}
        </button>
        <button
          type="button"
          role="tab"
          id="monitor-tab-playbooks"
          aria-selected={tab === 'playbooks'}
          aria-controls="monitor-panel-playbooks"
          onClick={() => setTab('playbooks')}
        >
          Playbooks
          <span className="monitor-tab-count">{playbooks.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          id="monitor-tab-settings"
          aria-selected={tab === 'settings'}
          aria-controls="monitor-panel-settings"
          onClick={() => {
            setTab('settings');
            void api.monitoring.getChanges({ limit: 100 }).then(setChanges).catch(() => {});
          }}
        >
          Changes &amp; Settings
          {changes.length > 0 && <span className="monitor-tab-count">{changes.length}</span>}
        </button>
      </div>

      {tab === 'incidents' && (
        <section
          id="monitor-panel-incidents"
          role="tabpanel"
          aria-labelledby="monitor-tab-incidents"
          className="monitor-panel"
        >
          {unhandledDownEntities.length > 0 && (
            <div className="monitor-down-banner" role="region" aria-label="Down entities without an active incident">
              <div className="monitor-down-banner-head">
                <AlertTriangle size={16} aria-hidden />
                <strong>
                  {unhandledDownEntities.length}{' '}
                  {unhandledDownEntities.length === 1 ? 'entity is' : 'entities are'} down without an active incident
                </strong>
              </div>
              <ul className="monitor-down-list">
                {unhandledDownEntities.slice(0, 6).map((entity) => {
                  const Icon = KIND_ICONS[entity.kind];
                  const busy = troubleshootingEntityId === entity.id;
                  return (
                    <li key={entity.id}>
                      <a href={mapHash(entity.id)} className="advisor-ref">
                        <Icon size={14} strokeWidth={1.75} aria-hidden />
                        <span>{entity.name}</span>
                        {entity.group && <small>({entity.group})</small>}
                      </a>
                      <button
                        type="button"
                        className="button monitor-mini-btn"
                        disabled={Boolean(troubleshootingEntityId)}
                        onClick={() => void quickTroubleshoot(entity.id)}
                      >
                        {busy ? (
                          <RefreshCw size={13} aria-hidden className="spinning" />
                        ) : (
                          <Play size={13} aria-hidden />
                        )}
                        {busy ? 'Running' : 'Troubleshoot'}
                      </button>
                    </li>
                  );
                })}
              </ul>
              {unhandledDownEntities.length > 6 && (
                <p className="quiet">
                  And {unhandledDownEntities.length - 6} more. Use Troubleshoot entity above to pick any resource.
                </p>
              )}
            </div>
          )}

          <div className="monitor-filters" role="region" aria-label="Filter incidents">
            <div className="advisor-filter-group">
              <label htmlFor="monitor-status-filter">Status</label>
              <select
                id="monitor-status-filter"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as StatusFilter)}
              >
                <option value="all">All</option>
                <option value="active">Active</option>
                <option value="awaiting_approval">Awaiting approval</option>
                <option value="resolved">Resolved</option>
                <option value="failed">Failed</option>
              </select>
            </div>

            <div className="search monitor-search">
              <SearchIcon size={15} aria-hidden />
              <input
                type="search"
                aria-label="Search incidents"
                placeholder="Filter by entity, namespace, playbook, or RCA…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>

            <span className="quiet advisor-filter-count" role="status">
              {filteredIncidents.length} of {incidents.length}{' '}
              {incidents.length === 1 ? 'incident' : 'incidents'}
              {hasFilters && (
                <>
                  {' · '}
                  <button
                    type="button"
                    className="text-button"
                    onClick={() => {
                      setStatusFilter('all');
                      setSearch('');
                    }}
                  >
                    Reset
                  </button>
                </>
              )}
            </span>
          </div>

          {filteredIncidents.length > 0 ? (
            <ul className="monitor-incidents" aria-label="Incidents">
              {filteredIncidents.map((incident, index) => {
                const isSelected = selectedId === incident.id;
                const defaultExpanded =
                  isSelected ||
                  incident.status === 'awaiting_approval' ||
                  (index === 0 && !selectedId && incidents.length <= 3);
                const expanded = expandOverrides[incident.id] ?? defaultExpanded;
                return (
                  <IncidentCard
                    key={incident.id}
                    incident={incident}
                    entities={entities}
                    expanded={expanded}
                    highlighted={isSelected}
                    onToggle={() => toggleExpanded(incident.id, expanded)}
                    onUpdated={upsertIncident}
                    onDeleted={removeIncidentLocal}
                  />
                );
              })}
            </ul>
          ) : (
            <div className="advisor-empty">
              <h2>{incidents.length === 0 ? 'No incidents recorded yet' : 'No incidents match these filters'}</h2>
              <p>
                {incidents.length === 0
                  ? 'When a synced entity goes down, Monitor runs the highest-priority matching playbook to diagnose the cause, propose or apply recovery, and write an RCA. You can also click Scan now or Troubleshoot entity to run one on demand.'
                  : 'Clear the status filter or search query to see all incidents.'}
              </p>
            </div>
          )}
        </section>
      )}

      {tab === 'playbooks' && (
        <section
          id="monitor-panel-playbooks"
          role="tabpanel"
          aria-labelledby="monitor-tab-playbooks"
          className="monitor-panel"
        >
          <div className="monitor-bar">
            <p className="quiet">
              Playbooks match failing entities by connector, kind, status, and name or namespace pattern. Custom
              playbooks take priority over built-in ones.
            </p>
            <button
              type="button"
              className="button primary"
              onClick={() => setDialogState({ intent: 'create' })}
            >
              <Plus size={15} aria-hidden />
              New playbook
            </button>
          </div>

          {loading ? (
            <p className="quiet">Loading playbooks…</p>
          ) : (
            <ul className="monitor-playbooks" aria-label="Playbooks">
              {playbooks.map((playbook) => (
                <PlaybookCard
                  key={playbook.id}
                  playbook={playbook}
                  onEdit={() => setDialogState({ intent: 'edit', playbook })}
                  onClone={() => setDialogState({ intent: 'clone', playbook })}
                  onUpdated={(updated) =>
                    setPlaybooks((current) => current.map((p) => (p.id === updated.id ? updated : p)))
                  }
                  onDeletedOrReset={async () => {
                    const refreshed = await api.monitoring.getPlaybooks();
                    setPlaybooks(refreshed);
                  }}
                />
              ))}
            </ul>
          )}
        </section>
      )}

      {tab === 'settings' && (
        <section
          id="monitor-panel-settings"
          role="tabpanel"
          aria-labelledby="monitor-tab-settings"
          className="monitor-panel"
        >
          <MonitoringSettingsCard
            config={config}
            connectorsCount={connectors.length}
            onSaved={setConfig}
          />
          <TopologyChangesCard
            changes={changes}
            entities={entities}
            onRefresh={async () => {
              const next = await api.monitoring.getChanges({ limit: 100 });
              setChanges(next);
            }}
          />
        </section>
      )}

      {dialogState && (
        <PlaybookDialog
          intent={dialogState.intent}
          playbook={dialogState.playbook}
          onClose={() => setDialogState(undefined)}
          onSaved={async () => {
            setDialogState(undefined);
            const refreshed = await api.monitoring.getPlaybooks();
            setPlaybooks(refreshed);
          }}
        />
      )}

      {troubleshootOpen && (
        <TroubleshootDialog
          entities={entities}
          playbooks={playbooks}
          onClose={() => setTroubleshootOpen(false)}
          onCreated={(incident) => {
            setTroubleshootOpen(false);
            upsertIncident(incident);
            setExpandOverrides((current) => ({ ...current, [incident.id]: true }));
            setTab('incidents');
            location.hash = monitorHash(incident.id);
          }}
        />
      )}
    </main>
  );
}

interface IncidentCardProps {
  incident: Incident;
  entities: Map<string, Entity>;
  expanded: boolean;
  highlighted: boolean;
  onToggle(): void;
  onUpdated(incident: Incident): void;
  onDeleted(id: string): void;
}

function IncidentCard({
  incident,
  entities,
  expanded,
  highlighted,
  onToggle,
  onUpdated,
  onDeleted,
}: IncidentCardProps) {
  const cardRef = useRef<HTMLLIElement>(null);
  const [note, setNote] = useState('');
  const [busyAction, setBusyAction] = useState<'approve' | 'skip' | 'resolve' | 'delete'>();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [actionError, setActionError] = useState<string>();

  useEffect(() => {
    if (highlighted) {
      cardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [highlighted]);

  const Icon = KIND_ICONS[incident.entityKind];
  const statusMeta = STATUS_META[incident.status];
  const isActive = isActiveIncidentStatus(incident.status);
  const awaitingApproval = incident.status === 'awaiting_approval';
  const pendingRemediations = incident.plannedRemediations.filter((r) => r.status === 'pending_approval');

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
      onUpdated(updated);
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
      onUpdated(updated);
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
            <span>·</span>
            <time dateTime={incident.openedAt} title={formatTimestamp(incident.openedAt)}>
              Opened {formatTimestamp(incident.openedAt)}
            </time>
          </div>

          <p className="monitor-trigger-reason">{incident.triggerReason}</p>
        </div>
      </div>

      {awaitingApproval && (
        <div className="monitor-approval-banner" role="region" aria-label="Remediation approval required">
          <div className="monitor-approval-head">
            <ShieldAlert size={17} aria-hidden />
            <div>
              <strong>Approval required before changing live infrastructure</strong>
              <p className="quiet">
                Review the planned recovery {pendingRemediations.length === 1 ? 'action' : 'actions'} below, then
                approve to restore or skip directly to RCA.
              </p>
            </div>
          </div>

          <ul className="monitor-remediations">
            {(pendingRemediations.length > 0 ? pendingRemediations : incident.plannedRemediations).map((rem) => (
              <li key={rem.stepId} className="monitor-remediation-item">
                <div className="monitor-remediation-top">
                  <strong>{rem.title || STEP_ACTION_META[rem.action].label}</strong>
                  <code>{rem.target}</code>
                </div>
                {rem.rationale && <p className="quiet">{rem.rationale}</p>}
              </li>
            ))}
          </ul>

          <div className="monitor-approval-controls">
            <input
              type="text"
              maxLength={500}
              aria-label="Approval note"
              placeholder="Optional admin note (recorded in timeline)…"
              value={note}
              disabled={Boolean(busyAction)}
              onChange={(e) => setNote(e.target.value)}
            />
            <div className="monitor-approval-buttons">
              <button
                type="button"
                className="button primary"
                disabled={Boolean(busyAction)}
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
                disabled={Boolean(busyAction)}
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
                  return (
                    <li key={entry.id} className="monitor-timeline-entry">
                      <span className={`monitor-dot status-${entry.status}`} aria-hidden />
                      <div className="monitor-timeline-content">
                        <div className="monitor-timeline-head">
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
                disabled={Boolean(busyAction)}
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

            {confirmDelete ? (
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
                disabled={Boolean(busyAction)}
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

function RcaSection({ rca, entities }: { rca: RcaReport; entities: Map<string, Entity> }) {
  const confidenceMeta = CONFIDENCE_META[rca.confidence];
  const { changeCorrelation, impact } = rca;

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
                <span>Actor: <code>{changeCorrelation.suspectedChange.actor}</code></span>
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
            <span className="tag">Outage duration: {formatDuration(impact.durationSeconds)}</span>
          )}
        </div>
        {impact.downstreamDown.length === 0 && impact.downstreamAtRisk.length === 0 ? (
          <p className="quiet">No downstream entities impacted.</p>
        ) : (
          <div className="monitor-impact-groups">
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

interface PlaybookCardProps {
  playbook: Playbook;
  onEdit(): void;
  onClone(): void;
  onUpdated(playbook: Playbook): void;
  onDeletedOrReset(): Promise<void>;
}

function PlaybookCard({ playbook, onEdit, onClone, onUpdated, onDeletedOrReset }: PlaybookCardProps) {
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string>();

  const overridden = isBuiltinOverridden(playbook);

  const toggleEnabled = async (nextEnabled: boolean) => {
    setBusy(true);
    setError(undefined);
    try {
      const updated = await api.monitoring.updatePlaybook(
        playbook.id,
        toPlaybookInput(playbook, { enabled: nextEnabled }),
      );
      onUpdated(updated);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const deleteOrReset = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await api.monitoring.deletePlaybook(playbook.id);
      setConfirming(false);
      await onDeletedOrReset();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <li className={`monitor-playbook-card${playbook.enabled ? '' : ' paused'}`}>
      <div className="monitor-playbook-head">
        <div className="monitor-playbook-title">
          <h3>{playbook.name}</h3>
          <div className="advisor-tags">
            <span className={`tag ${playbook.builtin ? 'low' : 'needs'}`}>
              {playbook.builtin ? (overridden ? 'Built-in · customized' : 'Built-in') : 'Custom'}
            </span>
            <span className={`tag ${playbook.mode === 'autonomous' ? 'at-risk' : ''}`}>
              {MODE_LABELS[playbook.mode]}
            </span>
          </div>
        </div>

        <label className="check">
          <input
            className="toggle"
            type="checkbox"
            checked={playbook.enabled}
            disabled={busy}
            onChange={(e) => void toggleEnabled(e.target.checked)}
          />
          {playbook.enabled ? 'Enabled' : 'Disabled'}
        </label>
      </div>

      {playbook.description && <p className="quiet">{playbook.description}</p>}

      <div className="monitor-match-tags">
        <span className="tag">
          Connectors: {playbook.match.connectorTypes.length > 0 ? playbook.match.connectorTypes.join(', ') : 'Any'}
        </span>
        <span className="tag">
          Kinds:{' '}
          {playbook.match.entityKinds.length > 0
            ? playbook.match.entityKinds.map((k) => KINDS[k].label).join(', ')
            : 'Any'}
        </span>
        <span className="tag">Triggers: {playbook.match.triggerStatus.join(', ')}</span>
        {playbook.match.groupPattern && (
          <code className="advisor-control">group: {playbook.match.groupPattern}</code>
        )}
        {playbook.match.namePattern && (
          <code className="advisor-control">name: {playbook.match.namePattern}</code>
        )}
      </div>

      <div className="advisor-block">
        <span className="advisor-label">Step pipeline ({playbook.steps.length})</span>
        <ol className="monitor-pipeline">
          {playbook.steps.map((step, index) => {
            const meta = STEP_ACTION_META[step.action];
            return (
              <li
                key={step.id}
                className={`monitor-pipeline-step phase-${meta.phase}${meta.mutating ? ' mutating' : ''}`}
                title={`${meta.label} (${meta.phase}${meta.mutating ? ', mutating' : ''})`}
              >
                <span className="monitor-pipeline-num">{index + 1}</span>
                <span>{step.title}</span>
                {meta.mutating && <span className={`tag ${STEP_PHASE_TONES[meta.phase]}`}>Mutating</span>}
              </li>
            );
          })}
        </ol>
      </div>

      {playbook.instructions && (
        <div className="advisor-block">
          <span className="advisor-label">Agent instructions</span>
          <p className="monitor-instructions-excerpt">{playbook.instructions}</p>
        </div>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="monitor-playbook-actions">
        <button type="button" className="button" disabled={busy} onClick={onEdit}>
          <Pencil size={14} aria-hidden />
          Edit
        </button>
        <button type="button" className="button" disabled={busy} onClick={onClone}>
          <Copy size={14} aria-hidden />
          Clone
        </button>

        {playbook.builtin ? (
          overridden && (
            <button type="button" className="button" disabled={busy} onClick={() => void deleteOrReset()}>
              <RotateCcw size={14} aria-hidden />
              Reset defaults
            </button>
          )
        ) : confirming ? (
          <span className="monitor-confirm">
            <span>Delete this playbook?</span>
            <button type="button" className="button danger" disabled={busy} onClick={() => void deleteOrReset()}>
              Delete
            </button>
            <button type="button" className="button" disabled={busy} onClick={() => setConfirming(false)}>
              Keep
            </button>
          </span>
        ) : (
          <button type="button" className="button" disabled={busy} onClick={() => setConfirming(true)}>
            <Trash2 size={14} aria-hidden />
            Delete
          </button>
        )}
      </div>
    </li>
  );
}

function MonitoringSettingsCard({
  config,
  connectorsCount,
  onSaved,
}: {
  config: MonitoringConfig;
  connectorsCount: number;
  onSaved(config: MonitoringConfig): void;
}) {
  const [enabled, setEnabled] = useState(config.enabled);
  const [cooldownMinutes, setCooldownMinutes] = useState(config.cooldownMinutes);
  const [autoResolveOnRecovery, setAutoResolveOnRecovery] = useState(config.autoResolveOnRecovery);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [error, setError] = useState<string>();

  const cooldownId = useId();

  useEffect(() => {
    setEnabled(config.enabled);
    setCooldownMinutes(config.cooldownMinutes);
    setAutoResolveOnRecovery(config.autoResolveOnRecovery);
  }, [config]);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    setSaving(true);
    setSavedNotice(false);
    setError(undefined);
    try {
      const updated = await api.monitoring.saveConfig({
        enabled,
        cooldownMinutes: Math.max(0, Math.min(1440, Math.round(cooldownMinutes))),
        autoResolveOnRecovery,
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
        <h2>Monitoring settings</h2>
        <span className="quiet">
          Watching {connectorsCount} {connectorsCount === 1 ? 'connector' : 'connectors'}
        </span>
      </div>

      <label className="check">
        <input
          className="toggle"
          type="checkbox"
          checked={enabled}
          onChange={(e) => {
            setEnabled(e.target.checked);
            setSavedNotice(false);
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
            setSavedNotice(false);
          }}
        />
        Auto-resolve active incidents when an entity recovers
      </label>

      <div className="field monitor-cooldown-field">
        <label htmlFor={cooldownId}>Incident cooldown (minutes)</label>
        <input
          id={cooldownId}
          type="number"
          min={0}
          max={1440}
          step={1}
          value={cooldownMinutes}
          onChange={(e) => {
            setCooldownMinutes(Number(e.target.value));
            setSavedNotice(false);
          }}
        />
        <small>Minimum minutes before opening another incident for the same entity (0–1440).</small>
      </div>

      <p className="monitor-ai-note">
        <Sparkles size={15} aria-hidden />
        <span>
          Rule-based root cause analysis always runs even without an API key.{' '}
          <a href={advisorHash()}>Configure an AI provider in Advisor</a> to enrich RCA summaries and remediation
          insights.
        </span>
      </p>

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}

      <div className="monitor-settings-actions">
        <button type="submit" className="button primary" disabled={saving}>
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

function TopologyChangesCard({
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

function TroubleshootDialog({
  entities,
  playbooks,
  onClose,
  onCreated,
}: {
  entities: Map<string, Entity>;
  playbooks: Playbook[];
  onClose(): void;
  onCreated(incident: Incident): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const sortedEntities = useMemo(() => {
    const rank = { down: 0, unknown: 1, up: 2 } as const;
    return [...entities.values()].toSorted(
      (a, b) => rank[a.status] - rank[b.status] || a.name.localeCompare(b.name, undefined, { numeric: true }),
    );
  }, [entities]);

  const [filter, setFilter] = useState('');
  const filteredEntities = useMemo(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return sortedEntities;
    return sortedEntities.filter((e) =>
      `${e.name} ${e.group ?? ''} ${KINDS[e.kind].label} ${e.status}`.toLowerCase().includes(q),
    );
  }, [sortedEntities, filter]);

  const [entityId, setEntityId] = useState<string>(() => sortedEntities[0]?.id ?? '');
  const [playbookId, setPlaybookId] = useState<string>('');
  const [mode, setMode] = useState<PlaybookMode | ''>('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string>();

  const titleId = useId();
  const filterId = useId();
  const entitySelectId = useId();
  const playbookSelectId = useId();
  const modeSelectId = useId();

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  useEffect(() => {
    if (filteredEntities.length === 0) {
      setEntityId('');
    } else if (!filteredEntities.some((e) => e.id === entityId)) {
      setEntityId(filteredEntities[0]!.id);
    }
  }, [filteredEntities, entityId]);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!entityId) {
      setError('Select an entity to troubleshoot.');
      return;
    }
    setRunning(true);
    setError(undefined);
    try {
      const incident = await api.monitoring.troubleshoot({
        entityId,
        ...(playbookId ? { playbookId } : {}),
        ...(mode ? { mode } : {}),
      });
      onCreated(incident);
    } catch (e) {
      setError((e as Error).message);
      setRunning(false);
    }
  };

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby={titleId}>
      <form onSubmit={submit}>
        <h1 id={titleId}>Troubleshoot entity</h1>
        <p className="quiet">
          Run a diagnostic and recovery playbook on any entity in your topology. Down entities are listed first.
        </p>

        <div className="field">
          <label htmlFor={filterId}>
            Filter entities<span className="optional">optional</span>
          </label>
          <input
            id={filterId}
            type="search"
            placeholder="Search by name, namespace, or kind…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor={entitySelectId}>Entity</label>
          <select
            id={entitySelectId}
            required
            value={entityId}
            disabled={filteredEntities.length === 0}
            onChange={(e) => setEntityId(e.target.value)}
          >
            {filteredEntities.length === 0 ? (
              <option value="">No matching entities</option>
            ) : (
              filteredEntities.map((entity) => (
                <option key={entity.id} value={entity.id}>
                  [{entity.status.toUpperCase()}] {entity.name} — {KINDS[entity.kind].label}
                  {entity.group ? ` (${entity.group})` : ''}
                </option>
              ))
            )}
          </select>
        </div>

        <div className="field">
          <label htmlFor={playbookSelectId}>Playbook</label>
          <select
            id={playbookSelectId}
            value={playbookId}
            onChange={(e) => setPlaybookId(e.target.value)}
          >
            <option value="">Auto-match best playbook</option>
            {playbooks.map((playbook) => (
              <option key={playbook.id} value={playbook.id}>
                {playbook.name} ({MODE_LABELS[playbook.mode]})
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor={modeSelectId}>
            Mode override<span className="optional">optional</span>
          </label>
          <select
            id={modeSelectId}
            value={mode}
            onChange={(e) => setMode(e.target.value as PlaybookMode | '')}
          >
            <option value="">Use playbook default</option>
            {PLAYBOOK_MODES.map((m) => (
              <option key={m} value={m}>
                {MODE_LABELS[m]}
              </option>
            ))}
          </select>
        </div>

        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="button primary" disabled={running || !entityId}>
            {running ? <RefreshCw size={14} aria-hidden className="spinning" /> : <Play size={14} aria-hidden />}
            {running ? 'Running…' : 'Run playbook'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
