import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  OctagonAlert,
  Play,
  Plus,
  RefreshCw,
  Search as SearchIcon,
  ShieldCheck,
  UserCheck,
  Wrench,
} from 'lucide-react';
import type { LicenseStatus } from '../shared/license.ts';
import type { ConnectorInfo, Entity } from '../shared/model.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  isActiveIncidentStatus,
  type AuditEvent,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type MonitoringRole,
  type Playbook,
  type ScanResponse,
} from '../shared/monitoring.ts';
import { api, loadMonitoringSupportingData, monitoringActorHasRole, type MonitoringActor } from './api.ts';
import { ComplianceExportCard } from './ComplianceExportCard.tsx';
import { DriftAlertsSection } from './DriftAlertsSection.tsx';
import { KIND_ICONS } from './icons.tsx';
import { IncidentCard } from './IncidentCard.tsx';
import { AuditLogCard, LicenseStatusCard, MonitoringSettingsCard, TopologyChangesCard } from './MonitoringSettings.tsx';
import { mapHash, monitorHash } from './parts.tsx';
import { PlaybookCard } from './PlaybookCard.tsx';
import { PlaybookDialog, type PlaybookDialogIntent } from './PlaybookDialog.tsx';
import { TroubleshootDialog } from './TroubleshootDialog.tsx';

type MonitorTab = 'incidents' | 'playbooks' | 'settings';
type StatusFilter =
  | 'all'
  | 'active'
  | 'awaiting_approval'
  | 'investigated'
  | 'remediated_unverified'
  | 'resolved'
  | 'failed';

function matchesStatusFilter(status: Incident['status'], filter: StatusFilter): boolean {
  switch (filter) {
    case 'all':
      return true;
    case 'active':
      return isActiveIncidentStatus(status);
    case 'awaiting_approval':
      return status === 'awaiting_approval';
    case 'investigated':
      return status === 'investigated';
    case 'remediated_unverified':
      return status === 'remediated_unverified';
    case 'resolved':
      return status === 'resolved';
    case 'failed':
      return status === 'failed';
    default: {
      const _exhaustive: never = filter;
      return _exhaustive;
    }
  }
}

const MONITOR_TABS: readonly { id: MonitorTab; tabId: string; panelId: string; label: string }[] = [
  { id: 'incidents', tabId: 'monitor-tab-incidents', panelId: 'monitor-panel-incidents', label: 'Incidents & RCA' },
  { id: 'playbooks', tabId: 'monitor-tab-playbooks', panelId: 'monitor-panel-playbooks', label: 'Playbooks' },
  {
    id: 'settings',
    tabId: 'monitor-tab-settings',
    panelId: 'monitor-panel-settings',
    label: 'Changes, Audit & Settings',
  },
];

interface Props {
  incidents: Incident[];
  entities: Map<string, Entity>;
  connectors: ConnectorInfo[];
  selectedId?: string;
  initialTab?: MonitorTab;
  license?: LicenseStatus;
  demoMode?: boolean;
}

export function MonitoringPage({
  incidents: propIncidents,
  entities,
  connectors,
  selectedId,
  initialTab,
  license,
  demoMode = false,
}: Props) {
  const [incidents, setIncidents] = useState<Incident[]>(propIncidents);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [config, setConfig] = useState<MonitoringConfig>(DEFAULT_MONITORING_CONFIG);
  const [changes, setChanges] = useState<EntityChange[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [actor, setActor] = useState<MonitoringActor>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();

  const [tab, setTab] = useState<MonitorTab>(initialTab ?? 'incidents');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [search, setSearch] = useState('');
  const [expandOverrides, setExpandOverrides] = useState<Record<string, boolean>>(() =>
    selectedId ? { [selectedId]: true } : {},
  );

  const [scanning, setScanning] = useState(false);
  const [togglingStop, setTogglingStop] = useState(false);
  const [scanNotice, setScanNotice] = useState<string>();
  const [liveAnnouncement, setLiveAnnouncement] = useState('');
  const [troubleshootingEntityId, setTroubleshootingEntityId] = useState<string>();
  const [troubleshootOpen, setTroubleshootOpen] = useState(false);
  const [dialogState, setDialogState] = useState<{ intent: PlaybookDialogIntent; playbook?: Playbook }>();

  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    setIncidents(propIncidents);
  }, [propIncidents]);

  const announce = useCallback((message: string) => {
    setLiveAnnouncement('');
    requestAnimationFrame(() => setLiveAnnouncement(message));
  }, []);

  const loadSupportingData = useCallback(async () => {
    const data = await loadMonitoringSupportingData();
    setActor(data.actor);
    setPlaybooks(data.playbooks);
    setConfig(data.config);
    setChanges(data.changes);
    setAuditEvents(data.auditEvents);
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
    if (initialTab) setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (!selectedId) return;
    setTab('incidents');
    setExpandOverrides((current) => (current[selectedId] === true ? current : { ...current, [selectedId]: true }));
  }, [selectedId]);

  const actorRole: MonitoringRole = actor?.role ?? 'viewer';
  const canReadAudit = monitoringActorHasRole(actor, 'auditor');
  const canTrigger = !demoMode && monitoringActorHasRole(actor, 'operator');
  const isAdmin = !demoMode && monitoringActorHasRole(actor, 'admin');

  const refreshAudit = useCallback(async () => {
    if (!canReadAudit) return;
    try {
      const nextAudit = await api.monitoring.listAudit(100);
      setAuditEvents(nextAudit);
    } catch {
      return;
    }
  }, [canReadAudit]);

  const upsertIncident = useCallback(
    (updated: Incident, announcement?: string) => {
      setIncidents((current) => {
        const exists = current.some((item) => item.id === updated.id);
        return exists ? current.map((item) => (item.id === updated.id ? updated : item)) : [updated, ...current];
      });
      if (announcement) announce(announcement);
      void refreshAudit();
    },
    [announce, refreshAudit],
  );

  const removeIncidentLocal = useCallback(
    (id: string) => {
      setIncidents((current) => current.filter((item) => item.id !== id));
      if (selectedId === id) location.hash = monitorHash();
      announce('Incident deleted.');
      void refreshAudit();
    },
    [selectedId, announce, refreshAudit],
  );

  const runScan = async () => {
    setScanning(true);
    setError(undefined);
    try {
      const result: ScanResponse = await api.monitoring.scan();
      const parts = [
        `Scanned ${result.scanned} ${result.scanned === 1 ? 'entity' : 'entities'}`,
        `${result.changesDetected} ${result.changesDetected === 1 ? 'change' : 'changes'}`,
        `${result.incidentsOpened} opened`,
        `${result.incidentsResolved} resolved`,
      ];
      const summary = parts.join(' · ');
      setScanNotice(summary);
      announce(`Scan complete. ${summary}.`);
      const [nextIncidents, nextChanges, nextAudit] = await Promise.all([
        api.monitoring.getIncidents(),
        api.monitoring.getChanges({ limit: 100 }),
        canReadAudit ? api.monitoring.listAudit(100).catch(() => auditEvents) : Promise.resolve<AuditEvent[]>([]),
      ]);
      setIncidents(nextIncidents);
      setChanges(nextChanges);
      if (canReadAudit) setAuditEvents(nextAudit);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setScanning(false);
    }
  };

  const toggleEmergencyStop = async (nextEmergencyStop: boolean) => {
    setTogglingStop(true);
    setError(undefined);
    try {
      const updated = await api.monitoring.saveConfig({
        ...config,
        emergencyStop: nextEmergencyStop,
      });
      setConfig(updated);
      announce(
        nextEmergencyStop
          ? 'Emergency stop enabled. All live remediations are blocked.'
          : 'Emergency stop disabled.',
      );
      void refreshAudit();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setTogglingStop(false);
    }
  };

  const quickTroubleshoot = async (entityId: string) => {
    setTroubleshootingEntityId(entityId);
    setError(undefined);
    try {
      const created = await api.monitoring.troubleshoot({ entityId });
      upsertIncident(created, `Started troubleshooting for ${created.entityName}.`);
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

  const activeEntityIds = useMemo(() => {
    const ids = new Set<string>();
    for (const incident of incidents) {
      if (!isActiveIncidentStatus(incident.status)) continue;
      ids.add(incident.entityId);
      for (const correlatedId of incident.correlatedEntityIds) {
        ids.add(correlatedId);
      }
    }
    return ids;
  }, [incidents]);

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
      if (!matchesStatusFilter(incident.status, statusFilter)) return false;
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

  const selectTab = (nextTab: MonitorTab) => {
    setTab(nextTab);
    if (nextTab === 'settings') {
      void api.monitoring
        .getChanges({ limit: 100 })
        .then((nextChanges) => setChanges(nextChanges))
        .catch(() => {});
      if (canReadAudit) {
        void api.monitoring
          .listAudit(100)
          .then((nextAudit) => setAuditEvents(nextAudit))
          .catch(() => {});
      }
    }
  };

  const onTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIndex: number;
    switch (event.key) {
      case 'ArrowLeft':
        nextIndex = (index + MONITOR_TABS.length - 1) % MONITOR_TABS.length;
        break;
      case 'ArrowRight':
        nextIndex = (index + 1) % MONITOR_TABS.length;
        break;
      case 'Home':
        nextIndex = 0;
        break;
      case 'End':
        nextIndex = MONITOR_TABS.length - 1;
        break;
      default:
        return;
    }
    event.preventDefault();
    const target = MONITOR_TABS[nextIndex]!;
    selectTab(target.id);
    tabRefs.current[nextIndex]?.focus();
  };

  const hasFilters = statusFilter !== 'all' || search.trim().length > 0;

  return (
    <main className="page monitor">
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {liveAnnouncement}
      </div>

      <div className="advisor-head">
        <div>
          <h1>Monitor</h1>
          <p>Automated outage detection, playbook-driven recovery, and root cause analysis.</p>
          {actor && (
            <p className="monitor-actor-bar">
              <UserCheck size={14} aria-hidden />
              <span>
                Signed in as <strong>{actor.actor}</strong>
              </span>
              <span className="tag needs">{actor.role}</span>
              <span className="quiet">({actor.authMode} auth)</span>
            </p>
          )}
        </div>
        <div className="advisor-actions">
          {isAdmin && (
            <button
              type="button"
              className={`button${config.emergencyStop ? '' : ' danger'}`}
              disabled={togglingStop}
              onClick={() => void toggleEmergencyStop(!config.emergencyStop)}
              title={
                config.emergencyStop
                  ? 'Clear emergency stop to permit configured remediations'
                  : 'Immediately halt all live cluster remediations'
              }
            >
              <OctagonAlert size={15} aria-hidden />
              {config.emergencyStop ? 'Clear emergency stop' : 'Emergency stop'}
            </button>
          )}
          <button
            type="button"
            className="button"
            disabled={scanning || !canTrigger}
            title={demoMode ? 'Disabled in read-only demo mode' : !canTrigger ? 'Operator role required to run a scan' : undefined}
            onClick={() => void runScan()}
          >
            <RefreshCw size={15} aria-hidden className={scanning ? 'spinning' : undefined} />
            {scanning ? 'Scanning' : 'Scan now'}
          </button>
          <button
            type="button"
            className="button primary"
            disabled={entities.size === 0 || !canTrigger}
            title={demoMode ? 'Disabled in read-only demo mode' : !canTrigger ? 'Operator role required to troubleshoot entities' : undefined}
            onClick={() => setTroubleshootOpen(true)}
          >
            <Wrench size={15} aria-hidden />
            Troubleshoot entity
          </button>
        </div>
      </div>

      {config.emergencyStop && (
        <div className="monitor-emergency-banner" role="alert">
          <OctagonAlert size={18} aria-hidden />
          <div>
            <strong>Emergency stop is active</strong>
            <p>
              All live cluster remediations and approval executions are immediately halted. Diagnostics, change
              tracking, and RCA remain available in read-only mode.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              className="button"
              disabled={togglingStop}
              onClick={() => void toggleEmergencyStop(false)}
            >
              Disable emergency stop
            </button>
          )}
        </div>
      )}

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
              onClick={() => selectTab('settings')}
              title="Open monitoring settings"
            >
              <span className={`advisor-dot${config.enabled ? ' ready' : ''}`} aria-hidden />
              <span>{config.enabled ? 'Active' : 'Paused'}</span>
            </button>
          </dd>
        </div>
        <div className="monitor-kpi">
          <dt>Remediation safety</dt>
          <dd>
            <button
              type="button"
              className={`monitor-status-pill${config.emergencyStop ? ' tone-down' : config.remediationEnabled ? ' tone-at-risk' : ''}`}
              onClick={() => selectTab('settings')}
              title="Configure remediation guardrails"
            >
              <ShieldCheck size={14} aria-hidden />
              <span>
                {config.emergencyStop
                  ? 'Emergency stop active'
                  : config.remediationEnabled
                    ? 'Remediation enabled'
                    : 'Read-only mode (diagnostics & RCA only)'}
              </span>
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
        {MONITOR_TABS.map((item, index) => {
          const selected = tab === item.id;
          return (
            <button
              key={item.id}
              ref={(el) => {
                tabRefs.current[index] = el;
              }}
              type="button"
              role="tab"
              id={item.tabId}
              aria-selected={selected}
              aria-controls={item.panelId}
              tabIndex={selected ? 0 : -1}
              onClick={() => selectTab(item.id)}
              onKeyDown={(event) => onTabKeyDown(event, index)}
            >
              {item.label}
              {item.id === 'incidents' && activeCount > 0 && <span className="badge">{activeCount}</span>}
              {item.id === 'playbooks' && <span className="monitor-tab-count">{playbooks.length}</span>}
              {item.id === 'settings' && changes.length + auditEvents.length > 0 && (
                <span className="monitor-tab-count">{changes.length + auditEvents.length}</span>
              )}
            </button>
          );
        })}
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
                        disabled={Boolean(troubleshootingEntityId) || !canTrigger}
                        title={!canTrigger ? 'Operator role required to troubleshoot' : undefined}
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
                <option value="investigated">Investigated</option>
                <option value="remediated_unverified">Unverified</option>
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
                    actorRole={actorRole}
                    emergencyStop={config.emergencyStop}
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
              disabled={!isAdmin}
              title={demoMode ? 'Disabled in read-only demo mode' : !isAdmin ? 'Admin role required to create playbooks' : undefined}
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
                  canEdit={isAdmin}
                  onEdit={() => setDialogState({ intent: 'edit', playbook })}
                  onClone={() => setDialogState({ intent: 'clone', playbook })}
                  onUpdated={(updated) => {
                    setPlaybooks((current) => current.map((p) => (p.id === updated.id ? updated : p)));
                    announce(`Playbook ${updated.name} ${updated.enabled ? 'enabled' : 'disabled'}.`);
                    void refreshAudit();
                  }}
                  onDeletedOrReset={async (actionLabel) => {
                    const refreshed = await api.monitoring.getPlaybooks();
                    setPlaybooks(refreshed);
                    announce(actionLabel);
                    void refreshAudit();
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
          {license && <LicenseStatusCard license={license} />}
          <ComplianceExportCard license={license} canExport={canReadAudit} demoMode={demoMode} />
          <DriftAlertsSection
            license={license}
            canEdit={isAdmin}
            actorRole={actorRole}
            demoMode={demoMode}
            onAuditChanged={() => void refreshAudit()}
          />
          <MonitoringSettingsCard
            config={config}
            connectorsCount={connectors.length}
            canEdit={isAdmin}
            actorRole={actorRole}
            demoMode={demoMode}
            onSaved={(saved) => {
              setConfig(saved);
              announce('Monitoring and safety settings saved.');
              void refreshAudit();
            }}
          />
          {canReadAudit ? (
            <AuditLogCard
              events={auditEvents}
              onRefresh={async () => {
                const next = await api.monitoring.listAudit(100);
                setAuditEvents(next);
              }}
            />
          ) : (
            <div className="advisor-card">
              <h2>Audit log</h2>
              <p className="quiet">
                Audit log entries require the <strong>auditor</strong> or <strong>admin</strong> role.
              </p>
            </div>
          )}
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
          onSaved={async (saved) => {
            setDialogState(undefined);
            const refreshed = await api.monitoring.getPlaybooks();
            setPlaybooks(refreshed);
            announce(`Saved playbook ${saved.name}.`);
            void refreshAudit();
          }}
        />
      )}

      {troubleshootOpen && (
        <TroubleshootDialog
          entities={entities}
          connectors={connectors}
          playbooks={playbooks}
          onClose={() => setTroubleshootOpen(false)}
          onCreated={(incident) => {
            setTroubleshootOpen(false);
            upsertIncident(incident, `Started troubleshooting for ${incident.entityName}.`);
            setExpandOverrides((current) => ({ ...current, [incident.id]: true }));
            setTab('incidents');
            location.hash = monitorHash(incident.id);
          }}
        />
      )}
    </main>
  );
}
