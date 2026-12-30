import { useEffect, useId, useMemo, useRef, useState, type SubmitEvent } from 'react';
import { Play, RefreshCw } from 'lucide-react';
import { KINDS, type ConnectorInfo, type Entity } from '../shared/model.ts';
import {
  PLAYBOOK_MODES,
  isModeEscalation,
  matchPlaybook,
  type Incident,
  type Playbook,
  type PlaybookMode,
} from '../shared/monitoring.ts';
import { api } from './api.ts';
import { MODE_LABELS } from './IncidentCard.tsx';

export function TroubleshootDialog({
  entities,
  connectors,
  playbooks,
  onClose,
  onCreated,
}: {
  entities: Map<string, Entity>;
  connectors: ConnectorInfo[];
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

  const connectorTypeById = useMemo(
    () => new Map(connectors.map((connector) => [connector.id, connector.type])),
    [connectors],
  );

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

  const enabledPlaybooks = useMemo(() => playbooks.filter((p) => p.enabled), [playbooks]);
  const disabledPlaybooks = useMemo(() => playbooks.filter((p) => !p.enabled), [playbooks]);

  const effectivePlaybook = useMemo(() => {
    if (playbookId) {
      return enabledPlaybooks.find((p) => p.id === playbookId);
    }
    const entity = entities.get(entityId);
    if (!entity) return undefined;
    const entityConnectorTypes = entity.sources
      .map((sourceId) => connectorTypeById.get(sourceId))
      .filter((type): type is string => Boolean(type));
    const probeEntity = entity.status === 'up' ? { ...entity, status: 'down' as const } : entity;
    return matchPlaybook(enabledPlaybooks, probeEntity, entityConnectorTypes);
  }, [playbookId, enabledPlaybooks, entities, entityId, connectorTypeById]);

  useEffect(() => {
    if (mode && effectivePlaybook && isModeEscalation(effectivePlaybook.mode, mode)) {
      setMode('');
    }
  }, [mode, effectivePlaybook]);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!entityId) {
      setError('Select an entity to troubleshoot.');
      return;
    }
    if (mode && effectivePlaybook && isModeEscalation(effectivePlaybook.mode, mode)) {
      setError('Mode override cannot escalate above the playbook configured mode.');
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
            <option value="">
              Auto-match best playbook
              {effectivePlaybook && !playbookId ? ` (${effectivePlaybook.name})` : ''}
            </option>
            {enabledPlaybooks.map((playbook) => (
              <option key={playbook.id} value={playbook.id}>
                {playbook.name} ({MODE_LABELS[playbook.mode]})
              </option>
            ))}
            {disabledPlaybooks.map((playbook) => (
              <option key={playbook.id} value={playbook.id} disabled>
                {playbook.name} (Disabled)
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor={modeSelectId}>
            Mode override<span className="optional">restrict only</span>
          </label>
          <select
            id={modeSelectId}
            value={mode}
            onChange={(e) => setMode(e.target.value as PlaybookMode | '')}
          >
            <option value="">
              Use playbook default
              {effectivePlaybook ? ` (${MODE_LABELS[effectivePlaybook.mode]})` : ''}
            </option>
            {PLAYBOOK_MODES.map((m) => {
              const escalated = effectivePlaybook ? isModeEscalation(effectivePlaybook.mode, m) : false;
              return (
                <option key={m} value={m} disabled={escalated}>
                  {MODE_LABELS[m]}
                  {escalated ? ' (cannot escalate above playbook mode)' : ''}
                </option>
              );
            })}
          </select>
          <small>
            You may choose a stricter mode (such as Dry run), but cannot escalate beyond the selected playbook&apos;s
            configured mode.
          </small>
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
