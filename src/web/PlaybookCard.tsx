import { useState } from 'react';
import { Copy, Pencil, RotateCcw, Trash2 } from 'lucide-react';
import { KINDS } from '../shared/model.ts';
import {
  BUILTIN_PLAYBOOKS,
  STEP_ACTION_META,
  type Playbook,
  type PlaybookInput,
  type StepActionPhase,
} from '../shared/monitoring.ts';
import { api } from './api.ts';
import { MODE_LABELS } from './IncidentCard.tsx';

const STEP_PHASE_TONES: Record<StepActionPhase, string> = {
  diagnostic: 'needs',
  remediation: 'at-risk',
  verification: 'up',
  rca: 'low',
};

const BUILTIN_BY_ID = new Map(BUILTIN_PLAYBOOKS.map((playbook) => [playbook.id, playbook]));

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
        params: s.params ?? null,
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

export interface PlaybookCardProps {
  playbook: Playbook;
  canEdit: boolean;
  onEdit(): void;
  onClone(): void;
  onUpdated(playbook: Playbook): void;
  onDeletedOrReset(announcement: string): Promise<void>;
}

export function PlaybookCard({ playbook, canEdit, onEdit, onClone, onUpdated, onDeletedOrReset }: PlaybookCardProps) {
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
      await onDeletedOrReset(
        playbook.builtin
          ? `Reset built-in playbook ${playbook.name} to defaults.`
          : `Deleted playbook ${playbook.name}.`,
      );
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

        <label className="check" title={!canEdit ? 'Admin role required to toggle playbooks' : undefined}>
          <input
            className="toggle"
            type="checkbox"
            checked={playbook.enabled}
            disabled={busy || !canEdit}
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
        <button
          type="button"
          className="button"
          disabled={busy || !canEdit}
          title={!canEdit ? 'Admin role required to edit playbooks' : undefined}
          onClick={onEdit}
        >
          <Pencil size={14} aria-hidden />
          Edit
        </button>
        <button
          type="button"
          className="button"
          disabled={busy || !canEdit}
          title={!canEdit ? 'Admin role required to clone playbooks' : undefined}
          onClick={onClone}
        >
          <Copy size={14} aria-hidden />
          Clone
        </button>

        {playbook.builtin ? (
          overridden && (
            <button
              type="button"
              className="button"
              disabled={busy || !canEdit}
              title={!canEdit ? 'Admin role required to reset playbooks' : undefined}
              onClick={() => void deleteOrReset()}
            >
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
          <button
            type="button"
            className="button"
            disabled={busy || !canEdit}
            title={!canEdit ? 'Admin role required to delete playbooks' : undefined}
            onClick={() => setConfirming(true)}
          >
            <Trash2 size={14} aria-hidden />
            Delete
          </button>
        )}
      </div>
    </li>
  );
}
