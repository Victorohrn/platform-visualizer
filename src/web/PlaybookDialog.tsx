import { useEffect, useId, useRef, useState, type SubmitEvent } from 'react';
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import { KINDS, type Kind } from '../shared/model.ts';
import {
  PLAYBOOK_MODES,
  PLAYBOOK_STEP_ACTIONS,
  STEP_ACTION_META,
  TRIGGER_STATUSES,
  validateStepParams,
  type Playbook,
  type PlaybookInput,
  type PlaybookMode,
  type PlaybookStepAction,
  type StepActionPhase,
  type TriggerStatus,
} from '../shared/monitoring.ts';
import { api } from './api.ts';

const CONNECTOR_TYPES = [
  'kubernetes',
  'docker',
  'linux',
  'aws',
  'azure',
  'gcp',
  'proxmox',
  'vsphere',
  'cloudflare',
  'unifi',
  'tailscale',
  'terraform',
  'inventory',
  'push',
] as const;

const COMMON_ENTITY_KINDS: readonly Kind[] = [
  'workload',
  'service',
  'ingress',
  'server',
  'container',
  'vm',
  'database',
  'app',
  'load_balancer',
];

const MODE_OPTIONS: Record<PlaybookMode, { label: string; hint: string }> = {
  approval_required: {
    label: 'Approval required',
    hint: 'Diagnose automatically, then ask an admin before running mutating steps.',
  },
  autonomous: {
    label: 'Autonomous',
    hint: 'Run diagnostic, remediation, verification, and RCA steps automatically.',
  },
  dry_run: {
    label: 'Dry run',
    hint: 'Diagnose and plan remediations without changing live infrastructure.',
  },
};

const PHASE_LABELS: Record<StepActionPhase, string> = {
  diagnostic: 'Diagnostic',
  remediation: 'Remediation',
  verification: 'Verification',
  rca: 'RCA',
};

const TRIGGER_LABELS: Record<TriggerStatus, string> = {
  down: 'Down',
  unknown: 'Unknown',
};

interface StepDraft {
  key: string;
  id?: string;
  action: PlaybookStepAction;
  title: string;
  description?: string;
  continueOnError: boolean;
  params?: Record<string, string | number | boolean>;
}

export type PlaybookDialogIntent = 'create' | 'edit' | 'clone';

interface Props {
  intent: PlaybookDialogIntent;
  playbook?: Playbook;
  onClose(): void;
  onSaved(playbook: Playbook): void;
}

function makeStepKey(index: number): string {
  return `draft-${index}-${Math.random().toString(36).slice(2, 8)}`;
}

function initialSteps(playbook?: Playbook): StepDraft[] {
  if (playbook && playbook.steps.length > 0) {
    return playbook.steps.map((step, index) => ({
      key: makeStepKey(index),
      id: step.id,
      action: step.action,
      title: step.title,
      ...(step.description ? { description: step.description } : {}),
      continueOnError: step.continueOnError,
      ...(step.params ? { params: step.params } : {}),
    }));
  }
  return [
    {
      key: makeStepKey(0),
      action: 'topology_check_dependencies',
      title: STEP_ACTION_META.topology_check_dependencies.label,
      continueOnError: true,
    },
    {
      key: makeStepKey(1),
      action: 'correlate_changes',
      title: STEP_ACTION_META.correlate_changes.label,
      continueOnError: true,
    },
    {
      key: makeStepKey(2),
      action: 'generate_rca',
      title: STEP_ACTION_META.generate_rca.label,
      continueOnError: true,
    },
  ];
}

function toggleValue<T extends string>(list: readonly T[], value: T): T[] {
  return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
}

export function PlaybookDialog({ intent, playbook, onClose, onSaved }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState(() => {
    if (!playbook) return '';
    return intent === 'clone' ? `${playbook.name} (Copy)` : playbook.name;
  });
  const [description, setDescription] = useState(playbook?.description ?? '');
  const [enabled, setEnabled] = useState(playbook?.enabled ?? true);
  const [mode, setMode] = useState<PlaybookMode>(playbook?.mode ?? 'approval_required');
  const [connectorTypes, setConnectorTypes] = useState<string[]>(playbook?.match.connectorTypes ?? []);
  const [entityKinds, setEntityKinds] = useState<Kind[]>(playbook?.match.entityKinds ?? []);
  const [triggerStatus, setTriggerStatus] = useState<TriggerStatus[]>(
    playbook?.match.triggerStatus.length ? [...playbook.match.triggerStatus] : ['down'],
  );
  const [groupPattern, setGroupPattern] = useState(playbook?.match.groupPattern ?? '');
  const [namePattern, setNamePattern] = useState(playbook?.match.namePattern ?? '');
  const [instructions, setInstructions] = useState(playbook?.instructions ?? '');
  const [steps, setSteps] = useState<StepDraft[]>(() => initialSteps(playbook));
  const [error, setError] = useState<string>();
  const [saving, setSaving] = useState(false);

  const titleId = useId();
  const nameId = useId();
  const descriptionId = useId();
  const modeId = useId();
  const groupPatternId = useId();
  const namePatternId = useId();
  const instructionsId = useId();

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  const allConnectorOptions = [
    ...CONNECTOR_TYPES,
    ...connectorTypes.filter((type) => !(CONNECTOR_TYPES as readonly string[]).includes(type)),
  ];
  const allKindOptions: Kind[] = [
    ...COMMON_ENTITY_KINDS,
    ...entityKinds.filter((kind) => !COMMON_ENTITY_KINDS.includes(kind)),
  ];

  const moveStep = (index: number, delta: -1 | 1) => {
    const nextIndex = index + delta;
    if (nextIndex < 0 || nextIndex >= steps.length) return;
    setSteps((current) => {
      const copy = [...current];
      const [moved] = copy.splice(index, 1);
      copy.splice(nextIndex, 0, moved!);
      return copy;
    });
  };

  const removeStep = (index: number) => {
    if (steps.length <= 1) return;
    setSteps((current) => current.filter((_, i) => i !== index));
  };

  const updateStep = (index: number, patch: Partial<StepDraft>) => {
    setSteps((current) =>
      current.map((step, i) => {
        if (i !== index) return step;
        const next: StepDraft = { ...step, ...patch };
        if (patch.action && patch.action !== step.action) {
          if (!step.title.trim() || step.title === STEP_ACTION_META[step.action].label) {
            next.title = STEP_ACTION_META[patch.action].label;
          }
          delete next.params;
        }
        return next;
      }),
    );
  };

  const updateStepNumericParam = (
    index: number,
    key: 'replicas' | 'tailLines' | 'targetRevision',
    raw: string,
  ) => {
    setSteps((current) =>
      current.map((step, i) => {
        if (i !== index) return step;
        const trimmed = raw.trim();
        const nextParams = { ...(step.params ?? {}) };
        if (!trimmed) {
          delete nextParams[key];
        } else {
          const parsed = Number(trimmed);
          if (Number.isFinite(parsed)) {
            nextParams[key] = Math.trunc(parsed);
          }
        }
        if (Object.keys(nextParams).length === 0) {
          const { params: _removed, ...rest } = step;
          return rest;
        }
        return { ...step, params: nextParams };
      }),
    );
  };

  const addStep = () => {
    const defaultAction: PlaybookStepAction = 'k8s_inspect_workload';
    setSteps((current) => [
      ...current,
      {
        key: makeStepKey(current.length),
        action: defaultAction,
        title: STEP_ACTION_META[defaultAction].label,
        continueOnError: true,
      },
    ]);
  };

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setError('Specify a playbook name.');
      return;
    }
    if (triggerStatus.length === 0) {
      setError('Select at least one trigger status.');
      return;
    }
    if (steps.length === 0) {
      setError('Add at least one step.');
      return;
    }
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i]!;
      if (!step.title.trim()) {
        setError(`Specify a title for step ${i + 1}.`);
        return;
      }
      const paramErrors = validateStepParams(step.action, step.params);
      if (paramErrors.length > 0) {
        setError(`Step ${i + 1}: ${paramErrors[0]}`);
        return;
      }
    }

    setSaving(true);
    setError(undefined);
    try {
      const trimmedGroup = groupPattern.trim();
      const trimmedNamePattern = namePattern.trim();
      const input: PlaybookInput = {
        name: trimmedName,
        description: description.trim(),
        instructions: instructions.trim(),
        enabled,
        mode,
        match: {
          connectorTypes,
          entityKinds,
          triggerStatus,
          ...(trimmedGroup ? { groupPattern: trimmedGroup } : {}),
          ...(trimmedNamePattern ? { namePattern: trimmedNamePattern } : {}),
        },
        steps: steps.map((step) => ({
          ...(intent === 'edit' && step.id ? { id: step.id } : {}),
          action: step.action,
          title: step.title.trim(),
          ...(step.description ? { description: step.description } : {}),
          continueOnError: step.continueOnError,
          ...(step.params ? { params: step.params } : {}),
        })),
      };
      const saved =
        intent === 'edit' && playbook
          ? await api.monitoring.updatePlaybook(playbook.id, input)
          : await api.monitoring.createPlaybook(input);
      onSaved(saved);
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };

  const heading =
    intent === 'edit' && playbook
      ? playbook.builtin
        ? `Customize ${playbook.name}`
        : `Edit ${playbook.name}`
      : intent === 'clone' && playbook
        ? `Clone ${playbook.name}`
        : 'New playbook';

  return (
    <dialog ref={dialog} className="playbook-dialog" onClose={onClose} aria-labelledby={titleId}>
      <form onSubmit={submit}>
        <h1 id={titleId}>{heading}</h1>

        {intent === 'edit' && playbook?.builtin && (
          <p className="access">
            <strong>Built-in playbook override</strong>
            Saving overrides this built-in playbook. You can reset it back to defaults from the Playbooks tab at any
            time.
          </p>
        )}

        <div className="field">
          <label htmlFor={nameId}>Name</label>
          <input
            id={nameId}
            type="text"
            required
            maxLength={200}
            placeholder="e.g. Production Payments Recovery"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor={descriptionId}>
            Description<span className="optional">optional</span>
          </label>
          <input
            id={descriptionId}
            type="text"
            maxLength={1000}
            placeholder="Short summary of when and how this playbook recovers an outage"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>

        <div className="playbook-row">
          <div className="field">
            <label htmlFor={modeId}>Execution mode</label>
            <select id={modeId} value={mode} onChange={(e) => setMode(e.target.value as PlaybookMode)}>
              {PLAYBOOK_MODES.map((m) => (
                <option key={m} value={m}>
                  {MODE_OPTIONS[m].label}
                </option>
              ))}
            </select>
            <small>{MODE_OPTIONS[mode].hint}</small>
          </div>

          <div className="field playbook-enabled-field">
            <label className="check">
              <input
                className="toggle"
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              Enabled
            </label>
            <small>Disabled playbooks are skipped during automatic scans.</small>
          </div>
        </div>

        <fieldset className="playbook-fieldset">
          <legend>Target matching rules</legend>

          <div className="field">
            <span className="playbook-sublabel">
              Connector types<span className="optional">empty matches any</span>
            </span>
            <div className="advisor-chips">
              {allConnectorOptions.map((type) => (
                <label key={type} className="advisor-chip">
                  <input
                    type="checkbox"
                    checked={connectorTypes.includes(type)}
                    onChange={() => setConnectorTypes((cur) => toggleValue(cur, type))}
                  />
                  <span>{type}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="field">
            <span className="playbook-sublabel">
              Entity kinds<span className="optional">empty matches any</span>
            </span>
            <div className="advisor-chips">
              {allKindOptions.map((kind) => (
                <label key={kind} className="advisor-chip">
                  <input
                    type="checkbox"
                    checked={entityKinds.includes(kind)}
                    onChange={() => setEntityKinds((cur) => toggleValue(cur, kind))}
                  />
                  <span>{KINDS[kind].label}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="field">
            <span className="playbook-sublabel">Trigger status</span>
            <div className="advisor-pillars">
              {TRIGGER_STATUSES.map((status) => (
                <label key={status} className="check">
                  <input
                    type="checkbox"
                    checked={triggerStatus.includes(status)}
                    onChange={() => {
                      setTriggerStatus((cur) => {
                        const next = toggleValue(cur, status);
                        return next.length > 0 ? next : cur;
                      });
                    }}
                  />
                  <span>{TRIGGER_LABELS[status]}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="playbook-row">
            <div className="field">
              <label htmlFor={groupPatternId}>
                Group / namespace pattern<span className="optional">optional</span>
              </label>
              <input
                id={groupPatternId}
                type="text"
                maxLength={200}
                spellCheck={false}
                placeholder="e.g. prod-*"
                value={groupPattern}
                onChange={(e) => setGroupPattern(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor={namePatternId}>
                Entity name pattern<span className="optional">optional</span>
              </label>
              <input
                id={namePatternId}
                type="text"
                maxLength={200}
                spellCheck={false}
                placeholder="e.g. payments-*"
                value={namePattern}
                onChange={(e) => setNamePattern(e.target.value)}
              />
            </div>
          </div>
        </fieldset>

        <div className="field">
          <label htmlFor={instructionsId}>
            Agent instructions<span className="optional">optional</span>
          </label>
          <textarea
            id={instructionsId}
            rows={3}
            maxLength={4000}
            placeholder="Guidance for troubleshooting, rollback criteria, escalation notes, or RCA focus."
            value={instructions}
            onChange={(e) => setInstructions(e.target.value)}
          />
        </div>

        <fieldset className="playbook-fieldset">
          <legend>Playbook steps ({steps.length})</legend>
          <p className="access">
            <strong>Safety execution pipeline</strong>
            Diagnostic steps run in order. The deterministic safety planner selects the single justified remediation
            from your enabled remediation steps based on live cluster evidence, then verifies rollout completion before
            generating RCA (if Generate RCA is included).
          </p>
          <div className="playbook-steps-head">
            <small>Mutating steps require live remediation enabled and wait for approval in Approval required mode.</small>
            <button type="button" className="button" onClick={addStep}>
              <Plus size={14} aria-hidden />
              Add step
            </button>
          </div>

          <ol className="playbook-steps-list">
            {steps.map((step, index) => {
              const meta = STEP_ACTION_META[step.action];
              return (
                <li key={step.key} className="playbook-step-item">
                  <div className="playbook-step-top">
                    <span className="playbook-step-num">{index + 1}</span>
                    <span className={`tag ${meta.mutating ? 'at-risk' : 'needs'}`}>
                      {PHASE_LABELS[meta.phase]}
                    </span>
                    {meta.mutating && <span className="tag down">Mutating</span>}
                    <div className="playbook-step-controls">
                      <button
                        type="button"
                        className="icon-button"
                        disabled={index === 0}
                        onClick={() => moveStep(index, -1)}
                        aria-label={`Move step ${index + 1} up`}
                        title="Move up"
                      >
                        <ArrowUp size={15} aria-hidden />
                      </button>
                      <button
                        type="button"
                        className="icon-button"
                        disabled={index === steps.length - 1}
                        onClick={() => moveStep(index, 1)}
                        aria-label={`Move step ${index + 1} down`}
                        title="Move down"
                      >
                        <ArrowDown size={15} aria-hidden />
                      </button>
                      <button
                        type="button"
                        className="icon-button"
                        disabled={steps.length <= 1}
                        onClick={() => removeStep(index)}
                        aria-label={`Remove step ${index + 1}`}
                        title="Remove step"
                      >
                        <Trash2 size={15} aria-hidden />
                      </button>
                    </div>
                  </div>

                  <div className="playbook-step-fields">
                    <div className="field">
                      <label htmlFor={`${step.key}-action`}>Action</label>
                      <select
                        id={`${step.key}-action`}
                        value={step.action}
                        onChange={(e) => updateStep(index, { action: e.target.value as PlaybookStepAction })}
                      >
                        {PLAYBOOK_STEP_ACTIONS.map((action) => {
                          const actionMeta = STEP_ACTION_META[action];
                          return (
                            <option key={action} value={action}>
                              {actionMeta.label} [{PHASE_LABELS[actionMeta.phase]}
                              {actionMeta.mutating ? ' · mutating' : ''}]
                            </option>
                          );
                        })}
                      </select>
                      <small>{meta.description}</small>
                    </div>

                    <div className="field">
                      <label htmlFor={`${step.key}-title`}>Step title</label>
                      <input
                        id={`${step.key}-title`}
                        type="text"
                        required
                        maxLength={200}
                        value={step.title}
                        onChange={(e) => updateStep(index, { title: e.target.value })}
                      />
                    </div>
                  </div>

                  {step.action === 'k8s_rollback_deployment' && (
                    <div className="field playbook-step-param">
                      <label htmlFor={`${step.key}-targetRevision`}>
                        Target revision<span className="optional">positive integer, optional</span>
                      </label>
                      <input
                        id={`${step.key}-targetRevision`}
                        type="number"
                        min={1}
                        step={1}
                        placeholder="Auto (previous healthy revision)"
                        value={typeof step.params?.targetRevision === 'number' ? step.params.targetRevision : ''}
                        onChange={(e) => updateStepNumericParam(index, 'targetRevision', e.target.value)}
                      />
                    </div>
                  )}

                  {step.action === 'k8s_scale_replicas' && (
                    <div className="field playbook-step-param">
                      <label htmlFor={`${step.key}-replicas`}>
                        Desired replicas<span className="optional">1–1000, optional</span>
                      </label>
                      <input
                        id={`${step.key}-replicas`}
                        type="number"
                        min={1}
                        max={1000}
                        step={1}
                        placeholder="e.g. 2 (leave blank to restore prior replica count)"
                        value={typeof step.params?.replicas === 'number' ? step.params.replicas : ''}
                        onChange={(e) => updateStepNumericParam(index, 'replicas', e.target.value)}
                      />
                    </div>
                  )}

                  {step.action === 'k8s_collect_logs' && (
                    <div className="field playbook-step-param">
                      <label htmlFor={`${step.key}-tailLines`}>
                        Tail lines<span className="optional">1–200, optional</span>
                      </label>
                      <input
                        id={`${step.key}-tailLines`}
                        type="number"
                        min={1}
                        max={200}
                        step={1}
                        placeholder="e.g. 60"
                        value={typeof step.params?.tailLines === 'number' ? step.params.tailLines : ''}
                        onChange={(e) => updateStepNumericParam(index, 'tailLines', e.target.value)}
                      />
                    </div>
                  )}

                  <label className="check playbook-step-check">
                    <input
                      type="checkbox"
                      checked={step.continueOnError}
                      onChange={(e) => updateStep(index, { continueOnError: e.target.checked })}
                    />
                    Continue remaining steps if this step fails
                  </label>
                </li>
              );
            })}
          </ol>
        </fieldset>

        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}

        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="button primary" disabled={saving}>
            {intent === 'edit' ? 'Save playbook' : 'Create playbook'}
          </button>
        </div>
      </form>
    </dialog>
  );
}
