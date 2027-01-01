import { useCallback, useEffect, useId, useRef, useState, type SubmitEvent } from 'react';
import {
  BellRing,
  CheckCircle2,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  Send,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import type { LicenseStatus } from '../shared/license.ts';
import type { MonitoringRole } from '../shared/monitoring.ts';
import {
  api,
  type DriftChannelDraft,
  type DriftChannelPatch,
  type DriftChannelSummary,
  type DriftChannelType,
  type DriftDelivery,
  type DriftDeliveryStatus,
  type DriftRuleType,
} from './api.ts';
import { formatTimestamp } from './IncidentCard.tsx';

interface Props {
  license?: LicenseStatus;
  canEdit: boolean;
  actorRole: MonitoringRole;
  demoMode?: boolean;
  onAuditChanged?: () => void;
}

const DRIFT_RULES: readonly { key: DriftRuleType; label: string; description: string }[] = [
  {
    key: 'new_internet_exposure',
    label: 'New internet-exposed entity',
    description: 'Alert when an entity becomes newly reachable from the public internet.',
  },
  {
    key: 'new_spof',
    label: 'New Single Point of Failure',
    description: 'Alert when topology analysis detects a newly introduced single point of failure.',
  },
  {
    key: 'new_excessive_access',
    label: 'New excessive IAM permission',
    description: 'Alert when IAM analysis discovers a new overly broad or high-risk access grant.',
  },
  {
    key: 'entity_status_regression',
    label: 'Entity status regression',
    description: 'Fires when a monitored entity transitions from up to down (including via unknown).',
  },
];

const RULE_LABEL_BY_KEY: Record<DriftRuleType, string> = {
  new_internet_exposure: 'New internet-exposed entity',
  new_spof: 'New Single Point of Failure',
  new_excessive_access: 'New excessive IAM permission',
  entity_status_regression: 'Entity status regression',
};

const CHANNEL_TYPES: readonly { value: DriftChannelType; label: string; badge: string; placeholder: string }[] = [
  {
    value: 'slack',
    label: 'Slack',
    badge: 'Slack',
    placeholder: 'https://hooks.slack.com/services/... or env:PV_DRIFT_SLACK_WEBHOOK',
  },
  {
    value: 'teams',
    label: 'Microsoft Teams',
    badge: 'Microsoft Teams',
    placeholder: 'https://...webhook.office.com/... or env:PV_DRIFT_TEAMS_WEBHOOK',
  },
  {
    value: 'webhook',
    label: 'Generic Webhook',
    badge: 'Webhook',
    placeholder: 'https://alerts.example.com/hook or env:PV_DRIFT_WEBHOOK',
  },
];

function channelTypeBadge(type: DriftChannelType): string {
  switch (type) {
    case 'slack':
      return 'Slack';
    case 'teams':
      return 'Microsoft Teams';
    case 'webhook':
      return 'Webhook';
    default: {
      const _exhaustive: never = type;
      return _exhaustive;
    }
  }
}

function channelTypeLabel(type: DriftChannelType): string {
  return CHANNEL_TYPES.find((item) => item.value === type)?.label ?? type;
}

function channelTypePlaceholder(type: DriftChannelType): string {
  const found = CHANNEL_TYPES.find((item) => item.value === type);
  return found?.placeholder ?? 'https://... or env:PV_DRIFT_WEBHOOK';
}

const DELIVERY_STATUS_META: Record<DriftDeliveryStatus, { label: string; tone: string }> = {
  succeeded: { label: 'Succeeded', tone: 'up' },
  failed: { label: 'Failed', tone: 'down' },
  blocked: { label: 'Blocked', tone: 'at-risk' },
};

const MIN_SIGNING_SECRET_LENGTH = 16;

function clampCooldown(value: number): number {
  if (!Number.isFinite(value)) return 60;
  return Math.max(1, Math.min(1440, Math.round(value)));
}

interface FormState {
  mode: 'create' | 'edit';
  editingId?: string;
  savedType?: DriftChannelType;
  existingSigningSecret: boolean;
  name: string;
  type: DriftChannelType;
  webhookUrl: string;
  signingSecret: string;
  clearSigningSecret: boolean;
  rules: DriftRuleType[];
  cooldownMinutes: number;
  enabled: boolean;
}

function createInitialForm(): FormState {
  return {
    mode: 'create',
    existingSigningSecret: false,
    name: '',
    type: 'slack',
    webhookUrl: '',
    signingSecret: '',
    clearSigningSecret: false,
    rules: DRIFT_RULES.map((r) => r.key),
    cooldownMinutes: 60,
    enabled: true,
  };
}

function formFromChannel(channel: DriftChannelSummary): FormState {
  return {
    mode: 'edit',
    editingId: channel.id,
    savedType: channel.type,
    existingSigningSecret: channel.signingSecretConfigured,
    name: channel.name,
    type: channel.type,
    webhookUrl: '',
    signingSecret: '',
    clearSigningSecret: false,
    rules: [...channel.rules],
    cooldownMinutes: channel.cooldownMinutes,
    enabled: channel.enabled,
  };
}

export function DriftAlertsSection({ license, canEdit, actorRole, demoMode = false, onAuditChanged }: Props) {
  const hasFeature = Boolean(license?.features.includes('drift_alerts'));
  const isActive = !demoMode && hasFeature;

  const [channels, setChannels] = useState<DriftChannelSummary[]>([]);
  const [deliveries, setDeliveries] = useState<DriftDelivery[]>([]);
  const [loading, setLoading] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string>();
  const [actionError, setActionError] = useState<string>();
  const [notice, setNotice] = useState<string>();

  const [form, setForm] = useState<FormState | null>(null);
  const [formSession, setFormSession] = useState(0);
  const [formError, setFormError] = useState<string>();
  const [saving, setSaving] = useState(false);
  const [busyChannelId, setBusyChannelId] = useState<string>();
  const [testingChannelId, setTestingChannelId] = useState<string>();
  const [confirmDeleteId, setConfirmDeleteId] = useState<string>();

  const nameId = useId();
  const typeId = useId();
  const webhookId = useId();
  const secretId = useId();
  const cooldownId = useId();
  const headingId = useId();
  const formHeadingId = useId();
  const readOnlyId = useId();

  const addButton = useRef<HTMLButtonElement>(null);
  const formOpener = useRef<HTMLButtonElement>(null);
  const cancelledDeleteId = useRef<string>(undefined);

  const loadData = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    setLoadError(undefined);
    try {
      const [channelsRes, deliveriesRes] = await Promise.all([
        api.ee.listDriftChannels(),
        api.ee.listDriftDeliveries(50),
      ]);
      setChannels(channelsRes.channels);
      setDeliveries(deliveriesRes.deliveries);
    } catch (e) {
      setLoadError((e as Error).message);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (!isActive) return;
    void loadData(false);
  }, [isActive, loadData]);

  const readOnlyDescription = canEdit ? undefined : readOnlyId;

  if (!isActive) {
    const statusBadge = (() => {
      if (demoMode) return { label: 'Demo mode', tone: 'needs' };
      if (license?.state === 'expired') return { label: 'Expired', tone: 'down' };
      if (license?.state === 'invalid') return { label: 'Invalid license', tone: 'down' };
      return { label: 'Locked', tone: '' };
    })();

    const message = (() => {
      if (demoMode) {
        return 'Read-only demo mode: outbound drift alert channels and webhook deliveries are strictly disabled (zero outbound network traffic).';
      }
      if (license && !license.eeModuleLoaded) {
        return 'This instance is running a pure MIT Community build without commercial ee/ modules. Core topology, IAM access auditing, and monitoring remain available under MIT.';
      }
      if (license?.state === 'expired' || license?.state === 'invalid') {
        return `${license.reason ?? (license.state === 'expired' ? 'Your commercial license has expired.' : 'The configured license key is invalid.')} Drift alert delivery is paused, while core topology and monitoring remain unaffected.`;
      }
      return 'Drift alerts (drift_alerts) require an offline Team+ license configured via PV_LICENSE_KEY or PV_LICENSE_FILE.';
    })();

    return (
      <section className="monitor-settings-card drift-alerts-card" aria-labelledby={headingId}>
        <div className="monitor-settings-head">
          <h2 id={headingId}>
            <BellRing size={16} aria-hidden /> Drift alerts
          </h2>
          <div className="advisor-tags">
            <span className="tag low">Team+</span>
            <span className={`tag${statusBadge.tone ? ` ${statusBadge.tone}` : ''}`}>
              <Lock size={11} aria-hidden />
              {statusBadge.label}
            </span>
          </div>
        </div>

        <p className={demoMode ? 'warning compliance-notice' : 'compliance-notice'} role="status">
          {message}
        </p>

        <div className="advisor-block">
          <span className="advisor-label">Supported destinations</span>
          <div className="advisor-tags">
            <span className="tag needs">Slack</span>
            <span className="tag needs">Microsoft Teams</span>
            <span className="tag needs">Generic Webhook (HMAC-SHA256)</span>
          </div>
        </div>

        <div className="advisor-block">
          <span className="advisor-label">Monitored drift rules</span>
          <ul className="license-features">
            {DRIFT_RULES.map((rule) => (
              <li key={rule.key} className="license-feature-row">
                <div>
                  <strong>{rule.label}</strong>
                  <small>{rule.description}</small>
                </div>
                <span className="tag">
                  <code>{rule.key}</code>
                </span>
              </li>
            ))}
          </ul>
        </div>
      </section>
    );
  }

  const openForm = (next: FormState, opener: HTMLButtonElement) => {
    formOpener.current = opener;
    setConfirmDeleteId(undefined);
    setFormError(undefined);
    setForm(next);
    setFormSession((session) => session + 1);
  };

  const closeForm = () => {
    setForm(null);
    setFormError(undefined);
    formOpener.current?.focus();
  };

  const changeFormType = (type: DriftChannelType) => {
    setForm((current) => {
      if (!current) return current;
      const leavingWebhook = current.type === 'webhook' && type !== 'webhook';
      return { ...current, type, ...(leavingWebhook ? { signingSecret: '', clearSigningSecret: false } : {}) };
    });
    setFormError(undefined);
  };

  const toggleFormRule = (rule: DriftRuleType, checked: boolean) => {
    setForm((current) => {
      if (!current) return current;
      const nextRules = checked
        ? [...new Set([...current.rules, rule])]
        : current.rules.filter((item) => item !== rule);
      return { ...current, rules: nextRules };
    });
    setFormError(undefined);
  };

  const handleSubmitForm = async (event: SubmitEvent) => {
    event.preventDefault();
    if (!form || !canEdit || saving) return;

    const trimmedName = form.name.trim();
    const trimmedUrl = form.webhookUrl.trim();
    const trimmedSecret = form.signingSecret.trim();

    if (!trimmedName) {
      setFormError('Channel name is required.');
      return;
    }
    if (form.mode === 'create' && !trimmedUrl) {
      setFormError('Webhook URL or env:VAR_NAME reference is required.');
      return;
    }
    if (
      form.type === 'webhook' &&
      trimmedSecret &&
      !trimmedSecret.startsWith('env:') &&
      trimmedSecret.length < MIN_SIGNING_SECRET_LENGTH
    ) {
      setFormError(`Signing secret must be at least ${MIN_SIGNING_SECRET_LENGTH} characters, or an env:PV_* reference.`);
      return;
    }
    if (form.rules.length === 0) {
      setFormError('Select at least one drift rule.');
      return;
    }

    setSaving(true);
    setFormError(undefined);
    setActionError(undefined);
    setNotice(undefined);

    try {
      const cooldownMinutes = clampCooldown(form.cooldownMinutes);
      if (form.mode === 'create') {
        const draft: DriftChannelDraft = {
          name: trimmedName,
          type: form.type,
          webhookUrl: trimmedUrl,
          enabled: form.enabled,
          rules: form.rules,
          cooldownMinutes,
          ...(form.type === 'webhook' && trimmedSecret ? { signingSecret: trimmedSecret } : {}),
        };
        const created = await api.ee.createDriftChannel(draft);
        setNotice(`Created drift alert channel "${created.name}".`);
      } else if (form.editingId) {
        const patch: DriftChannelPatch = {
          name: trimmedName,
          type: form.type,
          enabled: form.enabled,
          rules: form.rules,
          cooldownMinutes,
        };
        if (trimmedUrl) {
          patch.webhookUrl = trimmedUrl;
        }
        if (form.type === 'webhook') {
          if (form.clearSigningSecret) {
            patch.signingSecret = '';
          } else if (trimmedSecret) {
            patch.signingSecret = trimmedSecret;
          }
        }
        const updated = await api.ee.updateDriftChannel(form.editingId, patch);
        setNotice(`Updated drift alert channel "${updated.name}".`);
      }
      closeForm();
      await loadData(true);
      onAuditChanged?.();
    } catch (e) {
      setFormError((e as Error).message);
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (channel: DriftChannelSummary, nextEnabled: boolean) => {
    if (!canEdit || busyChannelId) return;
    setBusyChannelId(channel.id);
    setActionError(undefined);
    setNotice(undefined);
    try {
      const updated = await api.ee.updateDriftChannel(channel.id, { enabled: nextEnabled });
      setChannels((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      setNotice(`Channel "${updated.name}" ${updated.enabled ? 'enabled' : 'disabled'}.`);
      onAuditChanged?.();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusyChannelId(undefined);
    }
  };

  const handleTestChannel = async (channel: DriftChannelSummary) => {
    if (!canEdit || testingChannelId) return;
    setTestingChannelId(channel.id);
    setActionError(undefined);
    setNotice(undefined);
    try {
      const { delivery } = await api.ee.testDriftChannel(channel.id);
      const statusMeta = DELIVERY_STATUS_META[delivery.status];
      const httpPart = delivery.httpStatus !== undefined ? ` (HTTP ${delivery.httpStatus})` : '';
      if (delivery.status === 'succeeded') {
        setNotice(`Test alert sent to "${channel.name}"${httpPart}.`);
      } else {
        setActionError(
          `Test delivery to "${channel.name}" ${statusMeta.label.toLowerCase()}${httpPart}: ${delivery.error ?? delivery.summary}`,
        );
      }
      await loadData(true);
      onAuditChanged?.();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setTestingChannelId(undefined);
    }
  };

  const handleDeleteChannel = async (channel: DriftChannelSummary) => {
    if (!canEdit || busyChannelId) return;
    setBusyChannelId(channel.id);
    setActionError(undefined);
    setNotice(undefined);
    try {
      await api.ee.deleteDriftChannel(channel.id);
      setConfirmDeleteId(undefined);
      if (form?.editingId === channel.id) setForm(null);
      setNotice(`Deleted drift alert channel "${channel.name}".`);
      addButton.current?.focus();
      await loadData(true);
      onAuditChanged?.();
    } catch (e) {
      setActionError((e as Error).message);
    } finally {
      setBusyChannelId(undefined);
    }
  };

  const typeChanged = form?.savedType !== undefined && form.savedType !== form.type;

  return (
    <section className="monitor-settings-card drift-alerts-card" aria-labelledby={headingId}>
      <div className="monitor-settings-head drift-alerts-head">
        <h2 id={headingId}>
          <BellRing size={16} aria-hidden /> Drift alerts
        </h2>
        <div className="drift-head-actions">
          <span className="tag up">Enabled</span>
          {!canEdit && <span className="tag at-risk">Read-only</span>}
          <button
            type="button"
            className="button"
            disabled={refreshing || loading}
            onClick={() => void loadData(true)}
          >
            <RefreshCw size={14} aria-hidden className={refreshing ? 'spinning' : undefined} />
            Refresh
          </button>
          <button
            ref={addButton}
            type="button"
            className="button primary"
            disabled={!canEdit}
            aria-describedby={readOnlyDescription}
            onClick={(e) => openForm(createInitialForm(), e.currentTarget)}
          >
            <Plus size={15} aria-hidden />
            Add channel
          </button>
        </div>
      </div>

      <p className="quiet">
        Send outbound Slack, Microsoft Teams, or HMAC-signed webhook alerts when topology or IAM scans detect security
        and resilience drift.
      </p>

      {!canEdit && (
        <p id={readOnlyId} className="warning compliance-notice settings-gate">
          <Lock size={14} aria-hidden />
          <span>
            Read-only: your role is {actorRole}. Creating, editing, enabling, testing, and deleting drift alert channels
            requires the admin role.
          </span>
        </p>
      )}

      {notice && (
        <p className="compliance-success" role="status">
          <CheckCircle2 size={15} aria-hidden />
          <span>{notice}</span>
        </p>
      )}

      {actionError && (
        <p className="error" role="alert">
          {actionError}
        </p>
      )}

      {loadError && (
        <p className="error" role="alert">
          Could not load drift alert channels and deliveries: {loadError}
        </p>
      )}

      {form && (
        <form key={formSession} className="drift-form" onSubmit={handleSubmitForm} aria-labelledby={formHeadingId}>
          <div className="drift-form-head">
            <h3 id={formHeadingId}>{form.mode === 'create' ? 'New drift alert channel' : `Edit channel: ${form.name}`}</h3>
            <button
              type="button"
              className="icon-button"
              aria-label="Close channel form"
              onClick={closeForm}
            >
              <X size={16} aria-hidden />
            </button>
          </div>

          <div className="monitor-settings-grid">
            <div className="field">
              <label htmlFor={nameId}>Channel name</label>
              <input
                id={nameId}
                type="text"
                autoFocus
                required
                placeholder="e.g. Security Ops Slack"
                value={form.name}
                onChange={(e) => {
                  setForm({ ...form, name: e.target.value });
                  setFormError(undefined);
                }}
              />
            </div>

            <div className="field">
              <label htmlFor={typeId}>Destination type</label>
              <select
                id={typeId}
                value={form.type}
                onChange={(e) => changeFormType(e.target.value as DriftChannelType)}
              >
                {CHANNEL_TYPES.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="field">
            <label htmlFor={webhookId}>
              Webhook URL
              {form.mode === 'edit' && !typeChanged && <span className="optional">leave blank to keep existing URL</span>}
            </label>
            <input
              id={webhookId}
              type="text"
              spellCheck={false}
              required={form.mode === 'create'}
              placeholder={channelTypePlaceholder(form.type)}
              aria-describedby={`${webhookId}-type ${webhookId}-hint`}
              value={form.webhookUrl}
              onChange={(e) => {
                setForm({ ...form, webhookUrl: e.target.value });
                setFormError(undefined);
              }}
            />
            {/* Stays mounted so that screen readers announce the note when it appears. */}
            <div id={`${webhookId}-type`} role="status">
              {typeChanged && form.savedType && (
                <p className="warning compliance-notice">
                  Destination changed from {channelTypeLabel(form.savedType)} to {channelTypeLabel(form.type)}. Update
                  the webhook URL to match. If you leave it blank, alerts still go to the saved{' '}
                  {channelTypeLabel(form.savedType)} URL.
                </p>
              )}
            </div>
            <small id={`${webhookId}-hint`}>
              Supports <code>https://</code> webhook URLs or secret-free environment references like{' '}
              <code>env:PV_DRIFT_WEBHOOK</code>.
              {form.mode === 'edit' && !typeChanged ? ' Leaving this blank preserves the currently configured URL.' : ''}
            </small>
          </div>

          {form.type === 'webhook' && (
            <div className="field">
              <label htmlFor={secretId}>
                HMAC-SHA256 signing secret
                <span className="optional">
                  {form.mode === 'edit' && form.existingSigningSecret
                    ? 'configured, leave blank to keep'
                    : 'optional'}
                </span>
              </label>
              <input
                id={secretId}
                type="password"
                autoComplete="new-password"
                disabled={form.clearSigningSecret}
                placeholder="env:PV_DRIFT_SECRET"
                aria-describedby={`${secretId}-hint`}
                value={form.signingSecret}
                onChange={(e) => {
                  setForm({ ...form, signingSecret: e.target.value });
                  setFormError(undefined);
                }}
              />
              <small id={`${secretId}-hint`}>
                Optional HMAC-SHA256 secret (min 16 characters, or <code>env:PV_*</code>) sent as{' '}
                <code>X-PV-Signature-256</code> + <code>X-PV-Timestamp</code>.
              </small>
              {form.mode === 'edit' && form.existingSigningSecret && (
                <label className="check drift-clear-secret">
                  <input
                    type="checkbox"
                    checked={form.clearSigningSecret}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        clearSigningSecret: e.target.checked,
                        signingSecret: e.target.checked ? '' : form.signingSecret,
                      })
                    }
                  />
                  Clear existing signing secret on save
                </label>
              )}
            </div>
          )}

          <fieldset className="playbook-fieldset">
            <legend>Subscribed drift rules</legend>
            <div className="drift-rules-grid">
              {DRIFT_RULES.map((rule) => {
                const checked = form.rules.includes(rule.key);
                return (
                  <label key={rule.key} className="check drift-rule-option">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => toggleFormRule(rule.key, e.target.checked)}
                    />
                    <span>
                      <strong>{rule.label}</strong>
                      <small>{rule.description}</small>
                    </span>
                  </label>
                );
              })}
            </div>
          </fieldset>

          <div className="monitor-settings-grid">
            <div className="field">
              <label htmlFor={cooldownId}>Cooldown (minutes)</label>
              <input
                id={cooldownId}
                type="number"
                min={1}
                max={1440}
                step={1}
                aria-describedby={`${cooldownId}-hint`}
                value={form.cooldownMinutes}
                onChange={(e) => setForm({ ...form, cooldownMinutes: Number(e.target.value) })}
              />
              <small id={`${cooldownId}-hint`}>
                Suppresses repeat alerts for the same drift rule and target within this window (1–1440 minutes).
              </small>
            </div>

            <div className="field playbook-enabled-field">
              <label className="check">
                <input
                  className="toggle"
                  type="checkbox"
                  checked={form.enabled}
                  onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                />
                Enable channel immediately
              </label>
            </div>
          </div>

          {formError && (
            <p className="error" role="alert">
              {formError}
            </p>
          )}

          <div className="monitor-settings-actions">
            <button type="submit" className="button primary" disabled={saving}>
              {saving ? 'Saving…' : form.mode === 'create' ? 'Create channel' : 'Save changes'}
            </button>
            <button
              type="button"
              className="button"
              disabled={saving}
              onClick={closeForm}
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      <div className="advisor-block">
        <div className="drift-subhead">
          <span className="advisor-label">Alert channels</span>
          <span className="quiet">
            {channels.length} {channels.length === 1 ? 'channel' : 'channels'}
          </span>
        </div>

        {loading ? (
          <p className="quiet">Loading drift alert channels…</p>
        ) : channels.length === 0 ? (
          <p className="quiet">
            No drift alert channels configured yet. Add a Slack, Microsoft Teams, or webhook destination to receive
            notifications when security or resilience drift occurs.
          </p>
        ) : (
          <ul className="drift-channel-list" aria-label="Drift alert channels">
            {channels.map((channel) => {
              const isBusy = busyChannelId === channel.id;
              const isTesting = testingChannelId === channel.id;
              const confirmingDelete = confirmDeleteId === channel.id;
              const lastStatusMeta = channel.lastDeliveryStatus
                ? DELIVERY_STATUS_META[channel.lastDeliveryStatus]
                : undefined;

              return (
                <li
                  key={channel.id}
                  className={`drift-channel-item${channel.enabled ? '' : ' disabled'}`}
                >
                  <div className="drift-channel-top">
                    <div className="drift-channel-title">
                      <strong>{channel.name}</strong>
                      <div className="advisor-tags">
                        <span className="tag needs">{channelTypeBadge(channel.type)}</span>
                        <span className={`tag${channel.enabled ? ' up' : ''}`}>
                          {channel.enabled ? 'Enabled' : 'Disabled'}
                        </span>
                        {channel.type === 'webhook' && channel.signingSecretConfigured && (
                          <span className="tag low">
                            <Shield size={11} aria-hidden />
                            HMAC signed
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="drift-channel-meta">
                      <code>{channel.webhookPreview}</code>
                      <span className="quiet">{channel.cooldownMinutes}m cooldown</span>
                      {lastStatusMeta && (
                        <span className={`tag ${lastStatusMeta.tone}`}>Last: {lastStatusMeta.label}</span>
                      )}
                      {channel.lastDeliveryAt && (
                        <time className="quiet" dateTime={channel.lastDeliveryAt}>
                          {formatTimestamp(channel.lastDeliveryAt)}
                        </time>
                      )}
                    </div>
                  </div>

                  <ul className="drift-rule-chips" aria-label={`Subscribed rules for ${channel.name}`}>
                    {channel.rules.map((rule) => (
                      <li key={rule} className="tag">
                        {RULE_LABEL_BY_KEY[rule]}
                      </li>
                    ))}
                  </ul>

                  <div className="drift-channel-actions">
                    <label className="check drift-toggle-label">
                      <input
                        className="toggle"
                        type="checkbox"
                        checked={channel.enabled}
                        disabled={!canEdit || isBusy}
                        aria-label={`${channel.enabled ? 'Disable' : 'Enable'} ${channel.name}`}
                        aria-describedby={readOnlyDescription}
                        onChange={(e) => void handleToggleEnabled(channel, e.target.checked)}
                      />
                      <span>{channel.enabled ? 'Active' : 'Paused'}</span>
                    </label>

                    <div className="drift-channel-buttons">
                      <button
                        type="button"
                        className="button"
                        disabled={!canEdit || isTesting || isBusy}
                        aria-label={`${isTesting ? 'Sending test alert' : 'Send test alert'} to ${channel.name}`}
                        aria-describedby={readOnlyDescription}
                        onClick={() => void handleTestChannel(channel)}
                      >
                        {isTesting ? (
                          <RefreshCw size={14} aria-hidden className="spinning" />
                        ) : (
                          <Send size={14} aria-hidden />
                        )}
                        {isTesting ? 'Sending…' : 'Send test'}
                      </button>

                      <button
                        type="button"
                        className="button"
                        disabled={!canEdit || isBusy}
                        aria-label={`Edit ${channel.name}`}
                        aria-describedby={readOnlyDescription}
                        onClick={(e) => openForm(formFromChannel(channel), e.currentTarget)}
                      >
                        <Pencil size={14} aria-hidden />
                        Edit
                      </button>

                      {confirmingDelete ? (
                        <span className="monitor-confirm">
                          <span>Delete?</span>
                          <button
                            type="button"
                            className="button danger"
                            autoFocus
                            disabled={!canEdit || isBusy}
                            aria-label={`Confirm delete ${channel.name}`}
                            onClick={() => void handleDeleteChannel(channel)}
                          >
                            Confirm delete
                          </button>
                          <button
                            type="button"
                            className="button"
                            disabled={isBusy}
                            aria-label={`Cancel deleting ${channel.name}`}
                            onClick={() => {
                              cancelledDeleteId.current = channel.id;
                              setConfirmDeleteId(undefined);
                            }}
                          >
                            Cancel
                          </button>
                        </span>
                      ) : (
                        <button
                          ref={(button) => {
                            if (!button || cancelledDeleteId.current !== channel.id) return;
                            cancelledDeleteId.current = undefined;
                            button.focus();
                          }}
                          type="button"
                          className="button"
                          disabled={!canEdit || isBusy}
                          aria-label={`Delete ${channel.name}`}
                          aria-describedby={readOnlyDescription}
                          onClick={() => setConfirmDeleteId(channel.id)}
                        >
                          <Trash2 size={14} aria-hidden />
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="advisor-block">
        <div className="drift-subhead">
          <span className="advisor-label">Recent alert deliveries</span>
          <span className="quiet">
            {deliveries.length} {deliveries.length === 1 ? 'delivery' : 'deliveries'}
          </span>
        </div>

        {loading ? (
          <p className="quiet">Loading recent deliveries…</p>
        ) : deliveries.length === 0 ? (
          <p className="quiet">
            No drift alert deliveries recorded yet. Send a test alert or wait for a scheduled scan to trigger a drift
            rule.
          </p>
        ) : (
          <div className="monitor-audit-wrap">
            <table className="monitor-audit-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Channel</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Status</th>
                  <th scope="col">Events</th>
                  <th scope="col">Summary</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((delivery) => {
                  const statusMeta = DELIVERY_STATUS_META[delivery.status];
                  return (
                    <tr key={delivery.id}>
                      <td className="monitor-audit-time">
                        <time dateTime={delivery.timestamp} title={formatTimestamp(delivery.timestamp)}>
                          {formatTimestamp(delivery.timestamp)}
                        </time>
                      </td>
                      <td>
                        <div className="monitor-audit-actor">
                          <strong>{delivery.channelName}</strong>
                          <span className="tag">{channelTypeBadge(delivery.channelType)}</span>
                        </div>
                      </td>
                      <td>
                        <span className={`tag${delivery.test ? ' low' : ' needs'}`}>
                          {delivery.test ? 'Test' : 'Live'}
                        </span>
                      </td>
                      <td>
                        <div className="monitor-audit-actor">
                          <span className={`tag ${statusMeta.tone}`}>{statusMeta.label}</span>
                          {delivery.httpStatus !== undefined && (
                            <code className="quiet">HTTP {delivery.httpStatus}</code>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="drift-delivery-events">
                          <strong>{delivery.eventCount}</strong>
                          {delivery.rules.length > 0 && (
                            <span className="quiet">
                              {delivery.rules.map((r) => RULE_LABEL_BY_KEY[r] ?? r).join(', ')}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div>{delivery.summary}</div>
                        {delivery.error && <div className="error drift-delivery-error">{delivery.error}</div>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
