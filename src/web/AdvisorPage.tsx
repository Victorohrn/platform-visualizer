import { useEffect, useId, useMemo, useRef, useState, type SubmitEvent } from 'react';
import { RefreshCw, SlidersHorizontal, Sparkles, Trash2 } from 'lucide-react';
import { SEVERITIES, type Access, type Identity, type Severity } from '../shared/access.ts';
import {
  AI_PROVIDER_IDS,
  AI_PROVIDERS,
  detectPlatforms,
  EFFORT_LABELS,
  FRAMEWORK_IDS,
  FRAMEWORKS,
  PILLAR_IDS,
  PILLARS,
  type AdvisorConfigInfo,
  type AdvisorConfigInput,
  type AdvisorReport,
  type AiProviderId,
  type FrameworkId,
  type Pillar,
  type PlatformDetection,
  type Recommendation,
} from '../shared/advisor.ts';
import { KINDS, type ConnectorInfo, type Entity } from '../shared/model.ts';
import { api } from './api.ts';
import { IDENTITY_ICONS, KIND_ICONS } from './icons.tsx';
import { accessHash, mapHash, SeverityTag } from './parts.tsx';

const DEFAULT_CONFIG: AdvisorConfigInfo = {
  provider: 'openai',
  model: AI_PROVIDERS.openai.defaultModel,
  baseUrl: '',
  deployment: '',
  apiVersion: '',
  apiKeySet: false,
  configured: false,
};

const PILLAR_SHORT_LABELS: Record<Pillar, string> = {
  iam: 'IAM',
  security: 'Platform Security',
  scalability: 'Scalability',
};

const SEVERITY_LABELS: Record<Severity, string> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
};

function formatTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

function toggleInOrder<T extends string>(current: readonly T[], value: T, order: readonly T[]): T[] {
  const set = new Set(current);
  if (set.has(value)) set.delete(value);
  else set.add(value);
  return order.filter((item) => set.has(item));
}

interface Props {
  entities: Map<string, Entity>;
  access: Access;
  connectors: ConnectorInfo[];
  demoMode?: boolean;
}

export function AdvisorPage({ entities, access, connectors, demoMode = false }: Props) {
  const [config, setConfig] = useState<AdvisorConfigInfo>();
  const [report, setReport] = useState<AdvisorReport | null>(null);
  const [detection, setDetection] = useState<PlatformDetection>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const [analyzing, setAnalyzing] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [configuring, setConfiguring] = useState(false);

  const [customFrameworks, setCustomFrameworks] = useState<FrameworkId[]>();
  const [pillars, setPillars] = useState<Pillar[]>([...PILLAR_IDS]);
  const [focus, setFocus] = useState('');

  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [pillarFilter, setPillarFilter] = useState<Pillar | 'all'>('all');
  const [frameworkFilter, setFrameworkFilter] = useState<FrameworkId | 'all'>('all');

  const focusId = useId();
  const severityFilterId = useId();
  const pillarFilterId = useId();
  const frameworkFilterId = useId();

  useEffect(() => {
    let active = true;
    Promise.all([api.advisor.getConfig(), api.advisor.getReport()])
      .then(([nextConfig, reportData]) => {
        if (!active) return;
        setConfig(nextConfig);
        setReport(reportData.report);
        setDetection(reportData.detection);
        setError(undefined);
      })
      .catch((e: Error) => {
        if (!active) return;
        setError(e.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const fallbackDetection = useMemo(
    () => detectPlatforms(connectors, { entities: [...entities.values()], links: [] }),
    [connectors, entities],
  );
  const activeDetection = detection ?? fallbackDetection;
  const recommendedSet = useMemo(() => new Set(activeDetection.recommendedFrameworks), [activeDetection]);
  const selectedFrameworks = customFrameworks ?? activeDetection.recommendedFrameworks;

  const identityById = useMemo(() => new Map(access.identities.map((identity) => [identity.id, identity])), [access.identities]);
  const scopeNameById = useMemo(() => new Map(access.scopes.map((scope) => [scope.id, scope.name])), [access.scopes]);

  const canAnalyze = !demoMode && Boolean(config?.configured) && !analyzing && !loading && selectedFrameworks.length > 0 && pillars.length > 0;

  const resetFilters = () => {
    setSeverityFilter('all');
    setPillarFilter('all');
    setFrameworkFilter('all');
  };

  const runAnalysis = async () => {
    if (!canAnalyze) return;
    setAnalyzing(true);
    setError(undefined);
    try {
      const trimmedFocus = focus.trim();
      const nextReport = await api.advisor.analyze({
        frameworks: selectedFrameworks,
        pillars,
        ...(trimmedFocus ? { focus: trimmedFocus } : {}),
      });
      setReport(nextReport);
      resetFilters();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAnalyzing(false);
    }
  };

  const clearReport = async () => {
    setClearing(true);
    setError(undefined);
    try {
      await api.advisor.clearReport();
      setReport(null);
      resetFilters();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setClearing(false);
    }
  };

  const reportFrameworks = useMemo(() => {
    if (!report) return [];
    const present = new Set(report.recommendations.map((rec) => rec.framework));
    return FRAMEWORK_IDS.filter((id) => present.has(id));
  }, [report]);

  const activeFrameworkFilter =
    frameworkFilter !== 'all' && reportFrameworks.includes(frameworkFilter) ? frameworkFilter : 'all';

  const filteredRecommendations = useMemo(() => {
    if (!report) return [];
    return report.recommendations
      .filter(
        (rec) =>
          (severityFilter === 'all' || rec.severity === severityFilter) &&
          (pillarFilter === 'all' || rec.pillar === pillarFilter) &&
          (activeFrameworkFilter === 'all' || rec.framework === activeFrameworkFilter),
      )
      .toSorted((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  }, [report, severityFilter, pillarFilter, activeFrameworkFilter]);

  const hasActiveFilters = severityFilter !== 'all' || pillarFilter !== 'all' || activeFrameworkFilter !== 'all';

  return (
    <main className="page advisor">
      <div className="advisor-head">
        <div>
          <h1>AI Advisor</h1>
          <p>
            Architecture, IAM, security, and scalability recommendations grounded in cloud adoption frameworks, Zero
            Trust, and ISO 27001/27017.
          </p>
        </div>
        <div className="advisor-actions">
          {(config?.configured || report) && (
            <button
              type="button"
              className="button"
              disabled={loading || demoMode}
              title={demoMode ? 'Disabled in read-only demo mode' : undefined}
              onClick={() => setConfiguring(true)}
            >
              <SlidersHorizontal size={15} aria-hidden />
              Configure AI
            </button>
          )}
          <button
            type="button"
            className="button primary"
            disabled={!canAnalyze}
            title={demoMode ? 'Disabled in read-only demo mode' : undefined}
            onClick={() => void runAnalysis()}
          >
            {analyzing ? (
              <RefreshCw size={15} aria-hidden className="spinning" />
            ) : (
              <Sparkles size={15} aria-hidden />
            )}
            {analyzing ? 'Analyzing' : 'Analyze platform'}
          </button>
        </div>
      </div>

      <div className="advisor-status">
        <span className="advisor-status-item">
          <span className={`advisor-dot${config?.configured ? ' ready' : ''}`} aria-hidden />
          {loading ? (
            'Checking AI configuration…'
          ) : demoMode ? (
            'Read-only demo mode — showing preloaded sample recommendations (external AI calls disabled).'
          ) : config?.configured ? (
            <>
              <strong>{AI_PROVIDERS[config.provider].label}</strong>
              <code>{config.model}</code>
            </>
          ) : (
            'AI provider not configured.'
          )}
        </span>
        <span className="advisor-status-item">
          {activeDetection.platforms.length > 0 ? (
            <>
              <strong>Detected:</strong> {activeDetection.platforms.join(', ')}
            </>
          ) : (
            'No cloud connectors active yet — using Zero Trust & ISO 27001'
          )}
        </span>
      </div>

      <div className="advisor-controls">
        <fieldset>
          <legend>Frameworks</legend>
          <div className="advisor-chips">
            {FRAMEWORK_IDS.map((id) => {
              const framework = FRAMEWORKS[id];
              const checked = selectedFrameworks.includes(id);
              const recommended = recommendedSet.has(id);
              return (
                <label key={id} className="advisor-chip" title={framework.description}>
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={analyzing}
                    onChange={() => setCustomFrameworks(toggleInOrder(selectedFrameworks, id, FRAMEWORK_IDS))}
                  />
                  <span>{framework.shortLabel}</span>
                  {recommended && <span className="tag">Recommended</span>}
                </label>
              );
            })}
          </div>
        </fieldset>

        <fieldset>
          <legend>Focus pillars</legend>
          <div className="advisor-pillars">
            {PILLAR_IDS.map((id) => {
              const pillar = PILLARS[id];
              return (
                <label key={id} className="check" title={pillar.description}>
                  <input
                    type="checkbox"
                    checked={pillars.includes(id)}
                    disabled={analyzing}
                    onChange={() => setPillars((current) => toggleInOrder(current, id, PILLAR_IDS))}
                  />
                  <span>{pillar.label}</span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <div className="field">
          <label htmlFor={focusId}>
            Focus<span className="optional">optional</span>
          </label>
          <input
            id={focusId}
            type="text"
            maxLength={1000}
            disabled={analyzing}
            placeholder="Optional focus, e.g. production landing zone segmentation or privileged Entra ID roles"
            value={focus}
            onChange={(e) => setFocus(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && canAnalyze) {
                e.preventDefault();
                void runAnalysis();
              }
            }}
          />
        </div>

        {(selectedFrameworks.length === 0 || pillars.length === 0) && (
          <p className="quiet">Select at least one framework and one focus pillar to run an analysis.</p>
        )}
      </div>

      {error && (
        <p className="error advisor-error" role="alert">
          {error}
        </p>
      )}

      {analyzing && config && (
        <p className="advisor-running" role="status">
          <RefreshCw size={15} aria-hidden className="spinning" />
          <span>
            Analyzing topology, single points of failure, and IAM posture with {AI_PROVIDERS[config.provider].label} (
            <code>{config.model}</code>)…
          </span>
        </p>
      )}

      {report ? (
        <>
          <section className="advisor-summary" aria-label="Executive summary">
            <div className="advisor-summary-head">
              <div>
                <h2>Executive summary</h2>
                <p className="quiet">
                  Generated <time dateTime={report.generatedAt}>{formatTimestamp(report.generatedAt)}</time> ·{' '}
                  {AI_PROVIDERS[report.provider].label} <code>{report.model}</code>
                  {report.focus && <> · Focus: {report.focus}</>}
                </p>
              </div>
              <button
                type="button"
                className="button"
                disabled={clearing || analyzing || demoMode}
                title={demoMode ? 'Disabled in read-only demo mode' : undefined}
                onClick={() => void clearReport()}
              >
                <Trash2 size={14} aria-hidden />
                Clear
              </button>
            </div>
            <div className="advisor-summary-body">
              {report.executiveSummary
                .split(/\n+/)
                .filter((line) => line.trim().length > 0)
                .map((paragraph, index) => (
                  <p key={index}>{paragraph}</p>
                ))}
            </div>
            <dl className="advisor-stats">
              <div className="advisor-stat">
                <dt>Entities</dt>
                <dd>{report.contextStats.entities}</dd>
              </div>
              <div className="advisor-stat">
                <dt>Links</dt>
                <dd>{report.contextStats.links}</dd>
              </div>
              <div className="advisor-stat">
                <dt>IAM findings</dt>
                <dd>{report.contextStats.accessFindings}</dd>
              </div>
              <div className="advisor-stat">
                <dt>
                  <abbr title="Single points of failure">SPOFs</abbr>
                </dt>
                <dd>{report.contextStats.singlePointsOfFailure}</dd>
              </div>
            </dl>
          </section>

          <div className="advisor-filters" role="region" aria-label="Filter recommendations">
            <div className="advisor-filter-group">
              <label htmlFor={severityFilterId}>Severity</label>
              <select
                id={severityFilterId}
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
              >
                <option value="all">All</option>
                {SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {SEVERITY_LABELS[severity]}
                  </option>
                ))}
              </select>
            </div>

            <div className="advisor-filter-group">
              <label htmlFor={pillarFilterId}>Pillar</label>
              <select
                id={pillarFilterId}
                value={pillarFilter}
                onChange={(e) => setPillarFilter(e.target.value as Pillar | 'all')}
              >
                <option value="all">All</option>
                {PILLAR_IDS.map((pillar) => (
                  <option key={pillar} value={pillar}>
                    {PILLAR_SHORT_LABELS[pillar]}
                  </option>
                ))}
              </select>
            </div>

            {reportFrameworks.length > 0 && (
              <div className="advisor-filter-group">
                <label htmlFor={frameworkFilterId}>Framework</label>
                <select
                  id={frameworkFilterId}
                  value={activeFrameworkFilter}
                  onChange={(e) => setFrameworkFilter(e.target.value as FrameworkId | 'all')}
                >
                  <option value="all">All</option>
                  {reportFrameworks.map((framework) => (
                    <option key={framework} value={framework}>
                      {FRAMEWORKS[framework].shortLabel}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <span className="quiet advisor-filter-count" role="status">
              {filteredRecommendations.length} of {report.recommendations.length}{' '}
              {report.recommendations.length === 1 ? 'recommendation' : 'recommendations'}
              {hasActiveFilters && (
                <>
                  {' · '}
                  <button type="button" className="text-button" onClick={resetFilters}>
                    Reset
                  </button>
                </>
              )}
            </span>
          </div>

          {filteredRecommendations.length > 0 ? (
            <ul className="advisor-cards" aria-label="Recommendations">
              {filteredRecommendations.map((rec, index) => (
                <RecommendationCard
                  key={`${rec.id}-${index}`}
                  recommendation={rec}
                  entities={entities}
                  identities={identityById}
                  scopeNames={scopeNameById}
                />
              ))}
            </ul>
          ) : (
            <div className="advisor-empty">
              <p>
                {report.recommendations.length === 0
                  ? 'No recommendations were returned for this analysis.'
                  : 'No recommendations match the current filters.'}
              </p>
            </div>
          )}
        </>
      ) : (
        !analyzing &&
        !loading && (
          <div className="advisor-empty">
            <h2>{config?.configured ? 'Ready to analyze your platform' : 'Connect an AI provider to begin'}</h2>
            <p>
              {config?.configured
                ? 'Run an analysis to review topology resilience, single points of failure, exposure, and IAM permissions against your selected frameworks. Recommendations link directly to resources on the Map and identities on Access.'
                : 'Configure an OpenAI, Anthropic, Azure OpenAI, Gemini, or local OpenAI-compatible model to generate architecture and security recommendations for your platform.'}
            </p>
            {!config?.configured && (
              <p>
                <button type="button" className="button primary" onClick={() => setConfiguring(true)}>
                  Configure AI
                </button>
              </p>
            )}
          </div>
        )
      )}

      {configuring && (
        <AdvisorConfigDialog
          config={config ?? DEFAULT_CONFIG}
          onClose={() => setConfiguring(false)}
          onSaved={(saved) => {
            setConfig(saved);
            setConfiguring(false);
          }}
        />
      )}
    </main>
  );
}

interface RecommendationCardProps {
  recommendation: Recommendation;
  entities: Map<string, Entity>;
  identities: Map<string, Identity>;
  scopeNames: Map<string, string>;
}

function RecommendationCard({ recommendation: rec, entities, identities, scopeNames }: RecommendationCardProps) {
  const affectedEntities = [...new Set(rec.affectedEntities.filter((id) => id.trim().length > 0))];
  const affectedIdentities = [...new Set(rec.affectedIdentities.filter((id) => id.trim().length > 0))];

  return (
    <li className="advisor-card">
      <div className="advisor-card-head">
        <div className="advisor-card-title">
          <SeverityTag severity={rec.severity} />
          <h3>{rec.title}</h3>
        </div>
        <div className="advisor-tags">
          <span className="tag">{PILLARS[rec.pillar].label}</span>
          <span className="tag">{FRAMEWORKS[rec.framework].shortLabel}</span>
          {rec.controlRef && <code className="advisor-control">{rec.controlRef}</code>}
          <span className="tag">Effort: {EFFORT_LABELS[rec.effort]}</span>
        </div>
      </div>

      <p>{rec.summary}</p>

      <div className="advisor-block">
        <span className="advisor-label">Rationale</span>
        <p className="advisor-rationale">{rec.rationale}</p>
      </div>

      <div className="advisor-block">
        <span className="advisor-label">Action steps</span>
        <ol className="advisor-steps">
          {rec.steps.map((step, index) => (
            <li key={index}>{step}</li>
          ))}
        </ol>
      </div>

      {affectedEntities.length > 0 && (
        <div className="advisor-block">
          <span className="advisor-label">Affected resources</span>
          <div className="advisor-refs">
            {affectedEntities.map((id) => {
              const entity = entities.get(id);
              const Icon = entity ? KIND_ICONS[entity.kind] : undefined;
              const label = entity?.name ?? scopeNames.get(id) ?? id;
              const title = entity
                ? `${KINDS[entity.kind].label}${entity.group ? ` in ${entity.group}` : ''}`
                : id;
              return (
                <a key={id} href={mapHash(id)} className="advisor-ref" title={title}>
                  {Icon && <Icon size={14} strokeWidth={1.75} aria-hidden />}
                  <span>{label}</span>
                </a>
              );
            })}
          </div>
        </div>
      )}

      {affectedIdentities.length > 0 && (
        <div className="advisor-block">
          <span className="advisor-label">Affected identities</span>
          <div className="advisor-refs">
            {affectedIdentities.map((id) => {
              const identity = identities.get(id);
              const Icon = identity ? IDENTITY_ICONS[identity.kind] : undefined;
              const label = identity?.name ?? id;
              const title = identity?.email ? `${identity.name} (${identity.email})` : label;
              return (
                <a key={id} href={accessHash('identity', id)} className="advisor-ref" title={title}>
                  {Icon && <Icon size={14} strokeWidth={1.75} aria-hidden />}
                  <span>{label}</span>
                </a>
              );
            })}
          </div>
        </div>
      )}
    </li>
  );
}

interface AdvisorConfigDialogProps {
  config: AdvisorConfigInfo;
  onClose(): void;
  onSaved(config: AdvisorConfigInfo): void;
}

function AdvisorConfigDialog({ config, onClose, onSaved }: AdvisorConfigDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [provider, setProvider] = useState<AiProviderId>(config.provider);
  const [model, setModel] = useState(config.model || AI_PROVIDERS[config.provider].defaultModel);
  const [baseUrl, setBaseUrl] = useState(config.baseUrl);
  const [deployment, setDeployment] = useState(config.deployment);
  const [apiVersion, setApiVersion] = useState(config.apiVersion);
  const [apiKey, setApiKey] = useState<string | undefined>(undefined);
  const [error, setError] = useState<string>();
  const [saving, setSaving] = useState(false);

  const providerId = useId();
  const modelId = useId();
  const baseUrlId = useId();
  const deploymentId = useId();
  const apiVersionId = useId();
  const apiKeyId = useId();

  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  const meta = AI_PROVIDERS[provider];
  const baseUrlRequired = meta.needsBaseUrl && !meta.defaultBaseUrl;
  const saved = config.apiKeySet && provider === config.provider;
  const kept = saved && apiKey === undefined;
  const apiKeyContent = typeof apiKey === 'string' ? apiKey : '';

  const onProviderChange = (nextProvider: AiProviderId) => {
    const prevMeta = AI_PROVIDERS[provider];
    const nextMeta = AI_PROVIDERS[nextProvider];
    if (!model.trim() || model.trim() === prevMeta.defaultModel) {
      setModel(nextMeta.defaultModel);
    }
    setProvider(nextProvider);
    setError(undefined);
  };

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(undefined);
    try {
      const input: AdvisorConfigInput = {
        provider,
        model: model.trim(),
        baseUrl: baseUrl.trim(),
        deployment: meta.needsDeployment ? deployment.trim() : '',
        apiVersion: meta.needsDeployment ? apiVersion.trim() : '',
        ...(apiKey === undefined ? {} : { apiKey: apiKey.trim() }),
      };
      const updated = await api.advisor.saveConfig(input);
      onSaved(updated);
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="advisor-config-title">
      <form onSubmit={submit}>
        <h1 id="advisor-config-title">Configure AI Advisor</h1>

        <div className="field">
          <label htmlFor={providerId}>Provider</label>
          <select
            id={providerId}
            value={provider}
            onChange={(e) => onProviderChange(e.target.value as AiProviderId)}
          >
            {AI_PROVIDER_IDS.map((id) => (
              <option key={id} value={id}>
                {AI_PROVIDERS[id].label}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor={modelId}>Model</label>
          <input
            id={modelId}
            type="text"
            required
            maxLength={200}
            spellCheck={false}
            placeholder={meta.defaultModel}
            value={model}
            onChange={(e) => setModel(e.target.value)}
          />
        </div>

        <div className="field">
          <label htmlFor={baseUrlId}>
            Base URL{!baseUrlRequired && <span className="optional">optional</span>}
          </label>
          <input
            id={baseUrlId}
            type="url"
            required={baseUrlRequired}
            maxLength={500}
            spellCheck={false}
            placeholder={meta.defaultBaseUrl || 'https://your-resource.openai.azure.com'}
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
          />
          {meta.defaultBaseUrl && !baseUrlRequired && (
            <small>Leave empty to use {meta.defaultBaseUrl}.</small>
          )}
          {provider === 'openai_compatible' && (
            <small>
              A review needs a longer context than Ollama's usual 4,096 tokens. Start it with{' '}
              <code>OLLAMA_CONTEXT_LENGTH=32768</code>.
            </small>
          )}
        </div>

        {meta.needsDeployment && (
          <>
            <div className="field">
              <label htmlFor={deploymentId}>Deployment</label>
              <input
                id={deploymentId}
                type="text"
                required
                maxLength={200}
                spellCheck={false}
                placeholder="gpt-6.2-sol"
                value={deployment}
                onChange={(e) => setDeployment(e.target.value)}
              />
            </div>

            <div className="field">
              <label htmlFor={apiVersionId}>
                API version<span className="optional">optional</span>
              </label>
              <input
                id={apiVersionId}
                type="text"
                maxLength={64}
                spellCheck={false}
                placeholder="2024-10-21"
                value={apiVersion}
                onChange={(e) => setApiVersion(e.target.value)}
              />
            </div>
          </>
        )}

        <div className="field">
          <label htmlFor={apiKeyId}>
            API key{!meta.needsApiKey && <span className="optional">optional</span>}
          </label>
          <input
            id={apiKeyId}
            type="password"
            autoComplete="off"
            spellCheck={false}
            maxLength={1000}
            value={apiKeyContent}
            placeholder={kept ? 'Saved' : meta.needsApiKey ? `env:${meta.envKey}` : 'Optional'}
            onChange={(e) => setApiKey(e.target.value || !saved ? e.target.value : undefined)}
          />
          {kept && (
            <button type="button" className="text-button" onClick={() => setApiKey('')}>
              Remove the saved value
            </button>
          )}
          {saved && apiKey === '' && (
            <small>
              The saved value is removed when you save.{' '}
              <button type="button" className="text-button" onClick={() => setApiKey(undefined)}>
                Keep it
              </button>
            </small>
          )}
          <small>
            Write env:NAME to read from an environment variable, or set {meta.envKey}.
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
          <button type="submit" className="button primary" disabled={saving}>
            Save
          </button>
        </div>
      </form>
    </dialog>
  );
}
