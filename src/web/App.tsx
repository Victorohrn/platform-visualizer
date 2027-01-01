import { useCallback, useEffect, useMemo, useState } from 'react';
import { Monitor, Moon, RefreshCw, ShieldCheck, Sun } from 'lucide-react';
import { indexLinks, simulateFailure, trace } from '../shared/analysis.ts';
import type { LicenseStatus, LicenseTier } from '../shared/license.ts';
import type { Kind } from '../shared/model.ts';
import { isActiveIncidentStatus } from '../shared/monitoring.ts';
import { indexAccess } from './access-index.ts';
import { AccessPage } from './AccessPage.tsx';
import { AdvisorPage } from './AdvisorPage.tsx';
import { api, usePlatform } from './api.ts';
import { ConnectorsPage } from './ConnectorsPage.tsx';
import { Filter } from './Filter.tsx';
import { Inspector, type Question } from './Inspector.tsx';
import { InfrastructureMap, type Highlight } from './Map.tsx';
import { MonitoringPage } from './MonitoringPage.tsx';
import { accessHash, advisorHash, mapHash, monitorHash, type AccessView } from './parts.tsx';
import { Search } from './Search.tsx';
import { useTheme } from './theme.ts';
import { Welcome } from './Welcome.tsx';

const themes = [
  { option: 'system', label: 'System theme', Icon: Monitor },
  { option: 'light', label: 'Light mode', Icon: Sun },
  { option: 'dark', label: 'Dark mode', Icon: Moon },
] as const;

function ThemeSwitcher() {
  const [theme, setTheme] = useTheme();
  return (
    <div data-theme-switcher role="radiogroup" aria-label="Theme">
      {themes.map(({ option, label, Icon }, index) => (
        <button
          key={option}
          type="button"
          data-theme-option={option}
          role="radio"
          aria-checked={theme === option}
          aria-label={label}
          title={label}
          tabIndex={theme === option ? 0 : -1}
          onClick={() => setTheme(option)}
          onKeyDown={(event) => {
            let next: number;
            switch (event.key) {
              case 'ArrowLeft': case 'ArrowUp': next = (index + themes.length - 1) % themes.length; break;
              case 'ArrowRight': case 'ArrowDown': next = (index + 1) % themes.length; break;
              case 'Home': next = 0; break;
              case 'End': next = themes.length - 1; break;
              default: return;
            }
            event.preventDefault();
            setTheme(themes[next]!.option);
            event.currentTarget.parentElement?.querySelectorAll('button')[next]?.focus();
          }}
        >
          <Icon size={16} aria-hidden />
        </button>
      ))}
    </div>
  );
}

const TIER_LABELS: Record<LicenseTier, string> = {
  community: 'Community',
  team: 'Team',
  enterprise: 'Enterprise',
  msp: 'MSP',
};

function EditionBadge({ license }: { license: LicenseStatus }) {
  const label = license.edition === 'enterprise' ? TIER_LABELS[license.tier] : 'Community';
  const tone =
    license.state === 'grace'
      ? 'at-risk'
      : license.state === 'expired' || license.state === 'invalid'
        ? 'down'
        : license.edition === 'enterprise'
          ? 'up'
          : '';
  const suffix =
    license.state === 'grace'
      ? ' · Grace'
      : license.state === 'expired'
        ? ' · Expired'
        : license.state === 'invalid'
          ? ' · Invalid'
          : '';
  const titleParts = [
    `${label} edition (${license.state})`,
    license.org ? `Org: ${license.org}` : undefined,
    license.expiresAt ? `Expires: ${license.expiresAt}` : undefined,
    license.reason,
  ].filter(Boolean);

  return (
    <a
      className={`edition-pill${tone ? ` ${tone}` : ''}`}
      href="#monitor/settings"
      title={titleParts.join(' — ')}
      aria-label={`Edition: ${label}${suffix}. View license status`}
    >
      {license.edition === 'enterprise' && <ShieldCheck size={13} aria-hidden />}
      <span>{label}{suffix}</span>
    </a>
  );
}

type Route =
  | { page: 'map'; id?: string }
  | { page: 'access'; view: AccessView; id?: string }
  | { page: 'monitor'; id?: string; tab?: 'settings' }
  | { page: 'advisor' }
  | { page: 'connectors' };

function readRoute(): Route {
  const [page, ...rest] = location.hash.slice(1).split('/').map(decodeURIComponent);
  if (page === 'connectors') return { page };
  if (page === 'advisor') return { page };
  if (page === 'monitor') {
    if (rest[0] === 'settings') return { page, tab: 'settings' };
    return { page, id: rest[0] };
  }
  if (page === 'access') return { page, view: rest[0] === 'resource' ? 'resource' : 'identity', id: rest[1] };
  return { page: 'map', id: rest[0] };
}

function useRoute(): Route {
  const [route, setRoute] = useState(readRoute);
  useEffect(() => {
    const update = () => setRoute(readRoute());
    addEventListener('hashchange', update);
    return () => removeEventListener('hashchange', update);
  }, []);
  return route;
}

function useHiddenKinds(): [Set<Kind>, (hidden: Set<Kind>) => void] {
  const [hidden, setHidden] = useState<Set<Kind>>(() => {
    try {
      return new Set(JSON.parse(localStorage.getItem('hiddenKinds') ?? '[]') as Kind[]);
    } catch {
      return new Set();
    }
  });
  return [hidden, (next) => {
    setHidden(next);
    localStorage.setItem('hiddenKinds', JSON.stringify([...next]));
  }];
}

export function App() {
  const { platform, offline } = usePlatform();
  const route = useRoute();
  const [question, setQuestion] = useState<Question>('links');
  const [isolated, setIsolated] = useState(false);
  const [hiddenKinds, setHiddenKinds] = useHiddenKinds();
  const topology = platform?.topology;

  const index = useMemo(() => indexLinks(topology?.links ?? []), [topology]);
  const byId = useMemo(() => new Map(topology?.entities.map((e) => [e.id, e])), [topology]);
  const access = platform?.access;
  const accessIndex = useMemo(() => access && indexAccess(access, byId), [access, byId]);
  const down = useMemo(() => new Set(topology?.entities.filter((e) => e.status === 'down').map((e) => e.id)), [topology]);
  const selected = route.page === 'map' && route.id ? byId.get(route.id) : undefined;

  const highlight = useMemo((): Highlight | undefined => {
    if (!selected) return undefined;
    if (question === 'failure') return { question, selected: selected.id, impact: simulateFailure(index, selected.id, down) };
    return { question, selected: selected.id, needs: trace(index, selected.id, 'dependencies'), neededBy: trace(index, selected.id, 'dependents') };
  }, [selected, question, index, down]);

  const related = useMemo(() => {
    if (!highlight) return undefined;
    const ids = highlight.question === 'failure' ? [...highlight.impact.keys()] : [...highlight.needs.keys(), ...highlight.neededBy.keys()];
    return new Set([highlight.selected, ...ids]);
  }, [highlight]);

  const shown = useMemo(() => {
    const entities = (topology?.entities ?? []).filter((e) => (isolated && related ? related.has(e.id) : e.id === selected?.id || !hiddenKinds.has(e.kind)));
    const ids = new Set(entities.map((e) => e.id));
    return { entities, links: (topology?.links ?? []).filter((l) => ids.has(l.from) && ids.has(l.to)) };
  }, [topology, hiddenKinds, isolated, isolated ? related : undefined, selected && hiddenKinds.has(selected.kind) ? selected.id : undefined]);

  const select = useCallback((id: string | undefined) => {
    location.hash = mapHash(id);
    if (!id) setIsolated(false);
  }, []);
  const close = useCallback(() => {
    if (route.page === 'map') select(undefined);
    else if (route.page === 'access' && route.id) location.hash = accessHash(route.view);
    else if (route.page === 'monitor' && route.id) location.hash = monitorHash();
  }, [route, select]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !(event.target instanceof HTMLInputElement) && !document.querySelector('dialog[open], :popover-open')) close();
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  }, [close]);

  const failing = platform?.connectors.filter((c) => c.enabled && c.state === 'error').length ?? 0;
  const activeIncidents = platform?.incidents.filter((i) => isActiveIncidentStatus(i.status)).length ?? 0;
  const selectedIncident = selected
    ? platform?.incidents.find(
        (i) =>
          isActiveIncidentStatus(i.status) &&
          (i.entityId === selected.id || i.correlatedEntityIds.includes(selected.id)),
      )
    : undefined;
  const running = platform?.connectors.some((c) => c.state === 'running') ?? false;
  const demoMode = platform?.demoMode ?? false;

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#map" aria-label="Platform Visualizer">
          <img src="/icon.svg" alt="" width="22" height="22" />
          <span>Platform Visualizer</span>
        </a>
        <nav aria-label="Pages">
          <a href="#map" aria-current={route.page === 'map' ? 'page' : undefined}>Map</a>
          <a href="#access" aria-current={route.page === 'access' ? 'page' : undefined}>Access</a>
          <a href={monitorHash()} aria-current={route.page === 'monitor' ? 'page' : undefined}>
            Monitor
            {activeIncidents > 0 && (
              <span className="badge" title={`${activeIncidents} active`}>
                {activeIncidents}
                <span className="visually-hidden"> active incidents</span>
              </span>
            )}
          </a>
          <a href={advisorHash()} aria-current={route.page === 'advisor' ? 'page' : undefined}>Advisor</a>
          <a href="#connectors" aria-current={route.page === 'connectors' ? 'page' : undefined}>
            Connectors
            {failing > 0 && <span className="badge" title={`${failing} failing`}>{failing}<span className="visually-hidden"> failing</span></span>}
          </a>
        </nav>
        {route.page === 'map' && topology && topology.entities.length > 0 && (
          <div className="tools">
            <Search entities={topology.entities} onSelect={select} />
            <Filter entities={topology.entities} hidden={hiddenKinds} onChange={setHiddenKinds} />
            <button
              type="button"
              className="button"
              disabled={running || demoMode}
              title={demoMode ? 'Disabled in read-only demo mode' : undefined}
              onClick={() => void api.syncAll()}
            >
              <RefreshCw size={15} aria-hidden className={running ? 'spinning' : undefined} />
              <span className="wide-only">{running ? 'Syncing' : 'Sync now'}</span>
            </button>
          </div>
        )}
        <div className="topbar-end">
          {platform?.license && <EditionBadge license={platform.license} />}
          <ThemeSwitcher />
        </div>
      </header>
      {offline && <p className="offline" role="alert">Lost contact with the server. Showing the last known state and trying again.</p>}
      {demoMode && (
        <div className="demo-banner" role="region" aria-label="Interactive Read-Only Demo">
          <span className="tag needs">Interactive Read-Only Demo</span>
          <span className="demo-banner-tips">
            Click any node on the <a href="#map">Map</a> to try <strong>Dependencies</strong> and{' '}
            <strong>If this fails</strong>, check <a href="#access">Access</a> for <strong>Who Has Access</strong>, or
            inspect <a href={monitorHash()}>Monitor</a> for sample incidents &amp; RCA. Changes are disabled.
          </span>
        </div>
      )}
      {platform?.license &&
        (platform.license.state === 'grace' ||
          platform.license.state === 'expired' ||
          platform.license.state === 'invalid') && (
          <div
            className={`license-banner ${platform.license.state === 'grace' ? 'grace' : 'expired'}`}
            role="status"
          >
            <span>
              <strong>
                {platform.license.state === 'grace'
                  ? 'License grace period'
                  : platform.license.state === 'expired'
                    ? 'License expired'
                    : 'Invalid license key'}
                :
              </strong>{' '}
              {platform.license.reason ??
                'Commercial features are unavailable. Core topology and monitoring remain accessible.'}
            </span>
            <a href="#monitor/settings">License status</a>
          </div>
        )}

      {!platform ? (
        <main className="loading">{offline ? '' : 'Loading'}</main>
      ) : route.page === 'connectors' ? (
        <ConnectorsPage connectors={platform.connectors} demoMode={demoMode} />
      ) : route.page === 'monitor' ? (
        <MonitoringPage
          incidents={platform.incidents}
          entities={byId}
          connectors={platform.connectors}
          selectedId={route.id}
          initialTab={route.tab}
          license={platform.license}
          demoMode={demoMode}
        />
      ) : route.page === 'advisor' ? (
        <AdvisorPage entities={byId} access={platform.access} connectors={platform.connectors} demoMode={demoMode} />
      ) : route.page === 'access' ? (
        <AccessPage access={platform.access} index={accessIndex!} entities={byId} connectors={platform.connectors} view={route.view} id={route.id} />
      ) : platform.topology.entities.length === 0 ? (
        <Welcome connectors={platform.connectors} />
      ) : (
        <main className="workspace">
          <InfrastructureMap entities={shown.entities} links={shown.links} highlight={highlight} onSelect={select} />
          {selected && highlight && (
            <Inspector
              key={selected.id}
              entity={selected}
              entities={byId}
              index={index}
              highlight={highlight}
              connectors={platform.connectors}
              hasAccess={accessIndex!.resource.has(selected.id)}
              activeIncident={selectedIncident}
              isolated={isolated}
              demoMode={demoMode}
              onIsolate={setIsolated}
              onQuestion={setQuestion}
              onClose={close}
            />
          )}
        </main>
      )}
    </div>
  );
}
