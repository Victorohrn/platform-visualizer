import { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { indexLinks, simulateFailure, trace } from '../shared/analysis.ts';
import type { Kind } from '../shared/model.ts';
import { api, usePlatform } from './api.ts';
import { ConnectorsPage } from './ConnectorsPage.tsx';
import { Filter } from './Filter.tsx';
import { Inspector, type Question } from './Inspector.tsx';
import { InfrastructureMap, type Highlight } from './Map.tsx';
import { Search } from './Search.tsx';
import { Welcome } from './Welcome.tsx';

type Route = { page: 'map'; selected?: string } | { page: 'connectors' };

function readRoute(): Route {
  const [page, id] = location.hash.slice(1).split('/', 2);
  return page === 'connectors' ? { page } : { page: 'map', selected: id ? decodeURIComponent(id) : undefined };
}

const mapHash = (id?: string) => `#map${id ? `/${encodeURIComponent(id)}` : ''}`;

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
  const down = useMemo(() => new Set(topology?.entities.filter((e) => e.status === 'down').map((e) => e.id)), [topology]);
  const selected = route.page === 'map' && route.selected ? byId.get(route.selected) : undefined;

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
    // Selecting something only changes what is shown while isolated, or when its kind is hidden.
  }, [topology, hiddenKinds, isolated, isolated ? related : undefined, selected && hiddenKinds.has(selected.kind) ? selected.id : undefined]);

  const select = useCallback((id: string | undefined) => {
    location.hash = mapHash(id);
    if (!id) setIsolated(false);
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !(event.target instanceof HTMLInputElement) && !document.querySelector('dialog[open], :popover-open')) select(undefined);
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  }, [select]);

  const failing = platform?.connectors.filter((c) => c.enabled && c.state === 'error').length ?? 0;
  const running = platform?.connectors.some((c) => c.state === 'running') ?? false;

  return (
    <div className="app">
      <header className="topbar">
        <a className="brand" href="#map">
          <img src="/icon.svg" alt="" width="22" height="22" />
          <span>Platform Visualizer</span>
        </a>
        <nav aria-label="Pages">
          <a href="#map" aria-current={route.page === 'map' ? 'page' : undefined}>Map</a>
          <a href="#connectors" aria-current={route.page === 'connectors' ? 'page' : undefined}>
            Connectors
            {failing > 0 && <span className="badge" title={`${failing} failing`}>{failing}<span className="visually-hidden"> failing</span></span>}
          </a>
        </nav>
        {route.page === 'map' && topology && topology.entities.length > 0 && (
          <div className="tools">
            <Search entities={topology.entities} onSelect={select} />
            <Filter entities={topology.entities} hidden={hiddenKinds} onChange={setHiddenKinds} />
            <button type="button" className="button" disabled={running} onClick={() => void api.syncAll()}>
              <RefreshCw size={15} aria-hidden className={running ? 'spinning' : undefined} />
              <span className="wide-only">{running ? 'Syncing' : 'Sync now'}</span>
            </button>
          </div>
        )}
      </header>
      {offline && <p className="offline" role="alert">Lost contact with the server. Showing the last known state and trying again.</p>}

      {!platform ? (
        <main className="loading">{offline ? '' : 'Loading'}</main>
      ) : route.page === 'connectors' ? (
        <ConnectorsPage connectors={platform.connectors} />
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
              isolated={isolated}
              onIsolate={setIsolated}
              onQuestion={setQuestion}
              onSelect={select}
            />
          )}
        </main>
      )}
    </div>
  );
}
