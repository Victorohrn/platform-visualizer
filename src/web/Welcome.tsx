import type { ConnectorInfo } from '../shared/model.ts';
import { Suggestions } from './Suggestions.tsx';

export function Welcome({ connectors }: { connectors: ConnectorInfo[] }) {
  const running = connectors.some((c) => c.state === 'running');
  const failed = connectors.filter((c) => c.state === 'error');
  return (
    <main className="page welcome">
      {running ? (
        <>
          <h1>Reading your infrastructure</h1>
          <p>The map appears as soon as the first connector is done.</p>
        </>
      ) : failed.length > 0 ? (
        <>
          <h1>No connector has worked yet</h1>
          <ul className="problems">{failed.map((c) => <li key={c.id}><strong>{c.name}</strong> {c.lastError}</li>)}</ul>
          <p><a className="button primary" href="#connectors">Fix the connectors</a></p>
        </>
      ) : (
        <>
          <h1>See what depends on what</h1>
          <p>Connect the places your infrastructure lives in. Platform Visualizer reads them, matches up what they have in common and draws one map of applications, servers and networks.</p>
        </>
      )}
      {!running && <Suggestions connectors={connectors} />}
      {!running && failed.length === 0 && <p><a href="#connectors">See all connectors</a></p>}
    </main>
  );
}
