import { useEffect, useState } from 'react';
import type { ConnectorInfo, ConnectorSuggestion } from '../shared/model.ts';
import { api } from './api.ts';

export function Suggestions({ connectors }: { connectors: ConnectorInfo[] }) {
  const [suggestions, setSuggestions] = useState<ConnectorSuggestion[]>([]);
  const [error, setError] = useState<string>();
  const ids = connectors.map((c) => c.id).join();
  useEffect(() => {
    let current = true;
    api.suggestions().then((found) => current && setSuggestions(found), () => {});
    return () => {
      current = false;
    };
  }, [ids]);

  const offered = suggestions.filter((s) => s.type !== 'inventory' || connectors.length === 0);
  if (offered.length === 0) return null;
  const connect = ({ type, name, config }: ConnectorSuggestion) => {
    setError(undefined);
    api.create({ type, name, config, intervalMinutes: 15 }).catch((e: Error) => setError(e.message));
  };
  return (
    <section className="suggestions">
      <h2>Ready to connect</h2>
      <ul>
        {offered.map((s) => (
          <li key={`${s.type} ${s.name}`}>
            <span><strong>{s.name}</strong><small>{s.reason}</small></span>
            <button type="button" className="button" onClick={() => connect(s)} aria-label={`Connect ${s.name}`}>Connect</button>
          </li>
        ))}
      </ul>
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}
