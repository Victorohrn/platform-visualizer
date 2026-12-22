import { useCallback, useEffect, useState } from 'react';
import type { ConnectorInfo, ConnectorSuggestion, ConnectorTypeInfo, Topology } from '../shared/model.ts';

async function call<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { method, ...(body === undefined ? {} : { body: JSON.stringify(body), headers: { 'content-type': 'application/json' } }) });
  } catch {
    throw new Error('The Platform Visualizer server does not answer. Check that it is still running.');
  }
  const text = await response.text();
  const data = text ? JSON.parse(text) : undefined;
  if (!response.ok) throw new Error(data?.error ?? `The server answered ${response.status}`);
  return data as T;
}

export interface ConnectorDraft {
  name: string;
  intervalMinutes: number;
  config: Record<string, string | boolean>;
}

export const api = {
  types: () => call<ConnectorTypeInfo[]>('/connector-types'),
  suggestions: () => call<ConnectorSuggestion[]>('/suggestions'),
  create: (draft: ConnectorDraft & { type: string }) => call<ConnectorInfo>('/connectors', 'POST', draft),
  update: (id: string, changes: Partial<ConnectorDraft & { enabled: boolean }>) => call<ConnectorInfo>(`/connectors/${id}`, 'PATCH', changes),
  remove: (id: string) => call<void>(`/connectors/${id}`, 'DELETE'),
  sync: (id: string) => call<void>(`/connectors/${id}/sync`, 'POST'),
  syncAll: () => call<void>('/sync', 'POST'),
};

export interface Platform {
  topology: Topology;
  connectors: ConnectorInfo[];
}

/** Current state of the server, refreshed whenever it says something changed. */
export function usePlatform(): { platform: Platform | undefined; offline: boolean } {
  const [platform, setPlatform] = useState<Platform>();
  const [offline, setOffline] = useState(false);

  const load = useCallback(async () => {
    const [topology, connectors] = await Promise.all([call<Topology>('/topology'), call<ConnectorInfo[]>('/connectors')]);
    // Most changes are only a connector starting or finishing. Keeping the same object avoids a new layout.
    setPlatform((old) => ({ topology: old && JSON.stringify(old.topology) === JSON.stringify(topology) ? old.topology : topology, connectors }));
    setOffline(false);
  }, []);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const refresh = () => {
      clearTimeout(timer);
      timer = setTimeout(() => load().catch(() => setOffline(true)), 100);
    };
    const events = new EventSource('/api/events');
    events.addEventListener('change', refresh);
    events.onerror = () => setOffline(true);
    refresh();
    return () => {
      clearTimeout(timer);
      events.close();
    };
  }, [load]);

  return { platform, offline };
}
