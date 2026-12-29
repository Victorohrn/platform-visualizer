import { useCallback, useEffect, useState } from 'react';
import type { Access } from '../shared/access.ts';
import type {
  AdvisorConfigInfo,
  AdvisorConfigInput,
  AdvisorReport,
  AnalyzeRequest,
  PlatformDetection,
} from '../shared/advisor.ts';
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
  advisor: {
    getConfig: () => call<AdvisorConfigInfo>('/advisor/config'),
    saveConfig: (config: AdvisorConfigInput) => call<AdvisorConfigInfo>('/advisor/config', 'PUT', config),
    getReport: () => call<{ report: AdvisorReport | null; detection: PlatformDetection }>('/advisor/report'),
    analyze: (request: AnalyzeRequest) => call<AdvisorReport>('/advisor/analyze', 'POST', request),
    clearReport: () => call<void>('/advisor/report', 'DELETE'),
  },
};

export interface Platform {
  topology: Topology;
  access: Access;
  connectors: ConnectorInfo[];
}

const oldIfSame = <T,>(old: T | undefined, next: T): T => (old && JSON.stringify(old) === JSON.stringify(next) ? old : next);

export function usePlatform(): { platform: Platform | undefined; offline: boolean } {
  const [platform, setPlatform] = useState<Platform>();
  const [offline, setOffline] = useState(false);

  const load = useCallback(async () => {
    const [topology, access, connectors] = await Promise.all([call<Topology>('/topology'), call<Access>('/access'), call<ConnectorInfo[]>('/connectors')]);
    setPlatform((old) => ({ topology: oldIfSame(old?.topology, topology), access: oldIfSame(old?.access, access), connectors }));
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
