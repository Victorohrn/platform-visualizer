import { useCallback, useEffect, useState } from 'react';
import type { Access } from '../shared/access.ts';
import type {
  AdvisorConfigInfo,
  AdvisorConfigInput,
  AdvisorReport,
  AnalyzeRequest,
  PlatformDetection,
} from '../shared/advisor.ts';
import type { LicenseStatus } from '../shared/license.ts';
import type { ConnectorInfo, ConnectorSuggestion, ConnectorTypeInfo, Topology } from '../shared/model.ts';
import {
  hasMonitoringRole,
  type ApproveRemediationInput,
  type AuditEvent,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type MonitoringConfigInput,
  type MonitoringRole,
  type Playbook,
  type PlaybookInput,
  type ScanResponse,
  type TriggerTroubleshootingInput,
} from '../shared/monitoring.ts';

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function call<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let response: Response;
  const headers: Record<string, string> = {};
  if (method !== 'GET' && method !== 'HEAD') {
    headers['x-requested-with'] = 'platform-visualizer';
  }
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  try {
    response = await fetch(`/api${path}`, {
      method,
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw new Error('The Platform Visualizer server does not answer. Check that it is still running.');
  }
  const text = await response.text();
  const data = text ? JSON.parse(text) : undefined;
  if (!response.ok) throw new ApiError(data?.error ?? `The server answered ${response.status}`, response.status);
  return data as T;
}

export interface ConnectorDraft {
  name: string;
  intervalMinutes: number;
  config: Record<string, string | boolean>;
}

export type ComplianceFramework = 'all' | 'nis2' | 'iso27001' | 'soc2';
export type ComplianceFormat = 'json' | 'html';

export interface ComplianceExportResult {
  filename: string;
  sizeBytes: number;
}

export type DriftRuleType =
  | 'new_internet_exposure'
  | 'new_spof'
  | 'new_excessive_access'
  | 'entity_status_regression';

export type DriftChannelType = 'slack' | 'teams' | 'webhook';
export type DriftDeliveryStatus = 'succeeded' | 'failed' | 'blocked';

export interface DriftChannelSummary {
  id: string;
  name: string;
  type: DriftChannelType;
  enabled: boolean;
  rules: DriftRuleType[];
  cooldownMinutes: number;
  webhookPreview: string;
  signingSecretConfigured: boolean;
  createdAt: string;
  updatedAt: string;
  lastDeliveryAt?: string;
  lastDeliveryStatus?: DriftDeliveryStatus;
}

export interface DriftChannelDraft {
  name: string;
  type: DriftChannelType;
  webhookUrl: string;
  signingSecret?: string;
  enabled: boolean;
  rules: DriftRuleType[];
  cooldownMinutes: number;
}

export type DriftChannelPatch = Partial<DriftChannelDraft>;

export interface DriftDelivery {
  id: string;
  channelId: string;
  channelName: string;
  channelType: DriftChannelType;
  timestamp: string;
  test: boolean;
  status: DriftDeliveryStatus;
  httpStatus?: number;
  eventCount: number;
  rules: DriftRuleType[];
  summary: string;
  error?: string;
}

function parseContentDispositionFilename(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const utf8Match = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(header);
  if (utf8Match?.[1]) {
    try {
      const decoded = decodeURIComponent(utf8Match[1].trim().replace(/^"|"$/g, ''));
      if (decoded) return decoded;
    } catch {
      // fall through to standard filename parameter
    }
  }
  const quotedMatch = /filename\s*=\s*"([^"]+)"/i.exec(header);
  if (quotedMatch?.[1]?.trim()) return quotedMatch[1].trim();
  const plainMatch = /filename\s*=\s*([^;\s]+)/i.exec(header);
  if (plainMatch?.[1]?.trim()) return plainMatch[1].trim();
  return fallback;
}

export interface MonitoringActor {
  actor: string;
  role: MonitoringRole;
  roles?: readonly MonitoringRole[];
  authMode: 'loopback' | 'password' | 'proxy' | 'demo' | 'token' | 'system';
  demoMode?: boolean;
}

export function monitoringActorHasRole(actor: MonitoringActor | undefined, required: MonitoringRole): boolean {
  if (!actor) return false;
  if (actor.roles && actor.roles.length > 0) {
    return actor.roles.some((role) => hasMonitoringRole(role, required));
  }
  return hasMonitoringRole(actor.role, required);
}

export async function loadMonitoringSupportingData(
  client: Pick<typeof api.monitoring, 'getActor' | 'getPlaybooks' | 'getConfig' | 'getChanges' | 'listAudit'> = api.monitoring,
): Promise<{
  actor: MonitoringActor;
  playbooks: Playbook[];
  config: MonitoringConfig;
  changes: EntityChange[];
  auditEvents: AuditEvent[];
  canReadAudit: boolean;
}> {
  const actor = await client.getActor();
  const canReadAudit = monitoringActorHasRole(actor, 'auditor');
  const [playbooks, config, changes, auditEvents] = await Promise.all([
    client.getPlaybooks(),
    client.getConfig(),
    client.getChanges({ limit: 100 }),
    canReadAudit ? client.listAudit(100) : Promise.resolve<AuditEvent[]>([]),
  ]);
  return { actor, playbooks, config, changes, auditEvents, canReadAudit };
}

export const api = {
  license: () => call<LicenseStatus>('/license'),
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
  monitoring: {
    getConfig: () => call<MonitoringConfig>('/monitoring/config'),
    saveConfig: (config: MonitoringConfigInput) => call<MonitoringConfig>('/monitoring/config', 'PUT', config),
    getPlaybooks: () => call<Playbook[]>('/monitoring/playbooks'),
    createPlaybook: (input: PlaybookInput) => call<Playbook>('/monitoring/playbooks', 'POST', input),
    updatePlaybook: (id: string, input: PlaybookInput) => call<Playbook>(`/monitoring/playbooks/${encodeURIComponent(id)}`, 'PUT', input),
    deletePlaybook: (id: string) => call<void>(`/monitoring/playbooks/${encodeURIComponent(id)}`, 'DELETE'),
    getIncidents: () => call<Incident[]>('/monitoring/incidents'),
    getIncident: (id: string) => call<Incident>(`/monitoring/incidents/${encodeURIComponent(id)}`),
    troubleshoot: (input: TriggerTroubleshootingInput) => call<Incident>('/monitoring/troubleshoot', 'POST', input),
    approveRemediation: (id: string, input: ApproveRemediationInput) => call<Incident>(`/monitoring/incidents/${encodeURIComponent(id)}/approve`, 'POST', input),
    resolveIncident: (id: string) => call<Incident>(`/monitoring/incidents/${encodeURIComponent(id)}/resolve`, 'POST'),
    deleteIncident: (id: string) => call<void>(`/monitoring/incidents/${encodeURIComponent(id)}`, 'DELETE'),
    scan: () => call<ScanResponse>('/monitoring/scan', 'POST'),
    getChanges: (params?: { entityId?: string; limit?: number }) => {
      const search = new URLSearchParams();
      if (params?.entityId) search.set('entityId', params.entityId);
      if (params?.limit !== undefined) search.set('limit', String(params.limit));
      const query = search.toString();
      return call<EntityChange[]>(`/monitoring/changes${query ? `?${query}` : ''}`);
    },
    listAudit: (limit?: number) => {
      const query = limit !== undefined ? `?limit=${encodeURIComponent(String(limit))}` : '';
      return call<AuditEvent[]>(`/monitoring/audit${query}`);
    },
    getActor: () => call<MonitoringActor>('/monitoring/actor'),
  },
  ee: {
    downloadComplianceExport: async (
      framework: ComplianceFramework,
      format: ComplianceFormat,
    ): Promise<ComplianceExportResult> => {
      let response: Response;
      try {
        response = await fetch(
          `/api/ee/compliance-export?format=${encodeURIComponent(format)}&framework=${encodeURIComponent(framework)}`,
        );
      } catch {
        throw new Error('The Platform Visualizer server does not answer. Check that it is still running.');
      }
      if (!response.ok) {
        let message = `The server answered ${response.status}`;
        try {
          const text = await response.text();
          if (text) {
            const parsed = JSON.parse(text) as { error?: string };
            if (parsed.error) message = parsed.error;
          }
        } catch {
          // keep status fallback message
        }
        throw new ApiError(message, response.status);
      }
      const blob = await response.blob();
      const fallbackName = `platform-visualizer-compliance-${framework}.${format}`;
      const filename = parseContentDispositionFilename(response.headers.get('content-disposition'), fallbackName);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = filename;
      anchor.style.display = 'none';
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      return { filename, sizeBytes: blob.size };
    },
    listDriftChannels: () => call<{ channels: DriftChannelSummary[] }>('/ee/drift-alerts/channels'),
    createDriftChannel: (draft: DriftChannelDraft) =>
      call<DriftChannelSummary>('/ee/drift-alerts/channels', 'POST', draft),
    updateDriftChannel: (id: string, changes: DriftChannelPatch) =>
      call<DriftChannelSummary>(`/ee/drift-alerts/channels/${encodeURIComponent(id)}`, 'PATCH', changes),
    deleteDriftChannel: (id: string) =>
      call<{ deleted: true; id: string }>(`/ee/drift-alerts/channels/${encodeURIComponent(id)}`, 'DELETE'),
    testDriftChannel: (id: string) =>
      call<{ delivery: DriftDelivery }>(`/ee/drift-alerts/channels/${encodeURIComponent(id)}/test`, 'POST'),
    listDriftDeliveries: (limit = 50) =>
      call<{ deliveries: DriftDelivery[] }>(`/ee/drift-alerts/deliveries?limit=${encodeURIComponent(String(limit))}`),
  },
};

export interface Platform {
  topology: Topology;
  access: Access;
  connectors: ConnectorInfo[];
  incidents: Incident[];
  license?: LicenseStatus;
  demoMode: boolean;
}

const oldIfSame = <T,>(old: T | undefined, next: T): T => (old && JSON.stringify(old) === JSON.stringify(next) ? old : next);

const EMPTY_ACCESS: Access = { identities: [], scopes: [], grants: [], sources: [] };

export function usePlatform(): { platform: Platform | undefined; offline: boolean } {
  const [platform, setPlatform] = useState<Platform>();
  const [offline, setOffline] = useState(false);

  const load = useCallback(async () => {
    const optionalCall = <T,>(path: string, fallback: T): Promise<T> =>
      call<T>(path).catch((error) => {
        if (error instanceof ApiError && error.status === 403) return fallback;
        throw error;
      });
    const [actor, topology] = await Promise.all([
      optionalCall<MonitoringActor | undefined>('/monitoring/actor', undefined),
      call<Topology>('/topology'),
    ]);
    const canReadAccess =
      actor === undefined ||
      monitoringActorHasRole(actor, 'auditor') ||
      monitoringActorHasRole(actor, 'operator');
    const [access, connectors, incidents, license] = await Promise.all([
      canReadAccess ? optionalCall<Access>('/access', EMPTY_ACCESS) : Promise.resolve(EMPTY_ACCESS),
      optionalCall<ConnectorInfo[]>('/connectors', []),
      optionalCall<Incident[]>('/monitoring/incidents', []),
      optionalCall<LicenseStatus | undefined>('/license', undefined),
    ]);
    setPlatform((old) => ({
      topology: oldIfSame(old?.topology, topology),
      access: oldIfSame(old?.access, access),
      connectors,
      incidents: oldIfSame(old?.incidents, incidents),
      license: oldIfSame(old?.license, license),
      demoMode: Boolean(actor?.demoMode || license?.demoMode),
    }));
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
