import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { advisorReportSchema } from '../shared/advisor.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  entityChangeSchema,
  incidentSchema,
  type EntityChange,
  type Incident,
} from '../shared/monitoring.ts';
import { inventorySnapshot } from './connectors/inventory.ts';
import { parseYaml } from './parse.ts';
import type { Platform } from './platform.ts';
import type { Store } from './store.ts';

export const DEMO_READ_ONLY_ERROR =
  'Platform Visualizer is running in read-only public demo mode. Creating, modifying, syncing, or executing actions is disabled.';

const BUNDLED_DEMO_INVENTORY = resolve(import.meta.dirname, '../../examples/company.yaml');

export interface DemoSeedSummary {
  connectorId: string;
  entities: number;
  links: number;
  incidents: number;
  changes: number;
}

export function seedDemoState(
  store: Store,
  platform: Platform,
  now: Date = new Date(),
): DemoSeedSummary {
  const rawYaml = readFileSync(BUNDLED_DEMO_INVENTORY, 'utf8');
  const snapshot = inventorySnapshot(parseYaml('Demo company inventory', rawYaml));

  const connectorId = store.create({
    type: 'inventory',
    name: 'Example company (Demo)',
    enabled: true,
    intervalMinutes: 60,
    config: { path: '', content: '' },
  });
  store.recordSuccess(connectorId, snapshot, []);

  // Ensure demo monitoring is strictly read-only (no live remediation, no pod logs, no AI telemetry).
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    enabled: true,
    remediationEnabled: false,
    emergencyStop: false,
    collectPodLogs: false,
    sendTelemetryToAi: false,
  });

  const topology = platform.topology();
  const access = platform.access();
  const entityByName = (name: string) => topology.entities.find((e) => e.name === name);
  const identityByName = (name: string) => access.identities.find((i) => i.name === name);

  const warehouse = entityByName('Warehouse sync');
  const ordersApi = entityByName('orders-api');
  const ordersDb = entityByName('orders-db');
  const sessionCache = entityByName('session-cache');
  const fw01 = entityByName('fw-01');
  const db01 = entityByName('db-01');
  const hv01 = entityByName('hv-01');

  const isoAgo = (minutes: number) => new Date(now.getTime() - minutes * 60_000).toISOString();

  const changes: EntityChange[] = [];
  if (warehouse) {
    changes.push(
      entityChangeSchema.parse({
        id: 'chg-demo-warehouse-down',
        timestamp: isoAgo(18),
        entityId: warehouse.id,
        entityName: warehouse.name,
        entityKind: warehouse.kind,
        group: warehouse.group,
        connectorTypes: ['inventory'],
        changeType: 'status_changed',
        summary: 'Warehouse sync transitioned from up to down during scheduled inventory reconciliation.',
        before: { status: 'up' },
        after: { status: 'down' },
      }),
    );
  }
  if (ordersApi) {
    changes.push(
      entityChangeSchema.parse({
        id: 'chg-demo-orders-api-attr',
        timestamp: isoAgo(42),
        entityId: ordersApi.id,
        entityName: ordersApi.name,
        entityKind: ordersApi.kind,
        group: ordersApi.group,
        connectorTypes: ['inventory'],
        changeType: 'attributes_changed',
        summary: 'orders-api rollout updated webhook batch size and connection timeout.',
        before: { 'Webhook batch size': 50, 'API timeout': '15s' },
        after: { 'Webhook batch size': 250, 'API timeout': '5s' },
      }),
    );
  }
  if (ordersDb) {
    changes.push(
      entityChangeSchema.parse({
        id: 'chg-demo-orders-db-seen',
        timestamp: isoAgo(125),
        entityId: ordersDb.id,
        entityName: ordersDb.name,
        entityKind: ordersDb.kind,
        group: ordersDb.group,
        connectorTypes: ['inventory'],
        changeType: 'appeared',
        summary: 'orders-db (PostgreSQL 17) discovered on db-01 listening on port 5432.',
        after: { status: 'up', Engine: 'PostgreSQL 17' },
      }),
    );
  }
  if (changes.length > 0) {
    store.recordEntityChanges(changes);
  }

  const seededIncidents: Incident[] = [];

  if (warehouse) {
    const warehouseIncident = incidentSchema.parse({
      id: 'inc-demo-warehouse-sync',
      version: 1,
      entityId: warehouse.id,
      correlatedEntityIds: [],
      entityName: warehouse.name,
      entityKind: warehouse.kind,
      group: warehouse.group,
      connectorId,
      connectorType: 'inventory',
      playbookId: 'builtin-generic-outage-rca',
      playbookName: 'Generic Outage Investigation & RCA',
      mode: 'dry_run',
      status: 'investigated',
      severity: 'high',
      triggerReason: 'Entity status changed from up to down',
      triggeredBy: 'system-monitor',
      attemptCount: 0,
      openedAt: isoAgo(18),
      updatedAt: isoAgo(16),
      failureObservedAt: isoAgo(18),
      evidenceCapturedAt: isoAgo(17),
      includeRca: true,
      restored: false,
      timeline: [
        {
          id: 'tl-demo-1',
          timestamp: isoAgo(18),
          phase: 'detection',
          status: 'error',
          title: 'Outage detected on Warehouse sync',
          detail: 'Warehouse sync on util-01 reported status=down across consecutive health checks.',
        },
        {
          id: 'tl-demo-2',
          timestamp: isoAgo(17),
          stepId: 'check-dependencies',
          action: 'topology_check_dependencies',
          phase: 'diagnostic',
          status: 'ok',
          title: 'Checked upstream dependencies and blast radius',
          detail:
            'Upstream dependencies (orders-api, util-01, Application network) are healthy. Outage is localized to Warehouse sync with zero cascading customer checkout downtime.',
        },
        {
          id: 'tl-demo-3',
          timestamp: isoAgo(17),
          stepId: 'correlate-changes',
          action: 'correlate_changes',
          phase: 'diagnostic',
          status: 'warning',
          title: 'Correlated recent upstream configuration change',
          detail:
            'Detected attribute change on upstream dependency orders-api 24 minutes prior (API timeout tightened from 15s to 5s while webhook batch size increased to 250).',
        },
        {
          id: 'tl-demo-4',
          timestamp: isoAgo(16),
          stepId: 'generate-rca',
          action: 'generate_rca',
          phase: 'rca',
          status: 'info',
          title: 'Root cause analysis completed',
          detail:
            'Likely config mismatch between orders-api timeout reduction (5s) and Warehouse sync bulk reconciliation payloads. Live remediation is disabled in read-only demo mode.',
        },
      ],
      plannedRemediations: [],
      rca: {
        summary:
          'Warehouse sync stopped responding after an upstream timeout tightening on orders-api caused bulk fulfillment sync batches to time out and exhaust worker retries.',
        rootCauseCategory: 'config_change',
        rootCause:
          'orders-api reduced its API timeout from 15s to 5s while increasing webhook batch size from 50 to 250, causing Warehouse sync batch jobs on util-01 to fail repeatedly.',
        confidence: 'high',
        generatedBy: 'heuristic',
        changeCorrelation: {
          changeDetected: true,
          summary: 'Upstream orders-api configuration changed 24 minutes before Warehouse sync went down.',
          suspectedChange: {
            source: 'topology_history',
            description: 'orders-api updated Webhook batch size (50 -> 250) and API timeout (15s -> 5s)',
            changedAt: isoAgo(42),
            diff: ['Webhook batch size: 50 -> 250', 'API timeout: 15s -> 5s'],
          },
        },
        impact: {
          entityId: warehouse.id,
          entityName: warehouse.name,
          downstreamDown: [],
          downstreamAtRisk: [],
          observedDown: [warehouse.id],
          durationSeconds: 1080,
        },
        evidence: [
          'Warehouse sync transitioned up -> down while host VM util-01 and orders-api remained up.',
          'No other workloads on util-01 (grafana, prometheus, message-queue) reported health degradation.',
          'Topology change history recorded a timeout and batch-size change on direct dependency orders-api 24 minutes earlier.',
        ],
        hypotheses: [
          {
            category: 'config_change',
            summary: 'Tighter orders-api timeout breaks large Warehouse sync batches',
            confidence: 'high',
            supportingEvidence: [
              'Direct depends_on link from Warehouse sync to orders-api.',
              'orders-api timeout dropped from 15s to 5s shortly before failure.',
            ],
          },
          {
            category: 'resource_exhaustion',
            summary: 'Worker memory pressure on shared VM util-01',
            confidence: 'low',
            supportingEvidence: ['util-01 co-hosts Warehouse sync alongside grafana, prometheus, and message-queue.'],
          },
        ],
        restorationActions: [
          'Revert orders-api webhook batch size to 50 or raise the sync endpoint timeout back to 15s.',
          'Restart the Warehouse sync worker on util-01 and drain the pending fulfillment backlog.',
        ],
        preventiveActions: [
          'Decouple Warehouse sync from synchronous orders-api calls by consuming events via message-queue.',
          'Add canary timeout validation before changing shared API gateway defaults.',
        ],
        generatedAt: isoAgo(16),
      },
    });
    store.saveIncident(warehouseIncident);
    seededIncidents.push(warehouseIncident);
  }

  if (ordersApi) {
    const resolvedIncident = incidentSchema.parse({
      id: 'inc-demo-orders-cache',
      version: 1,
      entityId: ordersApi.id,
      correlatedEntityIds: sessionCache ? [sessionCache.id] : [],
      entityName: ordersApi.name,
      entityKind: ordersApi.kind,
      group: ordersApi.group,
      connectorId,
      connectorType: 'inventory',
      playbookId: 'builtin-generic-outage-rca',
      playbookName: 'Generic Outage Investigation & RCA',
      mode: 'dry_run',
      status: 'resolved',
      severity: 'medium',
      triggerReason: 'Elevated latency and readiness probe failures during cache eviction spike',
      triggeredBy: 'system-monitor',
      resolvedBy: 'system-monitor',
      attemptCount: 0,
      openedAt: isoAgo(210),
      updatedAt: isoAgo(185),
      resolvedAt: isoAgo(185),
      failureObservedAt: isoAgo(210),
      recoveredAt: isoAgo(185),
      evidenceCapturedAt: isoAgo(205),
      includeRca: true,
      restored: true,
      timeline: [
        {
          id: 'tl-demo-res-1',
          timestamp: isoAgo(210),
          phase: 'detection',
          status: 'warning',
          title: 'Degraded health observed on orders-api',
          detail: 'Readiness checks timed out on app-02 replica while app-01 stayed healthy.',
        },
        {
          id: 'tl-demo-res-2',
          timestamp: isoAgo(205),
          stepId: 'check-dependencies',
          action: 'topology_check_dependencies',
          phase: 'diagnostic',
          status: 'ok',
          title: 'Traced shared host contention on app-02',
          detail:
            'session-cache (Valkey 8) and orders-api share VM app-02. Storefront traffic stayed online via redundant app-01 replica.',
        },
        {
          id: 'tl-demo-res-3',
          timestamp: isoAgo(185),
          phase: 'resolution',
          status: 'ok',
          title: 'Auto-resolved after service recovery',
          detail: 'Both orders-api replicas returned healthy after cache memory pressure subsided.',
        },
      ],
      plannedRemediations: [],
      rca: {
        summary:
          'Transient session-cache memory pressure on app-02 briefly slowed one orders-api replica; dual-host redundancy kept shop.example.com available.',
        rootCauseCategory: 'resource_exhaustion',
        rootCause:
          'Valkey session-cache shares VM app-02 with orders-api and Invoicing, causing brief memory contention during peak checkout traffic.',
        confidence: 'medium',
        generatedBy: 'heuristic',
        changeCorrelation: {
          changeDetected: false,
          summary: 'No deployment or configuration changes preceded the spike.',
        },
        impact: {
          entityId: ordersApi.id,
          entityName: ordersApi.name,
          downstreamDown: [],
          downstreamAtRisk: ['storefront-1', 'storefront-2'],
          durationSeconds: 1500,
        },
        evidence: [
          'orders-api runs redundantly on both app-01 and app-02, preventing full storefront outage.',
          'session-cache (Valkey 8) is co-located on app-02 without a dedicated cache host.',
        ],
        restorationActions: [
          'Confirmed both orders-api replicas passed health checks and returned to normal latency.',
        ],
        preventiveActions: [
          'Move session-cache to a dedicated node or replicated Valkey pair separate from app-02.',
        ],
        generatedAt: isoAgo(185),
      },
    });
    store.saveIncident(resolvedIncident);
    seededIncidents.push(resolvedIncident);
  }

  // Seed a sample Advisor report grounded in examples/company.yaml so visitors can inspect recommendations immediately.
  const anyoneId = identityByName('Anyone on the internet')?.id;
  const guestId = identityByName('Robin Vance')?.id;
  const adminsId = identityByName('Platform admins')?.id;

  const demoAdvisorReport = advisorReportSchema.parse({
    id: 'adv-demo-sample',
    generatedAt: isoAgo(30),
    provider: 'openai',
    model: 'sample-demo-report',
    detectedPlatforms: ['Hybrid / On-Premises'],
    frameworks: ['hybrid_platform', 'zero_trust', 'iso_27001'],
    pillars: ['iam', 'security', 'scalability'],
    focus: 'Preloaded sample assessment for Example company (read-only demo)',
    executiveSummary:
      'Example company shows solid front-end redundancy across web-01/web-02 and app-01/app-02, but carries critical single points of failure on orders-db (db-01), hv-01, and perimeter firewall fw-01.\n\nIn Identity & Access, public read exposure on payroll-files and standing Contributor privileges for an external guest account require immediate Zero Trust remediation.',
    recommendations: [
      {
        id: 'rec-demo-public-payroll',
        title: 'Remove public internet access from payroll-files storage bucket',
        severity: 'high',
        pillar: 'iam',
        framework: 'zero_trust',
        controlRef: 'NIST SP 800-207 / ISO 27001 A.5.15',
        summary: 'Anyone on the internet currently holds read access to payroll-files in the Finance project.',
        rationale:
          'Sensitive financial and payroll artifacts must never be anonymously reachable. Even read-only public grants create immediate regulatory and breach exposure.',
        steps: [
          'Revoke the public grant for "Anyone on the internet" on payroll-files.',
          'Restrict bucket access exclusively to the Finance team group and audited backup service principals.',
          'Enable automated public-access block policies at the Production account scope.',
        ],
        effort: 'low',
        affectedEntities: [],
        affectedIdentities: anyoneId ? [anyoneId] : [],
      },
      {
        id: 'rec-demo-db-spof',
        title: 'Eliminate single point of failure on orders-db and hypervisor hv-01',
        severity: 'high',
        pillar: 'scalability',
        framework: 'hybrid_platform',
        controlRef: 'ISO 27001 A.8.14',
        summary:
          'orders-db runs solely on db-01 (hosted on hv-01), putting shop.example.com, Identity service, and Invoicing at total outage risk.',
        rationale:
          'Simulating failure of orders-db or db-01 in the Map shows cascading downtime across Storefront, orders-api, Identity service, and Invoicing.',
        steps: [
          'Provision a PostgreSQL streaming standby replica on a second VM pinned to hv-02.',
          'Configure anti-affinity rules across hv-01 and hv-02 for primary and standby database VMs.',
          'Run quarterly failover drills and verify connection string failover behavior.',
        ],
        effort: 'high',
        affectedEntities: [ordersDb?.id, db01?.id, hv01?.id].filter((id): id is string => Boolean(id)),
        affectedIdentities: [],
      },
      {
        id: 'rec-demo-guest-contributor',
        title: 'Scope down external guest Contributor privileges in Shop',
        severity: 'medium',
        pillar: 'iam',
        framework: 'iso_27001',
        controlRef: 'ISO 27001 A.5.18 / A.8.2',
        summary:
          'External guest Robin Vance inherits standing full Contributor access across the Shop project via Shop developers.',
        rationale:
          'External consultants should follow least-privilege, time-bound access rather than inheriting broad standing membership in internal developer groups.',
        steps: [
          'Move external guest accounts out of standing Shop developers group into a time-bound reviewer role.',
          'Require just-in-time elevation with approval for production Shop deployments.',
        ],
        effort: 'low',
        affectedEntities: [],
        affectedIdentities: [guestId, adminsId].filter((id): id is string => Boolean(id)),
      },
      {
        id: 'rec-demo-fw-ha',
        title: 'Deploy active-passive HA pair for perimeter firewall fw-01',
        severity: 'medium',
        pillar: 'security',
        framework: 'hybrid_platform',
        controlRef: 'ISO 27001 A.8.20 / A.8.14',
        summary: 'All ingress, Staff VPN, and core switch traffic depends on a single FortiGate 100F (fw-01).',
        rationale:
          'A hardware fault or firmware reboot on fw-01 simultaneously severs public storefront access and staff VPN administration.',
        steps: [
          'Add a secondary FortiGate unit in HA cluster mode with redundant uplinks to core-sw-01.',
          'Separate out-of-band management traffic from the DMZ and Application VLANs.',
        ],
        effort: 'medium',
        affectedEntities: fw01 ? [fw01.id] : [],
        affectedIdentities: [],
      },
    ],
    contextStats: {
      entities: topology.entities.length,
      links: topology.links.length,
      identities: access.identities.length,
      grants: access.grants.length,
      accessFindings: access.grants.length,
      singlePointsOfFailure: 4,
    },
  });
  store.saveAdvisorReport(demoAdvisorReport);

  store.appendAuditEvent({
    id: 'audit-demo-seed',
    timestamp: isoAgo(15),
    actor: 'system-demo',
    role: 'admin',
    authMode: 'system',
    action: 'demo.seed',
    targetType: 'topology',
    targetId: connectorId,
    outcome: 'succeeded',
    detail: `Preloaded read-only demo topology (${topology.entities.length} entities, ${topology.links.length} links, ${seededIncidents.length} sample incidents)`,
  });

  return {
    connectorId,
    entities: topology.entities.length,
    links: topology.links.length,
    incidents: seededIncidents.length,
    changes: changes.length,
  };
}
