import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { createApp } from '../src/server/app.ts';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import type {
  KubernetesOperations,
  VerifyHealthResult,
  WorkloadInspection,
} from '../src/server/monitoring/kubernetes.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import {
  BUILTIN_PLAYBOOKS,
  DEFAULT_MONITORING_CONFIG,
  type AuditEvent,
  type Incident,
  type Playbook,
  type ScanResponse,
} from '../src/shared/monitoring.ts';

let directory: string;
let store: Store;
let clockMs: number;
let currentSnapshot: Snapshot;
let k8sOps: KubernetesOperations;
let aiResponder: (() => Response) | undefined;
let aiRequests: Request[];
let platform: Platform;
let app: ReturnType<typeof createApp>;
let connectorId: string;
let k8sCalls: string[];
let currentInspection: WorkloadInspection;

function makeWorkloadInspection(overrides: Partial<WorkloadInspection> = {}): WorkloadInspection {
  return {
    namespace: 'prod',
    name: 'api',
    workloadKind: 'Deployment',
    uid: 'dep-uid-api',
    resourceVersion: '100',
    generation: 2,
    observedGeneration: 2,
    rolloutAt: '2026-12-30T18:55:00Z',
    currentTemplateHash: 'hash-rev-2',
    previousTemplateHash: 'hash-rev-1',
    badTemplateHashes: [],
    desiredReplicas: 2,
    updatedReplicas: 2,
    readyReplicas: 0,
    availableReplicas: 0,
    unavailableReplicas: 2,
    currentRevision: 2,
    previousRevision: 1,
    previousReplicaSetName: 'api-rs1',
    previousRestoredImages: ['api:v1'],
    replicaSets: [
      { name: 'api-rs2', uid: 'rs-2', revision: 2, replicas: 2, readyReplicas: 0, images: ['api:v2'], templateHash: 'hash-rev-2' },
      { name: 'api-rs1', uid: 'rs-1', revision: 1, replicas: 0, readyReplicas: 0, images: ['api:v1'], templateHash: 'hash-rev-1' },
    ],
    revisionDiff: {
      fromRevision: 1,
      toRevision: 2,
      fromReplicaSet: 'api-rs1',
      toReplicaSet: 'api-rs2',
      fieldManager: 'ci-bot',
      actor: 'ci-bot',
      changedAt: '2026-12-30T18:55:00Z',
      changes: ['Container "api" image changed: api:v1 -> api:v2'],
    },
    pods: [
      {
        name: 'api-rs2-abc',
        uid: 'pod-1',
        phase: 'Pending',
        ready: false,
        restarts: 0,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v2', ready: false, restartCount: 0, state: 'waiting', reason: 'ImagePullBackOff' }],
        failingReasons: ['ImagePullBackOff'],
      },
    ],
    failingReasons: ['ImagePullBackOff'],
    images: ['api:v2'],
    summary: 'Deployment prod/api: 0/2 pods ready (ImagePullBackOff)',
    ...overrides,
  };
}

function makeFakeK8sOps(
  getInspection: () => WorkloadInspection,
  calls: string[],
  options: {
    verifyResult?: VerifyHealthResult;
    inspectDelayMs?: number;
  } = {},
): KubernetesOperations {
  const verifyResult: VerifyHealthResult = options.verifyResult ?? {
    healthy: true,
    timedOut: false,
    observedGeneration: 3,
    generation: 3,
    readyReplicas: 2,
    updatedReplicas: 2,
    desiredReplicas: 2,
    summary: 'Deployment prod/api verified healthy (2/2 ready, 2/2 updated)',
    failingReasons: [],
  };

  return {
    async inspectWorkload(ns, name, kind, signal) {
      calls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (options.inspectDelayMs) {
        await new Promise<void>((resolve, reject) => {
          const t = setTimeout(resolve, options.inspectDelayMs);
          signal?.addEventListener('abort', () => {
            clearTimeout(t);
            reject(new Error('Aborted'));
          });
        });
      }
      return getInspection();
    },
    async collectEvents(ns, filter) {
      const obj = typeof filter === 'string' ? filter : filter?.involvedObjectName;
      calls.push(`collectEvents:${ns ?? 'cluster'}/${obj ?? '*'}`);
      const inspection = getInspection();
      if (inspection.failingReasons.includes('ImagePullBackOff')) {
        return [
          {
            type: 'Warning',
            reason: 'Failed',
            message: 'Error: ImagePullBackOff',
            count: 2,
            involvedKind: 'Pod',
            involvedName: `${obj ?? 'api'}-pod`,
            timestamp: new Date(clockMs).toISOString(),
          },
        ];
      }
      return [
        {
          type: 'Warning',
          reason: 'Unhealthy',
          message: 'Readiness probe failed: upstream database connection refused',
          count: 3,
          involvedKind: 'Pod',
          involvedName: `${obj ?? 'api'}-pod`,
          timestamp: new Date(clockMs).toISOString(),
        },
      ];
    },
    async collectPodLogs(ns, pod) {
      calls.push(`collectPodLogs:${ns}/${pod}`);
      return { podName: pod, previous: false, lines: 'failed to boot', truncated: false };
    },
    async inspectNode(nodeName) {
      calls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        uid: `node-uid-${nodeName}`,
        resourceVersion: '10',
        ready: false,
        unschedulable: false,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: 'False' }],
        failingConditions: [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: NotReady`,
      };
    },
    async rollbackDeployment(ns, name, opts) {
      calls.push(`rollbackDeployment:${ns}/${name}:${opts.targetRevision ?? 'prev'}`);
      return {
        rolledBackFrom: 2,
        rolledBackTo: opts.targetRevision ?? 1,
        targetReplicaSet: `${name}-rs1`,
        restoredImages: ['api:v1'],
        patchedGeneration: 3,
        summary: `Rolled back Deployment ${ns}/${name} from revision 2 to revision ${opts.targetRevision ?? 1}`,
      };
    },
    async restartWorkload(ns, name, kind) {
      calls.push(`restartWorkload:${ns}/${name}:${kind}`);
      return {
        workloadKind: kind,
        name,
        namespace: ns,
        restartedAt: new Date(clockMs).toISOString(),
        patchedGeneration: 3,
        summary: `Triggered rolling restart of ${kind} ${ns}/${name}`,
      };
    },
    async scaleWorkload(ns, name, kind, replicas) {
      calls.push(`scaleWorkload:${ns}/${name}:${replicas}`);
      return {
        workloadKind: kind === 'StatefulSet' ? 'StatefulSet' : 'Deployment',
        name,
        namespace: ns,
        previousReplicas: 0,
        replicas,
        patchedGeneration: 3,
        summary: `Scaled ${kind} ${ns}/${name} to ${replicas}`,
      };
    },
    async cordonNode(nodeName) {
      calls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned node ${nodeName}` };
    },
    async uncordonNode(nodeName) {
      calls.push(`uncordonNode:${nodeName}`);
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
    async verifyWorkloadHealth(ns, name, kind) {
      calls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return verifyResult;
    },
  };
}

function api(path: string, method = 'GET', body?: unknown, headers?: Record<string, string>) {
  return app.request(`http://localhost/api/monitoring/${path}`, {
    method,
    headers: { host: 'localhost', 'content-type': 'application/json', ...headers },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

function enableRemediation(overrides: Partial<typeof DEFAULT_MONITORING_CONFIG> = {}): void {
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    ...overrides,
  });
}

function makeAutonomousPlaybooks(): void {
  for (const bp of BUILTIN_PLAYBOOKS) {
    store.savePlaybook({ ...bp, mode: 'autonomous' });
  }
}

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'pv-mon-engine-'));
  store = new Store(directory);
  clockMs = Date.parse('2026-12-30T19:00:00Z');
  k8sCalls = [];
  currentInspection = makeWorkloadInspection();
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  aiRequests = [];
  aiResponder = undefined;

  currentSnapshot = {
    entities: [
      {
        id: 'workload:api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment', Image: 'api:v1' },
      },
    ],
    links: [],
  };

  const mockK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => currentSnapshot,
  };

  platform = new Platform(store, new Map([['kubernetes', mockK8sConnector]]), {
    advisorFetch: async (input, init) => {
      aiRequests.push(new Request(input, init));
      if (!aiResponder) throw new Error('No AI mock responder configured');
      return aiResponder();
    },
    monitoring: {
      k8sClientFactory: async () => k8sOps,
      now: () => new Date(clockMs),
      verifyOptions: { timeoutMs: 50, pollIntervalMs: 5 },
    },
  });

  connectorId = store.create({
    type: 'kubernetes',
    name: 'Prod Cluster',
    enabled: true,
    intervalMinutes: 15,
    config: { path: '/tmp/fake', kubeconfig: '', context: '', exclude: '' },
  });
  store.recordSuccess(connectorId, currentSnapshot, []);
  app = createApp(platform, {});
});

afterEach(async () => {
  delete process.env.AUTH_PROXY_ROLE_HEADER;
  delete process.env.MONITORING_REQUIRE_SEPARATE_APPROVER;
  await platform.stop();
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

test('monitoring config and playbook CRUD (create, update, built-in override & reset, delete)', async () => {
  const cfgRes = await api('config');
  assert.equal(cfgRes.status, 200);
  assert.deepEqual(await cfgRes.json(), DEFAULT_MONITORING_CONFIG);

  const updatedCfg = await api('config', 'PUT', { enabled: false, cooldownMinutes: 5, autoResolveOnRecovery: false });
  assert.equal(updatedCfg.status, 200);
  assert.deepEqual(await updatedCfg.json(), {
    ...DEFAULT_MONITORING_CONFIG,
    enabled: false,
    cooldownMinutes: 5,
    autoResolveOnRecovery: false,
  });

  const listRes = await api('playbooks');
  assert.equal(listRes.status, 200);
  const initialPlaybooks = (await listRes.json()) as Playbook[];
  assert.equal(initialPlaybooks.length, BUILTIN_PLAYBOOKS.length);

  const createRes = await api('playbooks', 'POST', {
    name: 'Custom Payments Recovery',
    description: 'Restart payments service automatically',
    instructions: 'Verify payment queue before restart.',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'], namePattern: 'pay*' },
    steps: [
      { action: 'k8s_inspect_workload', title: 'Inspect payments' },
      { action: 'generate_rca', title: 'Generate RCA' },
    ],
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as Playbook;
  assert.equal(created.builtin, false);
  assert.equal(created.steps[0]!.id, 'step-1');

  const editRes = await api(`playbooks/${created.id}`, 'PUT', {
    name: 'Custom Payments Recovery v2',
    description: 'Updated',
    instructions: 'Updated instructions',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'], namePattern: 'pay*' },
    steps: [{ action: 'generate_rca', title: 'RCA only' }],
  });
  assert.equal(editRes.status, 200);
  assert.equal(((await editRes.json()) as Playbook).name, 'Custom Payments Recovery v2');

  const builtinId = BUILTIN_PLAYBOOKS[0]!.id;
  const overrideRes = await api(`playbooks/${builtinId}`, 'PUT', {
    name: 'Overridden K8s Workload Recovery',
    description: 'Autonomous mode override',
    instructions: 'Auto rollback immediately.',
    enabled: true,
    mode: 'autonomous',
    match: BUILTIN_PLAYBOOKS[0]!.match,
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });
  assert.equal(overrideRes.status, 200);
  assert.equal(((await overrideRes.json()) as Playbook).mode, 'autonomous');

  const resetRes = await api(`playbooks/${builtinId}`, 'DELETE');
  assert.equal(resetRes.status, 204);
  const afterReset = (await (await api('playbooks')).json()) as Playbook[];
  assert.equal(afterReset.find((p) => p.id === builtinId)!.mode, BUILTIN_PLAYBOOKS[0]!.mode);

  assert.equal((await api(`playbooks/${created.id}`, 'DELETE')).status, 204);
  assert.equal((await api(`playbooks/${created.id}`, 'DELETE')).status, 404);
});

test('remediation opt-in is OFF by default, emergencyStop blocks mutations, and kube-system denylist blocks mutations', async () => {
  currentSnapshot = {
    entities: [
      { id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:dns', kind: 'workload', name: 'coredns', group: 'kube-system', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  makeAutonomousPlaybooks();

  // 1. Default config has remediationEnabled: false -> ZERO mutations!
  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const incReadOnly = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  assert.equal(incReadOnly.status, 'resolved');
  assert.equal(incReadOnly.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  assert.ok(incReadOnly.timeline.some((t) => t.detail.includes('remediationEnabled=false')));

  // 2. Enable remediation, but set emergencyStop: true -> STILL zero mutations!
  enableRemediation({ emergencyStop: true });
  const incStopped = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  assert.equal(incStopped.plannedRemediations.length, 0);
  assert.ok(incStopped.timeline.some((t) => t.detail.includes('emergency stop')));

  // 3. Disable emergencyStop, test kube-system denylist -> blocks mutation on kube-system!
  enableRemediation({ emergencyStop: false });
  const dnsEntity = platform.topology().entities.find((e) => e.name === 'coredns')!;
  currentInspection = makeWorkloadInspection({ namespace: 'kube-system', name: 'coredns' });
  const incDeniedNs = await platform.triggerTroubleshooting({ entityId: dnsEntity.id, mode: 'autonomous' });
  assert.equal(incDeniedNs.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
  assert.ok(incDeniedNs.timeline.some((t) => t.detail.includes('Namespace "kube-system" is blocked')));

  // 4. Emergency stop also blocks approving an already-paused awaiting_approval incident (HTTP 409)
  store.savePlaybook({ ...BUILTIN_PLAYBOOKS[0]!, mode: 'approval_required' });
  currentInspection = makeWorkloadInspection({ namespace: 'prod', name: 'api' });
  const paused = await platform.triggerTroubleshooting({ entityId: apiEntity.id });
  assert.equal(paused.status, 'awaiting_approval');

  enableRemediation({ emergencyStop: true });
  const blockedApprove = await api(`incidents/${paused.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(blockedApprove.status, 409);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
});

test('approval target drift (Service re-route blue->green, resourceVersion change, TTL expiry) returns 409 with ZERO mutations', async () => {
  enableRemediation({ approvalTtlMinutes: 10 });
  currentSnapshot = {
    entities: [
      { id: 'service:web', kind: 'service', name: 'web-svc', group: 'prod', status: 'down' },
      { id: 'workload:blue', kind: 'workload', name: 'blue', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:green', kind: 'workload', name: 'green', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:web', to: 'workload:blue', relation: 'routes_to' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '100' });

  // Case A: Service re-routed from blue -> green after approval request -> 409 stale, zero mutations!
  const svcEntity = platform.topology().entities.find((e) => e.name === 'web-svc')!;
  const pausedRoute = await platform.triggerTroubleshooting({ entityId: svcEntity.id });
  assert.equal(pausedRoute.status, 'awaiting_approval');

  currentSnapshot = {
    ...currentSnapshot,
    links: [{ from: 'service:web', to: 'workload:green', relation: 'routes_to' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  platform.events.emit('change');
  // Force topology cache invalidation via receive or new snapshot:
  store.recordSuccess(connectorId, currentSnapshot, []);
  // Note: platform.receive clears cached topology
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const driftRes1 = await api(`incidents/${pausedRoute.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(driftRes1.status, 409);
  assert.equal(store.getIncident(pausedRoute.id)!.plannedRemediations[0]!.status, 'stale');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
  await platform.resolveIncident(pausedRoute.id);

  // Case B: Deployment resourceVersion changed in cluster after approval request -> 409 stale, zero mutations!
  const blueEntity = platform.topology().entities.find((e) => e.name === 'blue')!;
  const pausedRv = await platform.triggerTroubleshooting({ entityId: blueEntity.id });
  assert.equal(pausedRv.status, 'awaiting_approval');

  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '105' });
  const driftRes2 = await api(`incidents/${pausedRv.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(driftRes2.status, 409);
  assert.equal(store.getIncident(pausedRv.id)!.plannedRemediations[0]!.status, 'stale');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
  await platform.resolveIncident(pausedRv.id);

  // Case C: Approval TTL expired -> 409 expired, zero mutations!
  const pausedExp = await platform.triggerTroubleshooting({ entityId: blueEntity.id });
  assert.equal(pausedExp.status, 'awaiting_approval');
  clockMs += 15 * 60_000; // > 10 min TTL
  const expRes = await api(`incidents/${pausedExp.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(expRes.status, 409);
  assert.equal(store.getIncident(pausedExp.id)!.plannedRemediations[0]!.status, 'expired');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
});

test('cascading Ingress -> Service -> Workload outage opens ONE primary incident with correlatedEntityIds', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1 });
  currentSnapshot = {
    entities: [
      { id: 'ingress:web', kind: 'ingress', name: 'shop.example.com', group: 'prod', status: 'down' },
      { id: 'service:web', kind: 'service', name: 'web-svc', group: 'prod', status: 'down' },
      { id: 'workload:web', kind: 'workload', name: 'web-deploy', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'ingress:web', to: 'service:web', relation: 'routes_to' },
      { from: 'service:web', to: 'workload:web', relation: 'routes_to' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  currentInspection = makeWorkloadInspection({ name: 'web-deploy' });

  const scanRes = await api('scan', 'POST');
  assert.equal(scanRes.status, 200);
  const scan = (await scanRes.json()) as ScanResponse;

  // Verify full ScanResponse shape
  assert.equal(scan.scanned, 3);
  assert.equal(scan.incidentsOpened, 1, 'must open ONLY ONE primary incident instead of 3');
  assert.equal(scan.incidentsResolved, 0);
  assert.equal(scan.opened.length, 1);

  const primary = scan.opened[0]!;
  assert.equal(primary.entityKind, 'workload');
  assert.equal(primary.entityName, 'web-deploy');
  assert.equal(primary.correlatedEntityIds.length, 2);

  await platform.waitForMonitoringIdle();
  const allIncidents = (await (await api('incidents')).json()) as Incident[];
  assert.equal(allIncidents.length, 1);
});

test('debounce ignores single-poll blip, opens on 2nd consecutive down, does NOT reopen while still down, respects cooldown after recovery', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 2, cooldownMinutes: 15 });

  // Baseline (up)
  const baseScan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(baseScan.scanned, 1);
  assert.equal(baseScan.changesDetected, 0);
  assert.equal(baseScan.incidentsOpened, 0);

  // Blip: 1 poll down -> must NOT open (debounce = 2)
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  // Recovers on next poll -> streak resets!
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  // Real outage: poll 1 down (suppressed), poll 2 down (opens 1 incident!)
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  clockMs += 60_000;
  const secondDown = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(secondDown.incidentsOpened, 1);
  await platform.waitForMonitoringIdle();

  // Resolve manually while STILL down -> subsequent scans (even hours later!) must NOT open 96 duplicate incidents!
  const firstId = secondDown.opened[0]!.id;
  await api(`incidents/${firstId}/resolve`, 'POST');

  clockMs += 60 * 60_000; // 1 hour later, still continuously down
  const stillDownScan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(stillDownScan.incidentsOpened, 0, 'continuously down entity must not reopen incidents');

  // Now entity recovers (up), then fails again within cooldown -> suppressed; after cooldown -> opens new incident!
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  // Fail again (2 consecutive scans) after >15m cooldown -> opens 2nd incident, then auto-resolves on recovery!
  clockMs += 20 * 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs += 60_000;
  const reopened = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(reopened.incidentsOpened, 1);
  await platform.waitForMonitoringIdle();

  clockMs += 120_000;
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const resolvedInc = (await (await api(`incidents/${reopened.opened[0]!.id}`)).json()) as Incident;
  assert.equal(resolvedInc.status, 'resolved');
  assert.equal(resolvedInc.restored, true);
  assert.ok(resolvedInc.recoveredAt);
});

test('concurrency race: manual resolve aborts active run and cannot be overwritten; delete forbids active or executed incidents (409)', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // Slow inspectWorkload so we can race manual resolve while active
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls, { inspectDelayMs: 80 });
  const entityId = platform.topology().entities[0]!.id;

  const triggerPromise = api('troubleshoot', 'POST', { entityId });
  // Wait briefly until incident is persisted in investigating state
  await new Promise((r) => setTimeout(r, 15));
  const activeInc = store.listActiveIncidents()[0]!;
  assert.ok(activeInc);

  // Deleting an active incident returns HTTP 409
  assert.equal((await api(`incidents/${activeInc.id}`, 'DELETE')).status, 409);

  // Manually resolve while in-flight -> aborts run and stays resolved
  const resolveRes = await api(`incidents/${activeInc.id}/resolve`, 'POST');
  assert.equal(resolveRes.status, 200);
  await triggerPromise;
  await platform.waitForMonitoringIdle();

  const finalState = store.getIncident(activeInc.id)!;
  assert.equal(finalState.status, 'resolved');
  assert.equal(finalState.resolvedBy, 'local-operator');

  // Now run a normal approval + execute rollback -> deleting an incident with executed remediation MUST return 409!
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  const paused = (await (await api('troubleshoot', 'POST', { entityId })).json()) as Incident;
  assert.equal(paused.status, 'awaiting_approval');
  const approved = (await (await api(`incidents/${paused.id}/approve`, 'POST', { decision: 'approve' })).json()) as Incident;
  assert.equal(approved.status, 'resolved');
  assert.equal(approved.plannedRemediations[0]!.status, 'executed');

  const delExecutedRes = await api(`incidents/${approved.id}`, 'DELETE');
  assert.equal(delExecutedRes.status, 409);

  // Deleting a resolved incident with NO executed remediation (skipped) succeeds with 204
  const paused2 = (await (await api('troubleshoot', 'POST', { entityId })).json()) as Incident;
  await api(`incidents/${paused2.id}/approve`, 'POST', { decision: 'skip' });
  assert.equal((await api(`incidents/${paused2.id}`, 'DELETE')).status, 204);
});

test('RBAC roles, anti-escalation, separate approver, disabled playbook rejection, and immutable audit log', async () => {
  process.env.AUTH_PROXY_ROLE_HEADER = 'x-role';
  process.env.MONITORING_REQUIRE_SEPARATE_APPROVER = 'true';
  enableRemediation();

  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const entityId = platform.topology().entities[0]!.id;

  app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-user' } });

  // Viewer can read actor, incidents, audit -> 200; denied on troubleshoot & config update -> 403
  const actorRes = await api('actor', 'GET', undefined, { 'x-user': 'valerie', 'x-role': 'viewer' });
  assert.equal(actorRes.status, 200);
  assert.deepEqual(await actorRes.json(), {
    actor: 'valerie',
    role: 'viewer',
    authMode: 'proxy',
    verifiedIdentity: true,
  });

  assert.equal((await api('incidents', 'GET', undefined, { 'x-user': 'valerie', 'x-role': 'viewer' })).status, 200);
  assert.equal((await api('troubleshoot', 'POST', { entityId }, { 'x-user': 'valerie', 'x-role': 'viewer' })).status, 403);
  assert.equal(
    (
      await api(
        'config',
        'PUT',
        { enabled: true, cooldownMinutes: 10, autoResolveOnRecovery: true },
        { 'x-user': 'valerie', 'x-role': 'viewer' },
      )
    ).status,
    403,
  );

  // Operator cannot escalate approval_required playbook to autonomous -> 403!
  const escalateRes = await api(
    'troubleshoot',
    'POST',
    { entityId, playbookId: BUILTIN_PLAYBOOKS[0]!.id, mode: 'autonomous' },
    { 'x-user': 'omar', 'x-role': 'operator' },
  );
  assert.equal(escalateRes.status, 403);

  // Disabled playbook is rejected with 400
  store.savePlaybook({ ...BUILTIN_PLAYBOOKS[0]!, id: 'pb-disabled', builtin: false, enabled: false });
  const disabledRes = await api(
    'troubleshoot',
    'POST',
    { entityId, playbookId: 'pb-disabled' },
    { 'x-user': 'omar', 'x-role': 'operator' },
  );
  assert.equal(disabledRes.status, 400);

  // Operator triggers approval_required incident
  const trigRes = await api(
    'troubleshoot',
    'POST',
    { entityId },
    { 'x-user': 'omar', 'x-role': 'operator,approver' },
  );
  assert.equal(trigRes.status, 201);
  const inc = (await trigRes.json()) as Incident;
  assert.equal(inc.status, 'awaiting_approval');
  assert.equal(inc.triggeredBy, 'omar');

  // Self-approval blocked when MONITORING_REQUIRE_SEPARATE_APPROVER=true -> 403!
  const selfApprove = await api(
    `incidents/${inc.id}/approve`,
    'POST',
    { decision: 'approve' },
    { 'x-user': 'omar', 'x-role': 'approver' },
  );
  assert.equal(selfApprove.status, 403);

  // Separate approver succeeds -> 200!
  const otherApprove = await api(
    `incidents/${inc.id}/approve`,
    'POST',
    { decision: 'approve', note: 'LGTM' },
    { 'x-user': 'alice', 'x-role': 'approver' },
  );
  assert.equal(otherApprove.status, 200);
  const approved = (await otherApprove.json()) as Incident;
  assert.equal(approved.status, 'resolved');
  assert.equal(approved.approvedBy, 'alice');

  // Audit log records denials + trigger + approval with actor and role
  const auditRes = await api('audit', 'GET', undefined, { 'x-user': 'valerie', 'x-role': 'viewer' });
  assert.equal(auditRes.status, 200);
  const auditEvents = (await auditRes.json()) as AuditEvent[];
  assert.ok(auditEvents.some((e) => e.actor === 'valerie' && e.outcome === 'denied'));
  assert.ok(auditEvents.some((e) => e.actor === 'omar' && e.action === 'monitoring.troubleshoot.trigger' && e.outcome === 'denied'));
  assert.ok(auditEvents.some((e) => e.actor === 'alice' && e.action === 'monitoring.incident.approve' && e.outcome === 'allowed'));
});

test('AI RCA is strictly opt-in (sendTelemetryToAi) and strictly advisory (cannot overwrite deterministic evidence/changeCorrelation/restorationActions)', async () => {
  enableRemediation({ sendTelemetryToAi: false });
  makeAutonomousPlaybooks();
  currentSnapshot = {
    entities: [{ id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const entityId = platform.topology().entities[0]!.id;

  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'test-key' });
  aiResponder = () =>
    Response.json({
      choices: [
        {
          message: {
            content: JSON.stringify({
              summary: 'AI Advisory Summary: broken image tag api:v2 rolled back.',
              rootCause: 'AI Advisory Root Cause: Deployment revision 2 referenced missing image api:v2.',
              preventiveActions: ['Validate container tags in CI before deploying.'],
              // Attempt to spoof deterministic fields (must be ignored by strict schema + merge!):
              changeCorrelation: { changeDetected: false, summary: 'SPOOFED' },
              restorationActions: ['SPOOFED'],
            }),
          },
        },
      ],
    });

  // 1. Default sendTelemetryToAi: false -> ZERO requests sent to AI even though Advisor is configured!
  const noAiInc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(noAiInc.rca?.generatedBy, 'heuristic');
  assert.equal(aiRequests.length, 0);

  // 2. Enable sendTelemetryToAi: true -> AI enriches summary/rootCause/preventiveActions ONLY!
  enableRemediation({ sendTelemetryToAi: true });
  const aiInc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(aiRequests.length, 1);
  assert.equal(aiInc.rca?.generatedBy, 'ai');
  assert.match(aiInc.rca?.summary ?? '', /^AI Advisory Summary:/);
  assert.equal(aiInc.rca?.changeCorrelation.changeDetected, true, 'deterministic changeCorrelation must NOT be overwritten');
  assert.notEqual(aiInc.rca?.changeCorrelation.summary, 'SPOOFED');
  assert.ok(aiInc.rca?.restorationActions.some((a) => a.includes('Rolled back')), 'deterministic restorationActions must NOT be overwritten');

  // 3. AI provider HTTP 500 -> graceful fallback to heuristic RCA
  aiResponder = () => new Response('upstream error', { status: 500 });
  const fallbackInc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(fallbackInc.status, 'resolved');
  assert.equal(fallbackInc.rca?.generatedBy, 'heuristic');
  assert.ok(fallbackInc.timeline.some((t) => t.title.includes('AI RCA unavailable')));
});

test('rca.impact uses canonical entity IDs, durationSeconds tracks failureObservedAt -> recoveredAt, and upstream dependency outage skips blind restart', async () => {
  enableRemediation();
  makeAutonomousPlaybooks();

  // Topology with downstream service + ingress so rca.impact.downstreamDown is populated with canonical IDs
  currentSnapshot = {
    entities: [
      { id: 'ingress:web', kind: 'ingress', name: 'Shop Ingress', group: 'prod', status: 'down' },
      { id: 'service:web', kind: 'service', name: 'Shop Service', group: 'prod', status: 'down' },
      { id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'ingress:web', to: 'service:web', relation: 'routes_to' },
      { from: 'service:web', to: 'workload:api', relation: 'routes_to' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // Advance clock slightly during verify so recoveredAt - failureObservedAt > 0
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind, opts) {
      clockMs += 45_000;
      return baseOps.verifyWorkloadHealth(ns, name, kind, opts);
    },
  };

  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const svcEntity = platform.topology().entities.find((e) => e.name === 'Shop Service')!;
  const ingEntity = platform.topology().entities.find((e) => e.name === 'Shop Ingress')!;

  const inc = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  assert.equal(inc.status, 'resolved');
  assert.ok(inc.rca);
  assert.ok(inc.rca.impact.downstreamDown.includes(svcEntity.id), 'downstreamDown must contain canonical entity IDs');
  assert.ok(inc.rca.impact.downstreamDown.includes(ingEntity.id));
  assert.ok(!inc.rca.impact.downstreamDown.includes('Shop Service'), 'must not store display names in downstreamDown');
  assert.equal(inc.rca.impact.durationSeconds, 45);
  assert.ok((inc.rca.hypotheses?.length ?? 0) >= 1);

  // Upstream dependency outage: skips blind restart and identifies dependency_outage
  k8sCalls.length = 0;
  currentSnapshot = {
    entities: [
      { id: 'workload:api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'db:orders', kind: 'database', name: 'orders-postgres', group: 'prod', status: 'down' },
    ],
    links: [{ from: 'workload:api', to: 'db:orders', relation: 'connects_to', evidence: 'configured' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  currentInspection = makeWorkloadInspection({
    currentRevision: 1,
    previousRevision: undefined,
    revisionDiff: undefined,
    rolloutAt: undefined,
    failingReasons: [],
    pods: [{ name: 'api-rs1-1', phase: 'Running', ready: false, restarts: 1, containers: [], failingReasons: [] }],
    summary: 'Deployment prod/api: 0/2 pods ready',
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const apiEntity2 = platform.topology().entities.find((e) => e.name === 'api')!;
  const depInc = await platform.triggerTroubleshooting({ entityId: apiEntity2.id, mode: 'autonomous' });
  assert.equal(depInc.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  assert.equal(depInc.rca?.rootCauseCategory, 'dependency_outage');
  assert.equal(depInc.rca?.impact.durationSeconds, undefined, 'unrecovered outage must omit durationSeconds');
});

test('crash reconciliation marks executing remediation as remediated_unverified, investigating as failed, and preserves awaiting_approval', async () => {
  const baseIncident = (id: string, status: Incident['status'], executing = false): Incident => ({
    id,
    version: 1,
    entityId: 'workload:api',
    canonicalTargetKey: `k8s:${connectorId}:prod:Deployment:api`,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'approval_required',
    status,
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: executing ? 1 : 0,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: executing
      ? [
          {
            stepId: 'rollback-deployment',
            action: 'k8s_rollback_deployment',
            title: 'Rollback deployment',
            target: 'prod/api',
            rationale: 'Bad rollout',
            status: 'executing',
            executionPlan: {
              operationId: 'op-crash-123',
              clusterName: 'Prod Cluster',
              connectorId,
              namespace: 'prod',
              resourceKind: 'Deployment',
              resourceName: 'api',
              resourceUid: 'dep-uid-api',
              expectedResourceVersion: '100',
              restoredImages: ['api:v1'],
              diffSummary: [],
              capturedAt: '2026-12-30T18:00:00Z',
              expiresAt: '2026-12-30T19:00:00Z',
              playbookId: BUILTIN_PLAYBOOKS[0]!.id,
            },
          },
        ]
      : [],
  });

  store.saveIncident(baseIncident('inc-inv', 'investigating', false));
  store.saveIncident(baseIncident('inc-rem-exec', 'remediating', true));
  store.saveIncident(baseIncident('inc-wait', 'awaiting_approval', false));

  platform.start();

  const inv = store.getIncident('inc-inv')!;
  const remExec = store.getIncident('inc-rem-exec')!;
  const wait = store.getIncident('inc-wait')!;

  assert.equal(inv.status, 'failed');
  assert.equal(inv.lastError, 'Interrupted by server restart');

  assert.equal(remExec.status, 'remediated_unverified', 'in-flight executing mutation must NOT silently allow blind retry');
  assert.ok(remExec.timeline.some((t) => t.detail.includes('op-crash-123')));

  assert.equal(wait.status, 'awaiting_approval', 'awaiting_approval must survive server restart');
});

test('mass outage circuit breaker forces dry_run, collectPodLogs defaults off, and generate_rca is conditional', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1, massOutageThreshold: 2, collectPodLogs: false });
  makeAutonomousPlaybooks();

  // 2 workloads fail simultaneously (>= massOutageThreshold: 2) -> circuit breaker forces dry_run & logs audit event
  currentSnapshot = {
    entities: [
      { id: 'workload:a', kind: 'workload', name: 'svc-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:b', kind: 'workload', name: 'svc-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const scan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();

  assert.equal(scan.incidentsOpened, 2);
  assert.ok(scan.opened.every((i) => i.mode === 'dry_run'));
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  assert.ok(!k8sCalls.some((c) => c.startsWith('collectPodLogs')), 'collectPodLogs=false must skip log collection');
  assert.ok(
    store.listAuditEvents(50).some((e) => e.action === 'monitoring.circuit_breaker.mass_outage'),
    'mass outage circuit breaker must be audited',
  );

  // Playbook omitting generate_rca must NOT attach RCA
  store.savePlaybook({
    id: 'pb-no-rca',
    name: 'Inspect Only',
    description: 'No RCA step',
    instructions: '',
    enabled: true,
    builtin: false,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [{ id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true }],
  });
  const entityA = platform.topology().entities.find((e) => e.name === 'svc-a')!;
  const noRcaInc = await platform.triggerTroubleshooting({ entityId: entityA.id, playbookId: 'pb-no-rca' });
  assert.equal(noRcaInc.rca, undefined);
});
