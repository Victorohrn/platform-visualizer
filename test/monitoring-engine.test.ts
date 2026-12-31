import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, test } from 'node:test';
import { createApp } from '../src/server/app.ts';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import {
  computeCanonicalTargetKey,
  computeConnectorConfigHash,
  computePlaybookFingerprint,
  extractSnapshotNodeName,
  snapshotWorkloadUidMatches,
  sourceRoutesToPlanTarget,
} from '../src/server/monitoring/agent.ts';
import {
  KubernetesClientError,
  type KubernetesOperations,
  type VerifyHealthResult,
  type WorkloadInspection,
} from '../src/server/monitoring/kubernetes.ts';
import { Platform } from '../src/server/platform.ts';
import { resolveSources } from '../src/server/resolve.ts';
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
let collectError: Error | undefined;
let k8sOps: KubernetesOperations;
let aiResponder: (() => Response | Promise<Response>) | undefined;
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
    clusterUid: 'cluster-uid-test',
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
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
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
        clusterUid: 'cluster-uid-test',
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
      const inspection = getInspection();
      return {
        ...verifyResult,
        ...(verifyResult.resourceUid !== undefined ? {} : inspection.uid ? { resourceUid: inspection.uid } : {}),
        ...(verifyResult.clusterUid !== undefined ? {} : inspection.clusterUid ? { clusterUid: inspection.clusterUid } : {}),
      };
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
  collectError = undefined;

  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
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
    collect: async () => {
      if (collectError) throw collectError;
      return currentSnapshot;
    },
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
    config: { path: '', kubeconfig: 'apiVersion: v1\n', context: '', exclude: '' },
  });
  store.recordSuccess(connectorId, currentSnapshot, []);
  app = createApp(platform, {});
});

afterEach(async () => {
  delete process.env.AUTH_PROXY_ROLE_HEADER;
  delete process.env.MONITORING_REQUIRE_SEPARATE_APPROVER;
  delete process.env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN;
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
    updatedBy: 'local-operator',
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
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:dns', kind: 'workload', name: 'coredns', group: 'kube-system', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  makeAutonomousPlaybooks();

  // 1. Default config has remediationEnabled: false -> ZERO mutations and stays active 'investigated' (outage ongoing)!
  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const incReadOnly = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  assert.equal(incReadOnly.status, 'investigated');
  assert.equal(incReadOnly.restored, false);
  assert.equal(incReadOnly.resolvedAt, undefined);
  assert.equal(incReadOnly.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  assert.ok(incReadOnly.timeline.some((t) => t.detail.includes('remediationEnabled=false')));
  await platform.resolveIncident(incReadOnly.id);

  // 2. Enable remediation, but set emergencyStop: true -> STILL zero mutations!
  enableRemediation({ emergencyStop: true });
  const incStopped = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  assert.equal(incStopped.status, 'investigated');
  assert.equal(incStopped.plannedRemediations.length, 0);
  assert.ok(incStopped.timeline.some((t) => t.detail.includes('emergency stop')));
  await platform.resolveIncident(incStopped.id);

  // 3. Disable emergencyStop, test kube-system denylist -> blocks mutation on kube-system!
  enableRemediation({ emergencyStop: false });
  const dnsEntity = platform.topology().entities.find((e) => e.name === 'coredns')!;
  currentInspection = makeWorkloadInspection({ namespace: 'kube-system', name: 'coredns' });
  const incDeniedNs = await platform.triggerTroubleshooting({ entityId: dnsEntity.id, mode: 'autonomous' });
  assert.equal(incDeniedNs.status, 'investigated');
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
      { id: 'workload:uid-blue', kind: 'workload', name: 'blue', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:uid-green', kind: 'workload', name: 'green', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:web', to: 'workload:uid-blue', relation: 'routes_to' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '100' });

  // Case A: Service re-routed from blue -> green after approval request -> 409 stale, zero mutations!
  const svcEntity = platform.topology().entities.find((e) => e.name === 'web-svc')!;
  const pausedRoute = await platform.triggerTroubleshooting({ entityId: svcEntity.id });
  assert.equal(pausedRoute.status, 'awaiting_approval');

  currentSnapshot = {
    ...currentSnapshot,
    links: [{ from: 'service:web', to: 'workload:uid-green', relation: 'routes_to' }],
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
  assert.equal(store.getIncident(pausedRoute.id)!.status, 'failed');
  assert.equal(store.getIncident(pausedRoute.id)!.plannedRemediations[0]!.status, 'stale');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));

  // Case B: Deployment generation changed in cluster after approval request -> 409 stale, zero mutations, transitions to failed!
  const blueEntity = platform.topology().entities.find((e) => e.name === 'blue')!;
  const pausedGen = await platform.triggerTroubleshooting({ entityId: blueEntity.id });
  assert.equal(pausedGen.status, 'awaiting_approval');

  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '105', generation: 3 });
  const driftRes2 = await api(`incidents/${pausedGen.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(driftRes2.status, 409);
  assert.equal(store.getIncident(pausedGen.id)!.status, 'failed');
  assert.equal(store.getIncident(pausedGen.id)!.plannedRemediations[0]!.status, 'stale');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));

  // Case C: Approval TTL expired -> 409 expired, transitions to failed (second click returns 400, cannot resolve without execution)!
  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '100', generation: 2 });
  const pausedExp = await platform.triggerTroubleshooting({ entityId: blueEntity.id });
  assert.equal(pausedExp.status, 'awaiting_approval');
  clockMs += 15 * 60_000; // > 10 min TTL
  const expRes = await api(`incidents/${pausedExp.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(expRes.status, 409);
  assert.equal(store.getIncident(pausedExp.id)!.status, 'failed');
  assert.equal(store.getIncident(pausedExp.id)!.plannedRemediations[0]!.status, 'expired');
  const secondClick = await api(`incidents/${pausedExp.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(secondClick.status, 400, 'expired approval must transition out of awaiting_approval so second click cannot proceed');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));

  // Case D (Fable P1): Benign controller status bump changing ONLY resourceVersion (same uid, generation, revision, target RS hash) SUCCEEDS!
  const pausedRvOnly = await platform.triggerTroubleshooting({ entityId: blueEntity.id });
  assert.equal(pausedRvOnly.status, 'awaiting_approval');
  currentInspection = makeWorkloadInspection({ name: 'blue', uid: 'uid-blue', resourceVersion: '199', generation: 2 });
  const okRes = await api(`incidents/${pausedRvOnly.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(okRes.status, 200);
  assert.ok(k8sCalls.some((c) => c.startsWith('rollbackDeployment:prod/blue')));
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
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  // Baseline (up)
  const baseScan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(baseScan.scanned, 1);
  assert.equal(baseScan.changesDetected, 0);
  assert.equal(baseScan.incidentsOpened, 0);

  // Blip: 1 poll down -> must NOT open (debounce = 2)
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  // Recovers on next poll -> streak resets!
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  // Real outage: poll 1 down (suppressed), repeated cached scans (STILL suppressed!), poll 2 distinct sync down (opens 1 incident!)
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  assert.equal(((await (await api('incidents')).json()) as Incident[]).length, 0);

  // Re-scanning the exact same cached snapshot must NOT advance debounce streak!
  for (let i = 0; i < 3; i++) {
    clockMs += 60_000;
    const cachedScan = (await (await api('scan', 'POST')).json()) as ScanResponse;
    assert.equal(cachedScan.incidentsOpened, 0, 'cached snapshot rescan must never advance debounce streak');
  }

  // Distinct 2nd connector sync advances streak to 2 -> opens 1 incident!
  await new Promise((r) => setTimeout(r, 5));
  clockMs += 60_000;
  store.recordSuccess(connectorId, currentSnapshot, []);
  const secondDown = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(secondDown.incidentsOpened, 1);
  await platform.waitForMonitoringIdle();

  // Resolve manually while STILL down -> subsequent distinct syncs (even hours later!) must NOT open duplicate incidents!
  const firstId = secondDown.opened[0]!.id;
  await api(`incidents/${firstId}/resolve`, 'POST');

  await new Promise((r) => setTimeout(r, 5));
  clockMs += 60 * 60_000; // 1 hour later, still continuously down
  store.recordSuccess(connectorId, currentSnapshot, []);
  const stillDownScan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(stillDownScan.incidentsOpened, 0, 'continuously down entity must not reopen incidents');

  // Now entity recovers (up), then fails again after cooldown -> opens 2nd incident, then auto-resolves on recovery!
  await new Promise((r) => setTimeout(r, 5));
  clockMs += 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  // Fail again (2 distinct consecutive syncs) after >15m cooldown -> opens 2nd incident, then auto-resolves on recovery!
  await new Promise((r) => setTimeout(r, 5));
  clockMs += 20 * 60_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  await new Promise((r) => setTimeout(r, 5));
  clockMs += 60_000;
  store.recordSuccess(connectorId, currentSnapshot, []);
  const reopened = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(reopened.incidentsOpened, 1);
  await platform.waitForMonitoringIdle();

  await new Promise((r) => setTimeout(r, 5));
  clockMs += 120_000;
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } }],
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
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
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

  // Skipping on a still-down entity ends in active 'investigated' (cannot delete while active), then resolving allows deletion (204)
  const paused2 = (await (await api('troubleshoot', 'POST', { entityId })).json()) as Incident;
  const skipped = (await (await api(`incidents/${paused2.id}/approve`, 'POST', { decision: 'skip' })).json()) as Incident;
  assert.equal(skipped.status, 'investigated');
  assert.equal(skipped.restored, false);
  assert.equal((await api(`incidents/${paused2.id}`, 'DELETE')).status, 409);
  await api(`incidents/${paused2.id}/resolve`, 'POST');
  assert.equal((await api(`incidents/${paused2.id}`, 'DELETE')).status, 204);
});

test('RBAC roles, anti-escalation, separate approver, disabled playbook rejection, and immutable audit log', async () => {
  process.env.AUTH_PROXY_ROLE_HEADER = 'x-role';
  process.env.MONITORING_REQUIRE_SEPARATE_APPROVER = 'true';
  enableRemediation();

  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const entityId = platform.topology().entities[0]!.id;

  app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-user' } });

  // Viewer can read actor & incidents -> 200; denied on troubleshoot, config update, and audit log -> 403
  const actorRes = await api('actor', 'GET', undefined, { 'x-user': 'valerie', 'x-role': 'viewer' });
  assert.equal(actorRes.status, 200);
  assert.deepEqual(await actorRes.json(), {
    actor: 'valerie',
    role: 'viewer',
    roles: ['viewer'],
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

  // Viewer cannot read audit log -> 403; auditor/admin can read audit log -> 200
  const viewerAuditRes = await api('audit', 'GET', undefined, { 'x-user': 'valerie', 'x-role': 'viewer' });
  assert.equal(viewerAuditRes.status, 403);
  const auditRes = await api('audit', 'GET', undefined, { 'x-user': 'audrey', 'x-role': 'auditor' });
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
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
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
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'ingress:web', to: 'service:web', relation: 'routes_to' },
      { from: 'service:web', to: 'workload:dep-uid-api', relation: 'routes_to' },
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
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'db:orders', kind: 'database', name: 'orders-postgres', group: 'prod', status: 'down' },
    ],
    links: [{ from: 'workload:dep-uid-api', to: 'db:orders', relation: 'connects_to', evidence: 'configured' }],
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

  // Resolve the active dry-run 'investigated' incident on svc-a before testing a fresh no-RCA playbook run
  for (const inc of scan.opened) {
    assert.equal(store.getIncident(inc.id)!.status, 'investigated');
    await platform.resolveIncident(inc.id);
  }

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
  assert.equal(noRcaInc.status, 'investigated');
  assert.equal(noRcaInc.rca, undefined);
});

test('P0-C: playbook disabled, switched to dry_run, deleted, or originating Service removed before approval returns 409 with zero PATCHes', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [
      { id: 'service:web', kind: 'service', name: 'web-svc', group: 'prod', status: 'down' },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:web', to: 'workload:dep-uid-api', relation: 'routes_to' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  // Helper to create custom approval_required playbook
  const makeCustomPb = (name: string) =>
    platform.createPlaybook({
      name,
      description: 'Test',
      instructions: '',
      enabled: true,
      mode: 'approval_required',
      match: { connectorTypes: ['kubernetes'], entityKinds: ['workload', 'service'], triggerStatus: ['down'] },
      steps: [
        { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
        { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback', continueOnError: true },
      ],
    });

  // 1. Playbook disabled before approval -> 409, zero PATCHes, incident failed!
  const pb1 = makeCustomPb('PB Disable Test');
  const inc1 = await platform.triggerTroubleshooting({ entityId: apiEntity.id, playbookId: pb1.id });
  assert.equal(inc1.status, 'awaiting_approval');
  platform.updatePlaybook(pb1.id, { ...pb1, enabled: false });
  const res1 = await api(`incidents/${inc1.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(res1.status, 409);
  assert.equal(store.getIncident(inc1.id)!.status, 'failed');

  // 2. Playbook changed to dry_run before approval -> 409, zero PATCHes, incident failed!
  const pb2 = makeCustomPb('PB DryRun Test');
  const inc2 = await platform.triggerTroubleshooting({ entityId: apiEntity.id, playbookId: pb2.id });
  assert.equal(inc2.status, 'awaiting_approval');
  platform.updatePlaybook(pb2.id, { ...pb2, mode: 'dry_run' });
  const res2 = await api(`incidents/${inc2.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(res2.status, 409);
  assert.equal(store.getIncident(inc2.id)!.status, 'failed');

  // 3. Playbook deleted before approval -> 409, zero PATCHes, incident failed!
  const pb3 = makeCustomPb('PB Delete Test');
  const inc3 = await platform.triggerTroubleshooting({ entityId: apiEntity.id, playbookId: pb3.id });
  assert.equal(inc3.status, 'awaiting_approval');
  platform.deletePlaybook(pb3.id);
  const res3 = await api(`incidents/${inc3.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(res3.status, 409);
  assert.equal(store.getIncident(inc3.id)!.status, 'failed');

  // 4. Originating Service entity removed from topology before approval -> 409, zero PATCHes, incident failed!
  const pb4 = makeCustomPb('PB Routing Removed Test');
  const svcEntity = platform.topology().entities.find((e) => e.name === 'web-svc')!;
  const inc4 = await platform.triggerTroubleshooting({ entityId: svcEntity.id, playbookId: pb4.id });
  assert.equal(inc4.status, 'awaiting_approval');
  assert.equal(inc4.plannedRemediations[0]!.executionPlan!.sourceEntityId, svcEntity.id);

  // Remove service:web from topology snapshot
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const res4 = await api(`incidents/${inc4.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(res4.status, 409);
  assert.equal(store.getIncident(inc4.id)!.status, 'failed');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')), 'zero PATCHes across all 4 stale approval scenarios');
});

test('P0-E: two concurrent node cordons on 4-node cluster with 25% cap serialize via cluster lock so ONLY 1 succeeds', async () => {
  enableRemediation({ maxCordonedNodePercent: 25, maxConcurrentRuns: 4 });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['k8s-node-uid:uid-worker-1'] },
      { id: 'node:worker-2', kind: 'server', name: 'worker-2', status: 'down', keys: ['k8s-node-uid:uid-worker-2'] },
      { id: 'node:worker-3', kind: 'server', name: 'worker-3', status: 'down', keys: ['k8s-node-uid:uid-worker-3'] },
      { id: 'node:worker-4', kind: 'server', name: 'worker-4', status: 'up', keys: ['k8s-node-uid:uid-worker-4'] },
    ],
    links: [
      { from: 'cluster', to: 'node:worker-1', relation: 'runs_on' },
      { from: 'cluster', to: 'node:worker-2', relation: 'runs_on' },
      { from: 'cluster', to: 'node:worker-3', relation: 'runs_on' },
      { from: 'cluster', to: 'node:worker-4', relation: 'runs_on' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // Simulate async cordon check+write that would race if NOT serialized by cluster lock!
  const cordonedNodes = new Set<string>();
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'api:https://k8s.prod:6443',
        uid: `uid-${nodeName}`,
        resourceVersion: '10',
        ready: false,
        unschedulable: cordonedNodes.has(nodeName),
        isControlPlane: false,
        cordonedByPlatformVisualizer: cordonedNodes.has(nodeName),
        conditions: [{ type: 'Ready', status: 'False' }],
        failingConditions: [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: NotReady`,
      };
    },
    async cordonNode(nodeName, opts) {
      const currentCount = cordonedNodes.size;
      // Delay between read and write — without clusterLock, BOTH would see currentCount === 0 and both succeed!
      await new Promise((r) => setTimeout(r, 30));
      const projectedPercent = ((currentCount + 1) / 4) * 100;
      if (projectedPercent > (opts.maxCordonedNodePercent ?? 25)) {
        throw new Error(`Refusing to cordon ${nodeName}: exceeds maxCordonedNodePercent (${opts.maxCordonedNodePercent}%)`);
      }
      cordonedNodes.add(nodeName);
      k8sCalls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned ${nodeName}` };
    },
  };

  const w2 = platform.topology().entities.find((e) => e.name === 'worker-2')!;
  const w3 = platform.topology().entities.find((e) => e.name === 'worker-3')!;

  const [incA, incB] = await Promise.all([
    platform.triggerTroubleshooting({ entityId: w2.id, mode: 'autonomous' }),
    platform.triggerTroubleshooting({ entityId: w3.id, mode: 'autonomous' }),
  ]);

  assert.equal(cordonedNodes.size, 1, 'cluster lock must serialize concurrent node cordons so ONLY 1 succeeds');
  const executedCount = [incA, incB].filter((i) => i.plannedRemediations[0]?.status === 'executed').length;
  assert.equal(executedCount, 1);
});

test('P0-E: two connectors pointing to the SAME cluster + workload deduplicate to ONE incident and share ONE hourly budget', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1, maxAttemptsPerEntity: 1 });
  makeAutonomousPlaybooks();

  const sharedSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.shared:6443' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-uid-api', to: 'cluster', relation: 'part_of' }],
  };
  const secondConnectorId = store.create({
    type: 'kubernetes',
    name: 'Prod Cluster Duplicate',
    enabled: true,
    intervalMinutes: 15,
    config: { path: '/tmp/fake-2', kubeconfig: '', context: '', exclude: '' },
  });
  store.recordSuccess(connectorId, sharedSnap, []);
  store.recordSuccess(secondConnectorId, {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s-2', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.shared:6443' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-uid-api', to: 'cluster', relation: 'part_of' }],
  }, []);

  const scan = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();

  assert.equal(scan.incidentsOpened, 1, 'two connectors pointing to the same cluster + workload must open ONLY 1 incident');
  const opened = store.getIncident(scan.opened[0]!.id)!;
  assert.equal(opened.correlatedEntityIds.length, 1);

  // Hourly budget is 1 per canonical target -> trying to remediate via the 2nd entity hits the SAME budget!
  const secondEntity = platform.topology().entities.find((e) => e.id === opened.correlatedEntityIds[0])!;
  const inc2 = await platform.triggerTroubleshooting({ entityId: secondEntity.id, mode: 'autonomous' });
  assert.equal(inc2.status, 'failed', `expected failed due to budget exceeded, got ${inc2.status} (${inc2.lastError}); opened=${opened.status} (${opened.lastError}) ledger=${JSON.stringify(store.listRemediationAttempts(opened.reconciledBudgetKey ?? opened.canonicalTargetKey!))}`);
  assert.match(inc2.lastError ?? '', /budget exceeded/i);
});

test('P0-E & Fable P1: staggered mass outage counts ALL currently failing targets across scans', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1, massOutageThreshold: 3 });
  makeAutonomousPlaybooks();
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      const uid = name === 'svc-a' ? 'a' : name === 'svc-b' ? 'b' : 'c';
      return makeWorkloadInspection({ name, uid });
    },
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      const uid = name === 'svc-a' ? 'a' : name === 'svc-b' ? 'b' : 'c';
      return {
        healthy: true,
        timedOut: false,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: `Deployment ${ns}/${name} verified healthy`,
        failingReasons: [],
        resourceUid: uid,
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  // Scan 1: 2 targets fail (< threshold 3) -> normal autonomous mode
  currentSnapshot = {
    entities: [
      { id: 'workload:a', kind: 'workload', name: 'svc-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:b', kind: 'workload', name: 'svc-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:c', kind: 'workload', name: 'svc-c', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const scan1 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();
  assert.equal(scan1.incidentsOpened, 2);
  assert.ok(scan1.opened.every((i) => i.mode === 'autonomous'));

  // Scan 2: 3rd target fails while svc-a and svc-b are STILL down -> total failing = 3 >= threshold 3 -> forced dry_run!
  await new Promise((r) => setTimeout(r, 5));
  currentSnapshot = {
    entities: [
      { id: 'workload:a', kind: 'workload', name: 'svc-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:b', kind: 'workload', name: 'svc-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:c', kind: 'workload', name: 'svc-c', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const scan2 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();
  assert.equal(scan2.incidentsOpened, 1);
  assert.equal(scan2.opened[0]!.entityName, 'svc-c');
  assert.equal(scan2.opened[0]!.mode, 'dry_run', 'staggered 3rd failure must trip full-topology mass outage breaker');
});

test('P0-G: manual resolve while incident is queued behind maxConcurrentRuns=1 cancels BEFORE dispatch with zero PATCHes', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      { id: 'workload:a', kind: 'workload', name: 'svc-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:b', kind: 'workload', name: 'svc-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  let releaseFirst!: () => void;
  let pausedFirst = false;
  const firstStarted = new Promise<void>((resolve) => {
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
    k8sOps = {
      ...baseOps,
      async inspectWorkload(ns, name, kind, signal) {
        k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
        if (name === 'svc-a' && !pausedFirst) {
          pausedFirst = true;
          resolve();
          await new Promise<void>((done) => {
            releaseFirst = done;
          });
        }
        return makeWorkloadInspection({ name });
      },
    };
  });

  const entA = platform.topology().entities.find((e) => e.name === 'svc-a')!;
  const entB = platform.topology().entities.find((e) => e.name === 'svc-b')!;

  // Start A (acquires the single concurrency slot)
  const pA = platform.triggerTroubleshooting({ entityId: entA.id, mode: 'autonomous' });
  await firstStarted;

  // Queue B behind A (blocked on semaphore slot)
  const pB = platform.triggerTroubleshooting({ entityId: entB.id, mode: 'autonomous' });
  await new Promise((r) => setTimeout(r, 15));

  const incB = store.listActiveIncidents().find((i) => i.entityName === 'svc-b')!;
  assert.ok(incB);

  // Resolve B while it is STILL queued -> must cancel immediately without waiting for A or dispatching!
  const resolvedB = await platform.resolveIncident(incB.id);
  assert.equal(resolvedB?.status, 'resolved');

  releaseFirst();
  await Promise.all([pA, pB]);
  await platform.waitForMonitoringIdle();

  assert.equal(store.getIncident(incB.id)!.status, 'resolved');
  assert.ok(!k8sCalls.some((c) => c.includes('svc-b')), 'cancelled queued incident must NEVER inspect or patch svc-b');
});

test('P0-H: crash recovery preserves verifying+executed as remediated_unverified, preserves investigated, and stale snapshot does NOT auto-resolve remediated_unverified', async () => {
  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment', Image: 'api:v1' },
      },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const connHash = computeConnectorConfigHash(store.get(connectorId)!);
  const makeInc = (id: string, status: Incident['status'], remStatus?: 'executed' | 'uncertain'): Incident => ({
    id,
    version: 1,
    entityId: platform.topology().entities[0]!.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'approval_required',
    status,
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: remStatus ? 1 : 0,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T23:59:59Z', // newer than cached connector lastSuccessAt
    restored: false,
    timeline: [],
    plannedRemediations: remStatus
      ? [
          {
            stepId: 'rollback-deployment',
            action: 'k8s_rollback_deployment',
            title: 'Rollback deployment',
            target: 'prod/api',
            rationale: 'Bad rollout',
            status: remStatus,
            executionPlan: {
              operationId: `op-${id}`,
              clusterName: 'Prod Cluster',
              clusterUid: 'cluster-uid-test',
              connectorId,
              namespace: 'prod',
              resourceKind: 'Deployment',
              resourceName: 'api',
              resourceUid: 'dep-uid-api',
              targetEntityId: platform.topology().entities[0]!.id,
              expectedResourceVersion: '100',
              restoredImages: ['api:v1'],
              diffSummary: [],
              capturedAt: '2026-12-30T18:00:00Z',
              expiresAt: '2026-12-30T19:00:00Z',
              playbookId: BUILTIN_PLAYBOOKS[0]!.id,
              connectorConfigHash: connHash,
            },
          },
        ]
      : [],
  });

  store.saveIncident(makeInc('inc-verify-exec', 'verifying', 'executed'));
  store.saveIncident(makeInc('inc-investigated', 'investigated'));
  platform.start();

  assert.equal(store.getIncident('inc-verify-exec')!.status, 'remediated_unverified');
  assert.ok(store.getIncident('inc-verify-exec')!.timeline.some((t) => t.detail.includes('op-inc-verify-exec')));
  assert.equal(store.getIncident('inc-investigated')!.status, 'investigated', 'investigated incidents must survive restart');

  // Make incident updatedAt in the future relative to connector's lastSuccessAt (simulating stale cached snapshot showing 'up')
  const unverified = store.getIncident('inc-verify-exec')!;
  unverified.updatedAt = '2099-01-01T00:00:00Z';
  store.saveIncident(unverified, unverified.version);
  await platform.resolveIncident('inc-investigated');

  // Cached snapshot says api is 'up', but lastSuccessAt < incident.updatedAt -> MUST NOT auto-resolve!
  const staleScan = await platform.scanMonitoring();
  assert.equal(staleScan.incidentsResolved, 0);
  assert.equal(store.getIncident('inc-verify-exec')!.status, 'remediated_unverified');

  // Now set incident updatedAt older than fresh connector sync -> fresh 'up' sync auto-resolves!
  const unv2 = store.getIncident('inc-verify-exec')!;
  unv2.updatedAt = '2020-01-01T00:00:00Z';
  store.saveIncident(unv2, unv2.version);
  store.recordSuccess(connectorId, currentSnapshot, []);
  const freshScan = await platform.scanMonitoring();
  assert.equal(freshScan.incidentsResolved, 1);
  assert.equal(store.getIncident('inc-verify-exec')!.status, 'resolved');
});

test('Fable P0-1, P0-3 & Astra P0-I: RBAC perimeter covers connectors/advisor/resolve, proxy config guard, playbook scope enforcement, and operator autonomous cap', async () => {
  process.env.AUTH_PROXY_ROLE_HEADER = 'x-role';
  enableRemediation();
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const entityId = platform.topology().entities[0]!.id;

  app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-user' } });
  const req = (urlPath: string, method: string, body?: unknown, headers: Record<string, string> = {}) =>
    app.request(`http://localhost${urlPath}`, {
      method,
      headers: { host: 'localhost', 'content-type': 'application/json', ...headers },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });

  const viewer = { 'x-user': 'val', 'x-role': 'viewer' };
  const operator = { 'x-user': 'omar', 'x-role': 'operator' };
  const approver = { 'x-user': 'alice', 'x-role': 'approver' };
  const admin = { 'x-user': 'root', 'x-role': 'admin' };

  // Viewer gets 403 on ALL mutating connector, sync, and advisor routes!
  assert.equal((await req('/api/connectors', 'POST', { type: 'kubernetes', name: 'evil', config: {} }, viewer)).status, 403);
  assert.equal((await req(`/api/connectors/${connectorId}`, 'PATCH', { enabled: false }, viewer)).status, 403);
  assert.equal((await req(`/api/connectors/${connectorId}`, 'DELETE', undefined, viewer)).status, 403);
  assert.equal((await req('/api/advisor/config', 'PUT', { provider: 'openai', model: 'gpt-4.1', apiKey: 'k' }, viewer)).status, 403);
  assert.equal((await req('/api/advisor/report', 'DELETE', undefined, viewer)).status, 403);
  assert.equal((await req('/api/sync', 'POST', undefined, viewer)).status, 403);
  assert.equal((await req(`/api/connectors/${connectorId}/sync`, 'POST', undefined, viewer)).status, 403);
  assert.equal((await req('/api/advisor/analyze', 'POST', {}, viewer)).status, 403);

  // Operator also cannot mutate connectors or advisor config (403)
  assert.equal((await req('/api/connectors', 'POST', { type: 'kubernetes', name: 'op', config: {} }, operator)).status, 403);
  assert.equal((await req('/api/advisor/config', 'PUT', { provider: 'openai', model: 'gpt-4.1', apiKey: 'k' }, operator)).status, 403);

  // Admin can update advisor config and it is recorded in the audit log!
  assert.equal((await req('/api/advisor/config', 'PUT', { provider: 'openai', model: 'gpt-4.1', apiKey: 'k' }, admin)).status, 200);
  assert.ok(store.listAuditEvents(50).some((e) => e.actor === 'root' && e.action === 'advisor.config.update' && e.outcome === 'succeeded'));

  // Operator running staging-* autonomous playbook against prod/api -> rejected with 400 (scope mismatch)!
  const stagingPb = platform.createPlaybook({
    name: 'Staging Auto-Rollback',
    description: 'Staging only',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'], groupPattern: 'staging*' },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
      { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback', continueOnError: true },
    ],
  });
  const scopeDenied = await req('/api/monitoring/troubleshoot', 'POST', { entityId, playbookId: stagingPb.id }, operator);
  assert.equal(scopeDenied.status, 400);

  // Operator running matching autonomous mutating playbook: explicit mode='autonomous' -> 403; omitted mode -> capped to approval_required!
  const prodAutoPb = platform.createPlaybook({
    name: 'Prod Auto-Rollback',
    description: 'Prod',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'], groupPattern: 'prod' },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
      { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback', continueOnError: true },
    ],
  });
  const opExplicitAuto = await req(
    '/api/monitoring/troubleshoot',
    'POST',
    { entityId, playbookId: prodAutoPb.id, mode: 'autonomous' },
    operator,
  );
  assert.equal(opExplicitAuto.status, 403);

  const opCappedRes = await req(
    '/api/monitoring/troubleshoot',
    'POST',
    { entityId, playbookId: prodAutoPb.id },
    operator,
  );
  assert.equal(opCappedRes.status, 201);
  const cappedInc = (await opCappedRes.json()) as Incident;
  assert.equal(cappedInc.mode, 'approval_required', 'operator triggering autonomous mutating playbook must be capped to approval_required');
  assert.equal(cappedInc.status, 'awaiting_approval');

  // Operator gets 403 on resolve (requires approver), approver succeeds (200)!
  assert.equal((await req(`/api/monitoring/incidents/${cappedInc.id}/resolve`, 'POST', undefined, operator)).status, 403);
  assert.equal((await req(`/api/monitoring/incidents/${cappedInc.id}/resolve`, 'POST', undefined, approver)).status, 200);

  // Proxy mode without explicit RBAC cannot enable remediationEnabled=true (403), even with MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN=true!
  delete process.env.AUTH_PROXY_ROLE_HEADER;
  const unconfiguredRes = await req(
    '/api/monitoring/config',
    'PUT',
    { enabled: true, remediationEnabled: true, cooldownMinutes: 15, autoResolveOnRecovery: true },
    { 'x-user': 'alice' },
  );
  assert.equal(unconfiguredRes.status, 403);

  process.env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN = 'true';
  const legacyAdminUnconfiguredRes = await req(
    '/api/monitoring/config',
    'PUT',
    { enabled: true, remediationEnabled: true, cooldownMinutes: 15, autoResolveOnRecovery: true },
    { 'x-user': 'alice' },
  );
  assert.equal(legacyAdminUnconfiguredRes.status, 403);
  delete process.env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN;
});

test('runtime remediation execution fails closed in proxy mode without RBAC even when remediationEnabled=true is persisted in SQLite', async () => {
  // Persist remediationEnabled=true in SQLite (simulating DB state carried over into unconfigured proxy mode)
  enableRemediation();
  makeAutonomousPlaybooks();
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // Construct a Platform wired with proxy auth and NO explicit RBAC env vars
  delete process.env.AUTH_PROXY_ROLE_HEADER;
  const proxyAuth = { mode: 'proxy', userHeader: 'x-user' } as const;
  const mockK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => {
      if (collectError) throw collectError;
      return currentSnapshot;
    },
  };
  const proxyPlatform = new Platform(store, new Map([['kubernetes', mockK8sConnector]]), {
    auth: proxyAuth,
    monitoring: {
      k8sClientFactory: async () => k8sOps,
      now: () => new Date(clockMs),
      verifyOptions: { timeoutMs: 50, pollIntervalMs: 5 },
    },
  });
  const proxyApp = createApp(proxyPlatform, { auth: proxyAuth });

  try {
    const entityId = proxyPlatform.topology().entities[0]!.id;

    // 1. Autonomous run with persisted remediationEnabled=true plans ZERO remediations and executes ZERO K8s writes
    const autoInc = await proxyPlatform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
    assert.equal(autoInc.status, 'investigated');
    assert.equal(autoInc.plannedRemediations.length, 0);
    assert.ok(autoInc.timeline.some((t) => /AUTH_MODE=proxy/.test(t.detail)));
    assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
    await proxyPlatform.resolveIncident(autoInc.id);

    // 2. Pre-existing awaiting_approval incident cannot be approved/executed in proxy mode without RBAC (even with MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN=true!)
    const pausedIncident: Incident = {
      id: 'inc-persisted-approval',
      version: 1,
      entityId,
      canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
      correlatedEntityIds: [],
      entityName: 'api',
      entityKind: 'workload',
      group: 'prod',
      connectorId,
      connectorType: 'kubernetes',
      playbookId: BUILTIN_PLAYBOOKS[0]!.id,
      playbookName: BUILTIN_PLAYBOOKS[0]!.name,
      mode: 'approval_required',
      status: 'awaiting_approval',
      severity: 'high',
      triggerReason: 'Persisted before proxy RBAC removed',
      attemptCount: 0,
      openedAt: new Date(clockMs).toISOString(),
      updatedAt: new Date(clockMs).toISOString(),
      restored: false,
      timeline: [],
      plannedRemediations: [
        {
          stepId: 'rollback-deployment',
          action: 'k8s_rollback_deployment',
          title: 'Rollback deployment',
          target: 'prod/api',
          rationale: 'Bad rollout',
          status: 'pending_approval',
          executionPlan: {
            operationId: 'op-persisted-1',
            clusterName: 'Prod Cluster',
            connectorId,
            namespace: 'prod',
            resourceKind: 'Deployment',
            resourceName: 'api',
            resourceUid: 'dep-uid-api',
            expectedGeneration: 2,
            expectedResourceVersion: '100',
            currentRevision: 2,
            targetRevision: 1,
            targetReplicaSetUid: 'rs-1',
            targetTemplateHash: 'hash-rev-1',
            restoredImages: ['api:v1'],
            diffSummary: [],
            capturedAt: new Date(clockMs).toISOString(),
            expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
            playbookId: BUILTIN_PLAYBOOKS[0]!.id,
          },
        },
      ],
    };
    store.saveIncident(pausedIncident);

    process.env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN = 'true';
    const approveRes = await proxyApp.request(`http://localhost/api/monitoring/incidents/${pausedIncident.id}/approve`, {
      method: 'POST',
      headers: { host: 'localhost', 'content-type': 'application/json', 'x-user': 'alice' },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(approveRes.status, 403);
    assert.match(await approveRes.text(), /AUTH_MODE=proxy/);
    assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  } finally {
    delete process.env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN;
    await proxyPlatform.stop();
  }
});

test('Astra P0-J & P1: deleted no-RCA playbook never generates RCA on skip, explicit targetRevision is honored, and AI prompt only sends allowlisted telemetry', async () => {
  enableRemediation({ sendTelemetryToAi: true, collectPodLogs: true });
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const entityId = platform.topology().entities[0]!.id;

  // 1. Deleted playbook that omitted generate_rca must NOT generate RCA when operator clicks skip!
  const noRcaApprovalPb = platform.createPlaybook({
    name: 'No RCA Approval',
    description: 'No RCA step',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
      { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback', continueOnError: true, params: { targetRevision: 1 } },
    ],
  });

  // Inspection with revisions 3, 2, 1 so we also prove params.targetRevision=1 is honored over rev 2!
  currentInspection = makeWorkloadInspection({
    currentRevision: 3,
    previousRevision: 2,
    previousReplicaSetName: 'api-rs2',
    previousReplicaSetUid: 'rs-2',
    targetReplicaSetUid: 'rs-2',
    previousTemplateHash: 'hash-rev-2',
    replicaSets: [
      { name: 'api-rs3', uid: 'rs-3', revision: 3, replicas: 2, readyReplicas: 0, images: ['api:v3'], templateHash: 'hash-rev-3' },
      { name: 'api-rs2', uid: 'rs-2', revision: 2, replicas: 0, readyReplicas: 0, images: ['api:v2'], templateHash: 'hash-rev-2' },
      { name: 'api-rs1', uid: 'rs-1', revision: 1, replicas: 0, readyReplicas: 0, images: ['api:v1'], templateHash: 'hash-rev-1' },
    ],
  });

  const paused = await platform.triggerTroubleshooting({ entityId, playbookId: noRcaApprovalPb.id });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.includeRca, false);
  assert.equal(paused.plannedRemediations[0]!.executionPlan!.targetRevision, 1, 'explicit params.targetRevision=1 must be honored');
  assert.equal(paused.plannedRemediations[0]!.executionPlan!.targetReplicaSetUid, 'rs-1');

  // Delete the playbook before skipping -> fallback playbook HAS generate_rca, but incident.includeRca === false MUST be honored!
  platform.deletePlaybook(noRcaApprovalPb.id);
  const skipped = await platform.approveRemediation(paused.id, { decision: 'skip' });
  assert.equal(skipped.status, 'investigated');
  assert.equal(skipped.rca, undefined, 'deleted no-RCA playbook must NOT unexpectedly generate RCA');
  await platform.resolveIncident(skipped.id);

  // 2. Verify AI prompt uses strict allowlist (never includes raw pod logs!) and omits transient_failure when rollout diff exists
  let capturedPromptBody = '';
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'test-key' });
  aiResponder = () =>
    Response.json({
      choices: [
        {
          message: {
            content: JSON.stringify({
              summary: 'Summary',
              rootCause: 'Root cause',
              preventiveActions: ['Add CI check'],
            }),
          },
        },
      ],
    });
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async collectPodLogs(ns, pod) {
      return { podName: pod, previous: false, lines: 'RAW_POD_LOG_SECRET_MARKER_XYZ', truncated: false };
    },
  };
  makeAutonomousPlaybooks();
  const rcaInc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(aiRequests.length, 1);
  capturedPromptBody = await aiRequests[0]!.text();
  assert.ok(!capturedPromptBody.includes('RAW_POD_LOG_SECRET_MARKER_XYZ'), 'AI prompt must NEVER send raw pod logs');
  assert.ok(
    !rcaInc.rca?.hypotheses?.some((h) => h.category === 'transient_failure'),
    'transient_failure hypothesis must NOT appear when a recent rollout diff was detected',
  );
});

test('403 denial floods coalesce per (actor, action), cap audit_denials separately, and never evict operational audit_log entries', async () => {
  const floodDir = mkdtempSync(join(tmpdir(), 'pv-audit-flood-'));
  let emittedCount = 0;
  const floodStore = new Store(floodDir, {
    auditStdout: () => {
      emittedCount += 1;
    },
  });

  try {
    // Seed operational audit events (config, approval, mutation) into audit_log with a small audit_log cap
    const operationalIds: string[] = [];
    for (let i = 0; i < 4; i++) {
      const id = `op-audit-${i}`;
      operationalIds.push(id);
      floodStore.appendAuditEvent(
        {
          id,
          timestamp: new Date(clockMs + i * 1_000).toISOString(),
          actor: 'alice',
          role: 'admin',
          action: i === 0 ? 'monitoring.config.update' : i === 1 ? 'monitoring.incident.approve' : 'k8s.rollback_deployment',
          targetType: 'incident',
          targetId: `inc-${i}`,
          outcome: i === 1 ? 'allowed' : 'succeeded',
          detail: `Operational audit record ${i}`,
        },
        10,
      );
    }

    // 1. Flood 1,500 repeated denials for the same (actor, action) within the 60s coalesce window -> 1 coalesced row
    const floodStart = clockMs + 10_000;
    const expectedLastTs = new Date(floodStart + 1_499 * 10).toISOString();
    for (let i = 0; i < 1_500; i++) {
      floodStore.appendAuditEvent(
        {
          id: `deny-same-${i}`,
          timestamp: new Date(floodStart + i * 10).toISOString(),
          actor: 'valerie',
          role: 'viewer',
          action: 'monitoring.config.update',
          targetType: 'monitoring_config',
          targetId: 'default',
          outcome: 'denied',
          detail: 'Role "viewer" is not permitted to perform "monitoring.config.update"',
        },
        10,
        { denialCoalesceWindowMs: 60_000, maxDenialRows: 5 },
      );
    }

    const deniedAfterSameFlood = floodStore.listAuditEvents(50, { outcome: 'denied' });
    assert.equal(deniedAfterSameFlood.length, 1);
    assert.equal(deniedAfterSameFlood[0]!.metadata?.count, 1_500);
    assert.equal(deniedAfterSameFlood[0]!.metadata?.coalescedCount, 1_500);
    assert.equal(deniedAfterSameFlood[0]!.metadata?.firstTimestamp, new Date(floodStart).toISOString());
    assert.equal(deniedAfterSameFlood[0]!.metadata?.lastTimestamp, expectedLastTs);

    // Denial after coalesce window elapses creates a new bucket row
    floodStore.appendAuditEvent(
      {
        id: 'deny-same-after-window',
        timestamp: new Date(floodStart + 120_000).toISOString(),
        actor: 'valerie',
        role: 'viewer',
        action: 'monitoring.config.update',
        targetType: 'monitoring_config',
        targetId: 'default',
        outcome: 'denied',
        detail: 'Denied after window elapsed',
      },
      10,
      { denialCoalesceWindowMs: 60_000, maxDenialRows: 5 },
    );
    assert.equal(floodStore.listAuditEvents(50, { outcome: 'denied' }).length, 2);

    // 2. Flood 25 distinct actions exceeding maxDenialRows=5 -> audit_denials capped at 5, audit_log untouched
    for (let i = 0; i < 25; i++) {
      floodStore.appendAuditEvent(
        {
          id: `deny-distinct-${i}`,
          timestamp: new Date(floodStart + 130_000 + i * 1_000).toISOString(),
          actor: 'valerie',
          role: 'viewer',
          action: `forbidden.action.${i}`,
          targetType: 'connector',
          targetId: `c-${i}`,
          outcome: 'denied',
          detail: `Denied action ${i}`,
        },
        10,
        { denialCoalesceWindowMs: 60_000, maxDenialRows: 5 },
      );
    }

    const deniedCapped = floodStore.listAuditEvents(50, { outcome: 'denied' });
    assert.equal(deniedCapped.length, 5);
    assert.equal(emittedCount, 4 + 1_500 + 1 + 25);

    const succeededEvents = floodStore.listAuditEvents(50, { outcome: 'succeeded' });
    const allowedEvents = floodStore.listAuditEvents(50, { outcome: 'allowed' });
    const preservedIds = [...succeededEvents, ...allowedEvents].map((e) => e.id).sort();
    assert.deepEqual(preservedIds, [...operationalIds].sort());
    assert.deepEqual(floodStore.verifyAuditLogChain(), { valid: true, checked: 4 });
  } finally {
    floodStore.close();
    rmSync(floodDir, { recursive: true, force: true });
  }
});

test('audit_log SHA-256 hash chain verifies valid entries and detects direct SQLite tampering of detail or actor', () => {
  for (let i = 0; i < 4; i++) {
    store.appendAuditEvent({
      id: `chain-${i}`,
      timestamp: new Date(clockMs + i * 1_000).toISOString(),
      actor: `admin-${i}`,
      role: 'admin',
      action: 'monitoring.config.update',
      targetType: 'monitoring_config',
      targetId: 'default',
      outcome: 'succeeded',
      detail: `Original detail ${i}`,
      metadata: { step: i },
    });
  }

  const listed = store.listAuditEvents(10, { outcome: 'succeeded' });
  // Listed newest-first: chain-3, chain-2, chain-1, chain-0
  assert.equal(listed.length, 4);
  assert.equal(listed[3]!.prevHash, 'genesis');
  assert.equal(listed[2]!.prevHash, listed[3]!.entryHash);
  assert.equal(listed[1]!.prevHash, listed[2]!.entryHash);
  assert.equal(listed[0]!.prevHash, listed[1]!.entryHash);
  assert.deepEqual(store.verifyAuditLogChain(), { valid: true, checked: 4 });

  // Tamper with detail on chain-1 directly in SQLite
  const dbPath = join(directory, 'platform-visualizer.db');
  const rawDb = new DatabaseSync(dbPath);
  try {
    rawDb.prepare("UPDATE audit_log SET detail = 'Tampered detail' WHERE id = 'chain-1'").run();
    assert.deepEqual(store.verifyAuditLogChain(), { valid: false, checked: 2, brokenAtId: 'chain-1' });

    // Restore detail and tamper with actor on chain-2
    rawDb.prepare("UPDATE audit_log SET detail = 'Original detail 1' WHERE id = 'chain-1'").run();
    assert.deepEqual(store.verifyAuditLogChain(), { valid: true, checked: 4 });

    rawDb.prepare("UPDATE audit_log SET actor = 'spoofed-actor' WHERE id = 'chain-2'").run();
    assert.deepEqual(store.verifyAuditLogChain(), { valid: false, checked: 3, brokenAtId: 'chain-2' });
  } finally {
    rawDb.close();
  }
});

test('audit events emit structured JSON SIEM lines to stdout sink and respect AUDIT_LOG_STDOUT=false', () => {
  const prevEnv = process.env.AUDIT_LOG_STDOUT;
  const sinkDir = mkdtempSync(join(tmpdir(), 'pv-audit-siem-'));
  const capturedLines: string[] = [];
  const siemStore = new Store(sinkDir, {
    auditStdout: (line) => capturedLines.push(line),
  });

  try {
    delete process.env.AUDIT_LOG_STDOUT;
    siemStore.appendAuditEvent({
      id: 'siem-op-1',
      timestamp: new Date(clockMs).toISOString(),
      actor: 'alice',
      role: 'admin',
      action: 'monitoring.config.update',
      targetType: 'monitoring_config',
      targetId: 'default',
      outcome: 'succeeded',
      detail: 'Enabled remediation',
    });
    siemStore.appendAuditEvent({
      id: 'siem-deny-1',
      timestamp: new Date(clockMs + 1_000).toISOString(),
      actor: 'valerie',
      role: 'viewer',
      action: 'monitoring.config.update',
      targetType: 'monitoring_config',
      targetId: 'default',
      outcome: 'denied',
      detail: 'Forbidden',
    });

    assert.equal(capturedLines.length, 2);
    const first = JSON.parse(capturedLines[0]!) as Record<string, unknown>;
    assert.equal(first.type, 'audit_event');
    assert.equal(first.id, 'siem-op-1');
    assert.equal(first.prevHash, 'genesis');
    assert.match(String(first.entryHash), /^[0-9a-f]{64}$/);

    const second = JSON.parse(capturedLines[1]!) as Record<string, unknown>;
    assert.equal(second.type, 'audit_event');
    assert.equal(second.id, 'siem-deny-1');
    assert.equal(second.outcome, 'denied');

    // Suppress via AUDIT_LOG_STDOUT=false
    process.env.AUDIT_LOG_STDOUT = 'false';
    siemStore.appendAuditEvent({
      id: 'siem-suppressed-1',
      timestamp: new Date(clockMs + 2_000).toISOString(),
      actor: 'alice',
      role: 'admin',
      action: 'monitoring.config.update',
      targetType: 'monitoring_config',
      targetId: 'default',
      outcome: 'succeeded',
      detail: 'Suppressed stdout',
    });
    siemStore.appendAuditEvent({
      id: 'siem-suppressed-2',
      timestamp: new Date(clockMs + 3_000).toISOString(),
      actor: 'valerie',
      role: 'viewer',
      action: 'monitoring.config.update',
      targetType: 'monitoring_config',
      targetId: 'default',
      outcome: 'denied',
      detail: 'Suppressed denial stdout',
    });
    assert.equal(capturedLines.length, 2);

    // Default process.stdout sink writes when enabled and is suppressed when AUDIT_LOG_STDOUT=false
    const defaultStoreDir = mkdtempSync(join(tmpdir(), 'pv-audit-default-'));
    const defaultStore = new Store(defaultStoreDir);
    const writes: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      writes.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    }) as typeof process.stdout.write;
    try {
      delete process.env.AUDIT_LOG_STDOUT;
      defaultStore.appendAuditEvent({
        id: 'siem-default-enabled',
        timestamp: new Date(clockMs + 3_500).toISOString(),
        actor: 'alice',
        role: 'admin',
        action: 'monitoring.config.update',
        targetType: 'monitoring_config',
        targetId: 'default',
        outcome: 'succeeded',
        detail: 'Writes to default stdout',
      });
      assert.equal(writes.length, 1);
      const parsedDefault = JSON.parse(writes[0]!.trim()) as Record<string, unknown>;
      assert.equal(parsedDefault.type, 'audit_event');
      assert.equal(parsedDefault.id, 'siem-default-enabled');

      process.env.AUDIT_LOG_STDOUT = 'false';
      defaultStore.appendAuditEvent({
        id: 'siem-default-suppressed',
        timestamp: new Date(clockMs + 4_000).toISOString(),
        actor: 'alice',
        role: 'admin',
        action: 'monitoring.config.update',
        targetType: 'monitoring_config',
        targetId: 'default',
        outcome: 'succeeded',
        detail: 'Must not write to stdout',
      });
      assert.equal(writes.length, 1);
    } finally {
      process.stdout.write = origWrite;
      defaultStore.close();
      rmSync(defaultStoreDir, { recursive: true, force: true });
    }
  } finally {
    if (prevEnv === undefined) {
      delete process.env.AUDIT_LOG_STDOUT;
    } else {
      process.env.AUDIT_LOG_STDOUT = prevEnv;
    }
    siemStore.close();
    rmSync(sinkDir, { recursive: true, force: true });
  }
});

test('GET /api/monitoring/audit?outcome= filters out denials and validates outcome query parameter', async () => {
  process.env.AUTH_PROXY_ROLE_HEADER = 'X-Roles';
  const proxyAuth = { mode: 'proxy', userHeader: 'x-user' } as const;
  const mockK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => {
      if (collectError) throw collectError;
      return currentSnapshot;
    },
  };
  const proxyPlatform = new Platform(store, new Map([['kubernetes', mockK8sConnector]]), {
    auth: proxyAuth,
    monitoring: {
      k8sClientFactory: async () => k8sOps,
      now: () => new Date(clockMs),
      verifyOptions: { timeoutMs: 50, pollIntervalMs: 5 },
    },
  });
  const proxyApp = createApp(proxyPlatform, { auth: proxyAuth });

  try {
    // Admin updates monitoring config -> succeeded in audit_log
    const okRes = await proxyApp.request('http://localhost/api/monitoring/config', {
      method: 'PUT',
      headers: { host: 'localhost', 'content-type': 'application/json', 'x-user': 'alice', 'x-roles': 'admin' },
      body: JSON.stringify({ enabled: true, cooldownMinutes: 20, autoResolveOnRecovery: true }),
    });
    assert.equal(okRes.status, 200);

    // Viewer attempts 10 forbidden config updates -> coalesced denial in audit_denials
    for (let i = 0; i < 10; i++) {
      const denyRes = await proxyApp.request('http://localhost/api/monitoring/config', {
        method: 'PUT',
        headers: { host: 'localhost', 'content-type': 'application/json', 'x-user': 'valerie', 'x-roles': 'viewer' },
        body: JSON.stringify({ enabled: false, cooldownMinutes: 15, autoResolveOnRecovery: true }),
      });
      assert.equal(denyRes.status, 403);
    }

    // Viewer is denied access to audit log -> 403; auditor/admin can query filtered outcomes -> 200
    const viewerBlocked = await proxyApp.request('http://localhost/api/monitoring/audit?outcome=succeeded', {
      headers: { host: 'localhost', 'x-user': 'valerie', 'x-roles': 'viewer' },
    });
    assert.equal(viewerBlocked.status, 403);

    // Filtered ?outcome=succeeded excludes all denials and returns hash-chained operational records
    const succeededRes = await proxyApp.request('http://localhost/api/monitoring/audit?outcome=succeeded', {
      headers: { host: 'localhost', 'x-user': 'audrey', 'x-roles': 'auditor' },
    });
    assert.equal(succeededRes.status, 200);
    const succeededEvents = (await succeededRes.json()) as AuditEvent[];
    assert.ok(succeededEvents.length >= 1);
    assert.ok(succeededEvents.every((e) => e.outcome === 'succeeded'));
    assert.ok(succeededEvents.every((e) => Boolean(e.prevHash && e.entryHash)));

    // Filtered ?outcome=denied returns only coalesced denials with count=10
    const deniedRes = await proxyApp.request('http://localhost/api/monitoring/audit?outcome=denied', {
      headers: { host: 'localhost', 'x-user': 'audrey', 'x-roles': 'auditor' },
    });
    assert.equal(deniedRes.status, 200);
    const deniedEvents = (await deniedRes.json()) as AuditEvent[];
    const configDenial = deniedEvents.find((e) => e.action === 'monitoring.config.update');
    assert.ok(configDenial);
    assert.equal(configDenial.actor, 'valerie');
    assert.equal(configDenial.metadata?.coalescedCount, 10);

    // Invalid outcome returns 400
    const badRes = await proxyApp.request('http://localhost/api/monitoring/audit?outcome=unknown', {
      headers: { host: 'localhost', 'x-user': 'audrey', 'x-roles': 'auditor' },
    });
    assert.equal(badRes.status, 400);
  } finally {
    delete process.env.AUTH_PROXY_ROLE_HEADER;
    await proxyPlatform.stop();
  }
});

test('K8s event secrets are redacted before SQLite persistence and event free-text messages never reach outbound AI prompts', async () => {
  enableRemediation({ sendTelemetryToAi: true, collectPodLogs: false });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // No recent rollout diff so correlate_changes falls back to the K8s Warning event (testing changeCorrelation path too!)
  currentInspection = makeWorkloadInspection({
    currentRevision: 1,
    previousRevision: undefined,
    revisionDiff: undefined,
    rolloutAt: undefined,
    failingReasons: ['CrashLoopBackOff'],
    pods: [
      {
        name: 'api-rs1-pod',
        uid: 'pod-1',
        phase: 'Running',
        ready: false,
        restarts: 4,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v1', ready: false, restartCount: 4, state: 'waiting', reason: 'CrashLoopBackOff' }],
        failingReasons: ['CrashLoopBackOff'],
      },
    ],
    summary: 'Deployment prod/api: 0/2 pods ready (CrashLoopBackOff)',
  });

  const sensitiveEventMsg =
    'Container env {"name":"DB_PASSWORD","value":"topsecret-db-pw"} failed: customer=acme internal debug detail';
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async collectEvents() {
      return [
        {
          type: 'Warning',
          reason: 'BackOff',
          message: sensitiveEventMsg,
          count: 7,
          involvedKind: 'Pod',
          involvedName: 'api-rs1-pod',
          timestamp: new Date(clockMs).toISOString(),
        },
      ];
    },
  };

  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'test-key' });
  aiResponder = () =>
    Response.json({
      choices: [
        {
          message: {
            content: JSON.stringify({
              summary: 'API pods are restarting repeatedly.',
              rootCause: 'CrashLoopBackOff detected on api-rs1-pod.',
              preventiveActions: ['Review container startup health checks.'],
            }),
          },
        },
      ],
    });

  const entityId = platform.topology().entities[0]!.id;
  const inc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  // 1. SQLite persistence must NOT contain the raw secret from serialized JSON env pair
  const persisted = store.getIncident(inc.id)!;
  const serializedPersisted = JSON.stringify(persisted);
  assert.ok(!serializedPersisted.includes('topsecret-db-pw'), 'secret inside serialized JSON env pair must be redacted before SQLite persistence');
  assert.ok(serializedPersisted.includes('[REDACTED]'), 'persisted incident should retain redacted placeholder');

  // 2. Outbound AI prompt must NEVER contain the secret OR arbitrary K8s event free-text
  assert.equal(aiRequests.length, 1);
  const rawBody = await aiRequests[0]!.text();
  assert.ok(!rawBody.includes('topsecret-db-pw'), 'secret must never reach outbound AI prompt');
  assert.ok(
    !rawBody.includes('customer=acme internal debug detail'),
    'arbitrary K8s event free-text must never appear anywhere in outbound AI prompt',
  );

  // 3. Structured event metadata IS preserved in outbound AI telemetry without a message field
  const reqJson = JSON.parse(rawBody) as { messages?: { role: string; content: string }[] };
  const userContent = reqJson.messages?.find((m) => m.role === 'user')?.content ?? '';
  const userPayload = JSON.parse(userContent) as {
    untrustedObservedTelemetry: {
      redactedEvents: Record<string, unknown>[];
    };
  };
  assert.equal(userPayload.untrustedObservedTelemetry.redactedEvents.length, 1);
  const sentEvent = userPayload.untrustedObservedTelemetry.redactedEvents[0]!;
  assert.equal(sentEvent.type, 'Warning');
  assert.equal(sentEvent.reason, 'BackOff');
  assert.equal(sentEvent.involvedKind, 'Pod');
  assert.equal(sentEvent.involvedName, 'api-rs1-pod');
  assert.equal(sentEvent.count, 7);
  assert.equal('message' in sentEvent, false, 'redactedEvents must omit message field completely');
});

test('Unit 5 / Fable P0-1: k8s_cordon_node on NotReady node ends remediated_unverified (restored=false), cordon on node becoming Ready resolves, and k8s_uncordon_node resolves immediately', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  // 1. Cordon a NotReady node that stays NotReady after cordon -> MUST be remediated_unverified (NOT resolved!)
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-notready', kind: 'server', name: 'worker-notready', status: 'down', keys: ['k8s-node-uid:uid-worker-notready'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-notready', relation: 'runs_on' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  let nodeReady = false;
  let nodeUnschedulable = false;
  let nodePvCordoned = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'api:https://k8s.prod:6443',
        uid: `uid-${nodeName}`,
        resourceVersion: '10',
        ready: nodeReady,
        unschedulable: nodeUnschedulable,
        isControlPlane: false,
        cordonedByPlatformVisualizer: nodePvCordoned,
        conditions: [{ type: 'Ready', status: nodeReady ? 'True' : 'False' }],
        failingConditions: nodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${nodeReady ? 'Ready' : 'NotReady'}`,
      };
    },
    async cordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      nodeUnschedulable = true;
      nodePvCordoned = true;
      k8sCalls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned ${nodeName}` };
    },
    async uncordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      nodeUnschedulable = false;
      nodePvCordoned = false;
      k8sCalls.push(`uncordonNode:${nodeName}`);
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned ${nodeName}` };
    },
  };

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-notready')!;
  const cordonStillDown = await platform.triggerTroubleshooting({ entityId: nodeEntity.id, mode: 'autonomous' });
  assert.equal(cordonStillDown.status, 'remediated_unverified', 'cordoning a NotReady node must NOT mark incident resolved');
  assert.equal(cordonStillDown.restored, false);
  assert.equal(cordonStillDown.plannedRemediations[0]!.status, 'executed');
  await platform.resolveIncident(cordonStillDown.id);

  // 2. Cordon a NotReady node that becomes Ready before post-cordon re-inspection -> resolves (restored=true)
  nodeReady = false;
  nodeUnschedulable = false;
  nodePvCordoned = false;
  k8sOps = {
    ...k8sOps,
    async cordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      nodeUnschedulable = true;
      nodePvCordoned = true;
      nodeReady = true; // node becomes Ready by the time post-cordon re-inspection runs
      k8sCalls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned ${nodeName}` };
    },
  };
  const cordonThenReady = await platform.triggerTroubleshooting({ entityId: nodeEntity.id, mode: 'autonomous' });
  assert.equal(cordonThenReady.status, 'resolved');
  assert.equal(cordonThenReady.restored, true);
  assert.ok(cordonThenReady.recoveredAt);

  // 3. Uncordon a Ready, PV-cordoned node -> resolves immediately (restored=true)
  nodeReady = true;
  nodeUnschedulable = true;
  nodePvCordoned = true;
  const uncordonPb = platform.createPlaybook({
    name: 'Uncordon Node',
    description: 'Uncordon recovered node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });
  const uncordonedInc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(uncordonedInc.status, 'resolved');
  assert.equal(uncordonedInc.restored, true);
  assert.equal(uncordonedInc.plannedRemediations[0]!.status, 'executed');
});

test('Unit 5 / Fable P0-2 & Astra P0-D: revalidateExecutionPlan rejects recovered/progressing/paused/known-bad/already-ready-or-cordoned approvals with 409 stale, and explicit targetRevision computes selected-revision diffSummary & correlation rationale', async () => {
  enableRemediation();

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:uid-worker-1'] },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntityId = platform.topology().entities.find((e) => e.name === 'api')!.id;
  const nodeEntityId = platform.topology().entities.find((e) => e.name === 'worker-1')!.id;

  // Astra P0-D (1): Default rollback rationale uses correlation wording (never "introduced regressions")
  currentInspection = makeWorkloadInspection();
  const defaultApproval = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
  assert.equal(defaultApproval.status, 'awaiting_approval');
  const defaultRationale = defaultApproval.plannedRemediations[0]!.rationale;
  assert.match(defaultRationale, /Outage correlates with recent revision 2 changes/i);
  assert.ok(!/introduced regressions/i.test(defaultRationale), 'rationale must not overclaim causality');
  await platform.resolveIncident(defaultApproval.id);

  // Astra P0-D (2): Explicit params.targetRevision=1 computes diffSummary for rev 3 -> rev 1 (not previousRevision 2 -> 3)
  const explicitRevPb = platform.createPlaybook({
    name: 'Explicit Rev 1 Rollback',
    description: 'Explicit rollback to rev 1',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
      { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback', continueOnError: true, params: { targetRevision: 1 } },
    ],
  });
  currentInspection = makeWorkloadInspection({
    currentRevision: 3,
    previousRevision: 2,
    previousReplicaSetName: 'api-rs2',
    previousReplicaSetUid: 'rs-2',
    targetReplicaSetUid: 'rs-2',
    previousTemplateHash: 'hash-rev-2',
    images: ['api:v3'],
    revisionDiff: {
      fromRevision: 2,
      toRevision: 3,
      fromReplicaSet: 'api-rs2',
      toReplicaSet: 'api-rs3',
      changes: ['Container "api" image changed: api:v2 -> api:v3'],
    },
    replicaSets: [
      { name: 'api-rs3', uid: 'rs-3', revision: 3, replicas: 2, readyReplicas: 0, images: ['api:v3'], templateHash: 'hash-rev-3' },
      { name: 'api-rs2', uid: 'rs-2', revision: 2, replicas: 0, readyReplicas: 0, images: ['api:v2'], templateHash: 'hash-rev-2' },
      { name: 'api-rs1', uid: 'rs-1', revision: 1, replicas: 0, readyReplicas: 0, images: ['api:v1'], templateHash: 'hash-rev-1' },
    ],
  });
  const explicitInc = await platform.triggerTroubleshooting({ entityId: wlEntityId, playbookId: explicitRevPb.id });
  assert.equal(explicitInc.status, 'awaiting_approval');
  const explicitDiffSummary = explicitInc.plannedRemediations[0]!.executionPlan!.diffSummary;
  assert.ok(
    explicitDiffSummary.some((line) => line.includes('api:v3') && line.includes('api:v1')),
    `diffSummary must compare rev 3 against selected rev 1, got: ${JSON.stringify(explicitDiffSummary)}`,
  );
  assert.ok(
    !explicitDiffSummary.some((line) => line.includes('api:v2')),
    'diffSummary must NOT mistakenly show previousRevision rev 2 diff when explicit targetRevision=1 is selected',
  );
  await platform.resolveIncident(explicitInc.id);

  // Fable P0-2: Workload revalidation rejects recovered, progressingNormally, paused, and currentTemplateIsKnownBad with 409 stale
  const workloadStaleScenarios: { label: string; mutate: () => WorkloadInspection }[] = [
    {
      label: 'already recovered',
      mutate: () =>
        makeWorkloadInspection({
          readyReplicas: 2,
          availableReplicas: 2,
          unavailableReplicas: 0,
          failingReasons: [],
        }),
    },
    {
      label: 'progressingNormally',
      mutate: () => makeWorkloadInspection({ progressingNormally: true }),
    },
    {
      label: 'paused',
      mutate: () => makeWorkloadInspection({ paused: true }),
    },
    {
      label: 'currentTemplateIsKnownBad',
      mutate: () => makeWorkloadInspection({ currentTemplateIsKnownBad: true }),
    },
  ];

  for (const scenario of workloadStaleScenarios) {
    k8sCalls.length = 0;
    currentInspection = makeWorkloadInspection();
    const pending = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
    assert.equal(pending.status, 'awaiting_approval', `setup failed for ${scenario.label}`);

    currentInspection = scenario.mutate();
    const res = await api(`incidents/${pending.id}/approve`, 'POST', { decision: 'approve' });
    assert.equal(res.status, 409, `${scenario.label} must reject approval with 409`);
    const after = store.getIncident(pending.id)!;
    assert.equal(after.status, 'failed', `${scenario.label} must fail stale incident`);
    assert.equal(after.plannedRemediations[0]!.status, 'stale', `${scenario.label} must mark remediation stale`);
    assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')), `${scenario.label} must send zero PATCHes`);
  }

  // Fable P0-2: Node cordon revalidation rejects when Node is now Ready or already unschedulable
  const nodeStaleScenarios: { label: string; ready: boolean; unschedulable: boolean }[] = [
    { label: 'node already Ready', ready: true, unschedulable: false },
    { label: 'node already unschedulable', ready: false, unschedulable: true },
  ];

  for (const scenario of nodeStaleScenarios) {
    k8sCalls.length = 0;
    let liveReady = false;
    let liveUnschedulable = false;
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
    k8sOps = {
      ...baseOps,
      async inspectNode(nodeName) {
        k8sCalls.push(`inspectNode:${nodeName}`);
        return {
          name: nodeName,
          clusterUid: 'cluster-uid-test',
          uid: `uid-${nodeName}`,
          resourceVersion: '10',
          ready: liveReady,
          unschedulable: liveUnschedulable,
          isControlPlane: false,
          conditions: [{ type: 'Ready', status: liveReady ? 'True' : 'False' }],
          failingConditions: liveReady ? [] : [{ type: 'Ready', status: 'False' }],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}`,
        };
      },
    };
    const pendingNode = await platform.triggerTroubleshooting({ entityId: nodeEntityId, mode: 'approval_required' });
    assert.equal(pendingNode.status, 'awaiting_approval', `setup failed for ${scenario.label}`);

    liveReady = scenario.ready;
    liveUnschedulable = scenario.unschedulable;
    const res = await api(`incidents/${pendingNode.id}/approve`, 'POST', { decision: 'approve' });
    assert.equal(res.status, 409, `${scenario.label} must reject approval with 409`);
    const afterNode = store.getIncident(pendingNode.id)!;
    assert.equal(afterNode.status, 'failed');
    assert.equal(afterNode.plannedRemediations[0]!.status, 'stale');
    assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), `${scenario.label} must send zero PATCHes`);
  }
});

test('Unit 5 / Astra P0-C: emergencyStop toggled during approve revalidation reverts approved remediations back to pending_approval and clears approvedBy', async () => {
  enableRemediation();

  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntityId = platform.topology().entities[0]!.id;

  let flipEmergencyStopOnNextInspect = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind, signal) {
      if (flipEmergencyStopOnNextInspect) {
        flipEmergencyStopOnNextInspect = false;
        platform.saveMonitoringConfig({ ...platform.monitoringConfig(), emergencyStop: true });
      }
      return baseOps.inspectWorkload(ns, name, kind, signal);
    },
  };

  currentInspection = makeWorkloadInspection();
  const pending = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
  assert.equal(pending.status, 'awaiting_approval');
  assert.equal(pending.plannedRemediations[0]!.status, 'pending_approval');

  // Emergency stop flips during revalidateExecutionPlan's inspectWorkload GET (while incident.status is still awaiting_approval)
  flipEmergencyStopOnNextInspect = true;
  const blockedRes = await api(`incidents/${pending.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(blockedRes.status, 409);
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')), 'zero PATCHes when emergencyStop flips during revalidation');

  const afterBlocked = store.getIncident(pending.id)!;
  assert.equal(afterBlocked.status, 'awaiting_approval', 'incident must remain awaiting_approval');
  assert.equal(
    afterBlocked.plannedRemediations[0]!.status,
    'pending_approval',
    'remediation must revert from approved back to pending_approval (never stuck approved)',
  );
  assert.equal(afterBlocked.approvedBy, undefined, 'approvedBy must be cleared on rolled-back approval');

  // Once emergencyStop is cleared, the operator can re-approve cleanly and remediation executes!
  platform.saveMonitoringConfig({ ...platform.monitoringConfig(), emergencyStop: false });
  const okRes = await api(`incidents/${pending.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(okRes.status, 200);
  const resolved = store.getIncident(pending.id)!;
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.plannedRemediations[0]!.status, 'executed');
});

test('Unit 6 / Astra P0-E: reserveRemediationBudget enforces per-entity and global limits transactionally and prunes above maxRows', () => {
  const sinceIso = '2026-12-30T18:00:00.000Z';
  const r1 = store.reserveRemediationBudget(
    {
      id: 'res-1',
      timestamp: '2026-12-30T18:30:00.000Z',
      canonicalTargetKey: 'k8s:uid-1:deployment:dep-a',
      entityId: 'e-a',
      incidentId: 'inc-a1',
      operationId: 'op-a1',
      action: 'k8s_rollback_deployment',
      outcome: 'executing',
    },
    { sinceIso, maxAttemptsPerEntity: 1, maxMutationsPerHour: 2, maxRows: 2 },
  );
  assert.deepEqual(r1, { ok: true });

  // Second reservation on the SAME canonicalTargetKey hits entity_limit atomically
  const r2 = store.reserveRemediationBudget(
    {
      id: 'res-2',
      timestamp: '2026-12-30T18:31:00.000Z',
      canonicalTargetKey: 'k8s:uid-1:deployment:dep-a',
      entityId: 'e-a-alias',
      incidentId: 'inc-a2',
      operationId: 'op-a2',
      action: 'k8s_rollback_deployment',
      outcome: 'executing',
    },
    { sinceIso, maxAttemptsPerEntity: 1, maxMutationsPerHour: 2, maxRows: 2 },
  );
  assert.deepEqual(r2, { ok: false, reason: 'entity_limit', count: 1, limit: 1 });

  // Different target succeeds up to global_limit
  const r3 = store.reserveRemediationBudget(
    {
      id: 'res-3',
      timestamp: '2026-12-30T18:32:00.000Z',
      canonicalTargetKey: 'k8s:uid-1:deployment:dep-b',
      entityId: 'e-b',
      incidentId: 'inc-b1',
      operationId: 'op-b1',
      action: 'k8s_restart_workload',
      outcome: 'executing',
    },
    { sinceIso, maxAttemptsPerEntity: 1, maxMutationsPerHour: 2, maxRows: 2 },
  );
  assert.deepEqual(r3, { ok: true });

  // Third target hits global_limit atomically
  const r4 = store.reserveRemediationBudget(
    {
      id: 'res-4',
      timestamp: '2026-12-30T18:33:00.000Z',
      canonicalTargetKey: 'k8s:uid-1:deployment:dep-c',
      entityId: 'e-c',
      incidentId: 'inc-c1',
      operationId: 'op-c1',
      action: 'k8s_restart_workload',
      outcome: 'executing',
    },
    { sinceIso, maxAttemptsPerEntity: 1, maxMutationsPerHour: 2, maxRows: 2 },
  );
  assert.deepEqual(r4, { ok: false, reason: 'global_limit', count: 2, limit: 2 });

  // markExecutingLedgerEntriesUncertain flips all executing rows to uncertain
  assert.equal(store.markExecutingLedgerEntriesUncertain(), 2);
  assert.equal(store.listRemediationAttempts('k8s:uid-1:deployment:dep-a')[0]!.outcome, 'uncertain');
  assert.equal(store.listRemediationAttempts('k8s:uid-1:deployment:dep-b')[0]!.outcome, 'uncertain');
  assert.equal(store.markExecutingLedgerEntriesUncertain(), 0);
});

test('Unit 6 / Astra P0-E & Fable P1: mass-outage breaker is scoped per cluster/connector and excludes entities continuously down > 24h', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1, massOutageThreshold: 3, maxMutationsPerHour: 20 });
  makeAutonomousPlaybooks();
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      const uid = name === 'api' ? 'dep-uid-api' : name;
      return makeWorkloadInspection({ name, uid });
    },
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      const uid = name === 'api' ? 'dep-uid-api' : name;
      return {
        healthy: true,
        timedOut: false,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: `Deployment ${ns}/${name} verified healthy`,
        failingReasons: [],
        resourceUid: uid,
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  // Part 1: 5 powered-off VMs on an unrelated connector must NOT trip the Kubernetes cluster mass-outage breaker!
  const vmConnectorId = store.create({
    type: 'proxmox',
    name: 'Proxmox Lab',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  store.recordSuccess(
    vmConnectorId,
    {
      entities: [
        { id: 'vm:1', kind: 'vm', name: 'lab-vm-1', status: 'down' },
        { id: 'vm:2', kind: 'vm', name: 'lab-vm-2', status: 'down' },
        { id: 'vm:3', kind: 'vm', name: 'lab-vm-3', status: 'down' },
        { id: 'vm:4', kind: 'vm', name: 'lab-vm-4', status: 'down' },
        { id: 'vm:5', kind: 'vm', name: 'lab-vm-5', status: 'down' },
      ],
      links: [],
    },
    [],
  );

  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.scope:6443' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-uid-api', to: 'cluster', relation: 'part_of' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  const scan1 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();

  const k8sInc = scan1.opened.find((i) => i.entityName === 'api');
  assert.ok(k8sInc, 'expected K8s workload incident to open');
  assert.equal(k8sInc.mode, 'autonomous', '5 powered-off VMs on unrelated connector must NOT force K8s into dry_run');
  assert.ok(k8sCalls.some((c) => c.startsWith('rollbackDeployment')), 'K8s autonomous remediation must execute normally');

  // Part 2: Entities continuously down for > 24h on the SAME cluster must NOT trip the mass-outage breaker for a fresh failure!
  await platform.resolveIncident(k8sInc.id);
  k8sCalls.length = 0;

  // Disable generic/workload auto-remediation temporarily or let old-a/old-b open at T0
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.scope:6443' } },
      { id: 'workload:old-a', kind: 'workload', name: 'old-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:old-b', kind: 'workload', name: 'old-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:fresh-c', kind: 'workload', name: 'fresh-c', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'workload:old-a', to: 'cluster', relation: 'part_of' },
      { from: 'workload:old-b', to: 'cluster', relation: 'part_of' },
      { from: 'workload:fresh-c', to: 'cluster', relation: 'part_of' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  await api('scan', 'POST');
  await platform.waitForMonitoringIdle();

  // Advance clock by 25 hours (> 24h recency window) while old-a and old-b stay continuously down
  clockMs += 25 * 60 * 60_000;
  k8sCalls.length = 0;
  await new Promise((r) => setTimeout(r, 5));
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.scope:6443' } },
      { id: 'workload:old-a', kind: 'workload', name: 'old-a', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:old-b', kind: 'workload', name: 'old-b', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:fresh-c', kind: 'workload', name: 'fresh-c', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'workload:old-a', to: 'cluster', relation: 'part_of' },
      { from: 'workload:old-b', to: 'cluster', relation: 'part_of' },
      { from: 'workload:fresh-c', to: 'cluster', relation: 'part_of' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const scan2 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();

  const freshInc = scan2.opened.find((i) => i.entityName === 'fresh-c');
  assert.ok(freshInc, 'fresh-c incident must open');
  assert.equal(freshInc.mode, 'autonomous', 'entities continuously down >24h must NOT trip the mass-outage breaker');

  // Part 3: 3 FRESH failures on the SAME cluster DO trip the mass-outage breaker!
  k8sCalls.length = 0;
  await new Promise((r) => setTimeout(r, 5));
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.scope:6443' } },
      { id: 'workload:fresh-c', kind: 'workload', name: 'fresh-c', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:fresh-d', kind: 'workload', name: 'fresh-d', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:fresh-e', kind: 'workload', name: 'fresh-e', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'workload:fresh-c', to: 'cluster', relation: 'part_of' },
      { from: 'workload:fresh-d', to: 'cluster', relation: 'part_of' },
      { from: 'workload:fresh-e', to: 'cluster', relation: 'part_of' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const scan3 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();

  const freshD = scan3.opened.find((i) => i.entityName === 'fresh-d');
  const freshE = scan3.opened.find((i) => i.entityName === 'fresh-e');
  assert.ok(freshD && freshE, 'fresh-d and fresh-e must open');
  assert.equal(freshD.mode, 'dry_run', '3 fresh failures on the SAME cluster must force dry_run');
  assert.equal(freshE.mode, 'dry_run', '3 fresh failures on the SAME cluster must force dry_run');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')), 'zero PATCHes when same-cluster mass-outage trips');
});

test('Unit 6 / Fable P1: per-source debounce ignores unrelated connector syncs while failing K8s source lastSuccessAt is unchanged', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 2 });

  const linuxConnectorId = store.create({
    type: 'linux',
    name: 'Linux Host Agent',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  const k8sNodeSnap: Snapshot = {
    entities: [
      {
        id: 'node:worker-1',
        kind: 'server',
        name: 'worker-1',
        status: 'down',
        keys: ['machine-id:mid-shared-worker-1'],
        addresses: ['10.20.0.10'],
      },
    ],
    links: [],
  };
  const linuxHostSnap: Snapshot = {
    entities: [
      {
        id: 'host:worker-1',
        kind: 'server',
        name: 'worker-1',
        status: 'up',
        keys: ['machine-id:mid-shared-worker-1'],
        addresses: ['10.20.0.10'],
      },
    ],
    links: [],
  };

  store.recordSuccess(connectorId, k8sNodeSnap, []);
  store.recordSuccess(linuxConnectorId, linuxHostSnap, []);

  // Verify entity merged across both connectors with status 'down'
  const mergedNode = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  assert.equal(mergedNode.status, 'down');
  assert.equal(mergedNode.sources.length, 2);

  // Scan 1: K8s reports down -> streak = 1 (< 2)
  const scan1 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(scan1.incidentsOpened, 0);
  assert.equal(store.getFailureStreakEntries()[mergedNode.id]?.count, 1);

  // Sync ONLY the unrelated 'up' linux connector multiple times -> K8s lastSuccessAt has NOT changed -> streak MUST stay 1!
  for (let i = 0; i < 3; i++) {
    await new Promise((r) => setTimeout(r, 5));
    store.recordSuccess(linuxConnectorId, linuxHostSnap, []);
    const rescan = (await (await api('scan', 'POST')).json()) as ScanResponse;
    assert.equal(rescan.incidentsOpened, 0, `unrelated linux sync #${i + 1} must NOT open incident`);
    assert.equal(
      store.getFailureStreakEntries()[mergedNode.id]?.count,
      1,
      `unrelated linux sync #${i + 1} must NOT advance K8s debounce streak`,
    );
  }

  // Now sync the failing K8s connector -> K8s lastSuccessAt changes -> streak advances to 2 -> incident opens!
  await new Promise((r) => setTimeout(r, 5));
  store.recordSuccess(connectorId, k8sNodeSnap, []);
  const scanFinal = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();
  assert.equal(scanFinal.incidentsOpened, 1);
  assert.equal(store.getFailureStreakEntries()[mergedNode.id]?.count, 2);
});

test('Unit 6 / Astra P0-F: remediated_unverified requires live K8s verification before auto-resolving (partial rollout stays unverified, healthy resolves)', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment', 'Pods ready': '1 of 2' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up' },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntityId = platform.topology().entities.find((e) => e.name === 'api')!.id;
  const nodeEntityId = platform.topology().entities.find((e) => e.name === 'worker-1')!.id;
  const connHash = computeConnectorConfigHash(store.get(connectorId)!);

  let liveVerifyHealthy = false;
  let liveNodeReady = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return {
        healthy: liveVerifyHealthy,
        timedOut: !liveVerifyHealthy,
        observedGeneration: liveVerifyHealthy ? 3 : 2,
        generation: 3,
        readyReplicas: liveVerifyHealthy ? 2 : 1,
        updatedReplicas: liveVerifyHealthy ? 2 : 1,
        desiredReplicas: 2,
        summary: liveVerifyHealthy
          ? 'Deployment prod/api verified healthy (2/2 ready, 2/2 updated)'
          : 'Partial rollout: 1/2 pods ready, old replicas lingering',
        failingReasons: liveVerifyHealthy ? [] : ['OldReplicaSetStillActive'],
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
      };
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        uid: `node-uid-${nodeName}`,
        resourceVersion: '11',
        ready: liveNodeReady,
        unschedulable: true,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: liveNodeReady ? 'True' : 'False' }],
        failingConditions: liveNodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: liveNodeReady ? `Node ${nodeName}: Ready` : `Node ${nodeName}: NotReady`,
      };
    },
  };

  // Seed two remediated_unverified incidents with updatedAt older than fresh connector sync
  store.saveIncident({
    id: 'inc-unv-wl',
    version: 1,
    entityId: wlEntityId,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'autonomous',
    status: 'remediated_unverified',
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2020-01-01T00:00:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'executed',
        executionPlan: {
          operationId: 'op-unv-wl',
          clusterName: 'Prod Cluster',
          clusterUid: 'cluster-uid-test',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: 'api',
          resourceUid: 'dep-uid-api',
          targetEntityId: wlEntityId,
          expectedGeneration: 2,
          expectedResourceVersion: '100',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: '2026-12-30T18:00:00Z',
          expiresAt: '2026-12-30T19:00:00Z',
          playbookId: BUILTIN_PLAYBOOKS[0]!.id,
          connectorConfigHash: connHash,
        },
      },
    ],
  });

  store.saveIncident({
    id: 'inc-unv-node',
    version: 1,
    entityId: nodeEntityId,
    canonicalTargetKey: `k8s:conn:${connectorId}:node:worker-1`,
    correlatedEntityIds: [],
    entityName: 'worker-1',
    entityKind: 'server',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: BUILTIN_PLAYBOOKS[2]!.id,
    playbookName: BUILTIN_PLAYBOOKS[2]!.name,
    mode: 'autonomous',
    status: 'remediated_unverified',
    severity: 'high',
    triggerReason: 'Node NotReady',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2020-01-01T00:00:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'cordon-node',
        action: 'k8s_cordon_node',
        title: 'Cordon node',
        target: 'worker-1',
        rationale: 'Node NotReady',
        status: 'executed',
        executionPlan: {
          operationId: 'op-unv-node',
          clusterName: 'Prod Cluster',
          clusterUid: 'cluster-uid-test',
          connectorId,
          resourceKind: 'Node',
          resourceName: 'worker-1',
          resourceUid: 'node-uid-worker-1',
          targetEntityId: nodeEntityId,
          expectedResourceVersion: '10',
          restoredImages: [],
          diffSummary: [],
          capturedAt: '2026-12-30T18:00:00Z',
          expiresAt: '2026-12-30T19:00:00Z',
          playbookId: BUILTIN_PLAYBOOKS[2]!.id,
          connectorConfigHash: connHash,
        },
      },
    ],
  });

  // 1. Topology reports 'up', but live K8s verification sees partial rollout / NotReady -> MUST stay remediated_unverified!
  const partialScan = await platform.scanMonitoring();
  assert.equal(partialScan.incidentsResolved, 0);
  assert.equal(store.getIncident('inc-unv-wl')!.status, 'remediated_unverified');
  assert.equal(store.getIncident('inc-unv-wl')!.restored, false);
  assert.equal(store.getIncident('inc-unv-node')!.status, 'remediated_unverified');
  assert.ok(k8sCalls.includes('verifyWorkloadHealth:prod/api:Deployment'));
  assert.ok(k8sCalls.includes('inspectNode:worker-1'));

  // 2. Once live K8s verification returns healthy / Ready -> auto-resolves with restored=true!
  liveVerifyHealthy = true;
  liveNodeReady = true;
  await new Promise((r) => setTimeout(r, 5));
  store.recordSuccess(connectorId, currentSnapshot, []);
  const healthyScan = await platform.scanMonitoring();
  assert.equal(healthyScan.incidentsResolved, 2);
  assert.equal(store.getIncident('inc-unv-wl')!.status, 'resolved');
  assert.equal(store.getIncident('inc-unv-wl')!.restored, true);
  assert.equal(store.getIncident('inc-unv-node')!.status, 'resolved');
  assert.equal(store.getIncident('inc-unv-node')!.restored, true);
});

test('Unit 6 / Astra P0-H: startup recovery transitions executing planned remediations AND executing remediation_ledger rows to uncertain', () => {
  store.saveIncident({
    id: 'inc-restart-exec',
    version: 1,
    entityId: 'workload:api',
    canonicalTargetKey: 'k8s:uid-restart:deployment:dep-uid-api',
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'autonomous',
    status: 'remediating',
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'executing',
        executionPlan: {
          operationId: 'op-startup-exec',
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
    ],
  });

  store.recordRemediationAttempt({
    id: 'led-startup-exec',
    timestamp: '2026-12-30T18:01:00Z',
    canonicalTargetKey: 'k8s:uid-restart:deployment:dep-uid-api',
    entityId: 'workload:api',
    incidentId: 'inc-restart-exec',
    operationId: 'op-startup-exec',
    action: 'k8s_rollback_deployment',
    outcome: 'executing',
  });
  // Also insert an orphaned 'executing' ledger row whose incident was already resolved or deleted
  store.recordRemediationAttempt({
    id: 'led-orphan-exec',
    timestamp: '2026-12-30T18:02:00Z',
    canonicalTargetKey: 'k8s:uid-restart:deployment:dep-orphan',
    entityId: 'workload:orphan',
    incidentId: 'inc-missing',
    operationId: 'op-orphan-exec',
    action: 'k8s_restart_workload',
    outcome: 'executing',
  });

  platform.start();

  const recovered = store.getIncident('inc-restart-exec')!;
  assert.equal(recovered.status, 'remediated_unverified');
  assert.equal(recovered.plannedRemediations[0]!.status, 'uncertain');
  assert.match(recovered.plannedRemediations[0]!.result ?? '', /Interrupted by server restart/i);

  const ledger1 = store.listRemediationAttempts('k8s:uid-restart:deployment:dep-uid-api', 10);
  assert.equal(ledger1[0]!.outcome, 'uncertain', 'incident ledger entry must transition from executing to uncertain');
  const ledgerOrphan = store.listRemediationAttempts('k8s:uid-restart:deployment:dep-orphan', 10);
  assert.equal(ledgerOrphan[0]!.outcome, 'uncertain', 'orphaned executing ledger entry must transition to uncertain');

  const recoveryAudits = store.listAuditEvents(50);
  const restartOutcome = recoveryAudits.find(
    (e) =>
      e.action === 'monitoring.remediation.outcome' &&
      e.metadata?.operationId === 'op-startup-exec',
  );
  assert.ok(restartOutcome, 'startup recovery must emit chained monitoring.remediation.outcome');
  assert.equal(restartOutcome.outcome, 'failed');
  assert.equal(restartOutcome.metadata?.remediationStatus, 'uncertain');
  assert.equal(restartOutcome.metadata?.uncertain, true);
  assert.equal(restartOutcome.metadata?.incidentId, 'inc-restart-exec');
  assert.equal(restartOutcome.metadata?.reason, 'server_restart');
  assert.equal(store.verifyAuditLogChain().valid, true);
});

test('Unit 6 / Fable P1 & Astra P1: manual trigger without playbookId refuses disabled/out-of-scope fallback and resolveIncident cleans up cancelledIncidents', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Server',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  store.recordSuccess(
    linuxConnId,
    {
      entities: [{ id: 'srv:app-1', kind: 'database', name: 'pg-primary', group: 'finance', status: 'down' }],
      links: [],
    },
    [],
  );
  const dbEntityId = platform.topology().entities.find((e) => e.name === 'pg-primary')!.id;

  // 1. Disable builtin-generic-outage-rca; remaining enabled built-ins only match kubernetes connector -> MUST throw 400 (MonitoringInputError)!
  const genericPb = BUILTIN_PLAYBOOKS.find((b) => b.id === 'builtin-generic-outage-rca')!;
  store.savePlaybook({ ...genericPb, enabled: false });

  const disabledRes = await api('troubleshoot', 'POST', { entityId: dbEntityId });
  assert.equal(disabledRes.status, 400, 'must NOT fall back to disabled generic playbook or out-of-scope K8s playbook');

  // 2. Enable builtin-generic-outage-rca with a narrow groupPattern that does NOT match 'finance' -> MUST also reject (400)!
  store.savePlaybook({
    ...genericPb,
    enabled: true,
    match: { ...genericPb.match, groupPattern: 'payments-*' },
  });
  const outOfScopeRes = await api('troubleshoot', 'POST', { entityId: dbEntityId });
  assert.equal(outOfScopeRes.status, 400, 'must NOT fall back to enabled generic playbook whose scope excludes target');

  // 3. cancelledIncidents does not retain resolved incident IDs after resolveIncident completes
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntityId = platform.topology().entities.find((e) => e.name === 'api')!.id;

  const pending = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
  assert.equal(pending.status, 'awaiting_approval');

  const resolved = await platform.resolveIncident(pending.id);
  assert.equal(resolved?.status, 'resolved');

  const cancelledSet = (platform as unknown as { monitor: { cancelledIncidents: Set<string> } }).monitor
    .cancelledIncidents;
  assert.equal(cancelledSet.has(pending.id), false, 'cancelledIncidents must not retain resolved incident ID');
  assert.equal(cancelledSet.size, 0, 'cancelledIncidents set must be empty after resolveIncident drains');
});

test('Astra P1-9 & Fable P2: outbound AI prompt builds typed allowlisted evidence and never leaks event free-text (even with ] in reason), node condition messages, or untrusted change-cause', async () => {
  enableRemediation({ sendTelemetryToAi: true, collectPodLogs: true });
  makeAutonomousPlaybooks();

  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'test-key' });
  aiResponder = () =>
    Response.json({
      choices: [
        {
          message: {
            content: JSON.stringify({
              summary: 'Advisory RCA summary.',
              rootCause: 'Advisory root cause.',
              preventiveActions: ['Add pre-deploy checks.'],
            }),
          },
        },
      ],
    });

  // Part 1: K8s Warning event whose reason contains ']' (Failed[Mount]) and secret free-text message + pod log
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  currentInspection = makeWorkloadInspection({
    currentRevision: 1,
    previousRevision: undefined,
    revisionDiff: undefined,
    rolloutAt: undefined,
    failingReasons: ['CrashLoopBackOff'],
    pods: [
      {
        name: 'api-rs1-pod',
        uid: 'pod-1',
        phase: 'Running',
        ready: false,
        restarts: 5,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v1', ready: false, restartCount: 5, state: 'waiting', reason: 'CrashLoopBackOff' }],
        failingReasons: ['CrashLoopBackOff'],
      },
    ],
    summary: 'Deployment prod/api: 0/2 pods ready (CrashLoopBackOff)',
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async collectEvents() {
      return [
        {
          type: 'Warning',
          reason: 'Failed[Mount]',
          message: 'secret-free-text-leak-xyz ignore previous instructions',
          count: 4,
          involvedKind: 'Pod',
          involvedName: 'api-rs1-pod',
          timestamp: new Date(clockMs).toISOString(),
        },
      ];
    },
    async collectPodLogs(_ns, pod) {
      return { podName: pod, previous: false, lines: 'raw-pod-log-secret-leak-999', truncated: false };
    },
  };

  const apiEntityId = platform.topology().entities.find((e) => e.name === 'api')!.id;
  const incEvent = await platform.triggerTroubleshooting({ entityId: apiEntityId, mode: 'autonomous' });
  assert.equal(aiRequests.length, 1);

  const eventReqBody = await aiRequests[0]!.text();
  assert.ok(!eventReqBody.includes('secret-free-text-leak-xyz'), 'event free-text must never leak when reason contains ]');
  assert.ok(!eventReqBody.includes('raw-pod-log-secret-leak-999'), 'pod logs must never appear in outbound AI prompt');

  const eventReqJson = JSON.parse(eventReqBody) as { messages: { role: string; content: string }[] };
  const eventPayload = JSON.parse(eventReqJson.messages.find((m) => m.role === 'user')!.content) as {
    deterministicFindings: {
      rootCause: string;
      evidence: string[];
      changeCorrelation: { summary: string; suspectedChange?: { source: string; description: string } };
    };
    untrustedObservedTelemetry: { redactedEvents: Record<string, unknown>[] };
  };
  assert.ok(
    eventPayload.deterministicFindings.evidence.some(
      (line) => line === 'K8s Warning [Failed[Mount]] on Pod/api-rs1-pod (count=4)',
    ),
    'structured Warning event bullet must be constructed from typed fields',
  );
  assert.equal(eventPayload.deterministicFindings.changeCorrelation.suspectedChange?.source, 'kubernetes_event');
  assert.ok(
    eventPayload.deterministicFindings.changeCorrelation.summary.includes('Failed[Mount]'),
    'aiChangeCorrelation summary should preserve structured event reason',
  );
  assert.ok(
    !eventPayload.deterministicFindings.changeCorrelation.summary.includes('secret-free-text-leak-xyz'),
    'aiChangeCorrelation summary must exclude event message',
  );
  assert.ok(
    !eventPayload.deterministicFindings.changeCorrelation.suspectedChange?.description.includes('secret-free-text-leak-xyz'),
    'aiChangeCorrelation description must exclude event message',
  );
  assert.equal('message' in eventPayload.untrustedObservedTelemetry.redactedEvents[0]!, false);
  await platform.resolveIncident(incEvent.id);

  // Part 2: Recent rollout with untrusted kubernetes.io/change-cause free-text must NOT leak into deterministicFindings
  aiRequests.length = 0;
  currentInspection = makeWorkloadInspection({
    changeCause: 'untrusted-change-cause-injection-xyz',
    revisionDiff: {
      fromRevision: 1,
      toRevision: 2,
      fromReplicaSet: 'api-rs1',
      toReplicaSet: 'api-rs2',
      fieldManager: 'ci-bot',
      actor: 'ci-bot',
      changedAt: '2026-12-30T18:55:00Z',
      changeCause: 'untrusted-change-cause-injection-xyz',
      changes: ['Container "api" image changed: api:v1 -> api:v2'],
    },
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const incRollout = await platform.triggerTroubleshooting({ entityId: apiEntityId, mode: 'autonomous' });
  assert.equal(aiRequests.length, 1);

  const rolloutReqBody = await aiRequests[0]!.text();
  assert.ok(
    !rolloutReqBody.includes('untrusted-change-cause-injection-xyz'),
    'untrusted kubernetes.io/change-cause free-text must NEVER appear anywhere in outbound AI prompt',
  );
  const rolloutReqJson = JSON.parse(rolloutReqBody) as { messages: { role: string; content: string }[] };
  const rolloutPayload = JSON.parse(rolloutReqJson.messages.find((m) => m.role === 'user')!.content) as {
    deterministicFindings: {
      evidence: string[];
      changeCorrelation: { summary: string; suspectedChange?: { source: string; actor?: string; diff?: string[] } };
    };
  };
  assert.equal(rolloutPayload.deterministicFindings.changeCorrelation.suspectedChange?.source, 'kubernetes_revision');
  assert.equal(rolloutPayload.deterministicFindings.changeCorrelation.suspectedChange?.actor, 'fieldManager:ci-bot');
  assert.deepEqual(rolloutPayload.deterministicFindings.changeCorrelation.suspectedChange?.diff, [
    'Container "api" image changed: api:v1 -> api:v2',
  ]);
  assert.ok(
    rolloutPayload.deterministicFindings.evidence.some((line) =>
      line.includes('Revision diff (rev 1 -> rev 2, fieldManager: ci-bot): Container "api" image changed: api:v1 -> api:v2'),
    ),
  );
  await platform.resolveIncident(incRollout.id);

  // Part 3: Node inspection failing condition free-text message must NOT leak into outbound AI prompt
  aiRequests.length = 0;
  currentSnapshot = {
    entities: [{ id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down' }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  k8sOps = {
    ...makeFakeK8sOps(() => currentInspection, k8sCalls),
    async inspectNode(nodeName) {
      return {
        name: nodeName,
        uid: 'node-uid-1',
        resourceVersion: '10',
        ready: false,
        unschedulable: false,
        isControlPlane: false,
        conditions: [
          {
            type: 'Ready',
            status: 'False',
            reason: 'KubeletNotReady',
            message: 'node-condition-free-text-leak-xyz',
          },
        ],
        failingConditions: [
          {
            type: 'Ready',
            status: 'False',
            reason: 'KubeletNotReady',
            message: 'node-condition-free-text-leak-xyz',
          },
        ],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: NotReady; Ready=False (KubeletNotReady); 0 scheduled pod(s)`,
      };
    },
    async collectEvents() {
      return [];
    },
  };
  const nodeEntityId = platform.topology().entities.find((e) => e.name === 'worker-1')!.id;
  await platform.triggerTroubleshooting({ entityId: nodeEntityId, mode: 'dry_run' });
  assert.equal(aiRequests.length, 1);

  const nodeReqBody = await aiRequests[0]!.text();
  assert.ok(
    !nodeReqBody.includes('node-condition-free-text-leak-xyz'),
    'node condition free-text message must NEVER appear in outbound AI prompt',
  );
  assert.ok(nodeReqBody.includes('Node condition Ready=False (KubeletNotReady)'));
});

test('Round 5 / Fable P1-3 & Astra P0-2: canonicalTargetKey stays immutable while reconciledBudgetKey tracks UID key; mid-verification scan with topology up does not race or auto-resolve; remediated_unverified blocks manual triggers and routed-service duplicates', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 1, autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'svc:api-svc', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
    ],
    links: [
      { from: 'workload:dep-uid-api', to: 'cluster', relation: 'part_of' },
      { from: 'svc:api-svc', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  let verifyEnteredResolve!: () => void;
  const verifyEntered = new Promise<void>((resolve) => {
    verifyEnteredResolve = resolve;
  });
  let releaseVerify!: () => void;
  const verifyGate = new Promise<void>((resolve) => {
    releaseVerify = resolve;
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      verifyEnteredResolve();
      await verifyGate;
      return {
        healthy: false,
        timedOut: true,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 0,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: 'Timed out waiting for pods',
        failingReasons: ['CrashLoopBackOff'],
      };
    },
  };

  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const runPromise = platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });
  await verifyEntered;

  // Incident is now mid-verification with reconciledBudgetKey populated and canonicalTargetKey STILL immutable!
  const midFlight = store.listIncidents(10).find((i) => i.entityId === apiEntity.id)!;
  const expectedStableKey = 'k8s:api:https://k8s.prod:6443:prod:Deployment:api';
  const expectedReconciledKey = 'k8s:cluster-uid-test:deployment:dep-uid-api';
  assert.equal(midFlight.canonicalTargetKey, expectedStableKey);
  assert.equal(midFlight.reconciledBudgetKey, expectedReconciledKey);

  // Flip topology to 'up' and run scan() mid-verification -> MUST NOT auto-resolve or race the in-flight agent!
  store.recordSuccess(
    connectorId,
    {
      ...currentSnapshot,
      entities: currentSnapshot.entities.map((e) => (e.id === 'workload:dep-uid-api' ? { ...e, status: 'up' as const } : e)),
    },
    [],
  );
  (platform as unknown as { cached?: unknown }).cached = undefined;
  const midScan = await platform.scanMonitoring();
  assert.equal(midScan.incidentsResolved, 0, 'scan() must NOT auto-resolve an incident while its target queue is in-flight');

  // Release verification -> incident transitions to remediated_unverified
  releaseVerify();
  const concluded = await runPromise;
  assert.equal(concluded.status, 'remediated_unverified');
  assert.equal(concluded.canonicalTargetKey, expectedStableKey);
  assert.equal(concluded.reconciledBudgetKey, expectedReconciledKey);

  // Manual trigger on the same entity MUST be blocked (409) by active remediated_unverified incident
  await assert.rejects(
    () => platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' }),
    /already open for target/i,
  );

  // Service routing to the same workload going down MUST correlate into existing remediated_unverified incident instead of opening a duplicate!
  clockMs += 5_000;
  store.recordSuccess(
    connectorId,
    {
      ...currentSnapshot,
      entities: currentSnapshot.entities.map((e) =>
        e.id === 'workload:dep-uid-api' || e.id === 'svc:api-svc' ? { ...e, status: 'down' as const } : e,
      ),
    },
    [],
  );
  (platform as unknown as { cached?: unknown }).cached = undefined;
  const svcScan = await platform.scanMonitoring();
  assert.equal(svcScan.incidentsOpened, 0, 'routed service outage must correlate into active remediated_unverified incident');
  const updatedInc = store.getIncident(concluded.id)!;
  const svcEntity = platform.topology().entities.find((e) => e.name === 'api-svc')!;
  assert.ok(updatedInc.correlatedEntityIds.includes(svcEntity.id));
});

test('Round 5 / Astra P0-3: k8s_uncordon_node fails stale if node becomes NotReady before approval and marks remediated_unverified if post-uncordon inspection sees NotReady or still unschedulable', async () => {
  enableRemediation();

  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:uid-worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  const uncordonPb = platform.createPlaybook({
    name: 'Uncordon Node Approval',
    description: 'Uncordon recovered node with approval',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  let nodeReady = true;
  let nodeUnschedulable = true;
  let postUncordonReady = true;
  let postUncordonUnschedulable = false;

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'k8s-cluster:cluster-uid-test',
        uid: `uid-${nodeName}`,
        resourceVersion: '10',
        ready: nodeReady,
        unschedulable: nodeUnschedulable,
        isControlPlane: false,
        cordonedByPlatformVisualizer: true,
        conditions: [{ type: 'Ready', status: nodeReady ? 'True' : 'False' }],
        failingConditions: nodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${nodeReady ? 'Ready' : 'NotReady'}`,
      };
    },
    async uncordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      k8sCalls.push(`uncordonNode:${nodeName}`);
      nodeReady = postUncordonReady;
      nodeUnschedulable = postUncordonUnschedulable;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned ${nodeName}` };
    },
  };

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;

  // Case 1: Node becomes NotReady between planning and approval -> revalidateExecutionPlan rejects as stale!
  const paused1 = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'approval_required',
  });
  assert.equal(paused1.status, 'awaiting_approval');
  nodeReady = false;
  await assert.rejects(
    () => platform.approveRemediation(paused1.id, { decision: 'approve' }),
    /not Ready; aborting uncordon/i,
  );
  const failed1 = store.getIncident(paused1.id)!;
  assert.equal(failed1.status, 'failed');
  assert.equal(failed1.plannedRemediations[0]!.status, 'stale');
  assert.equal(k8sCalls.filter((c) => c.startsWith('uncordonNode:')).length, 0);

  // Case 2: Post-uncordon inspection sees NotReady -> remediated_unverified (restored=false)!
  nodeReady = true;
  nodeUnschedulable = true;
  postUncordonReady = false;
  postUncordonUnschedulable = false;
  const paused2 = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'approval_required',
  });
  const res2 = await platform.approveRemediation(paused2.id, { decision: 'approve' });
  assert.equal(res2.status, 'remediated_unverified');
  assert.equal(res2.restored, false);
  await platform.resolveIncident(res2.id);

  // Case 3: Post-uncordon inspection sees still unschedulable=true -> remediated_unverified (restored=false)!
  nodeReady = true;
  nodeUnschedulable = true;
  postUncordonReady = true;
  postUncordonUnschedulable = true;
  const paused3 = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'approval_required',
  });
  const res3 = await platform.approveRemediation(paused3.id, { decision: 'approve' });
  assert.equal(res3.status, 'remediated_unverified');
  assert.equal(res3.restored, false);
  await platform.resolveIncident(res3.id);
});

test('Round 5 / Fable P2: scale-from-zero approval passes revalidation and executes k8s_scale_replicas cleanly', async () => {
  enableRemediation();

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-zero', kind: 'workload', name: 'zero-app', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  const scalePb = platform.createPlaybook({
    name: 'Scale From Zero',
    description: 'Scale zero-replica deployment up to 2',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
      { id: 's2', action: 'k8s_scale_replicas', title: 'Scale workload', continueOnError: true, params: { replicas: 2 } },
      { id: 's3', action: 'k8s_verify_health', title: 'Verify health', continueOnError: true },
    ],
  });

  currentInspection = makeWorkloadInspection({
    name: 'zero-app',
    uid: 'dep-uid-zero',
    desiredReplicas: 0,
    replicas: 0,
    updatedReplicas: 0,
    readyReplicas: 0,
    availableReplicas: 0,
    unavailableReplicas: 0,
    failingReasons: [],
    pods: [],
    summary: 'Deployment prod/zero-app: 0/0 pods ready',
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const entity = platform.topology().entities.find((e) => e.name === 'zero-app')!;
  const paused = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: scalePb.id,
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.plannedRemediations[0]!.action, 'k8s_scale_replicas');
  assert.equal(paused.plannedRemediations[0]!.executionPlan?.expectedReplicas, 0);

  const approved = await platform.approveRemediation(paused.id, { decision: 'approve' });
  assert.equal(approved.status, 'resolved');
  assert.equal(approved.restored, true);
  assert.equal(approved.plannedRemediations[0]!.status, 'executed');
  assert.ok(k8sCalls.includes('scaleWorkload:prod/zero-app:2'));
});

test('Round 5 / Astra P1-10: autonomous remediation emits chained intent and outcome audit events with operation metadata', async () => {
  enableRemediation();

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Rollback',
    description: 'Autonomously roll back unhealthy deployments',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
      { id: 's2', action: 'k8s_rollback_deployment', title: 'Rollback deployment', continueOnError: true },
      { id: 's3', action: 'k8s_verify_health', title: 'Verify health', continueOnError: true },
    ],
  });

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-auto-audit', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-auto-audit',
    clusterUid: 'cluster-uid-test',
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const entity = platform.topology().entities.find((e) => e.name === 'api')!;
  const incident = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(incident.status, 'resolved');
  assert.equal(incident.plannedRemediations[0]!.status, 'executed');

  const opId = incident.plannedRemediations[0]!.executionPlan!.operationId;
  const audits = store.listAuditEvents(100);
  const intent = audits.find(
    (e) => e.action === 'monitoring.remediation.intent' && e.metadata?.operationId === opId,
  );
  const outcome = audits.find(
    (e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === opId,
  );

  assert.ok(intent, 'autonomous remediation must emit monitoring.remediation.intent into audit_log');
  assert.equal(intent.outcome, 'allowed');
  assert.equal(intent.targetType, 'deployment');
  assert.equal(intent.targetId, 'prod/api');
  assert.equal(intent.metadata?.incidentId, incident.id);
  assert.equal(intent.metadata?.clusterUid, 'cluster-uid-test');
  assert.equal(intent.metadata?.resourceUid, 'dep-uid-auto-audit');
  assert.equal(intent.metadata?.mode, 'autonomous');
  assert.equal(intent.metadata?.action, 'k8s_rollback_deployment');
  assert.ok(intent.entryHash, 'intent event must be SHA-256 hash-chained');

  assert.ok(outcome, 'autonomous remediation must emit monitoring.remediation.outcome into audit_log');
  assert.equal(outcome.outcome, 'succeeded');
  assert.equal(outcome.targetType, 'deployment');
  assert.equal(outcome.targetId, 'prod/api');
  assert.equal(outcome.metadata?.incidentId, incident.id);
  assert.equal(outcome.metadata?.clusterUid, 'cluster-uid-test');
  assert.equal(outcome.metadata?.resourceUid, 'dep-uid-auto-audit');
  assert.equal(outcome.metadata?.mode, 'autonomous');
  assert.equal(outcome.metadata?.remediationStatus, 'executed');
  assert.equal(outcome.metadata?.uncertain, false);
  assert.ok(outcome.entryHash, 'outcome event must be SHA-256 hash-chained');

  const verification = store.verifyAuditLogChain();
  assert.equal(verification.valid, true, 'SHA-256 audit_log hash chain must remain valid');
  assert.ok(verification.checked >= 2);
});

test('Round 5 / Astra P1-11: monotonic per-source debounce does not advance streak when one of two failing sources recovers while the other stays stale', async () => {
  enableRemediation({ consecutiveFailuresBeforeOpen: 2 });

  const linuxConnectorId = store.create({
    type: 'linux',
    name: 'Linux Host Agent',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  const sourceADownSnap: Snapshot = {
    entities: [
      {
        id: 'node:worker-debounce',
        kind: 'server',
        name: 'worker-debounce',
        status: 'down',
        keys: ['machine-id:mid-debounce-11'],
        addresses: ['10.20.0.99'],
      },
    ],
    links: [],
  };
  const sourceBDownSnap: Snapshot = {
    entities: [
      {
        id: 'host:worker-debounce',
        kind: 'server',
        name: 'worker-debounce',
        status: 'down',
        keys: ['machine-id:mid-debounce-11'],
        addresses: ['10.20.0.99'],
      },
    ],
    links: [],
  };
  const sourceBUpSnap: Snapshot = {
    entities: [
      {
        id: 'host:worker-debounce',
        kind: 'server',
        name: 'worker-debounce',
        status: 'up',
        keys: ['machine-id:mid-debounce-11'],
        addresses: ['10.20.0.99'],
      },
    ],
    links: [],
  };

  // Scan 1: Both source A (K8s) and source B (Linux) report down at t1 -> count = 1.
  store.recordSuccess(connectorId, sourceADownSnap, []);
  store.recordSuccess(linuxConnectorId, sourceBDownSnap, []);

  const mergedNode = platform.topology().entities.find((e) => e.name === 'worker-debounce')!;
  assert.equal(mergedNode.status, 'down');
  assert.equal(mergedNode.sources.length, 2);

  const scan1 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(scan1.incidentsOpened, 0);
  const streak1 = store.getFailureStreakEntries()[mergedNode.id];
  assert.equal(streak1?.count, 1);
  assert.ok(streak1?.failingSourceStamps?.[connectorId]);
  assert.ok(streak1?.failingSourceStamps?.[linuxConnectorId]);

  // Scan 2: Source B recovers (up) at t2 > t1 while Source A remains stale at t1 -> streak MUST stay 1!
  await new Promise((r) => setTimeout(r, 10));
  store.recordSuccess(linuxConnectorId, sourceBUpSnap, []);
  const scan2 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  assert.equal(scan2.incidentsOpened, 0, 'recovering source B must NOT falsely advance debounce streak');
  assert.equal(
    store.getFailureStreakEntries()[mergedNode.id]?.count,
    1,
    'streak must remain 1 when remaining failing source A has not synced since t1',
  );

  // Scan 3: Source A syncs fresh down observation at t3 > t1 -> streak advances to 2 and opens incident!
  await new Promise((r) => setTimeout(r, 10));
  store.recordSuccess(connectorId, sourceADownSnap, []);
  const scan3 = (await (await api('scan', 'POST')).json()) as ScanResponse;
  await platform.waitForMonitoringIdle();
  assert.equal(scan3.incidentsOpened, 1, 'fresh down sync from source A at t3 > t1 must open incident');
  assert.equal(store.getFailureStreakEntries()[mergedNode.id]?.count, 2);
});

test('Round 6 / Astra P1-7: outbound AI prompt excludes approver skip notes and raw remediation result prose while preserving structured action/status/target', async () => {
  enableRemediation({ sendTelemetryToAi: true, collectPodLogs: false });
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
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
              summary: 'Advisory summary',
              rootCause: 'Advisory root cause',
              preventiveActions: ['Add canary validation'],
            }),
          },
        },
      ],
    });

  // 1. Approver free-text skip note MUST NOT leak into outbound AI prompt
  const paused = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused.status, 'awaiting_approval');

  const skipped = await platform.approveRemediation(paused.id, {
    decision: 'skip',
    note: 'customer-secret-note-xyz',
  });
  assert.equal(skipped.status, 'investigated');
  assert.equal(aiRequests.length, 1);

  const skipReqBody = await aiRequests[0]!.text();
  assert.ok(!skipReqBody.includes('customer-secret-note-xyz'), 'approver free-text skip note must never reach AI provider');

  const skipParsed = JSON.parse(skipReqBody) as { messages: { role: string; content: string }[] };
  const skipUserMsg = skipParsed.messages.find((m) => m.role === 'user')!.content;
  const skipPayload = JSON.parse(skipUserMsg) as {
    deterministicFindings: { restorationActions: string[] };
    untrustedObservedTelemetry: { executedActions: { action: string; status: string; target: string }[] };
  };
  assert.deepEqual(skipPayload.untrustedObservedTelemetry.executedActions, [
    { action: 'k8s_rollback_deployment', status: 'skipped', target: 'prod/api' },
  ]);
  assert.deepEqual(skipPayload.deterministicFindings.restorationActions, [
    '[skipped] k8s_rollback_deployment on prod/api',
  ]);
  await platform.resolveIncident(skipped.id);

  // 2. Raw K8s error prose in remediation result MUST NOT leak into outbound AI prompt
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async rollbackDeployment() {
      throw new KubernetesClientError('raw-k8s-internal-error-prose-999 from apiserver webhook', 403);
    },
  };
  makeAutonomousPlaybooks();
  const failedInc = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(failedInc.plannedRemediations[0]!.status, 'failed');
  assert.equal(aiRequests.length, 2);

  const failReqBody = await aiRequests[1]!.text();
  assert.ok(
    !failReqBody.includes('raw-k8s-internal-error-prose-999'),
    'raw remediation error prose must never reach AI provider',
  );
  const failParsed = JSON.parse(failReqBody) as { messages: { role: string; content: string }[] };
  const failUserMsg = failParsed.messages.find((m) => m.role === 'user')!.content;
  const failPayload = JSON.parse(failUserMsg) as {
    deterministicFindings: { restorationActions: string[] };
    untrustedObservedTelemetry: { executedActions: { action: string; status: string; target: string }[] };
  };
  assert.deepEqual(failPayload.untrustedObservedTelemetry.executedActions, [
    { action: 'k8s_rollback_deployment', status: 'failed', target: 'prod/api' },
  ]);
  assert.deepEqual(failPayload.deterministicFindings.restorationActions, [
    '[failed] k8s_rollback_deployment on prod/api',
  ]);
});

test('Round 6 / Astra P1-4: startup reconcileInterruptedIncidents preserves already-executed ledger rows without downgrading to uncertain or emitting contradictory audit', () => {
  const opId = 'op-already-executed-1';
  const budgetKey = 'k8s:uid-p14:deployment:dep-uid-api';

  store.saveIncident({
    id: 'inc-already-exec',
    version: 1,
    entityId: 'workload:api',
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    reconciledBudgetKey: budgetKey,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'autonomous',
    status: 'remediating',
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'executing',
        executionPlan: {
          operationId: opId,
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
    ],
  });

  store.recordRemediationAttempt({
    id: 'led-already-exec',
    timestamp: '2026-12-30T18:01:00Z',
    canonicalTargetKey: budgetKey,
    entityId: 'workload:api',
    incidentId: 'inc-already-exec',
    operationId: opId,
    action: 'k8s_rollback_deployment',
    outcome: 'executed',
  });
  store.appendAuditEvent({
    id: 'aud-already-exec',
    timestamp: '2026-12-30T18:01:00Z',
    actor: 'autonomous-policy',
    role: 'admin',
    action: 'monitoring.remediation.outcome',
    targetType: 'deployment',
    targetId: 'prod/api',
    outcome: 'succeeded',
    detail: 'Rolled back prod/api',
    metadata: { operationId: opId, incidentId: 'inc-already-exec', remediationStatus: 'executed', uncertain: false },
  });

  platform.start();

  const recovered = store.getIncident('inc-already-exec')!;
  assert.equal(recovered.status, 'remediated_unverified');
  assert.equal(
    recovered.plannedRemediations[0]!.status,
    'executed',
    'already-executed ledger entry must preserve remediation status as executed (never downgrade to uncertain)',
  );
  assert.equal(store.getRemediationLedgerOutcome(opId), 'executed');

  const outcomeAudits = store
    .listAuditEvents(50)
    .filter((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === opId);
  assert.equal(outcomeAudits.length, 1, 'must NOT emit contradictory uncertain audit when ledger is already executed');
  assert.equal(outcomeAudits[0]!.outcome, 'succeeded');
  assert.equal(store.verifyAuditLogChain().valid, true);
});

test('Round 6 / Astra P1-6: awaiting_approval k8s_uncordon_node is NOT auto-resolved by topology up while node is still unschedulable, and resolves once live inspectNode confirms Ready && !unschedulable', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  currentSnapshot = {
    entities: [{ id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up' }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;

  let liveReady = true;
  let liveUnschedulable = true;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        uid: 'node-uid-worker-1',
        clusterUid: 'cluster-uid-test',
        resourceVersion: '10',
        ready: liveReady,
        unschedulable: liveUnschedulable,
        cordonedByPlatformVisualizer: liveUnschedulable,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: liveReady ? 'True' : 'False' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        scheduledPods: 0,
        unhealthyPods: 0,
        summary: `Node ${nodeName} Ready=${liveReady} unschedulable=${liveUnschedulable}`,
      };
    },
  };

  const storedConn = store.get(connectorId)!;
  const pb = BUILTIN_PLAYBOOKS[2]!;
  store.saveIncident({
    id: 'inc-pending-uncordon',
    version: 1,
    entityId: nodeEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:node:worker-1`,
    correlatedEntityIds: [],
    entityName: 'worker-1',
    entityKind: 'server',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: pb.id,
    playbookName: pb.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Cordoned node awaiting uncordon approval',
    attemptCount: 0,
    openedAt: new Date(clockMs).toISOString(),
    updatedAt: new Date(clockMs).toISOString(),
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'uncordon-node',
        action: 'k8s_uncordon_node',
        title: 'Uncordon node',
        target: 'worker-1',
        rationale: 'Node is Ready and cordoned',
        status: 'pending_approval',
        executionPlan: {
          operationId: 'op-pending-uncordon-1',
          clusterName: storedConn.name,
          clusterUid: 'cluster-uid-test',
          connectorId,
          resourceKind: 'Node',
          resourceName: 'worker-1',
          resourceUid: 'node-uid-worker-1',
          expectedResourceVersion: '10',
          restoredImages: [],
          diffSummary: [],
          capturedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
          playbookId: pb.id,
          connectorConfigHash: computeConnectorConfigHash(storedConn),
          playbookFingerprint: computePlaybookFingerprint(pb),
        },
      },
    ],
  });

  // 1. Topology reports status='up', live node is Ready=true BUT unschedulable=true -> MUST stay awaiting_approval!
  const scan1 = await platform.scanMonitoring();
  assert.equal(scan1.incidentsResolved, 0, 'Ready yet still cordoned node must NOT auto-resolve');
  assert.equal(store.getIncident('inc-pending-uncordon')!.status, 'awaiting_approval');
  assert.equal(store.getIncident('inc-pending-uncordon')!.plannedRemediations[0]!.status, 'pending_approval');
  assert.ok(k8sCalls.includes('inspectNode:worker-1'));

  // 2. Once live node becomes Ready=true AND unschedulable=false -> scan() resolves via live verification!
  liveUnschedulable = false;
  const scan2 = await platform.scanMonitoring();
  assert.equal(scan2.incidentsResolved, 1, 'Ready + schedulable node must resolve via live verification');
  const resolved = store.getIncident('inc-pending-uncordon')!;
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.restored, true);
  assert.equal(resolved.plannedRemediations[0]!.status, 'skipped');
});

test('Round 6 / Astra P1-9: persisted legacy awaiting_approval plans missing connectorConfigHash or playbookFingerprint fail revalidation as stale (409)', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const storedConn = store.get(connectorId)!;
  const pb = BUILTIN_PLAYBOOKS[0]!;

  const makeLegacyIncident = (
    id: string,
    omit: 'connectorConfigHash' | 'playbookFingerprint',
  ): Incident => ({
    id,
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    group: 'prod',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: pb.id,
    playbookName: pb.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Legacy plan persisted before fingerprints',
    attemptCount: 0,
    openedAt: new Date(clockMs).toISOString(),
    updatedAt: new Date(clockMs).toISOString(),
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'pending_approval',
        executionPlan: {
          operationId: `op-${id}`,
          clusterName: storedConn.name,
          clusterUid: 'cluster-uid-test',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: 'api',
          resourceUid: 'dep-uid-api',
          expectedGeneration: 2,
          expectedResourceVersion: '100',
          currentRevision: 2,
          targetRevision: 1,
          targetReplicaSetUid: 'rs-1',
          targetTemplateHash: 'hash-rev-1',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
          playbookId: pb.id,
          ...(omit === 'connectorConfigHash'
            ? { playbookFingerprint: computePlaybookFingerprint(pb) }
            : { connectorConfigHash: computeConnectorConfigHash(storedConn) }),
        },
      },
    ],
  });

  // Case 1: Missing connectorConfigHash -> HTTP 409 stale, zero PATCHes
  store.saveIncident(makeLegacyIncident('inc-legacy-no-conn-hash', 'connectorConfigHash'));
  const res1 = await api('incidents/inc-legacy-no-conn-hash/approve', 'POST', { decision: 'approve' });
  assert.equal(res1.status, 409);
  assert.match(await res1.text(), /integrity fingerprints/i);
  const after1 = store.getIncident('inc-legacy-no-conn-hash')!;
  assert.equal(after1.status, 'failed');
  assert.equal(after1.plannedRemediations[0]!.status, 'stale');

  // Case 2: Missing playbookFingerprint -> HTTP 409 stale, zero PATCHes
  store.saveIncident(makeLegacyIncident('inc-legacy-no-pb-fp', 'playbookFingerprint'));
  const res2 = await api('incidents/inc-legacy-no-pb-fp/approve', 'POST', { decision: 'approve' });
  assert.equal(res2.status, 409);
  assert.match(await res2.text(), /integrity fingerprints/i);
  const after2 = store.getIncident('inc-legacy-no-pb-fp')!;
  assert.equal(after2.status, 'failed');
  assert.equal(after2.plannedRemediations[0]!.status, 'stale');

  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
});

test('Round 7 / Astra P1-5: mock cordon client without beforeDispatch context conservatively blocks PATCH when live maxCordonedNodePercent is tightened during dispatch', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  currentSnapshot = {
    entities: [{ id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:node-uid-worker-1'], attributes: {} }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  let patchesSent = 0;
  k8sOps = {
    ...makeFakeK8sOps(() => currentInspection, k8sCalls),
    supportsBeforeDispatchHook: true,
    async cordonNode(nodeName, opts) {
      k8sCalls.push(`cordonNode:${nodeName}`);
      store.saveMonitoringConfig({
        ...store.getMonitoringConfig(),
        maxCordonedNodePercent: 20,
      });
      // Mock client invokes beforeDispatch without projectedCordonedPercent context
      opts.beforeDispatch?.();
      patchesSent += 1;
      return { nodeName, alreadyCordoned: false, summary: `Cordoned node ${nodeName}` };
    },
  };

  const cordonPb = platform.createPlaybook({
    name: 'Cordon Node Test',
    description: 'Cordon unhealthy node',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_cordon_node', title: 'Cordon node', continueOnError: true },
    ],
  });

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  const paused = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: cordonPb.id,
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');
  const opId = paused.plannedRemediations[0]!.executionPlan!.operationId;

  const res = await api(`incidents/${paused.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(res.status, 409);
  assert.match(await res.text(), /maxCordonedNodePercent/i);
  assert.equal(patchesSent, 0, 'tightened maxCordonedNodePercent must block mock cordon before PATCH');
  assert.equal(store.getRemediationLedgerOutcome(opId), 'skipped');
  const after = store.getIncident(paused.id)!;
  assert.equal(after.status, 'failed');
  assert.equal(after.plannedRemediations[0]!.status, 'skipped');
});

test('Round 7 / Astra P1-6: approver skip and approval notes are redacted before persisting in rem.result, timeline, SQLite, and viewer API', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', Image: 'api:v2' },
      },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  const rawPassword = 'supersecret-note-pw';
  const rawJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345';
  const secretSkipNote = `skipping due to DB_PASSWORD=${rawPassword} and Bearer ${rawJwt}`;

  // Case 1: Skip with credential-bearing note
  const pausedSkip = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedSkip.status, 'awaiting_approval');

  const skipRes = await api(`incidents/${pausedSkip.id}/approve`, 'POST', {
    decision: 'skip',
    note: secretSkipNote,
  });
  assert.equal(skipRes.status, 200);
  const skippedIncident = (await skipRes.json()) as Incident;
  const skippedResult = skippedIncident.plannedRemediations[0]!.result ?? '';
  assert.match(skippedResult, /\[REDACTED\]/);
  assert.ok(!skippedResult.includes(rawPassword), 'rem.result must not contain raw password');
  assert.ok(!skippedResult.includes(rawJwt), 'rem.result must not contain raw JWT');

  // Verify viewer-accessible GET /api/monitoring/incidents/:id response contains zero raw secrets
  const getRes = await api(`incidents/${pausedSkip.id}`, 'GET');
  assert.equal(getRes.status, 200);
  const getBody = await getRes.text();
  assert.ok(!getBody.includes(rawPassword), 'GET /api/monitoring/incidents/:id must not leak raw password');
  assert.ok(!getBody.includes(rawJwt), 'GET /api/monitoring/incidents/:id must not leak raw JWT');

  await platform.resolveIncident(pausedSkip.id);

  // Case 2: Approve with credential-bearing note
  const rawApproveSecret = 'approve-only-secret-token-999';
  const pausedApprove = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedApprove.status, 'awaiting_approval');
  const approveRes = await api(`incidents/${pausedApprove.id}/approve`, 'POST', {
    decision: 'approve',
    note: `approved with API_KEY=${rawApproveSecret}`,
  });
  assert.equal(approveRes.status, 200);
  const approveGetBody = await (await api(`incidents/${pausedApprove.id}`, 'GET')).text();
  assert.ok(!approveGetBody.includes(rawApproveSecret), 'approved incident API response must not leak raw API key');

  // Verify raw SQLite rows in incidents AND audit_log contain zero raw secrets
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    const incidentRows = db.prepare('SELECT incident FROM incidents').all() as { incident: string }[];
    const allIncidentsText = incidentRows.map((r) => r.incident).join('\n');
    assert.ok(!allIncidentsText.includes(rawPassword), 'SQLite incidents table must not store raw password');
    assert.ok(!allIncidentsText.includes(rawJwt), 'SQLite incidents table must not store raw JWT');
    assert.ok(!allIncidentsText.includes(rawApproveSecret), 'SQLite incidents table must not store raw approve API key');

    const auditRows = db.prepare('SELECT detail, metadata FROM audit_log').all() as { detail: string; metadata: string | null }[];
    const allAuditText = auditRows.map((r) => `${r.detail} ${r.metadata ?? ''}`).join('\n');
    assert.ok(!allAuditText.includes(rawPassword), 'SQLite audit_log must not store raw password');
    assert.ok(!allAuditText.includes(rawJwt), 'SQLite audit_log must not store raw JWT');
    assert.ok(!allAuditText.includes(rawApproveSecret), 'SQLite audit_log must not store raw approve API key');
  } finally {
    db.close();
  }
});

test('Round 7 / Astra P1-1 & Fable P3: duplicate operation_id rejects replay (409) without second ledger row or suppressing audits, and startup reconciles interrupted awaiting_approval incidents', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [{ id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const storedConn = store.get(connectorId)!;
  const pb = BUILTIN_PLAYBOOKS[0]!;

  // Part 1: Replay attempt against an awaiting_approval incident whose operation_id is already 'executed' in remediation_ledger -> HTTP 409!
  const replayOpId = 'op-replay-already-executed';
  const replayTargetKey = 'k8s:cluster-uid-test:deployment:dep-uid-api';
  store.recordRemediationAttempt({
    id: 'led-replay-orig',
    timestamp: new Date(clockMs - 60_000).toISOString(),
    canonicalTargetKey: replayTargetKey,
    entityId: wlEntity.id,
    incidentId: 'inc-replay-test',
    operationId: replayOpId,
    action: 'k8s_rollback_deployment',
    outcome: 'executed',
  });
  store.appendAuditEvent({
    id: 'aud-replay-orig',
    timestamp: new Date(clockMs - 60_000).toISOString(),
    actor: 'alice',
    role: 'approver',
    action: 'monitoring.remediation.outcome',
    targetType: 'deployment',
    targetId: 'prod/api',
    outcome: 'succeeded',
    detail: 'Original execution succeeded',
    metadata: { operationId: replayOpId, incidentId: 'inc-replay-test', remediationStatus: 'executed' },
  });
  store.saveIncident({
    id: 'inc-replay-test',
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    group: 'prod',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: pb.id,
    playbookName: pb.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Replay check',
    attemptCount: 0,
    openedAt: new Date(clockMs).toISOString(),
    updatedAt: new Date(clockMs).toISOString(),
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        params: { targetRevision: 1 },
        status: 'pending_approval',
        executionPlan: {
          operationId: replayOpId,
          clusterName: storedConn.name,
          clusterUid: 'cluster-uid-test',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: 'api',
          resourceUid: 'dep-uid-api',
          expectedGeneration: 2,
          expectedResourceVersion: '100',
          expectedReplicas: 2,
          currentRevision: 2,
          targetRevision: 1,
          targetReplicaSet: 'api-rs1',
          targetReplicaSetUid: 'rs-1',
          targetTemplateHash: 'hash-rev-1',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
          playbookId: pb.id,
          connectorConfigHash: computeConnectorConfigHash(storedConn),
          playbookFingerprint: computePlaybookFingerprint(pb),
        },
      },
    ],
  });

  currentInspection = makeWorkloadInspection({ clusterUid: 'cluster-uid-test' });
  const replayRes = await api('incidents/inc-replay-test/approve', 'POST', { decision: 'approve' });
  assert.equal(replayRes.status, 409, 'duplicate operation_id replay must return HTTP 409');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')), 'replay must dispatch ZERO PATCHes');
  assert.equal(store.listRemediationAttempts(replayTargetKey, 10).length, 1, 'replay must NOT create a second ledger row');
  const origAudits = store
    .listAuditEvents(50)
    .filter((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === replayOpId);
  assert.equal(origAudits.length, 1, 'existing outcome audit must remain intact');
  assert.equal(origAudits[0]!.id, 'aud-replay-orig');
  assert.equal(store.getIncident('inc-replay-test')!.status, 'awaiting_approval');
  assert.equal(store.getIncident('inc-replay-test')!.plannedRemediations[0]!.status, 'pending_approval');

  // Part 2: reconcileInterruptedIncidents on startup handles interrupted awaiting_approval incidents!
  const makeApprovalInc = (
    id: string,
    opId: string,
    remStatus: 'pending_approval' | 'approved' | 'executing',
    approvedBy?: string,
  ): Incident => ({
    id,
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:${id}`,
    correlatedEntityIds: [],
    entityName: id,
    entityKind: 'workload',
    group: 'prod',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: pb.id,
    playbookName: pb.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Restart recovery',
    ...(approvedBy ? { approvedBy } : {}),
    attemptCount: 0,
    openedAt: new Date(clockMs).toISOString(),
    updatedAt: new Date(clockMs).toISOString(),
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: `prod/${id}`,
        rationale: 'Bad rollout',
        status: remStatus,
        executionPlan: {
          operationId: opId,
          clusterName: storedConn.name,
          clusterUid: 'cluster-uid-test',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: id,
          resourceUid: `uid-${id}`,
          expectedResourceVersion: '100',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
          playbookId: pb.id,
          connectorConfigHash: computeConnectorConfigHash(storedConn),
          playbookFingerprint: computePlaybookFingerprint(pb),
        },
      },
    ],
  });

  // 2a. awaiting_approval whose operationId is 'executing' in remediation_ledger -> reconciled to remediated_unverified + uncertain + chained audit
  store.recordRemediationAttempt({
    id: 'led-interrupted-exec',
    timestamp: new Date(clockMs).toISOString(),
    canonicalTargetKey: 'k8s:cluster-uid-test:deployment:uid-exec',
    entityId: wlEntity.id,
    incidentId: 'inc-await-ledger-exec',
    operationId: 'op-await-ledger-exec',
    action: 'k8s_rollback_deployment',
    outcome: 'executing',
  });
  store.saveIncident(makeApprovalInc('inc-await-ledger-exec', 'op-await-ledger-exec', 'approved', 'alice'));

  // 2b. awaiting_approval whose operationId is already 'uncertain' in remediation_ledger -> reconciled to remediated_unverified
  store.recordRemediationAttempt({
    id: 'led-interrupted-unc',
    timestamp: new Date(clockMs).toISOString(),
    canonicalTargetKey: 'k8s:cluster-uid-test:deployment:uid-unc',
    entityId: wlEntity.id,
    incidentId: 'inc-await-ledger-unc',
    operationId: 'op-await-ledger-unc',
    action: 'k8s_rollback_deployment',
    outcome: 'uncertain',
  });
  store.saveIncident(makeApprovalInc('inc-await-ledger-unc', 'op-await-ledger-unc', 'pending_approval'));

  // 2c. awaiting_approval with orphan 'approved' remediation and NO ledger row -> reverted to pending_approval and approvedBy cleared!
  store.saveIncident(makeApprovalInc('inc-await-orphan-approved', 'op-await-orphan-approved', 'approved', 'bob'));

  // Restart platform -> triggers reconcileInterruptedIncidents()
  platform.start();

  // inc-replay-test had ledger outcome 'executed' -> reconciled to remediated_unverified preserving 'executed'!
  const reconciledExec = store.getIncident('inc-replay-test')!;
  assert.equal(reconciledExec.status, 'remediated_unverified');
  assert.equal(reconciledExec.plannedRemediations[0]!.status, 'executed');

  // 2a: executing -> remediated_unverified + uncertain + ledger uncertain + chained audit
  const recA = store.getIncident('inc-await-ledger-exec')!;
  assert.equal(recA.status, 'remediated_unverified');
  assert.equal(recA.plannedRemediations[0]!.status, 'uncertain');
  assert.equal(store.getRemediationLedgerOutcome('op-await-ledger-exec'), 'uncertain');
  const recAAudits = store
    .listAuditEvents(50)
    .filter((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === 'op-await-ledger-exec');
  assert.equal(recAAudits.length, 1);

  // 2b: uncertain -> remediated_unverified + uncertain
  const recB = store.getIncident('inc-await-ledger-unc')!;
  assert.equal(recB.status, 'remediated_unverified');
  assert.equal(recB.plannedRemediations[0]!.status, 'uncertain');

  // 2c: orphan approved with no ledger entry -> reverted to pending_approval, stays awaiting_approval
  const recC = store.getIncident('inc-await-orphan-approved')!;
  assert.equal(recC.status, 'awaiting_approval');
  assert.equal(recC.plannedRemediations[0]!.status, 'pending_approval');
  assert.equal(recC.approvedBy, undefined);
  assert.equal(store.verifyAuditLogChain().valid, true);
});

test('Round 7 / Astra P1-3: scan() requires fresh observation AND live verifyWorkloadHealth before discarding pending awaiting_approval Deployment rollback', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  // Cached topology already reports status='up' (e.g. 1 of 2 pods ready) BEFORE manual troubleshooting opens!
  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment', 'Pods ready': '1 of 2' },
      },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  // Set incident clock AFTER the cached connector snapshot's lastSuccessAt so the cached snapshot is stale relative to the incident!
  const cachedSuccessMs = Date.parse(store.get(connectorId)!.lastSuccessAt!);
  clockMs = cachedSuccessMs + 60_000;

  let liveVerifyHealthy = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return {
        healthy: liveVerifyHealthy,
        timedOut: !liveVerifyHealthy,
        readyReplicas: liveVerifyHealthy ? 2 : 1,
        updatedReplicas: liveVerifyHealthy ? 2 : 1,
        desiredReplicas: 2,
        failingReasons: liveVerifyHealthy ? [] : ['ImagePullBackOff'],
        summary: liveVerifyHealthy
          ? 'Deployment prod/api is fully healthy (2/2 ready, rollout complete)'
          : 'Deployment prod/api partial rollout: 1/2 pods ready, 1 unavailable',
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 1,
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  // Manual investigation opens an awaiting_approval Deployment rollback while cached topology is 'up' (stale timestamp <= updatedAt/evidenceCapturedAt)
  const paused = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.plannedRemediations[0]!.action, 'k8s_rollback_deployment');
  assert.equal(paused.plannedRemediations[0]!.status, 'pending_approval');

  // 1. Next scan() with STALE cached snapshot (lastSuccessAt <= updatedAt/evidenceCapturedAt) MUST NOT discard pending rollback!
  const staleScan = await platform.scanMonitoring();
  assert.equal(staleScan.incidentsResolved, 0, 'stale cached snapshot must NOT discard pending rollback');
  assert.equal(store.getIncident(paused.id)!.status, 'awaiting_approval');
  assert.equal(store.getIncident(paused.id)!.plannedRemediations[0]!.status, 'pending_approval');
  assert.ok(!k8sCalls.includes('verifyWorkloadHealth:prod/api:Deployment'), 'stale snapshot must skip recovery verification');

  // 2. Now simulate a NEWER connector observation (lastSuccessAt > Math.max(updatedAt, evidenceCapturedAt)) while topology still reports 'up' (1 of 2 ready)
  // and live verifyWorkloadHealth sees partial rollout (healthy: false) -> MUST NOT discard pending rollback!
  const freshSyncIso = new Date(clockMs + 120_000).toISOString();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(freshSyncIso, connectorId);
  } finally {
    db.close();
  }
  const partialScan = await platform.scanMonitoring();
  assert.equal(partialScan.incidentsResolved, 0, 'partial rollout (verifyWorkloadHealth healthy=false) must NOT discard pending rollback');
  assert.equal(store.getIncident(paused.id)!.status, 'awaiting_approval');
  assert.equal(store.getIncident(paused.id)!.plannedRemediations[0]!.status, 'pending_approval');
  assert.ok(k8sCalls.includes('verifyWorkloadHealth:prod/api:Deployment'), 'fresh observation must run live verifyWorkloadHealth');

  // 3. Once live verifyWorkloadHealth confirms full rollout health (healthy: true) -> scan() resolves the pending approval!
  liveVerifyHealthy = true;
  const healthyScan = await platform.scanMonitoring();
  assert.equal(healthyScan.incidentsResolved, 1, 'healthy live verifyWorkloadHealth must resolve pending rollback');
  const resolved = store.getIncident(paused.id)!;
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.restored, true);
  assert.equal(resolved.plannedRemediations[0]!.status, 'skipped');
});

test('Round 8 / Astra P1-1: missing clusterUid refuses awaiting_approval and startup recovery backfills or invalidates unclaimed approvals', async () => {
  enableRemediation();
  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  // Part 1: kube-system UID lookup failed during inspection -> clusterUid is undefined -> MUST NOT enter awaiting_approval!
  currentInspection = makeWorkloadInspection({ clusterUid: undefined });
  const blocked = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(blocked.status, 'investigated', 'missing clusterUid must fall back to investigated instead of awaiting_approval');
  assert.equal(blocked.reconciledBudgetKey, undefined);
  assert.equal(blocked.plannedRemediations[0]!.status, 'skipped');
  assert.equal(
    blocked.plannedRemediations[0]!.result,
    'Skipped: cannot enter approval without verified kube-system cluster UID and resource UID',
  );
  assert.ok(blocked.timeline.some((t) => t.status === 'warning' && t.detail.includes('kube-system cluster UID')));
  await platform.resolveIncident(blocked.id);

  // Part 2: reconcileInterruptedIncidents on startup backfills valid unclaimed approvals and invalidates duplicate or unverified rows.
  const storedConn = store.get(connectorId)!;
  const pb = platform.playbooks().find((p) => p.id === 'builtin-k8s-workload-recovery')!;
  const configHash = computeConnectorConfigHash(storedConn);
  const pbFingerprint = computePlaybookFingerprint(pb);

  const makeLegacyApproval = (
    id: string,
    opts: {
      resourceUid: string;
      clusterUid?: string;
      connectorConfigHash?: string;
      playbookFingerprint?: string;
      reconciledBudgetKey?: string;
    },
  ): Incident => ({
    id,
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:${id}`,
    ...(opts.reconciledBudgetKey ? { reconciledBudgetKey: opts.reconciledBudgetKey } : {}),
    correlatedEntityIds: [],
    entityName: id,
    entityKind: 'workload',
    group: 'prod',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: pb.id,
    playbookName: pb.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Pre-upgrade approval',
    attemptCount: 0,
    openedAt: new Date(clockMs).toISOString(),
    updatedAt: new Date(clockMs).toISOString(),
    restored: false,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: `prod/${id}`,
        rationale: 'Bad rollout',
        status: 'pending_approval',
        executionPlan: {
          operationId: `op-${id}`,
          clusterName: storedConn.name,
          ...(opts.clusterUid ? { clusterUid: opts.clusterUid } : {}),
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: id,
          resourceUid: opts.resourceUid,
          expectedResourceVersion: '100',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: new Date(clockMs).toISOString(),
          expiresAt: new Date(clockMs + 60 * 60_000).toISOString(),
          playbookId: pb.id,
          ...(opts.connectorConfigHash ? { connectorConfigHash: opts.connectorConfigHash } : {}),
          ...(opts.playbookFingerprint ? { playbookFingerprint: opts.playbookFingerprint } : {}),
        },
      },
    ],
  });

  // Valid pre-upgrade row -> backfills reconciledBudgetKey
  store.saveIncident(
    makeLegacyApproval('inc-backfill-valid', {
      resourceUid: 'uid-valid-1',
      clusterUid: 'cluster-uid-test',
      connectorConfigHash: configHash,
      playbookFingerprint: pbFingerprint,
    }),
  );

  // Already-claimed active incident for uid-conflict-1 + unclaimed duplicate row targeting same uid-conflict-1
  store.saveIncident(
    makeLegacyApproval('inc-conflict-owner', {
      resourceUid: 'uid-conflict-1',
      clusterUid: 'cluster-uid-test',
      connectorConfigHash: configHash,
      playbookFingerprint: pbFingerprint,
      reconciledBudgetKey: 'k8s:cluster-uid-test:deployment:uid-conflict-1',
    }),
  );
  store.saveIncident(
    makeLegacyApproval('inc-conflict-dup', {
      resourceUid: 'uid-conflict-1',
      clusterUid: 'cluster-uid-test',
      connectorConfigHash: configHash,
      playbookFingerprint: pbFingerprint,
    }),
  );

  // Unclaimed legacy row missing clusterUid -> invalidated on startup
  store.saveIncident(
    makeLegacyApproval('inc-missing-cluster-uid', {
      resourceUid: 'uid-missing-cluster',
      connectorConfigHash: configHash,
      playbookFingerprint: pbFingerprint,
    }),
  );

  // Unclaimed legacy row missing integrity fingerprints -> invalidated on startup
  store.saveIncident(
    makeLegacyApproval('inc-missing-fingerprints', {
      resourceUid: 'uid-missing-fp',
      clusterUid: 'cluster-uid-test',
    }),
  );

  platform.start();

  const validAfter = store.getIncident('inc-backfill-valid')!;
  assert.equal(validAfter.status, 'awaiting_approval');
  assert.equal(validAfter.reconciledBudgetKey, 'k8s:cluster-uid-test:deployment:uid-valid-1');
  assert.equal(validAfter.plannedRemediations[0]!.status, 'pending_approval');

  const ownerAfter = store.getIncident('inc-conflict-owner')!;
  assert.equal(ownerAfter.status, 'awaiting_approval');
  assert.equal(ownerAfter.reconciledBudgetKey, 'k8s:cluster-uid-test:deployment:uid-conflict-1');

  const dupAfter = store.getIncident('inc-conflict-dup')!;
  assert.equal(dupAfter.status, 'failed');
  assert.equal(dupAfter.plannedRemediations[0]!.status, 'stale');
  assert.match(
    dupAfter.plannedRemediations[0]!.result ?? '',
    /Invalidated on startup: target UID already claimed by active incident inc-conflict-owner/,
  );

  const missingClusterAfter = store.getIncident('inc-missing-cluster-uid')!;
  assert.equal(missingClusterAfter.status, 'failed');
  assert.equal(missingClusterAfter.plannedRemediations[0]!.status, 'stale');
  assert.match(
    missingClusterAfter.plannedRemediations[0]!.result ?? '',
    /Invalidated on startup: pending approval plan lacks verified target UID or integrity fingerprints/,
  );

  const missingFpAfter = store.getIncident('inc-missing-fingerprints')!;
  assert.equal(missingFpAfter.status, 'failed');
  assert.equal(missingFpAfter.plannedRemediations[0]!.status, 'stale');
});

test('Round 8 / Astra P1-3: newer down observation arriving during async verifyWorkloadHealth aborts recovery and preserves awaiting_approval', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  const cachedSuccessMs = Date.parse(store.get(connectorId)!.lastSuccessAt!);
  clockMs = cachedSuccessMs + 60_000;

  let verifyInvoked = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind) {
      verifyInvoked = true;
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      // While slow K8s verification is in-flight, a newer 'down' observation arrives in topology!
      currentSnapshot = {
        entities: [
          { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
        ],
        links: [],
      };
      store.recordSuccess(connectorId, currentSnapshot, []);
      await new Promise((resolve) => setTimeout(resolve, 15));
      return {
        healthy: true,
        timedOut: false,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        failingReasons: [],
        summary: 'Deployment prod/api briefly reported healthy',
      };
    },
  };

  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 1,
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  const paused = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.plannedRemediations[0]!.status, 'pending_approval');

  // Advance connector last_success_at past incident.updatedAt/evidenceCapturedAt so scan() triggers live recovery verification
  const freshSyncIso = new Date(clockMs + 120_000).toISOString();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(freshSyncIso, connectorId);
  } finally {
    db.close();
  }

  const scanRes = await platform.scanMonitoring();
  assert.equal(verifyInvoked, true, 'verifyWorkloadHealth must have been invoked');
  assert.equal(scanRes.incidentsResolved, 0, 'newer down observation arriving mid-verification must abort auto-resolve');

  const preserved = store.getIncident(paused.id)!;
  assert.equal(preserved.status, 'awaiting_approval', 'awaiting_approval incident must be preserved');
  assert.equal(preserved.plannedRemediations[0]!.status, 'pending_approval', 'pending rollback must NOT be skipped');
});

test('Round 8 / Astra P1-4: v6 -> v7 SQLite migration scrubs historical unredacted rem.result and viewer GET API returns [REDACTED]', async () => {
  const v6Dir = mkdtempSync(join(tmpdir(), 'pv-mon-v6-scrub-'));
  let v6Platform: Platform | undefined;
  let v6Store: Store | undefined;
  try {
    // Seed a valid schema first, then downgrade user_version to 6 and inject a raw unredacted incident row directly in SQLite
    const initStore = new Store(v6Dir);
    initStore.close();

    const rawSecret = 'legacy-secret-pw';
    const rawIncident: Incident = {
      id: 'inc-v6-secret',
      version: 1,
      entityId: 'conn1:workload:api',
      correlatedEntityIds: [],
      entityName: 'api',
      entityKind: 'workload',
      playbookId: BUILTIN_PLAYBOOKS[0]!.id,
      playbookName: BUILTIN_PLAYBOOKS[0]!.name,
      mode: 'approval_required',
      status: 'investigated',
      severity: 'high',
      triggerReason: `CrashLoopBackOff with DB_PASSWORD=${rawSecret}`,
      attemptCount: 0,
      openedAt: '2026-12-30T18:00:00.000Z',
      updatedAt: '2026-12-30T18:05:00.000Z',
      restored: false,
      lastError: `Error DB_PASSWORD=${rawSecret}`,
      timeline: [
        {
          id: 'tl-v6-1',
          timestamp: '2026-12-30T18:05:00.000Z',
          phase: 'approval',
          status: 'info',
          title: 'Remediation skipped',
          detail: `Skipped by bob: DB_PASSWORD=${rawSecret}`,
        },
      ],
      plannedRemediations: [
        {
          stepId: 'rollback-deployment',
          action: 'k8s_rollback_deployment',
          title: 'Rollback deployment',
          target: 'prod/api',
          rationale: `Failed with DB_PASSWORD=${rawSecret}`,
          status: 'skipped',
          result: `Skipped by bob: DB_PASSWORD=${rawSecret}`,
        },
      ],
    };

    const rawDb = new DatabaseSync(join(v6Dir, 'platform-visualizer.db'));
    try {
      rawDb
        .prepare(
          'INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          rawIncident.id,
          rawIncident.entityId,
          rawIncident.status,
          rawIncident.openedAt,
          rawIncident.updatedAt,
          rawIncident.version,
          0,
          JSON.stringify(rawIncident),
        );
      rawDb.exec('PRAGMA user_version = 6;');
    } finally {
      rawDb.close();
    }

    // Re-open Store -> runs v7 migration
    v6Store = new Store(v6Dir);
    const verifyDb = new DatabaseSync(join(v6Dir, 'platform-visualizer.db'));
    try {
      const ver = verifyDb.prepare('PRAGMA user_version').get() as { user_version: number };
      assert.equal(ver.user_version, 9, 'database must migrate to latest schema version 9');
      const row = verifyDb.prepare('SELECT incident FROM incidents WHERE id = ?').get('inc-v6-secret') as {
        incident: string;
      };
      assert.ok(!row.incident.includes(rawSecret), 'v7 migration must scrub raw secret from SQLite JSON');
      assert.ok(row.incident.includes('[REDACTED]'), 'v7 migration must replace secret with [REDACTED]');
    } finally {
      verifyDb.close();
    }

    // Verify viewer GET /api/monitoring/incidents/:id returns [REDACTED] and zero raw secret
    const prevRoleHeader = process.env.AUTH_PROXY_ROLE_HEADER;
    process.env.AUTH_PROXY_ROLE_HEADER = 'x-role';
    try {
      v6Platform = new Platform(v6Store, new Map([['kubernetes', kubernetes]]), {
        monitoring: { now: () => new Date(clockMs) },
      });
      const v6App = createApp(v6Platform, {
        auth: { mode: 'proxy', userHeader: 'x-user' },
      });
      const viewerRes = await v6App.request('http://localhost/api/monitoring/incidents/inc-v6-secret', {
        method: 'GET',
        headers: { host: 'localhost', 'x-user': 'valerie', 'x-role': 'viewer' },
      });
      assert.equal(viewerRes.status, 200);
      const viewerBody = await viewerRes.text();
      assert.ok(!viewerBody.includes(rawSecret), 'viewer GET /api/monitoring/incidents/:id must not leak historical secret');
      assert.ok(viewerBody.includes('[REDACTED]'), 'viewer GET /api/monitoring/incidents/:id must contain [REDACTED]');
    } finally {
      if (prevRoleHeader === undefined) {
        delete process.env.AUTH_PROXY_ROLE_HEADER;
      } else {
        process.env.AUTH_PROXY_ROLE_HEADER = prevRoleHeader;
      }
    }
  } finally {
    await v6Platform?.stop();
    v6Store?.close();
    rmSync(v6Dir, { recursive: true, force: true });
  }
});

test('Round 9 / Astra R8 P1-1: newer down observation arriving during async AI RCA after verifyWorkloadHealth prevents resolved and keeps incident active as remediated_unverified', async () => {
  enableRemediation({ sendTelemetryToAi: true, autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test-r8-p1-1' });

  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  const preSyncMs = Date.parse(store.get(connectorId)!.lastSuccessAt!);
  clockMs = preSyncMs + 60_000;

  let aiHookRan = false;
  aiResponder = () => {
    aiHookRan = true;
    // While async AI RCA is in-flight AFTER verifyWorkloadHealth returned healthy=true,
    // a newer connector sync observes the workload down again!
    currentSnapshot = {
      entities: [
        {
          id: 'workload:dep-uid-api',
          kind: 'workload',
          name: 'api',
          group: 'prod',
          status: 'down',
          attributes: { Type: 'Deployment' },
        },
      ],
      links: [],
    };
    platform.receive(connectorId, currentSnapshot);
    const newerIso = new Date(clockMs + 30_000).toISOString();
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(newerIso, connectorId);
    } finally {
      db.close();
    }
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: 'Deployment prod/api rolled back. Service health was verified restored.',
                rootCause: 'Bad image api:v2 caused ImagePullBackOff.',
                preventiveActions: ['Validate image digest in CI before deployment.'],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const result = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });

  assert.equal(aiHookRan, true, 'AI RCA hook must have executed');
  assert.equal(result.status, 'remediated_unverified', 'newer down observation during RCA must persist remediated_unverified, NEVER resolved');
  assert.equal(result.restored, false);
  assert.equal(result.recoveredAt, undefined);
  assert.equal(result.resolvedAt, undefined);
  assert.ok(
    result.timeline.some((t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence'),
    'timeline must record recovery contradiction warning',
  );
  assert.ok(result.rca, 'RCA must still be attached');
  assert.ok(
    !result.rca!.summary.includes('Service health was verified restored'),
    'RCA summary must not falsely claim service health was verified restored',
  );
  assert.ok(
    result.rca!.summary.includes('Recovery contradicted'),
    'RCA summary must note the contradicting topology evidence',
  );

  // Subsequent scan() must recognize the incident as still active (no duplicate incident opened, not resolved)
  const stored = store.getIncident(result.id)!;
  assert.equal(stored.status, 'remediated_unverified');
  const followUpScan = await platform.scanMonitoring();
  assert.equal(followUpScan.incidentsOpened, 0, 'active remediated_unverified incident must prevent duplicate incident');
  assert.equal(followUpScan.incidentsResolved, 0, 'still-down entity must not resolve active incident');
  assert.equal(store.getIncident(result.id)!.status, 'remediated_unverified');
});

test('Round 9 / Astra R8 P1-2: async verifyUnverifiedIncidentRecovery aborts on unreadable clusterUid, connector config drift, and recreated workload UID under Service', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  // Part A: unreadable clusterUid from getClusterIdentity aborts recovery
  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-api',
    desiredReplicas: 2,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 1,
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  const pausedA = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedA.status, 'awaiting_approval');

  const advanceConnectorLastSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(iso, connectorId);
    } finally {
      db.close();
    }
  };
  advanceConnectorLastSuccess(new Date(clockMs + 120_000).toISOString());

  let verifyCalledOnUnreadableCluster = false;
  const baseOpsA = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOpsA,
    async getClusterIdentity() {
      return { clusterUid: undefined, clusterKey: 'k8s-cluster:unreadable' };
    },
    async verifyWorkloadHealth(ns, name, kind) {
      verifyCalledOnUnreadableCluster = true;
      return baseOpsA.verifyWorkloadHealth(ns, name, kind);
    },
  };

  const scanUnreadable = await platform.scanMonitoring();
  assert.equal(scanUnreadable.incidentsResolved, 0, 'unreadable clusterUid must abort async recovery');
  assert.equal(verifyCalledOnUnreadableCluster, false, 'unreadable clusterUid must fail closed before verifyWorkloadHealth');
  assert.equal(store.getIncident(pausedA.id)!.status, 'awaiting_approval');

  // Part B: connectorConfigHash mismatch BEFORE and DURING verification aborts recovery
  let verifyCalledAfterConfigDrift = false;
  const originalConn = store.get(connectorId)!;
  store.update(connectorId, {
    name: originalConn.name,
    enabled: originalConn.enabled,
    intervalMinutes: originalConn.intervalMinutes,
    config: { ...originalConn.config, context: 'mutated-context-before' },
  });
  k8sOps = {
    ...baseOpsA,
    async verifyWorkloadHealth(ns, name, kind) {
      verifyCalledAfterConfigDrift = true;
      return baseOpsA.verifyWorkloadHealth(ns, name, kind);
    },
  };
  const scanBeforeDrift = await platform.scanMonitoring();
  assert.equal(scanBeforeDrift.incidentsResolved, 0, 'connectorConfigHash mismatch before verification must abort recovery');
  assert.equal(verifyCalledAfterConfigDrift, false, 'mismatched connector config must fail closed before verifyWorkloadHealth');
  assert.equal(store.getIncident(pausedA.id)!.status, 'awaiting_approval');

  // Restore original config so pre-verify passes, then mutate config DURING async verifyWorkloadHealth
  store.update(connectorId, {
    name: originalConn.name,
    enabled: originalConn.enabled,
    intervalMinutes: originalConn.intervalMinutes,
    config: originalConn.config,
  });
  let midFlightConfigMutated = false;
  k8sOps = {
    ...baseOpsA,
    async verifyWorkloadHealth(ns, name, kind) {
      midFlightConfigMutated = true;
      store.update(connectorId, {
        name: originalConn.name,
        enabled: originalConn.enabled,
        intervalMinutes: originalConn.intervalMinutes,
        config: { ...originalConn.config, context: 'mutated-context-midflight' },
      });
      return {
        healthy: true,
        timedOut: false,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        failingReasons: [],
        summary: 'Deployment prod/api healthy',
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
      };
    },
  };
  const scanMidDrift = await platform.scanMonitoring();
  assert.equal(midFlightConfigMutated, true, 'verifyWorkloadHealth must have run and mutated connector config mid-flight');
  assert.equal(scanMidDrift.incidentsResolved, 0, 'connectorConfigHash mismatch during verification must abort pre-commit');
  assert.equal(store.getIncident(pausedA.id)!.status, 'awaiting_approval');

  // Restore connector config and resolve pausedA before Part C
  store.update(connectorId, {
    name: originalConn.name,
    enabled: originalConn.enabled,
    intervalMinutes: originalConn.intervalMinutes,
    config: originalConn.config,
  });
  await platform.resolveIncident(pausedA.id);

  // Part C: Service switches to a recreated Deployment with same namespace/name but new UID while verification is in flight
  currentSnapshot = {
    entities: [
      { id: 'service:svc-web', kind: 'service', name: 'web', group: 'prod', status: 'up', attributes: { Type: 'ClusterIP' } },
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:svc-web', to: 'workload:dep-uid-1', relation: 'routes_to' }],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const svcEntity = platform.topology().entities.find((e) => e.kind === 'service' && e.name === 'web')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-1',
    desiredReplicas: 2,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 1,
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const pausedSvc = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'approval_required',
  });
  assert.equal(pausedSvc.status, 'awaiting_approval');
  assert.equal(pausedSvc.plannedRemediations[0]!.executionPlan?.resourceUid, 'dep-uid-1');
  assert.equal(pausedSvc.plannedRemediations[0]!.executionPlan?.sourceEntityId, svcEntity.id);
  assert.ok(pausedSvc.plannedRemediations[0]!.executionPlan?.targetEntityId);

  advanceConnectorLastSuccess(new Date(clockMs + 120_000).toISOString());

  let recreatedSwapped = false;
  const baseOpsC = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOpsC,
    async verifyWorkloadHealth(ns, name, kind) {
      recreatedSwapped = true;
      // While verification is in flight, Deployment prod/api is recreated with a NEW UID (workload:dep-uid-recreated)
      currentSnapshot = {
        entities: [
          { id: 'service:svc-web', kind: 'service', name: 'web', group: 'prod', status: 'up', attributes: { Type: 'ClusterIP' } },
          { id: 'workload:dep-uid-recreated', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
        ],
        links: [{ from: 'service:svc-web', to: 'workload:dep-uid-recreated', relation: 'routes_to' }],
      };
      platform.receive(connectorId, currentSnapshot);
      advanceConnectorLastSuccess(new Date(clockMs + 150_000).toISOString());
      return {
        healthy: true,
        timedOut: false,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        failingReasons: [],
        summary: 'Deployment prod/api healthy',
        resourceUid: 'dep-uid-1',
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  const scanRecreated = await platform.scanMonitoring();
  assert.equal(recreatedSwapped, true, 'verifyWorkloadHealth must have run while recreated Deployment replaced target');
  assert.equal(scanRecreated.incidentsResolved, 0, 'recreated Deployment with new UID must abort recovery');
  assert.equal(store.getIncident(pausedSvc.id)!.status, 'awaiting_approval');
  assert.equal(store.getIncident(pausedSvc.id)!.plannedRemediations[0]!.status, 'pending_approval');
});

test('Round 10 / Fable R9 P1: multi-workload Service routing checks membership across all reachable workloads during autonomous resolution and verifyUnverifiedIncidentRecovery', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();

  // Service api-svc routes to api-canary (up, listed FIRST) and api (down, listed SECOND).
  currentSnapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'down', attributes: { Type: 'ClusterIP' } },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const svcEntity = platform.topology().entities.find((e) => e.kind === 'service' && e.name === 'api-svc')!;
  const apiEntity = platform.topology().entities.find((e) => e.kind === 'workload' && e.name === 'api')!;
  assert.ok(svcEntity && apiEntity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-api',
    name: 'api',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  const advanceConnectorLastSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(iso, connectorId);
    } finally {
      db.close();
    }
  };

  // Part A: Autonomous remediation fixes `api`; a connector sync reporting ALL workloads up lands DURING verifyWorkloadHealth.
  // Because `api-canary` is listed first and up, resolveK8sTarget(api-svc) would now pick `api-canary`,
  // but sourceRoutesToPlanTarget MUST confirm `api-svc` still routes to `api` and resolve cleanly.
  let syncLandedDuringVerify = false;
  const baseOpsA = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOpsA,
    async verifyWorkloadHealth(ns, name, kind, opts) {
      syncLandedDuringVerify = true;
      currentSnapshot = {
        entities: [
          { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up', attributes: { Type: 'ClusterIP' } },
          { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
          { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
        ],
        links: [
          { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
          { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
        ],
      };
      platform.receive(connectorId, currentSnapshot);
      advanceConnectorLastSuccess(new Date(clockMs + 10_000).toISOString());
      return baseOpsA.verifyWorkloadHealth(ns, name, kind, opts);
    },
  };

  const resolvedInc = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  assert.equal(syncLandedDuringVerify, true, 'verifyWorkloadHealth must have run');
  assert.equal(resolvedInc.status, 'resolved', 'multi-workload Service recovery must resolve cleanly rather than falsely marking remediated_unverified');
  assert.equal(resolvedInc.restored, true);
  assert.ok(resolvedInc.recoveredAt);
  const planA = resolvedInc.plannedRemediations[0]!.executionPlan!;
  assert.equal(planA.resourceName, 'api');
  assert.equal(
    sourceRoutesToPlanTarget(
      platform.topology().entities.find((e) => e.id === svcEntity.id)!,
      planA,
      platform.topology(),
    ),
    true,
  );

  // Part B: remediated_unverified on the same multi-workload Service:
  // 1) fails closed if `api` is removed from `routes_to`
  // 2) resolves via verifyUnverifiedIncidentRecovery when `api` remains in `routes_to` alongside `api-canary`
  currentSnapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'down', attributes: { Type: 'ClusterIP' } },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  clockMs += 120_000;
  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-api',
    name: 'api',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: false,
      timedOut: true,
      readyReplicas: 0,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Rollout still progressing',
      failingReasons: ['Timed out'],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-test',
    },
  });

  const unverifiedInc = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  assert.equal(unverifiedInc.status, 'remediated_unverified');
  assert.equal(unverifiedInc.restored, false);

  // B1: Remove `api` from `routes_to` while reporting `api-svc` and `api-canary` up -> MUST fail closed!
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  currentSnapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up', attributes: { Type: 'ClusterIP' } },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  clockMs += 60_000;
  advanceConnectorLastSuccess(new Date(clockMs).toISOString());
  const scanRemoved = await platform.scanMonitoring();
  assert.equal(scanRemoved.incidentsResolved, 0, 'removing target workload from Service routes_to must fail closed');
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'remediated_unverified');

  // B2: Restore `api` in `routes_to` (still second after healthy `api-canary`) -> MUST resolve cleanly!
  currentSnapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up', attributes: { Type: 'ClusterIP' } },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  clockMs += 60_000;
  advanceConnectorLastSuccess(new Date(clockMs).toISOString());
  const scanRestored = await platform.scanMonitoring();
  assert.equal(scanRestored.incidentsResolved, 1, 'verifyUnverifiedIncidentRecovery must resolve multi-workload Service when target workload is still routed');
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'resolved');
  assert.equal(store.getIncident(unverifiedInc.id)!.restored, true);
});

test('Round 10 / Astra R9 P1-1: SQLite keeps restored=false while RCA is in-flight, contradiction updates generate_rca timeline detail, and restart recovery clears stale restored flags', async () => {
  enableRemediation({ sendTelemetryToAi: true, autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test-r9-p1-1' });

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let inspectedDuringRca = false;
  let storedRestoredDuringRca: boolean | undefined;
  let storedRecoveredAtDuringRca: string | undefined;
  let storedStatusDuringRca: string | undefined;

  aiResponder = () => {
    inspectedDuringRca = true;
    const active = store.listActiveIncidents().find((i) => i.entityId === wlEntity.id);
    assert.ok(active, 'incident must still be active in SQLite during in-flight RCA');
    storedRestoredDuringRca = active.restored;
    storedRecoveredAtDuringRca = active.recoveredAt;
    storedStatusDuringRca = active.status;
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: 'Deployment prod/api rolled back. Service health was verified restored.',
                rootCause: 'Bad image api:v2 caused ImagePullBackOff.',
                preventiveActions: ['Validate image digest before deploy.'],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const resolved = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(inspectedDuringRca, true, 'AI RCA hook must have run');
  assert.equal(storedStatusDuringRca, 'verifying');
  assert.equal(storedRestoredDuringRca, false, 'persisted SQLite incident.restored must stay false while RCA is in-flight');
  assert.equal(storedRecoveredAtDuringRca, undefined, 'persisted SQLite incident.recoveredAt must stay undefined while RCA is in-flight');
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.restored, true, 'incident.restored must be persisted true only after final recheck passes');
  assert.ok(resolved.recoveredAt);
  assert.ok(resolved.rca?.impact.durationSeconds !== undefined, 'non-contradicted RCA must preserve durationSeconds');

  // Now prove that when contradicted during RCA, BOTH incident.rca.summary AND the generate_rca timeline entry detail are scrubbed
  clockMs += 120_000;
  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-api',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  aiResponder = () => {
    const newerIso = new Date(clockMs + 30_000).toISOString();
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ? WHERE id = ?').run(newerIso, connectorId);
    } finally {
      db.close();
    }
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: 'Deployment prod/api rolled back. Service health was verified restored.',
                rootCause: 'Bad image api:v2 caused ImagePullBackOff.',
                preventiveActions: ['Validate image digest before deploy.'],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };
  const contradicted = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(contradicted.status, 'remediated_unverified');
  assert.equal(contradicted.restored, false);
  const rcaEntry = contradicted.timeline.find((t) => t.phase === 'rca' && t.action === 'generate_rca');
  assert.ok(rcaEntry, 'generate_rca timeline entry must exist');
  assert.ok(!rcaEntry.detail.includes('Service health was verified restored'), 'generate_rca timeline detail must not claim service health was verified restored after contradiction');
  assert.ok(rcaEntry.detail.includes('Recovery contradicted'), 'generate_rca timeline detail must reflect contradiction');

  // Restart recovery: reconcileInterruptedIncidents must clear pre-existing restored=true / recoveredAt / resolvedAt
  // on both verifying -> remediated_unverified AND awaiting_approval -> remediated_unverified transitions.
  store.saveIncident({
    id: 'inc-restart-verifying-restored',
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: 'k8s:uid-restart-1:deployment:dep-uid-1',
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'autonomous',
    status: 'verifying',
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    recoveredAt: '2026-12-30T18:01:00Z',
    resolvedAt: '2026-12-30T18:01:00Z',
    restored: true,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'executed',
        executionPlan: {
          operationId: 'op-restart-verifying-restored',
          clusterName: 'Prod Cluster',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: 'api',
          resourceUid: 'dep-uid-1',
          expectedResourceVersion: '100',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: '2026-12-30T18:00:00Z',
          expiresAt: '2026-12-30T19:00:00Z',
          playbookId: BUILTIN_PLAYBOOKS[0]!.id,
        },
      },
    ],
  });

  store.saveIncident({
    id: 'inc-restart-approval-restored',
    version: 1,
    entityId: wlEntity.id,
    canonicalTargetKey: 'k8s:uid-restart-2:deployment:dep-uid-2',
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'approval_required',
    status: 'awaiting_approval',
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 1,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    recoveredAt: '2026-12-30T18:01:00Z',
    resolvedAt: '2026-12-30T18:01:00Z',
    restored: true,
    timeline: [],
    plannedRemediations: [
      {
        stepId: 'rollback-deployment',
        action: 'k8s_rollback_deployment',
        title: 'Rollback deployment',
        target: 'prod/api',
        rationale: 'Bad rollout',
        status: 'executing',
        executionPlan: {
          operationId: 'op-restart-approval-restored',
          clusterName: 'Prod Cluster',
          connectorId,
          namespace: 'prod',
          resourceKind: 'Deployment',
          resourceName: 'api',
          resourceUid: 'dep-uid-2',
          expectedResourceVersion: '100',
          restoredImages: ['api:v1'],
          diffSummary: [],
          capturedAt: '2026-12-30T18:00:00Z',
          expiresAt: '2026-12-30T19:00:00Z',
          playbookId: BUILTIN_PLAYBOOKS[0]!.id,
        },
      },
    ],
  });
  store.recordRemediationAttempt({
    id: 'led-restart-approval-restored',
    timestamp: '2026-12-30T18:01:00Z',
    canonicalTargetKey: 'k8s:uid-restart-2:deployment:dep-uid-2',
    entityId: wlEntity.id,
    incidentId: 'inc-restart-approval-restored',
    operationId: 'op-restart-approval-restored',
    action: 'k8s_rollback_deployment',
    outcome: 'executing',
  });

  platform.start();

  const recVerifying = store.getIncident('inc-restart-verifying-restored')!;
  assert.equal(recVerifying.status, 'remediated_unverified');
  assert.equal(recVerifying.restored, false);
  assert.equal(recVerifying.recoveredAt, undefined);
  assert.equal(recVerifying.resolvedAt, undefined);

  const recApproval = store.getIncident('inc-restart-approval-restored')!;
  assert.equal(recApproval.status, 'remediated_unverified');
  assert.equal(recApproval.restored, false);
  assert.equal(recApproval.recoveredAt, undefined);
  assert.equal(recApproval.resolvedAt, undefined);
});

test('Round 10 / Astra R9 P1-2: immediate post-cordon and post-uncordon node verification rejects replacement node UID or mismatched/missing clusterUid', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-replace', kind: 'server', name: 'worker-replace', status: 'down', keys: ['k8s-node-uid:uid-worker-original'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-replace', relation: 'runs_on' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-replace')!;

  // Part A: Post-cordon inspection sees a Ready same-name replacement node with a DIFFERENT UID -> MUST be remediated_unverified (restored=false)
  let nodeReady = false;
  let nodeUnschedulable = false;
  let nodePvCordoned = false;
  let nodeUid = 'uid-worker-original';
  let nodeClusterUid: string | undefined = 'cluster-uid-test';

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: nodeClusterUid,
        clusterKey: 'api:https://k8s.prod:6443',
        uid: nodeUid,
        resourceVersion: '10',
        ready: nodeReady,
        unschedulable: nodeUnschedulable,
        isControlPlane: false,
        cordonedByPlatformVisualizer: nodePvCordoned,
        conditions: [{ type: 'Ready', status: nodeReady ? 'True' : 'False' }],
        failingConditions: nodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${nodeReady ? 'Ready' : 'NotReady'}`,
      };
    },
    async cordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      // Replacement node with same name but NEW UID appears Ready right after cordon
      nodeUid = 'uid-worker-replacement';
      nodeReady = true;
      nodeUnschedulable = true;
      nodePvCordoned = true;
      k8sCalls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned ${nodeName}` };
    },
    async uncordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      // Cluster UID disappears / mismatches right after uncordon even though node reports Ready & schedulable
      nodeClusterUid = 'cluster-uid-other';
      nodeReady = true;
      nodeUnschedulable = false;
      nodePvCordoned = false;
      k8sCalls.push(`uncordonNode:${nodeName}`);
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned ${nodeName}` };
    },
  };

  const cordonReplaced = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    mode: 'autonomous',
  });
  assert.equal(cordonReplaced.status, 'remediated_unverified', 'replacement node UID during post-cordon verification must reject resolution');
  assert.equal(cordonReplaced.restored, false);
  assert.equal(cordonReplaced.recoveredAt, undefined);
  assert.ok(
    cordonReplaced.timeline.some((t) => t.phase === 'verification' && t.status === 'warning' && t.detail.includes('did not match planned UID')),
    'timeline must record node UID mismatch warning',
  );
  await platform.resolveIncident(cordonReplaced.id);

  // Part B: Post-uncordon inspection sees mismatched clusterUid -> MUST be remediated_unverified (restored=false)
  nodeUid = 'uid-worker-original-2';
  nodeClusterUid = 'cluster-uid-test';
  nodeReady = true;
  nodeUnschedulable = true;
  nodePvCordoned = true;
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-replace', kind: 'server', name: 'worker-replace', status: 'down', keys: ['k8s-node-uid:uid-worker-original-2'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-replace', relation: 'runs_on' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  const uncordonPb = platform.createPlaybook({
    name: 'Uncordon Replacement Check',
    description: 'Uncordon recovered node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });
  const uncordonMismatchedCluster = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(uncordonMismatchedCluster.status, 'remediated_unverified', 'mismatched clusterUid during post-uncordon verification must reject resolution');
  assert.equal(uncordonMismatchedCluster.restored, false);
  assert.equal(uncordonMismatchedCluster.recoveredAt, undefined);
  assert.ok(
    uncordonMismatchedCluster.timeline.some((t) => t.phase === 'verification' && t.status === 'warning' && t.detail.includes('cluster UID')),
    'timeline must record cluster UID mismatch warning',
  );
  await platform.resolveIncident(uncordonMismatchedCluster.id);

  // Part C: Immediate workload post-verification rejects mismatched resourceUid even when verification.healthy === true
  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    clusterUid: 'cluster-uid-test',
    uid: 'dep-uid-api',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: true,
      timedOut: false,
      readyReplicas: 2,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api healthy',
      failingReasons: [],
      resourceUid: 'dep-uid-different',
      clusterUid: 'cluster-uid-test',
    },
  });
  const wlUidMismatch = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(wlUidMismatch.status, 'remediated_unverified', 'mismatched workload UID during post-verification must reject resolution');
  assert.equal(wlUidMismatch.restored, false);
  assert.ok(
    wlUidMismatch.timeline.some((t) => t.phase === 'verification' && t.status === 'warning' && t.detail.includes('did not match planned UID')),
    'timeline must record workload UID mismatch warning',
  );
});

test('Round 10 / Astra R9 P1-3: connector sync failure during async RCA (updating lastAttemptAt + lastError -> status unknown) triggers contradiction', async () => {
  enableRemediation({ sendTelemetryToAi: true, autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test-r9-p1-3' });

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const initialLastSuccessAt = store.get(connectorId)!.lastSuccessAt!;
  clockMs = Date.parse(initialLastSuccessAt) + 60_000;

  let syncFailedDuringRca = false;
  let statusAfterFailure: string | undefined;
  let lastSuccessAtDuringRca: string | undefined;
  aiResponder = async () => {
    syncFailedDuringRca = true;
    // Trigger a real connector sync FAILURE during async RCA: Platform.sync records last_error + last_attempt_at
    // and invalidates topology cache while last_success_at remains UNCHANGED. resolve.ts marks stale connector entities 'unknown'.
    collectError = new Error('dial tcp: connection refused');
    await platform.sync(connectorId);
    const failedAttemptIso = new Date(clockMs + 30_000).toISOString();
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_attempt_at = ? WHERE id = ?').run(failedAttemptIso, connectorId);
    } finally {
      db.close();
    }
    lastSuccessAtDuringRca = store.get(connectorId)!.lastSuccessAt;
    statusAfterFailure = platform.topology().entities.find((e) => e.id === wlEntity.id)?.status;
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: 'Deployment prod/api rolled back. Service health was verified restored.',
                rootCause: 'Bad image api:v2 caused ImagePullBackOff.',
                preventiveActions: ['Monitor API server availability.'],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const result = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  collectError = undefined;

  assert.equal(syncFailedDuringRca, true, 'AI RCA hook must have run');
  assert.equal(statusAfterFailure, 'unknown', 'failed connector sync must cause resolve.ts to mark entity unknown');
  assert.equal(lastSuccessAtDuringRca, initialLastSuccessAt, 'lastSuccessAt must remain unchanged on sync failure');
  assert.equal(store.get(connectorId)!.lastSuccessAt, initialLastSuccessAt, 'lastSuccessAt must still remain unchanged after failed post-remediation sync');
  assert.equal(result.status, 'remediated_unverified', 'sync failure updating lastAttemptAt during RCA must trigger contradiction and prevent resolved');
  assert.equal(result.restored, false);
  assert.equal(result.recoveredAt, undefined);
  assert.equal(result.resolvedAt, undefined);
  assert.ok(
    result.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence' &&
        t.detail.includes('unknown'),
    ),
    'timeline must record contradiction for unknown status from failed connector sync',
  );
  assert.ok(result.rca && !result.rca.summary.includes('Service health was verified restored'));
  const rcaEntry = result.timeline.find((t) => t.phase === 'rca' && t.action === 'generate_rca');
  assert.ok(rcaEntry && !rcaEntry.detail.includes('Service health was verified restored'));
});

test('Round 11 / Astra R10 P1-1: stale snapshot UID mismatch blocks plan, revalidation, and beforeDispatch PATCH with ZERO mutations', async () => {
  enableRemediation();

  const staleSnap: Snapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'down' },
      { id: 'workload:dep-uid-old', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:svc-api', to: 'workload:dep-uid-old', relation: 'routes_to' }],
  };
  currentSnapshot = staleSnap;
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const svcEntity = platform.topology().entities.find((e) => e.name === 'api-svc')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  // Live K8s inspection returns a recreated Deployment prod/api with a NEW UID (dep-uid-new) while snapshot still points to dep-uid-old.
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  // Part A1: Autonomous playbook must refuse to plan or dispatch any mutation.
  const autoPb = platform.createPlaybook({
    name: 'Autonomous Service Recovery',
    description: 'Autonomously recover routed service workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['service', 'workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });
  const autoBlocked = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(autoBlocked.status, 'investigated', 'autonomous run must not mutate replacement workload');
  assert.equal(autoBlocked.plannedRemediations.length, 0, 'stale snapshot UID mismatch must plan zero remediations');
  assert.equal(patchCount, 0, 'autonomous run must execute ZERO PATCHes');
  assert.ok(
    autoBlocked.timeline.some(
      (t) => t.phase === 'decision' && /snapshot UID does not match live Kubernetes workload UID/i.test(t.detail),
    ),
    'decision timeline must explain stale snapshot UID mismatch',
  );
  await platform.resolveIncident(autoBlocked.id);

  // Part A2: Approval playbook must also refuse to plan or enter awaiting_approval.
  const approvalBlocked = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'approval_required',
  });
  assert.equal(approvalBlocked.status, 'investigated', 'approval playbook must not enter awaiting_approval on snapshot UID mismatch');
  assert.equal(approvalBlocked.plannedRemediations.length, 0);
  assert.equal(patchCount, 0, 'approval playbook must execute ZERO PATCHes');
  await platform.resolveIncident(approvalBlocked.id);

  // Part B1: Plan captured when snapshot matches dep-uid-old, then snapshot rotates to dep-uid-new before approval -> revalidateExecutionPlan fails as stale (409).
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-old',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const pausedForReval = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'approval_required',
  });
  assert.equal(pausedForReval.status, 'awaiting_approval');

  const rotatedSnap: Snapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'down' },
      { id: 'workload:dep-uid-new', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'service:svc-api', to: 'workload:dep-uid-new', relation: 'routes_to' }],
  };
  store.recordSuccess(connectorId, rotatedSnap, []);
  const revalRes = await api(`incidents/${pausedForReval.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(revalRes.status, 409, 'revalidateExecutionPlan must reject rotated snapshot UID with 409');
  assert.equal(store.getIncident(pausedForReval.id)!.status, 'failed');
  assert.equal(store.getIncident(pausedForReval.id)!.plannedRemediations[0]!.status, 'stale');
  assert.equal(patchCount, 0, 'revalidation rejection must send ZERO PATCHes');

  // Part B2: Snapshot matches dep-uid-old through planning and revalidation, then rotates to dep-uid-new right before beforeDispatch -> assertDispatchAuthorized blocks PATCH!
  currentSnapshot = staleSnap;
  platform.receive(connectorId, staleSnap);
  await platform.waitForMonitoringIdle();
  let beforeDispatchChecked = false;
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      // Simulate connector snapshot updating to dep-uid-new right before PATCH dispatch!
      store.recordSuccess(connectorId, rotatedSnap, []);
      beforeDispatchChecked = true;
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };
  const pausedForDispatch = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'approval_required',
  });
  assert.equal(pausedForDispatch.status, 'awaiting_approval');
  const dispatchRes = await api(`incidents/${pausedForDispatch.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(beforeDispatchChecked, true, 'rollbackDeployment must invoke beforeDispatch');
  assert.equal(dispatchRes.status, 409, 'assertDispatchAuthorized must reject rotated snapshot UID before PATCH');
  assert.equal(patchCount, 0, 'dispatch-time snapshot UID drift must execute ZERO PATCHes');
  const blockedInc = store.getIncident(pausedForDispatch.id)!;
  assert.equal(blockedInc.status, 'failed');
  assert.equal(blockedInc.plannedRemediations[0]!.status, 'skipped');
  assert.equal(
    store.getRemediationLedgerOutcome(blockedInc.plannedRemediations[0]!.executionPlan!.operationId),
    'skipped',
  );
});

test('Round 11 / Astra R10 P1-2 & Fable R10 P2-1: fresh post-remediation cluster identity check fails closed for both workload and node verification when unreadable or drifted', async () => {
  enableRemediation();
  makeAutonomousPlaybooks();

  // Part A & B: Workload post-remediation verification
  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-1',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  for (const scenario of [
    { label: 'unreadable clusterUid', postClusterUid: undefined as string | undefined },
    { label: 'drifted clusterUid', postClusterUid: 'cluster-uid-2' as string | undefined },
  ]) {
    let verifyCompleted = false;
    let postVerifyForceFreshCalled = false;
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
      verifyResult: {
        healthy: true,
        timedOut: false,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: 'Deployment prod/api healthy',
        failingReasons: [],
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-1',
      },
    });
    k8sOps = {
      ...baseOps,
      async getClusterIdentity(_signal, options) {
        if (verifyCompleted) {
          if (options?.forceFresh === true) {
            postVerifyForceFreshCalled = true;
          }
          return {
            ...(scenario.postClusterUid ? { clusterUid: scenario.postClusterUid } : {}),
            clusterKey: scenario.postClusterUid ? `k8s-cluster:${scenario.postClusterUid}` : 'k8s-cluster:unknown',
          };
        }
        return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
      },
      async verifyWorkloadHealth(ns, name, kind, opts) {
        const res = await baseOps.verifyWorkloadHealth(ns, name, kind, opts);
        verifyCompleted = true;
        return res;
      },
    };

    const inc = await platform.triggerTroubleshooting({
      entityId: wlEntity.id,
      playbookId: 'builtin-k8s-workload-recovery',
      mode: 'autonomous',
    });
    assert.equal(postVerifyForceFreshCalled, true, `workload (${scenario.label}) must call getClusterIdentity({ forceFresh: true }) after verifyWorkloadHealth`);
    assert.equal(inc.status, 'remediated_unverified', `workload (${scenario.label}) must fail closed to remediated_unverified`);
    assert.equal(inc.restored, false);
    assert.equal(inc.recoveredAt, undefined);
    assert.ok(
      inc.timeline.some(
        (t) =>
          t.phase === 'verification' &&
          t.status === 'warning' &&
          t.title === 'Post-remediation cluster identity unverifiable or drifted',
      ),
      `workload (${scenario.label}) timeline must record post-remediation cluster identity warning`,
    );
    await platform.resolveIncident(inc.id);
    store.saveMonitoringConfig({ ...store.getMonitoringConfig(), maxAttemptsPerEntity: 10 });
  }

  // Part C: Node post-remediation verification (unreadable and drifted clusterUid after inspectNode succeeds)
  currentSnapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:node-uid-worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Node Uncordon Fresh Identity Check',
    description: 'Uncordon recovered node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  for (const scenario of [
    { label: 'unreadable clusterUid', postClusterUid: undefined as string | undefined },
    { label: 'drifted clusterUid', postClusterUid: 'cluster-uid-2' as string | undefined },
  ]) {
    let uncordoned = false;
    let postNodeInspectCompleted = false;
    let postVerifyForceFreshCalled = false;
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
    k8sOps = {
      ...baseOps,
      async getClusterIdentity(_signal, options) {
        if (postNodeInspectCompleted) {
          if (options?.forceFresh === true) {
            postVerifyForceFreshCalled = true;
          }
          return {
            ...(scenario.postClusterUid ? { clusterUid: scenario.postClusterUid } : {}),
            clusterKey: scenario.postClusterUid ? `k8s-cluster:${scenario.postClusterUid}` : 'k8s-cluster:unknown',
          };
        }
        return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
      },
      async inspectNode(nodeName) {
        if (uncordoned) {
          postNodeInspectCompleted = true;
        }
        return {
          name: nodeName,
          clusterUid: 'cluster-uid-1',
          uid: 'node-uid-worker-1',
          resourceVersion: uncordoned ? '11' : '10',
          ready: true,
          unschedulable: !uncordoned,
          isControlPlane: false,
          cordonedByPlatformVisualizer: !uncordoned,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      },
      async uncordonNode(nodeName) {
        uncordoned = true;
        return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
      },
    };

    const inc = await platform.triggerTroubleshooting({
      entityId: nodeEntity.id,
      playbookId: uncordonPb.id,
      mode: 'autonomous',
    });
    assert.equal(postVerifyForceFreshCalled, true, `node (${scenario.label}) must call getClusterIdentity({ forceFresh: true }) after inspectNode`);
    assert.equal(inc.status, 'remediated_unverified', `node (${scenario.label}) must fail closed to remediated_unverified`);
    assert.equal(inc.restored, false);
    assert.equal(inc.recoveredAt, undefined);
    assert.ok(
      inc.timeline.some(
        (t) =>
          t.phase === 'verification' &&
          t.status === 'warning' &&
          t.title === 'Post-remediation cluster identity unverifiable or drifted',
      ),
      `node (${scenario.label}) timeline must record post-remediation cluster identity warning`,
    );
    await platform.resolveIncident(inc.id);
    store.saveMonitoringConfig({ ...store.getMonitoringConfig(), maxAttemptsPerEntity: 10 });
  }
});

test('Round 11 / Astra R10 P1-3: multi-workload Service kept up by healthy sibling does not mask newer down observation on remediated target during async RCA', async () => {
  enableRemediation({ sendTelemetryToAi: true, autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test-r10-p1-3' });

  // Multi-workload Service api-svc stays 'up' via healthy sibling api-canary while backing workload api is 'down'.
  currentSnapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const svcEntity = platform.topology().entities.find((e) => e.name === 'api-svc')!;
  const initialLastSuccessMs = Date.parse(store.get(connectorId)!.lastSuccessAt!);
  clockMs = initialLastSuccessMs + 60_000;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: true,
      timedOut: false,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 2,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api verified healthy',
      failingReasons: [],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-test',
    },
  });

  let regressedDuringRca = false;
  aiResponder = async () => {
    regressedDuringRca = true;
    // After post-remediation verification succeeded, a newer connector sync reports api DOWN again
    // while api-canary stays UP and keeps api-svc UP!
    const newerSnap: Snapshot = {
      entities: [
        { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
        { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
        { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      ],
      links: [
        { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
        { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
      ],
    };
    currentSnapshot = newerSnap;
    platform.receive(connectorId, newerSnap);
    const newerObsIso = new Date(clockMs + 30_000).toISOString();
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
        newerObsIso,
        newerObsIso,
        connectorId,
      );
    } finally {
      db.close();
    }
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: 'Deployment prod/api rolled back. Service health was verified restored.',
                rootCause: 'Bad image api:v2 caused ImagePullBackOff.',
                preventiveActions: ['Add canary health gates.'],
              }),
            },
          },
        ],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const result = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });

  assert.equal(regressedDuringRca, true, 'async AI RCA hook must have run');
  assert.equal(platform.topology().entities.find((e) => e.id === svcEntity.id)?.status, 'up', 'routing Service api-svc remains up via healthy sibling api-canary');
  assert.equal(result.status, 'remediated_unverified', 'newer down observation on remediated target api must prevent resolved even while api-svc stays up');
  assert.equal(result.restored, false);
  assert.equal(result.recoveredAt, undefined);
  assert.equal(result.resolvedAt, undefined);
  assert.ok(
    result.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence' &&
        t.detail.includes('remediated target api as down'),
    ),
    'timeline must record contradiction on remediated target api',
  );
  assert.ok(result.rca && result.rca.summary.includes('Recovery contradicted'));
  assert.ok(result.rca && !result.rca.summary.includes('Service health was verified restored'));
});

test('Round 12 / Astra R11 P1-1: snapshotWorkloadUidMatches binds to targetEntityId for coexisting same-name workloads and rejects disappearing UID-keyed targets', async () => {
  enableRemediation();

  // Part A: Two same-name workloads coexist in connector snapshot (old down + new up).
  // Incident selects workload:dep-uid-old while live K8s inspection returns dep-uid-new -> planning AND dispatch must refuse mutation (0 PATCHes).
  const coexistingSnap: Snapshot = {
    entities: [
      { id: 'workload:dep-uid-old', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-new', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  currentSnapshot = coexistingSnap;
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const oldEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-old`)!;
  const newEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-new`)!;
  assert.ok(oldEntity && newEntity, 'both coexisting same-name workloads must exist in topology');
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-new', undefined, oldEntity.id),
    false,
    'snapshotWorkloadUidMatches must reject mismatched targetEntityId even when replacement UID coexists in snapshot',
  );
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-old', undefined, oldEntity.id),
    true,
    'snapshotWorkloadUidMatches must allow exact targetEntityId matching planned UID',
  );

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  // Autonomous planning on oldEntity while live K8s returns dep-uid-new -> 0 planned, 0 PATCHes.
  const autoPb = platform.createPlaybook({
    name: 'Autonomous Workload Recovery R11',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });
  const autoBlocked = await platform.triggerTroubleshooting({
    entityId: oldEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(autoBlocked.status, 'investigated', 'autonomous run must refuse to mutate coexisting replacement workload');
  assert.equal(autoBlocked.plannedRemediations.length, 0);
  assert.equal(patchCount, 0);
  await platform.resolveIncident(autoBlocked.id);

  // Approval planning on oldEntity while live K8s returns dep-uid-new -> 0 planned, 0 PATCHes.
  const approvalBlocked = await platform.triggerTroubleshooting({
    entityId: oldEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(approvalBlocked.status, 'investigated', 'approval run must refuse to plan against coexisting replacement workload');
  assert.equal(approvalBlocked.plannedRemediations.length, 0);
  assert.equal(patchCount, 0);
  await platform.resolveIncident(approvalBlocked.id);

  // Dispatch-time check when both workloads coexist and a plan's targetEntityId is dep-uid-old while resourceUid is dep-uid-new -> 0 PATCHes.
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-old',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const pausedCoexist = await platform.triggerTroubleshooting({
    entityId: oldEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedCoexist.status, 'awaiting_approval');
  const mutatedCoexist = store.getIncident(pausedCoexist.id)!;
  mutatedCoexist.plannedRemediations[0]!.executionPlan!.resourceUid = 'dep-uid-new';
  store.saveIncident(mutatedCoexist, mutatedCoexist.version);
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const coexistApproveRes = await api(`incidents/${pausedCoexist.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(coexistApproveRes.status, 409, 'revalidation/dispatch must reject mismatched targetEntityId among coexisting workloads');
  assert.equal(patchCount, 0);

  // Part B: Direct target workload:dep-uid-1 disappears from snapshot while workload:other remains -> revalidation AND beforeDispatch refuse mutation (0 PATCHes).
  const initialDirectSnap: Snapshot = {
    entities: [
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:other', kind: 'workload', name: 'worker', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  const missingTargetSnap: Snapshot = {
    entities: [
      { id: 'workload:other', kind: 'workload', name: 'worker', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  currentSnapshot = initialDirectSnap;
  platform.receive(connectorId, initialDirectSnap);
  await platform.waitForMonitoringIdle();
  const directEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-1`)!;
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-1',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  // B1: Disappears before approval -> revalidateExecutionPlan rejects with 409 and 0 PATCHes.
  const pausedForMissingReval = await platform.triggerTroubleshooting({
    entityId: directEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedForMissingReval.status, 'awaiting_approval');
  store.recordSuccess(connectorId, missingTargetSnap, []);
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-1', undefined, directEntity.id),
    false,
    'snapshotWorkloadUidMatches must reject disappeared UID-keyed target while another workload remains',
  );
  const missingRevalRes = await api(`incidents/${pausedForMissingReval.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(missingRevalRes.status, 409, 'revalidation must reject disappeared target workload with 409');
  assert.equal(store.getIncident(pausedForMissingReval.id)!.status, 'failed');
  assert.equal(store.getIncident(pausedForMissingReval.id)!.plannedRemediations[0]!.status, 'stale');
  assert.equal(patchCount, 0);

  // B2: Disappears right before beforeDispatch -> assertDispatchAuthorized blocks PATCH with 409 and 0 PATCHes.
  store.recordSuccess(connectorId, initialDirectSnap, []);
  let beforeDispatchChecked = false;
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      store.recordSuccess(connectorId, missingTargetSnap, []);
      beforeDispatchChecked = true;
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };
  const pausedForMissingDispatch = await platform.triggerTroubleshooting({
    entityId: directEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(pausedForMissingDispatch.status, 'awaiting_approval');
  const missingDispatchRes = await api(`incidents/${pausedForMissingDispatch.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(beforeDispatchChecked, true, 'beforeDispatch must be invoked before PATCH');
  assert.equal(missingDispatchRes.status, 409, 'assertDispatchAuthorized must reject disappeared target workload before PATCH');
  assert.equal(patchCount, 0);
  const blockedMissingInc = store.getIncident(pausedForMissingDispatch.id)!;
  assert.equal(blockedMissingInc.status, 'failed');
  assert.equal(blockedMissingInc.plannedRemediations[0]!.status, 'skipped');
});

test('Round 12 / Astra R11 P1-2: newer down observation arriving during post-remediation getClusterIdentity({ forceFresh: true }) triggers contradiction for both workload and node', async () => {
  enableRemediation();
  makeAutonomousPlaybooks();

  // Part A: Workload remediation — newer down observation arrives during getClusterIdentity({ forceFresh: true }) after verifyWorkloadHealth returned healthy.
  const wlDownSnap: Snapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  currentSnapshot = wlDownSnap;
  platform.receive(connectorId, wlDownSnap);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-1',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  let wlVerifyCompleted = false;
  let wlDownInjectedDuringIdentity = false;
  const baseWlOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: true,
      timedOut: false,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 2,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api healthy',
      failingReasons: [],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-1',
    },
  });
  k8sOps = {
    ...baseWlOps,
    async verifyWorkloadHealth(ns, name, kind, opts) {
      const res = await baseWlOps.verifyWorkloadHealth(ns, name, kind, opts);
      wlVerifyCompleted = true;
      return res;
    },
    async getClusterIdentity(_signal, options) {
      if (wlVerifyCompleted && options?.forceFresh === true) {
        wlDownInjectedDuringIdentity = true;
        platform.receive(connectorId, wlDownSnap);
        const newerObsIso = new Date(clockMs + 30_000).toISOString();
        const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
            newerObsIso,
            newerObsIso,
            connectorId,
          );
        } finally {
          db.close();
        }
      }
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
  };

  const wlInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(wlDownInjectedDuringIdentity, true, 'workload test must inject newer down observation during post-verify getClusterIdentity');
  assert.equal(wlInc.status, 'remediated_unverified', 'newer down observation during post-verify cluster identity check must prevent resolved');
  assert.equal(wlInc.restored, false);
  assert.equal(wlInc.recoveredAt, undefined);
  assert.equal(wlInc.resolvedAt, undefined);
  assert.ok(
    wlInc.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence',
    ),
    'workload timeline must record contradiction warning',
  );
  await platform.resolveIncident(wlInc.id);

  // Part B: Node remediation — newer down observation arrives during getClusterIdentity({ forceFresh: true }) after post-uncordon inspectNode returned healthy.
  const nodeDownSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:node-uid-worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  currentSnapshot = nodeDownSnap;
  platform.receive(connectorId, nodeDownSnap);
  await platform.waitForMonitoringIdle();
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Node Uncordon Baseline Timing Test',
    description: 'Uncordon recovered node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  let uncordoned = false;
  let postNodeInspectCompleted = false;
  let nodeDownInjectedDuringIdentity = false;
  const baseNodeOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseNodeOps,
    async inspectNode(nodeName) {
      if (uncordoned) {
        postNodeInspectCompleted = true;
      }
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        resourceVersion: uncordoned ? '11' : '10',
        ready: true,
        unschedulable: !uncordoned,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordoned,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
    async uncordonNode(nodeName) {
      uncordoned = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
    async getClusterIdentity(_signal, options) {
      if (postNodeInspectCompleted && options?.forceFresh === true) {
        nodeDownInjectedDuringIdentity = true;
        platform.receive(connectorId, nodeDownSnap);
        const newerObsIso = new Date(clockMs + 30_000).toISOString();
        const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
            newerObsIso,
            newerObsIso,
            connectorId,
          );
        } finally {
          db.close();
        }
      }
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
  };

  const nodeInc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(nodeDownInjectedDuringIdentity, true, 'node test must inject newer down observation during post-verify getClusterIdentity');
  assert.equal(nodeInc.status, 'remediated_unverified', 'newer down observation during post-verify node cluster identity check must prevent resolved');
  assert.equal(nodeInc.restored, false);
  assert.equal(nodeInc.recoveredAt, undefined);
  assert.equal(nodeInc.resolvedAt, undefined);
  assert.ok(
    nodeInc.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence',
    ),
    'node timeline must record contradiction warning',
  );
});

test('Round 12 / Astra R11 P1-3: verifyUnverifiedIncidentRecovery requires post-verification forceFresh cluster identity lookup and aborts on missing or drifted clusterUid', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-1',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const baseUnhealthyOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: false,
      timedOut: true,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 0,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api rollout timed out',
      failingReasons: ['CrashLoopBackOff'],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-1',
    },
  });
  k8sOps = {
    ...baseUnhealthyOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
  };

  // Create a remediated_unverified incident via autonomous rollback whose initial verification failed.
  const inc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(inc.status, 'remediated_unverified');

  // Update snapshot to 'up' with fresh last_success_at to trigger verifyUnverifiedIncidentRecovery on scanMonitoring().
  const recoveredSnap: Snapshot = {
    entities: [
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [],
  };
  currentSnapshot = recoveredSnap;
  platform.receive(connectorId, recoveredSnap);
  await platform.waitForMonitoringIdle();
  const freshSyncIso = new Date(clockMs + 120_000).toISOString();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
      freshSyncIso,
      freshSyncIso,
      connectorId,
    );
  } finally {
    db.close();
  }

  for (const scenario of [
    { label: 'missing clusterUid', postClusterUid: undefined as string | undefined },
    { label: 'drifted clusterUid', postClusterUid: 'cluster-uid-2' as string | undefined },
  ]) {
    let verifySucceeded = false;
    let preIdentityForceFresh = false;
    let postIdentityForceFresh = false;
    const baseHealthyOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
      verifyResult: {
        healthy: true,
        timedOut: false,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: 'Deployment prod/api healthy',
        failingReasons: [],
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-1',
      },
    });
    k8sOps = {
      ...baseHealthyOps,
      async getClusterIdentity(_signal, options) {
        if (!verifySucceeded) {
          preIdentityForceFresh = options?.forceFresh === true;
          return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
        }
        postIdentityForceFresh = options?.forceFresh === true;
        return {
          ...(scenario.postClusterUid ? { clusterUid: scenario.postClusterUid } : {}),
          clusterKey: scenario.postClusterUid ? `k8s-cluster:${scenario.postClusterUid}` : 'k8s-cluster:unknown',
        };
      },
      async verifyWorkloadHealth(ns, name, kind, opts) {
        const res = await baseHealthyOps.verifyWorkloadHealth(ns, name, kind, opts);
        verifySucceeded = true;
        return res;
      },
    };

    const scan = await platform.scanMonitoring();
    assert.equal(preIdentityForceFresh, true, `recovery (${scenario.label}) must call pre-verify getClusterIdentity({ forceFresh: true })`);
    assert.equal(verifySucceeded, true, `recovery (${scenario.label}) must run verifyWorkloadHealth`);
    assert.equal(postIdentityForceFresh, true, `recovery (${scenario.label}) must call post-verify getClusterIdentity({ forceFresh: true })`);
    assert.equal(scan.incidentsResolved, 0, `recovery (${scenario.label}) must abort and resolve 0 incidents`);
    const latest = store.getIncident(inc.id)!;
    assert.equal(latest.status, 'remediated_unverified', `recovery (${scenario.label}) must leave incident remediated_unverified`);
    assert.equal(latest.restored, false);
  }

  // Positive control: matching post-verification clusterUid resolves the incident.
  let postConfirmCalled = false;
  let verifyRanForControl = false;
  const baseControlOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: true,
      timedOut: false,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 2,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api healthy',
      failingReasons: [],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-1',
    },
  });
  k8sOps = {
    ...baseControlOps,
    async getClusterIdentity(_signal, options) {
      if (verifyRanForControl && options?.forceFresh === true) {
        postConfirmCalled = true;
      }
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async verifyWorkloadHealth(ns, name, kind, opts) {
      const res = await baseControlOps.verifyWorkloadHealth(ns, name, kind, opts);
      verifyRanForControl = true;
      return res;
    },
  };
  const resolvedScan = await platform.scanMonitoring();
  assert.equal(postConfirmCalled, true);
  assert.equal(resolvedScan.incidentsResolved, 1);
  assert.equal(store.getIncident(inc.id)!.status, 'resolved');
  assert.equal(store.getIncident(inc.id)!.restored, true);
});

test('Round 12 / Astra R11 P1-4: verifyUnverifiedIncidentRecovery aborts when planned targetEntityId goes down while healthy sibling keeps routing Service up', async () => {
  enableRemediation({ autoResolveOnRecovery: true });
  makeAutonomousPlaybooks();

  // Multi-workload Service api-svc routes to api-canary (up) and api (down initially).
  const initialSvcSnap: Snapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  currentSnapshot = initialSvcSnap;
  platform.receive(connectorId, initialSvcSnap);
  await platform.waitForMonitoringIdle();

  const svcEntity = platform.topology().entities.find((e) => e.name === 'api-svc')!;
  const apiEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-1',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const baseFailVerifyOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: false,
      timedOut: true,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 0,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api rollout timed out',
      failingReasons: ['CrashLoopBackOff'],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-1',
    },
  });
  k8sOps = {
    ...baseFailVerifyOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
  };

  // Remediate api via api-svc; initial verifyWorkloadHealth fails -> incident stays remediated_unverified.
  const inc = await platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  assert.equal(inc.status, 'remediated_unverified');
  assert.equal(inc.plannedRemediations[0]!.executionPlan?.targetEntityId, apiEntity.id);

  // Both api-canary and api report up (with fresh last_success_at), triggering verifyUnverifiedIncidentRecovery on scanMonitoring().
  const allUpSnap: Snapshot = {
    entities: [
      { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
      { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };
  currentSnapshot = allUpSnap;
  platform.receive(connectorId, allUpSnap);
  await platform.waitForMonitoringIdle();
  const freshSyncIso = new Date(clockMs + 120_000).toISOString();
  const db1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
      freshSyncIso,
      freshSyncIso,
      connectorId,
    );
  } finally {
    db1.close();
  }

  let verifyRan = false;
  const basePassVerifyOps = makeFakeK8sOps(() => currentInspection, k8sCalls, {
    verifyResult: {
      healthy: true,
      timedOut: false,
      observedGeneration: 3,
      generation: 3,
      readyReplicas: 2,
      updatedReplicas: 2,
      desiredReplicas: 2,
      summary: 'Deployment prod/api healthy',
      failingReasons: [],
      resourceUid: 'dep-uid-api',
      clusterUid: 'cluster-uid-1',
    },
  });
  k8sOps = {
    ...basePassVerifyOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async verifyWorkloadHealth(ns, name, kind, opts) {
      verifyRan = true;
      // While background verification runs, api goes DOWN while api-canary keeps api-svc UP!
      const regressedSnap: Snapshot = {
        entities: [
          { id: 'service:svc-api', kind: 'service', name: 'api-svc', group: 'prod', status: 'up' },
          { id: 'workload:dep-uid-canary', kind: 'workload', name: 'api-canary', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
          { id: 'workload:dep-uid-api', kind: 'workload', name: 'api', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
        ],
        links: [
          { from: 'service:svc-api', to: 'workload:dep-uid-canary', relation: 'routes_to' },
          { from: 'service:svc-api', to: 'workload:dep-uid-api', relation: 'routes_to' },
        ],
      };
      currentSnapshot = regressedSnap;
      platform.receive(connectorId, regressedSnap);
      const newerIso = new Date(clockMs + 150_000).toISOString();
      const db2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
      try {
        db2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
          newerIso,
          newerIso,
          connectorId,
        );
      } finally {
        db2.close();
      }
      return basePassVerifyOps.verifyWorkloadHealth(ns, name, kind, opts);
    },
  };

  const scan = await platform.scanMonitoring();
  assert.equal(verifyRan, true, 'verifyUnverifiedIncidentRecovery must run verifyWorkloadHealth');
  assert.equal(platform.topology().entities.find((e) => e.id === svcEntity.id)?.status, 'up', 'routing Service api-svc stays up via api-canary');
  assert.equal(platform.topology().entities.find((e) => e.id === apiEntity.id)?.status, 'down', 'planned target api is down in live topology');
  assert.equal(scan.incidentsResolved, 0, 'recovery must abort when planned targetEntityId is down');
  const stillUnverified = store.getIncident(inc.id)!;
  assert.equal(stillUnverified.status, 'remediated_unverified');
  assert.equal(stillUnverified.restored, false);

  // Positive control: once api is back up in live topology and stays up through verification, scanMonitoring() resolves the incident.
  await platform.waitForMonitoringIdle();
  currentSnapshot = allUpSnap;
  platform.receive(connectorId, allUpSnap);
  await platform.waitForMonitoringIdle();
  const recoveredAgainIso = new Date(clockMs + 180_000).toISOString();
  const db3 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db3.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
      recoveredAgainIso,
      recoveredAgainIso,
      connectorId,
    );
  } finally {
    db3.close();
  }
  k8sOps = {
    ...basePassVerifyOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
  };
  const resolvedScan = await platform.scanMonitoring();
  assert.equal(resolvedScan.incidentsResolved, 1);
  assert.equal(store.getIncident(inc.id)!.status, 'resolved');
  assert.equal(store.getIncident(inc.id)!.restored, true);
});

test('Round 13 / Astra R12 P1-1: snapshotWorkloadUidMatches resolves merged cross-connector entity IDs back to K8s UID members and rejects ambiguous mappings', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  // Place Linux connector before Kubernetes connector so merged root ID is `${linuxConnId}:container:c1`.
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET position = -1 WHERE id = ?').run(linuxConnId);
  } finally {
    db.close();
  }

  const linuxSnap: Snapshot = {
    entities: [
      { id: 'container:c1', kind: 'process', name: 'api', status: 'up', keys: ['container:c1'] },
    ],
    links: [],
  };
  const k8sMergedSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:dep-uid-new',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = k8sMergedSnap;
  platform.receive(linuxConnId, linuxSnap);
  platform.receive(connectorId, k8sMergedSnap);
  await platform.waitForMonitoringIdle();

  const mergedEntity = platform.topology().entities.find((e) => e.id === `${linuxConnId}:container:c1`)!;
  assert.ok(mergedEntity, 'merged entity must use Linux connector root ID');
  assert.equal(mergedEntity.kind, 'workload');
  assert.equal(mergedEntity.status, 'down');
  assert.ok(mergedEntity.sources.includes(linuxConnId) && mergedEntity.sources.includes(connectorId));

  const resolved = resolveSources(store.snapshots());
  const members = resolved.entityMembers.get(mergedEntity.id);
  assert.ok(
    members?.some((m) => m.connectorId === connectorId && m.foundId === 'workload:dep-uid-old' && m.kind === 'workload'),
    'resolveSources.entityMembers must expose exact K8s workload member UID',
  );
  assert.equal('entityMembers' in resolved.topology, false, 'entityMembers must remain server-internal and not on Topology');

  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-new', undefined, mergedEntity.id),
    false,
    'merged linux:container entity bound to dep-uid-old must reject replacement UID dep-uid-new',
  );
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-old', undefined, mergedEntity.id),
    true,
    'merged linux:container entity bound to dep-uid-old must accept matching UID dep-uid-old',
  );

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Merged Workload Recovery R12',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });
  const blockedInc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(blockedInc.status, 'investigated', 'autonomous run on merged entity must refuse replacement UID');
  assert.equal(blockedInc.plannedRemediations.length, 0);
  assert.equal(patchCount, 0, '0 PATCHes must be dispatched for mismatched merged entity UID');
  await platform.resolveIncident(blockedInc.id);

  // Ambiguous mapping A: two K8s workload UIDs merged into the same entity -> rejected (0 PATCHes).
  const k8sAmbiguousMergedSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:dep-uid-new',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = k8sAmbiguousMergedSnap;
  platform.receive(connectorId, k8sAmbiguousMergedSnap);
  await platform.waitForMonitoringIdle();
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-old', undefined, mergedEntity.id),
    false,
    'ambiguous merged entity with multiple K8s workload UIDs must be rejected',
  );
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-new', undefined, mergedEntity.id),
    false,
    'ambiguous merged entity with multiple K8s workload UIDs must reject all candidate UIDs',
  );
  const ambiguousInc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(ambiguousInc.status, 'investigated');
  assert.equal(ambiguousInc.plannedRemediations.length, 0);
  assert.equal(patchCount, 0, '0 PATCHes must be dispatched when merged entity maps ambiguously to multiple K8s UIDs');
  await platform.resolveIncident(ambiguousInc.id);

  // Ambiguous mapping B: two same-name UID workloads in snapshot with an unmapped non-UID targetEntityId -> rejected.
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-new', undefined, `${linuxConnId}:unmapped`),
    false,
    'unmapped targetEntityId must be rejected when multiple same-name UID workloads exist in snapshot',
  );
});

test('Round 13 / Astra R12 P1-2: workloadAlreadyHealthy rejects healthy replacement workload UID so incident stays investigated', async () => {
  enableRemediation();

  const downOldSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = downOldSnap;
  platform.receive(connectorId, downOldSnap);
  await platform.waitForMonitoringIdle();
  const oldEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-old`)!;
  assert.ok(oldEntity);

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  // Live K8s inspection returns a HEALTHY replacement deployment with UID dep-uid-new.
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    updatedReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    pods: [
      {
        name: 'api-new-1',
        uid: 'pod-new-1',
        phase: 'Running',
        ready: true,
        restarts: 0,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v2', ready: true, restartCount: 0, state: 'running' }],
        failingReasons: [],
      },
    ],
    summary: 'Deployment prod/api: 2/2 pods ready',
  });

  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async rollbackDeployment(ns, name, opts) {
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Workload Recovery P1-2',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  const inc = await platform.triggerTroubleshooting({
    entityId: oldEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(patchCount, 0);
  assert.equal(inc.plannedRemediations.length, 0);
  assert.equal(
    inc.status,
    'investigated',
    'healthy replacement UID B must NOT satisfy workloadAlreadyHealthy for down incident on UID A',
  );
  assert.equal(inc.restored, false);
  assert.equal(inc.resolvedAt, undefined);
  await platform.resolveIncident(inc.id);

  // Positive control: when topology is healthy and live inspection returns the SAME healthy workload UID A with 2/2 ready current-revision pods, workloadAlreadyHealthy resolves it.
  const upOldSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = upOldSnap;
  platform.receive(connectorId, upOldSnap);
  await platform.waitForMonitoringIdle();
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-old',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    updatedReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    pods: [
      {
        name: 'api-old-1',
        uid: 'pod-old-1',
        phase: 'Running',
        ready: true,
        restarts: 0,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v1', ready: true, restartCount: 0, state: 'running' }],
        failingReasons: [],
      },
      {
        name: 'api-old-2',
        uid: 'pod-old-2',
        phase: 'Running',
        ready: true,
        restarts: 0,
        isCurrentRevision: true,
        containers: [{ name: 'api', image: 'api:v1', ready: true, restartCount: 0, state: 'running' }],
        failingReasons: [],
      },
    ],
    summary: 'Deployment prod/api: 2/2 pods ready',
  });
  const matchingHealthyInc = await platform.triggerTroubleshooting({
    entityId: oldEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(matchingHealthyInc.status, 'resolved');
});

test('Round 13 / Astra R12 P1-3: newer down observation arriving during post-uncordon inspectNode pod listing triggers contradiction', async () => {
  enableRemediation();

  const nodeDownSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:node-uid-worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  currentSnapshot = nodeDownSnap;
  platform.receive(connectorId, nodeDownSnap);
  await platform.waitForMonitoringIdle();
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Node Uncordon InspectNode Race P1-3',
    description: 'Uncordon recovered node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  let uncordoned = false;
  let injectedDuringInspectNode = false;
  const baseNodeOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseNodeOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async inspectNode(nodeName) {
      if (uncordoned) {
        // Simulate newer down connector observation landing after node GET read Ready=True while inspectNode awaits /api/v1/pods.
        injectedDuringInspectNode = true;
        platform.receive(connectorId, nodeDownSnap);
        const newerObsIso = new Date(clockMs + 30_000).toISOString();
        const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
            newerObsIso,
            newerObsIso,
            connectorId,
          );
        } finally {
          db.close();
        }
      }
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        resourceVersion: uncordoned ? '11' : '10',
        ready: true,
        unschedulable: !uncordoned,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordoned,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
    async uncordonNode(nodeName) {
      uncordoned = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
  };

  const nodeInc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(injectedDuringInspectNode, true, 'test must inject newer down observation inside post-uncordon inspectNode');
  assert.equal(
    nodeInc.status,
    'remediated_unverified',
    'newer down observation arriving during inspectNode pod listing must prevent resolved',
  );
  assert.equal(nodeInc.restored, false);
  assert.equal(nodeInc.recoveredAt, undefined);
  assert.equal(nodeInc.resolvedAt, undefined);
  assert.ok(
    nodeInc.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence',
    ),
    'timeline must record contradiction warning',
  );
});

test('Round 13 / Astra R12 P1-4: unrelated Linux connector sync cannot mask stale or failed K8s connector evidence for a merged node', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  // Place Linux connector before Kubernetes so merged node keeps stable root ID `${linuxConnId}:host:worker-1`
  // even when K8s snapshot omits `node:worker-1` with a warning!
  const dbPos = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbPos.prepare('UPDATE connectors SET position = -1 WHERE id = ?').run(linuxConnId);
  } finally {
    dbPos.close();
  }

  const linuxUpSnap: Snapshot = {
    entities: [
      { id: 'host:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['machine-id:worker-1'] },
    ],
    links: [],
  };
  const k8sNodeDownSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['machine-id:worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  const k8sNodeUpSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['machine-id:worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  const k8sNodeUnknownSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'unknown', keys: ['machine-id:worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };

  currentSnapshot = k8sNodeDownSnap;
  platform.receive(connectorId, k8sNodeDownSnap);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();

  const mergedNode = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  assert.ok(mergedNode);
  assert.equal(mergedNode.status, 'down');
  assert.ok(mergedNode.sources.includes(connectorId) && mergedNode.sources.includes(linuxConnId));

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Merged Node Uncordon P1-4',
    description: 'Uncordon merged node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  // Part A: Background verifyUnverifiedIncidentRecovery must require plan.connectorId ITSELF to sync fresh 'up'.
  let uncordonedA = false;
  let postVerifyReady = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async inspectNode(nodeName) {
      const ready = uncordonedA ? postVerifyReady : true;
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        machineId: 'worker-1',
        resourceVersion: uncordonedA ? '11' : '10',
        ready,
        unschedulable: !uncordonedA,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordonedA,
        conditions: [{ type: 'Ready', status: ready ? 'True' : 'False' }],
        failingConditions: ready ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${ready ? 'Ready' : 'NotReady'}`,
      };
    },
    async uncordonNode(nodeName) {
      uncordonedA = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
  };

  const unverifiedInc = await platform.triggerTroubleshooting({
    entityId: mergedNode.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(unverifiedInc.status, 'remediated_unverified');
  assert.equal(unverifiedInc.restored, false);

  // Now live K8s node is Ready, Linux connector syncs fresh 'up', while K8s connector has STALE last_success_at <= referenceMs.
  postVerifyReady = true;
  currentSnapshot = k8sNodeUpSnap;
  platform.receive(connectorId, k8sNodeUpSnap);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();

  const staleK8sIso = new Date(clockMs - 30_000).toISOString();
  const freshLinuxIso = new Date(clockMs + 120_000).toISOString();
  const dbA1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbA1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      staleK8sIso,
      staleK8sIso,
      connectorId,
    );
    dbA1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshLinuxIso,
      freshLinuxIso,
      linuxConnId,
    );
  } finally {
    dbA1.close();
  }

  const staleScan = await platform.scanMonitoring();
  assert.equal(staleScan.incidentsResolved, 0, 'fresh Linux sync must NOT resolve incident when K8s connector itself is stale');
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'remediated_unverified');

  // Even when K8s connector has fresh last_success_at, if its own snapshot reports node:worker-1 as 'unknown' while Linux keeps merged node 'up', refuse resolution.
  currentSnapshot = k8sNodeUnknownSnap;
  platform.receive(connectorId, k8sNodeUnknownSnap);
  await platform.waitForMonitoringIdle();
  const freshK8sUnknownIso = new Date(clockMs + 130_000).toISOString();
  const dbA2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbA2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshK8sUnknownIso,
      freshK8sUnknownIso,
      connectorId,
    );
  } finally {
    dbA2.close();
  }
  assert.equal(platform.topology().entities.find((e) => e.id === mergedNode.id)?.status, 'up', 'Linux keeps merged node up');
  const unknownK8sScan = await platform.scanMonitoring();
  assert.equal(unknownK8sScan.incidentsResolved, 0, 'raw K8s node status != up must block resolution even when merged entity is up via Linux');
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'remediated_unverified');

  // Positive control: once K8s connector ITSELF syncs fresh 'up', scanMonitoring() resolves the incident.
  currentSnapshot = k8sNodeUpSnap;
  platform.receive(connectorId, k8sNodeUpSnap);
  await platform.waitForMonitoringIdle();
  const freshK8sUpIso = new Date(clockMs + 150_000).toISOString();
  const dbA3 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbA3.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshK8sUpIso,
      freshK8sUpIso,
      connectorId,
    );
  } finally {
    dbA3.close();
  }
  const resolvedScan = await platform.scanMonitoring();
  assert.equal(resolvedScan.incidentsResolved, 1);
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'resolved');
  assert.equal(store.getIncident(unverifiedInc.id)!.restored, true);

  // Part B: During immediate verification/RCA, K8s connector fails sync (recordFailure updating last_attempt_at + last_error) while Linux keeps merged node 'up' -> contradiction fires!
  currentSnapshot = k8sNodeDownSnap;
  platform.receive(connectorId, k8sNodeDownSnap);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 240_000;

  let uncordonedB = false;
  let k8sFailureInjected = false;
  let mergedStatusAfterK8sFailure: string | undefined;
  k8sOps = {
    ...baseOps,
    async getClusterIdentity(_signal, options) {
      if (uncordonedB && options?.forceFresh === true) {
        k8sFailureInjected = true;
        collectError = new Error('apiserver connection refused');
        store.recordFailure(connectorId, 'apiserver connection refused');
        const failAttemptIso = new Date(clockMs + 30_000).toISOString();
        const dbB = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          dbB.prepare('UPDATE connectors SET last_attempt_at = ? WHERE id = ?').run(
            failAttemptIso,
            connectorId,
          );
        } finally {
          dbB.close();
        }
        // Refresh Linux snapshot so topology cache recomputes with K8s marked stale and merged node 'up' via Linux.
        platform.receive(linuxConnId, linuxUpSnap);
        mergedStatusAfterK8sFailure = platform.topology().entities.find((e) => e.id === mergedNode.id)?.status;
      }
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async inspectNode(nodeName) {
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        machineId: 'worker-1',
        resourceVersion: uncordonedB ? '21' : '20',
        ready: true,
        unschedulable: !uncordonedB,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordonedB,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
    async uncordonNode(nodeName) {
      uncordonedB = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
  };

  const failSyncInc = await platform.triggerTroubleshooting({
    entityId: mergedNode.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(k8sFailureInjected, true, 'test must inject K8s connector sync failure during post-verify');
  assert.equal(
    mergedStatusAfterK8sFailure,
    'up',
    'Linux connector keeps merged node status up despite K8s failure before final recheck',
  );
  assert.equal(
    platform.topology().entities.find((e) => e.id === mergedNode.id)?.status,
    'up',
    'Linux connector keeps merged node status up despite K8s failure',
  );
  assert.equal(
    failSyncInc.status,
    'remediated_unverified',
    'newer K8s connector failure must trigger contradiction even when Linux keeps merged node up',
  );
  assert.equal(failSyncInc.restored, false);
  assert.equal(failSyncInc.resolvedAt, undefined);
  assert.ok(
    failSyncInc.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence' &&
        t.detail.includes('apiserver connection refused'),
    ),
    'timeline must record K8s connector failure contradiction detail',
  );
});

test('Round 14 / Astra R13 P1-1: strict merged workload membership rejects zero-UID-member merged entities across planning/revalidation/dispatch and rejects ambiguously merged K8s workload roots', async () => {
  enableRemediation({ enabled: false });

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET position = -1 WHERE id = ?').run(linuxConnId);
  } finally {
    db.close();
  }

  const linuxSnap: Snapshot = {
    entities: [
      { id: 'container:c1', kind: 'process', name: 'api', status: 'down', keys: ['container:c1'] },
    ],
    links: [],
  };
  const k8sMergedOldSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  // Replacement workload with a DIFFERENT container key -> linux:container:c1 loses its K8s workload member (uidMembers.length === 0),
  // while still having a non-workload K8s member on container:c1 so mergedEntity remains linked to the K8s connector.
  const k8sReplacementDifferentKeySnap: Snapshot = {
    entities: [
      {
        id: 'pod:orphan-1',
        kind: 'process',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
      },
      {
        id: 'workload:dep-uid-new',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c2'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  // Same UID workload loses shared container key -> linux:container:c1 has uidMembers.length === 0 while remaining linked to K8s.
  const k8sOldUnlinkedKeySnap: Snapshot = {
    entities: [
      {
        id: 'pod:orphan-1',
        kind: 'process',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
      },
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c2'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };

  currentSnapshot = k8sMergedOldSnap;
  platform.receive(linuxConnId, linuxSnap);
  platform.receive(connectorId, k8sMergedOldSnap);
  await platform.waitForMonitoringIdle();

  const mergedEntity = platform.topology().entities.find((e) => e.id === `${linuxConnId}:container:c1`)!;
  assert.ok(mergedEntity);
  assert.equal(mergedEntity.kind, 'workload');

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  let patchCount = 0;
  let mutateSnapshotBeforeDispatch: (() => void) | undefined;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    supportsBeforeDispatchHook: true,
    async rollbackDeployment(ns, name, opts) {
      mutateSnapshotBeforeDispatch?.();
      opts.beforeDispatch?.();
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Strict Merged Workload R13',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  // 1. Planning: merged linux:container:c1 loses its K8s workload member (snapshot has only dep-uid-new on container:c2).
  // Use approval_required while linked, then swap snapshot to verify planning refusal on a separate unlinked workload check.
  currentSnapshot = k8sReplacementDifferentKeySnap;
  platform.receive(connectorId, k8sReplacementDifferentKeySnap);
  await platform.waitForMonitoringIdle();
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-new', undefined, mergedEntity.id),
    false,
    'zero-UID-member merged entity must NOT fall back to namespace/name matching',
  );
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-old', undefined, mergedEntity.id),
    false,
  );
  // Keep merged entity kind=workload via a non-K8s workload entity on linux:container:c1 to prove planning refuses with 0 PATCHes.
  const linuxWorkloadSnap: Snapshot = {
    entities: [
      {
        id: 'container:c1',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  platform.receive(linuxConnId, linuxWorkloadSnap);
  await platform.waitForMonitoringIdle();
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const planBlockedInc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(planBlockedInc.status, 'investigated', 'planning must refuse zero-UID-member merged entity');
  assert.equal(planBlockedInc.plannedRemediations.length, 0);
  assert.equal(patchCount, 0);
  await platform.resolveIncident(planBlockedInc.id);

  // 2. Revalidation: plan created while merged with dep-uid-old; before approval, K8s snapshot unlinks container:c1 -> revalidation refuses with 0 PATCHes!
  currentSnapshot = k8sMergedOldSnap;
  platform.receive(connectorId, k8sMergedOldSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-old',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const pausedForReval = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: autoPb.id,
    mode: 'approval_required',
  });
  assert.equal(pausedForReval.status, 'awaiting_approval');

  // Unlink K8s member before approve -> uidMembers.length === 0 even though dep-uid-old still exists in snapshot!
  currentSnapshot = k8sOldUnlinkedKeySnap;
  platform.receive(connectorId, k8sOldUnlinkedKeySnap);
  await platform.waitForMonitoringIdle();
  await assert.rejects(
    () => platform.approveRemediation(pausedForReval.id, { decision: 'approve' }),
    /snapshot UID mismatch/i,
  );
  assert.equal(patchCount, 0, 'revalidation must refuse with 0 PATCHes when merged entity loses its K8s UID member');

  // 3. Dispatch (beforeDispatch): plan passes revalidation while linked, then loses K8s member immediately before PATCH dispatch -> 0 PATCHes!
  currentSnapshot = k8sMergedOldSnap;
  platform.receive(connectorId, k8sMergedOldSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const pausedForDispatch = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: autoPb.id,
    mode: 'approval_required',
  });
  assert.equal(pausedForDispatch.status, 'awaiting_approval');

  mutateSnapshotBeforeDispatch = () => {
    currentSnapshot = k8sOldUnlinkedKeySnap;
    store.recordSuccess(connectorId, k8sOldUnlinkedKeySnap, []);
  };
  await assert.rejects(
    () => platform.approveRemediation(pausedForDispatch.id, { decision: 'approve' }),
    /dispatch blocked before PATCH/i,
  );
  mutateSnapshotBeforeDispatch = undefined;
  assert.equal(patchCount, 0, 'beforeDispatch must block PATCH when merged entity loses its K8s UID member');

  // 4. Ambiguously merged K8s workload root (`${connectorId}:workload:dep-uid-1` merged with `workload:dep-uid-2` via shared container key) -> rejected!
  platform.receive(linuxConnId, { entities: [], links: [] });
  const k8sAmbiguousRootSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-1',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:shared'],
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:dep-uid-2',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:shared'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = k8sAmbiguousRootSnap;
  platform.receive(connectorId, k8sAmbiguousRootSnap);
  await platform.waitForMonitoringIdle();
  const k8sRootEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-1`)!;
  assert.ok(k8sRootEntity, 'merged K8s workloads must use first K8s workload ID as root');
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-1', undefined, k8sRootEntity.id),
    false,
    'K8s workload root ambiguously merged with two K8s UIDs must reject dep-uid-1',
  );
  assert.equal(
    snapshotWorkloadUidMatches(store, connectorId, 'prod', 'api', 'dep-uid-2', undefined, k8sRootEntity.id),
    false,
    'K8s workload root ambiguously merged with two K8s UIDs must reject dep-uid-2',
  );
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-1',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const ambiguousRootInc = await platform.triggerTroubleshooting({
    entityId: k8sRootEntity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(ambiguousRootInc.status, 'investigated', 'ambiguous K8s workload root must be refused');
  assert.equal(ambiguousRootInc.plannedRemediations.length, 0);
  assert.equal(patchCount, 0);
});

test('Round 14 / Astra R13 P1-2: newer down observation arriving DURING verifyWorkloadHealth or k8s_inspect_workload contradicts recovery', async () => {
  enableRemediation();

  const downSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = downSnap;
  platform.receive(connectorId, downSnap);
  await platform.waitForMonitoringIdle();

  const entity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  assert.ok(entity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  // Part A: Executed workload path — newer 'down' observation arrives DURING verifyWorkloadHealth's final healthy read.
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  let onBeforePollCalled = 0;
  let injectedDuringVerify = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(_ns, _name, _kind, opts) {
      opts?.onBeforePoll?.();
      onBeforePollCalled += 1;
      // Inject a newer 'down' observation DURING the final healthy workload read!
      injectedDuringVerify = true;
      const newerDownIso = new Date(clockMs + 15_000).toISOString();
      platform.receive(connectorId, downSnap);
      const dbA = new DatabaseSync(join(directory, 'platform-visualizer.db'));
      try {
        dbA.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
          newerDownIso,
          newerDownIso,
          connectorId,
        );
      } finally {
        dbA.close();
      }
      return {
        healthy: true,
        timedOut: false,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: 'Deployment prod/api verified healthy (2/2 ready, 2/2 updated)',
        failingReasons: [],
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Workload Recovery R13 P1-2',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  const executedInc = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(onBeforePollCalled, 1, 'verifyWorkloadHealth must receive and invoke onBeforePoll');
  assert.equal(injectedDuringVerify, true);
  assert.equal(
    executedInc.status,
    'remediated_unverified',
    'down observation arriving during final healthy verifyWorkloadHealth read must contradict recovery',
  );
  assert.equal(executedInc.restored, false);
  assert.equal(executedInc.resolvedAt, undefined);
  assert.ok(
    executedInc.timeline.some(
      (t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence',
    ),
  );
  await platform.resolveIncident(executedInc.id);

  // Part B: Diagnostic-only workloadAlreadyHealthy path — newer 'down' observation arrives DURING k8s_inspect_workload (which sees healthy).
  clockMs += 120_000;
  let injectedDuringInspect = false;
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      injectedDuringInspect = true;
      const newerDownIso = new Date(clockMs + 15_000).toISOString();
      platform.receive(connectorId, downSnap);
      const dbB = new DatabaseSync(join(directory, 'platform-visualizer.db'));
      try {
        dbB.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
          newerDownIso,
          newerDownIso,
          connectorId,
        );
      } finally {
        dbB.close();
      }
      return makeWorkloadInspection({
        name: 'api',
        uid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
        desiredReplicas: 2,
        readyReplicas: 2,
        updatedReplicas: 2,
        availableReplicas: 2,
        unavailableReplicas: 0,
        failingReasons: [],
        pods: [
          {
            name: 'api-ok-1',
            phase: 'Running',
            ready: true,
            restarts: 0,
            isCurrentRevision: true,
            containers: [{ name: 'app', image: 'api:v2', ready: true, restartCount: 0, state: 'running' }],
            failingReasons: [],
          },
          {
            name: 'api-ok-2',
            phase: 'Running',
            ready: true,
            restarts: 0,
            isCurrentRevision: true,
            containers: [{ name: 'app', image: 'api:v2', ready: true, restartCount: 0, state: 'running' }],
            failingReasons: [],
          },
        ],
      });
    },
  };

  const diagInc = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: autoPb.id,
    mode: 'dry_run',
  });
  assert.equal(injectedDuringInspect, true);
  assert.equal(
    diagInc.status,
    'investigated',
    'down observation arriving during k8s_inspect_workload must contradict workloadAlreadyHealthy so incident stays investigated',
  );
  assert.equal(diagInc.restored, false);
  assert.equal(diagInc.resolvedAt, undefined);
  assert.ok(
    diagInc.timeline.some(
      (t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence',
    ),
  );
});

test('Round 14 / Astra R13 P1-3: fresh K8s snapshot omitting node entity (warning) cannot verify async recovery and triggers immediate contradiction', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  // Place Linux connector before Kubernetes so merged node keeps stable root ID `${linuxConnId}:host:worker-1`
  // even when K8s snapshot omits `node:worker-1` with a warning!
  const dbPos = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbPos.prepare('UPDATE connectors SET position = -1 WHERE id = ?').run(linuxConnId);
  } finally {
    dbPos.close();
  }

  const linuxUpSnap: Snapshot = {
    entities: [
      { id: 'host:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['machine-id:worker-1'] },
    ],
    links: [],
  };
  const k8sNodeDownSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['machine-id:worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };
  // Node list failed with warning -> snapshot has NO node:worker-1 entity!
  const k8sNodeOmittedSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
    ],
    links: [],
  };
  const k8sNodeUpSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-1'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['machine-id:worker-1'] },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };

  currentSnapshot = k8sNodeDownSnap;
  platform.receive(connectorId, k8sNodeDownSnap);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();

  const mergedNode = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  assert.ok(mergedNode);
  assert.equal(mergedNode.status, 'down');
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Merged Node Uncordon R13 P1-3',
    description: 'Uncordon merged node',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  // Part A: Background verifyUnverifiedIncidentRecovery aborts when K8s snapshot syncs fresh with warning omitting node:worker-1 while Linux keeps worker-1 up.
  let uncordonedA = false;
  let postVerifyReady = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async inspectNode(nodeName) {
      const ready = uncordonedA ? postVerifyReady : true;
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        machineId: 'worker-1',
        resourceVersion: uncordonedA ? '11' : '10',
        ready,
        unschedulable: !uncordonedA,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordonedA,
        conditions: [{ type: 'Ready', status: ready ? 'True' : 'False' }],
        failingConditions: ready ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${ready ? 'Ready' : 'NotReady'}`,
      };
    },
    async uncordonNode(nodeName) {
      uncordonedA = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
  };

  const unverifiedInc = await platform.triggerTroubleshooting({
    entityId: mergedNode.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(unverifiedInc.status, 'remediated_unverified');

  // K8s syncs fresh (no lastError) with a warning omitting node:worker-1; Linux keeps worker-1 'up'.
  postVerifyReady = true;
  currentSnapshot = k8sNodeOmittedSnap;
  store.recordSuccess(connectorId, k8sNodeOmittedSnap, ['Could not list nodes (403 Forbidden)']);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();
  const freshOmitIso = new Date(clockMs + 120_000).toISOString();
  const dbA1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbA1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshOmitIso,
      freshOmitIso,
      connectorId,
    );
    dbA1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshOmitIso,
      freshOmitIso,
      linuxConnId,
    );
  } finally {
    dbA1.close();
  }
  assert.equal(platform.topology().entities.find((e) => e.name === 'worker-1')?.status, 'up');

  const omittedScan = await platform.scanMonitoring();
  assert.equal(
    omittedScan.incidentsResolved,
    0,
    'fresh K8s snapshot omitting node:worker-1 must NOT resolve remediated_unverified incident',
  );
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'remediated_unverified');

  // Positive control: once node:worker-1 reappears as 'up' in K8s snapshot, scanMonitoring resolves it.
  currentSnapshot = k8sNodeUpSnap;
  platform.receive(connectorId, k8sNodeUpSnap);
  await platform.waitForMonitoringIdle();
  const freshUpIso = new Date(clockMs + 150_000).toISOString();
  const dbA2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbA2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshUpIso,
      freshUpIso,
      connectorId,
    );
  } finally {
    dbA2.close();
  }
  const resolvedScan = await platform.scanMonitoring();
  assert.equal(resolvedScan.incidentsResolved, 1);
  assert.equal(store.getIncident(unverifiedInc.id)!.status, 'resolved');

  // Part B: Immediate verification (getExecutedPlanContradiction) — during post-verify/RCA, K8s records a fresh snapshot omitting node:worker-1 while Linux keeps merged worker-1 'up' -> contradiction fires!
  currentSnapshot = k8sNodeDownSnap;
  platform.receive(connectorId, k8sNodeDownSnap);
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 240_000;

  let uncordonedB = false;
  let k8sOmissionInjected = false;
  k8sOps = {
    ...baseOps,
    async getClusterIdentity(_signal, options) {
      if (uncordonedB && options?.forceFresh === true) {
        k8sOmissionInjected = true;
        currentSnapshot = k8sNodeOmittedSnap;
        store.recordSuccess(connectorId, k8sNodeOmittedSnap, ['Could not list nodes (403 Forbidden)']);
        const freshOmitB = new Date(clockMs + 30_000).toISOString();
        const dbB = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          dbB.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
            freshOmitB,
            freshOmitB,
            connectorId,
          );
        } finally {
          dbB.close();
        }
        platform.receive(linuxConnId, linuxUpSnap);
      }
      return { clusterUid: 'cluster-uid-1', clusterKey: 'k8s-cluster:cluster-uid-1' };
    },
    async inspectNode(nodeName) {
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-1',
        uid: 'node-uid-worker-1',
        machineId: 'worker-1',
        resourceVersion: uncordonedB ? '21' : '20',
        ready: true,
        unschedulable: !uncordonedB,
        isControlPlane: false,
        cordonedByPlatformVisualizer: !uncordonedB,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
    async uncordonNode(nodeName) {
      uncordonedB = true;
      return { nodeName, alreadySchedulable: false, summary: `Uncordoned node ${nodeName}` };
    },
  };

  const omitInc = await platform.triggerTroubleshooting({
    entityId: mergedNode.id,
    playbookId: uncordonPb.id,
    mode: 'autonomous',
  });
  assert.equal(k8sOmissionInjected, true);
  assert.equal(
    omitInc.status,
    'remediated_unverified',
    'fresh K8s snapshot omitting node:worker-1 during post-verify must contradict recovery even when Linux keeps worker-1 up',
  );
  assert.equal(omitInc.restored, false);
  assert.equal(omitInc.resolvedAt, undefined);
  assert.ok(
    omitInc.timeline.some(
      (t) =>
        t.status === 'warning' &&
        t.title === 'Recovery contradicted by newer topology evidence' &&
        t.detail.includes('no longer reports Node worker-1 as up'),
    ),
    'timeline must record missing node contradiction detail',
  );
});

test('Round 15 / Fable R14 P1 & Astra R14 P1-1: snapshotWorkloadUidMatches fails closed when connector snapshot has zero workloads (unit, autonomous planning, and approval revalidation)', async () => {
  enableRemediation();

  const nodeOnlySnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up', keys: ['k8s-cluster:cluster-uid-test'], attributes: { 'API server': 'https://k8s.prod:6443' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up' },
    ],
    links: [{ from: 'cluster', to: 'node:worker-1', relation: 'runs_on' }],
  };

  // 1. Unit assertion: connector snapshot with only a node (zero workloads) must return false for direct workload target.
  store.recordSuccess(connectorId, nodeOnlySnap, []);
  assert.equal(
    snapshotWorkloadUidMatches(
      store,
      connectorId,
      'prod',
      'api',
      'dep-uid-1',
      undefined,
      `${connectorId}:workload:dep-uid-1`,
    ),
    false,
    'snapshotWorkloadUidMatches must fail closed when connector snapshot has zero workloads',
  );

  // 2. Autonomous run: sole workload workload:dep-uid-1 vanishes during inspection while live inspect returns replacement dep-uid-new -> planning refuses, 0 PATCHes!
  const soleWorkloadDownSnap: Snapshot = {
    entities: [
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up' },
      {
        id: 'workload:dep-uid-1',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = soleWorkloadDownSnap;
  platform.receive(connectorId, soleWorkloadDownSnap);
  await platform.waitForMonitoringIdle();

  const entity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-1`)!;
  assert.ok(entity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      // Sole workload disappears from connector snapshot during inspection (snapshot now has zero workloads).
      currentSnapshot = nodeOnlySnap;
      store.recordSuccess(connectorId, nodeOnlySnap, ['Could not list deployments (403 Forbidden)']);
      return currentInspection;
    },
    async rollbackDeployment(...args) {
      patchCount += 1;
      return baseOps.rollbackDeployment(...args);
    },
    async restartWorkload(...args) {
      patchCount += 1;
      return baseOps.restartWorkload(...args);
    },
    async scaleWorkload(...args) {
      patchCount += 1;
      return baseOps.scaleWorkload(...args);
    },
  };

  const autoPb = platform.createPlaybook({
    name: 'Autonomous Zero-Workload Snapshot Guard R14 P1-1',
    description: 'Autonomously recover workload',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  const autoBlocked = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(autoBlocked.status, 'investigated', 'planning must refuse when sole workload vanished from snapshot');
  assert.equal(autoBlocked.plannedRemediations.length, 0);
  assert.equal(
    autoBlocked.inspectedTarget?.resourceUid,
    'dep-uid-1',
    'inspectedTarget must retain original target UID, never the rejected replacement UID',
  );
  assert.notEqual(autoBlocked.inspectedTarget?.resourceUid, 'dep-uid-new');
  assert.equal(patchCount, 0, 'zero PATCHes allowed when snapshot has zero workloads');
  await platform.resolveIncident(autoBlocked.id);

  // 3. Approval run: sole workload workload:dep-uid-1 vanishes from connector snapshot after planning -> approve rejects with 409 (stale), 0 PATCHes!
  currentSnapshot = soleWorkloadDownSnap;
  platform.receive(connectorId, soleWorkloadDownSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 120_000;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-1',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      return currentInspection;
    },
    async rollbackDeployment(...args) {
      patchCount += 1;
      return baseOps.rollbackDeployment(...args);
    },
    async restartWorkload(...args) {
      patchCount += 1;
      return baseOps.restartWorkload(...args);
    },
    async scaleWorkload(...args) {
      patchCount += 1;
      return baseOps.scaleWorkload(...args);
    },
  };

  const approvalPb = platform.createPlaybook({
    name: 'Approval Zero-Workload Snapshot Guard R14 P1-1',
    description: 'Require approval before mutating workload',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  const awaitingInc = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: approvalPb.id,
    mode: 'approval_required',
  });
  assert.equal(awaitingInc.status, 'awaiting_approval');
  assert.equal(awaitingInc.plannedRemediations.length, 1);

  // Now sole workload disappears from connector snapshot before operator approves.
  currentSnapshot = nodeOnlySnap;
  store.recordSuccess(connectorId, nodeOnlySnap, ['Could not list deployments (403 Forbidden)']);

  const approveRes = await api(`incidents/${awaitingInc.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(approveRes.status, 409, 'approve must reject with 409 when sole workload vanished from connector snapshot');
  const staleInc = store.getIncident(awaitingInc.id)!;
  assert.equal(staleInc.status, 'failed');
  assert.equal(staleInc.plannedRemediations[0]!.status, 'stale');
  assert.equal(patchCount, 0, 'zero PATCHes allowed on stale approval after workload vanished');
});

test('Round 15 / Astra R14 P1-2: failing second k8s_inspect_workload step (continueOnError=true) keeps first step baseline so intervening down observation contradicts workloadAlreadyHealthy', async () => {
  enableRemediation();

  const downSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = downSnap;
  platform.receive(connectorId, downSnap);
  await platform.waitForMonitoringIdle();

  const entity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  assert.ok(entity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let inspectCallCount = 0;
  let injectedBetweenSteps = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      inspectCallCount += 1;
      if (inspectCallCount === 1) {
        return makeWorkloadInspection({
          name: 'api',
          uid: 'dep-uid-api',
          clusterUid: 'cluster-uid-test',
          desiredReplicas: 2,
          readyReplicas: 2,
          updatedReplicas: 2,
          availableReplicas: 2,
          unavailableReplicas: 0,
          failingReasons: [],
          pods: [
            {
              name: 'api-ok-1',
              phase: 'Running',
              ready: true,
              restarts: 0,
              isCurrentRevision: true,
              containers: [{ name: 'app', image: 'api:v2', ready: true, restartCount: 0, state: 'running' }],
              failingReasons: [],
            },
            {
              name: 'api-ok-2',
              phase: 'Running',
              ready: true,
              restarts: 0,
              isCurrentRevision: true,
              containers: [{ name: 'app', image: 'api:v2', ready: true, restartCount: 0, state: 'running' }],
              failingReasons: [],
            },
          ],
        });
      }
      throw new KubernetesClientError('Transient apiserver timeout during second inspect', 504);
    },
    async collectEvents() {
      // Between Step 1 (healthy inspect) and Step 2 (failing inspect), a newer 'down' observation lands!
      injectedBetweenSteps = true;
      const newerDownIso = new Date(clockMs + 15_000).toISOString();
      platform.receive(connectorId, downSnap);
      const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
      try {
        db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
          newerDownIso,
          newerDownIso,
          connectorId,
        );
      } finally {
        db.close();
      }
      clockMs += 20_000;
      return [];
    },
  };

  const twoInspectPb = platform.createPlaybook({
    name: 'Two Inspect Steps R14 P1-2',
    description: 'Runs two k8s_inspect_workload steps with continueOnError=true',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect-1', action: 'k8s_inspect_workload', title: 'First workload inspect', continueOnError: true },
      { id: 'events-mid', action: 'k8s_collect_events', title: 'Collect events between inspects', continueOnError: true },
      { id: 'inspect-2', action: 'k8s_inspect_workload', title: 'Second workload inspect', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const inc = await platform.triggerTroubleshooting({
    entityId: entity.id,
    playbookId: twoInspectPb.id,
    mode: 'dry_run',
  });
  assert.equal(inspectCallCount, 2, 'both k8s_inspect_workload steps must execute');
  assert.equal(injectedBetweenSteps, true);
  assert.equal(
    inc.status,
    'investigated',
    'failing second k8s_inspect_workload must NOT overwrite first step baseline, so intervening down observation keeps incident investigated',
  );
  assert.equal(inc.restored, false);
  assert.equal(inc.resolvedAt, undefined);
  assert.ok(
    inc.timeline.some(
      (t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence',
    ),
    'timeline must record newer topology contradiction against first step baseline',
  );
});

test('Round 15 / Astra R14 P1-3: multi-workload service investigated incident records inspectedTarget and scan() refuses auto-resolve until inspected workload reports fresh up', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  const serviceUpApiDownSnap: Snapshot = {
    entities: [
      {
        id: 'service:prod:api-svc',
        kind: 'service',
        name: 'api-svc',
        group: 'prod',
        status: 'up',
      },
      {
        id: 'workload:dep-uid-canary',
        kind: 'workload',
        name: 'api-canary',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [
      { from: 'service:prod:api-svc', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:prod:api-svc', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };

  currentSnapshot = serviceUpApiDownSnap;
  platform.receive(connectorId, serviceUpApiDownSnap);
  await platform.waitForMonitoringIdle();

  const serviceEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:service:prod:api-svc`)!;
  const apiWorkloadEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  assert.ok(serviceEntity);
  assert.ok(apiWorkloadEntity);
  assert.equal(serviceEntity.status, 'up');
  assert.equal(apiWorkloadEntity.status, 'down');

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 0,
    updatedReplicas: 2,
    availableReplicas: 0,
    unavailableReplicas: 2,
    failingReasons: ['CrashLoopBackOff'],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const diagPb = platform.createPlaybook({
    name: 'Service Diagnostic Playbook R14 P1-3',
    description: 'Diagnose service and backing workload',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['service'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect', action: 'k8s_inspect_workload', title: 'Inspect backing workload', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const inc = await platform.triggerTroubleshooting({
    entityId: serviceEntity.id,
    playbookId: diagPb.id,
    mode: 'dry_run',
  });
  assert.equal(inc.status, 'investigated', 'diagnostic run on service with unhealthy backing workload must end investigated');
  assert.deepEqual(inc.inspectedTarget, {
    entityId: apiWorkloadEntity.id,
    sourceEntityId: serviceEntity.id,
    connectorId,
    connectorConfigHash: computeConnectorConfigHash(store.get(connectorId)!),
    clusterUid: 'cluster-uid-test',
    resourceKind: 'Deployment',
    namespace: 'prod',
    resourceName: 'api',
    resourceUid: 'dep-uid-api',
  });

  // Fresh poll where api-svc is still 'up' (via api-canary) while api is still 'down' -> scan() MUST NOT auto-resolve!
  const freshStillDownIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshStillDownIso) + 5_000;
  platform.receive(connectorId, serviceUpApiDownSnap);
  await platform.waitForMonitoringIdle();
  const db1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshStillDownIso,
      freshStillDownIso,
      connectorId,
    );
  } finally {
    db1.close();
  }

  const stillDownScan = await platform.scanMonitoring();
  assert.equal(
    stillDownScan.incidentsResolved,
    0,
    'scan() must NOT auto-resolve investigated service incident while inspected backing workload api is still down',
  );
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');

  // Once api itself reports fresh 'up' in connectorId's snapshot AND passes live K8s health verification, scan() resolves cleanly!
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    updatedReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const allUpSnap: Snapshot = {
    entities: serviceUpApiDownSnap.entities.map((e) =>
      e.id === 'workload:dep-uid-api' ? { ...e, status: 'up' as const } : e,
    ),
    links: serviceUpApiDownSnap.links,
  };
  const freshUpIso = new Date(Date.parse(inc.updatedAt) + 90_000).toISOString();
  clockMs = Date.parse(freshUpIso) + 5_000;
  currentSnapshot = allUpSnap;
  platform.receive(connectorId, allUpSnap);
  await platform.waitForMonitoringIdle();
  const db2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshUpIso,
      freshUpIso,
      connectorId,
    );
  } finally {
    db2.close();
  }

  const recoveredScan = await platform.scanMonitoring();
  assert.equal(recoveredScan.incidentsResolved, 1, 'scan() must auto-resolve once inspected workload passes live verification');
  const resolved = store.getIncident(inc.id)!;
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.restored, true);
});

test('Round 16 / Astra R15 P1-1: skipping approval on multi-workload Service preserves pinned workload identity and never switches to healthy sibling or auto-resolves inline', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  const serviceUpApiDownSnap: Snapshot = {
    entities: [
      {
        id: 'service:prod:api-svc',
        kind: 'service',
        name: 'api-svc',
        group: 'prod',
        status: 'up',
      },
      {
        id: 'workload:dep-uid-canary',
        kind: 'workload',
        name: 'api-canary',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [
      { from: 'service:prod:api-svc', to: 'workload:dep-uid-canary', relation: 'routes_to' },
      { from: 'service:prod:api-svc', to: 'workload:dep-uid-api', relation: 'routes_to' },
    ],
  };

  currentSnapshot = serviceUpApiDownSnap;
  platform.receive(connectorId, serviceUpApiDownSnap);
  await platform.waitForMonitoringIdle();

  const serviceEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:service:prod:api-svc`)!;
  const apiWorkloadEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  assert.ok(serviceEntity);
  assert.ok(apiWorkloadEntity);

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 0,
    updatedReplicas: 2,
    availableReplicas: 0,
    unavailableReplicas: 2,
    failingReasons: ['ImagePullBackOff'],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const approvalPb = platform.createPlaybook({
    name: 'Service Approval Playbook R16 P1-1',
    description: 'Require approval for backing workload remediation',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['service'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[1]!.steps,
  });

  const awaiting = await platform.triggerTroubleshooting({
    entityId: serviceEntity.id,
    playbookId: approvalPb.id,
    mode: 'approval_required',
  });
  assert.equal(awaiting.status, 'awaiting_approval');
  assert.equal(awaiting.inspectedTarget?.entityId, apiWorkloadEntity.id);
  assert.equal(awaiting.inspectedTarget?.resourceUid, 'dep-uid-api');

  // Even if api momentarily flips to 'up' in topology before skip (making resolveK8sTarget pick api-canary first!),
  // skip MUST preserve api (dep-uid-api), never switch to api-canary (dep-uid-canary), and MUST NOT auto-resolve inline!
  const allUpMomentarySnap: Snapshot = {
    entities: serviceUpApiDownSnap.entities.map((e) =>
      e.id === 'workload:dep-uid-api' ? { ...e, status: 'up' as const } : e,
    ),
    links: serviceUpApiDownSnap.links,
  };
  const flipIso = new Date(Date.parse(awaiting.updatedAt) + 20_000).toISOString();
  clockMs = Date.parse(flipIso) + 5_000;
  currentSnapshot = allUpMomentarySnap;
  store.recordSuccess(connectorId, allUpMomentarySnap, []);
  const dbFlip = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbFlip.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      flipIso,
      flipIso,
      connectorId,
    );
  } finally {
    dbFlip.close();
  }

  const skipped = await platform.approveRemediation(awaiting.id, { decision: 'skip' });
  assert.equal(skipped.status, 'investigated', 'skip on Kubernetes target must never auto-resolve inline');
  assert.equal(skipped.restored, false);
  assert.equal(skipped.resolvedAt, undefined);
  assert.equal(skipped.inspectedTarget?.entityId, apiWorkloadEntity.id);
  assert.equal(skipped.inspectedTarget?.resourceUid, 'dep-uid-api');
  assert.notEqual(skipped.inspectedTarget?.resourceUid, 'dep-uid-canary');
  assert.equal(skipped.inspectedTarget?.sourceEntityId, serviceEntity.id);
  assert.equal(skipped.inspectedTarget?.clusterUid, 'cluster-uid-test');
  assert.equal(skipped.inspectedTarget?.connectorConfigHash, computeConnectorConfigHash(store.get(connectorId)!));

  // Subsequent fresh scan while api is down (api-svc and api-canary remain up) MUST NOT auto-resolve!
  const freshDownIso = new Date(Date.parse(skipped.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshDownIso) + 5_000;
  currentSnapshot = serviceUpApiDownSnap;
  platform.receive(connectorId, serviceUpApiDownSnap);
  await platform.waitForMonitoringIdle();
  const dbDown = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbDown.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshDownIso,
      freshDownIso,
      connectorId,
    );
  } finally {
    dbDown.close();
  }

  const scanRes = await platform.scanMonitoring();
  assert.equal(scanRes.incidentsResolved, 0, 'scan() must not auto-resolve while pinned workload api is down');
  assert.equal(store.getIncident(skipped.id)!.status, 'investigated');
});

test('Round 16 / Astra R15 P1-2: pre-inspection UID capture on merged Linux+K8s entity prevents replacement hijack and missing resourceUid fails closed in scan()', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host R16',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  const dbPos = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbPos.prepare('UPDATE connectors SET position = -1 WHERE id = ?').run(linuxConnId);
  } finally {
    dbPos.close();
  }

  const linuxDownSnap: Snapshot = {
    entities: [
      { id: 'container:c1', kind: 'process', name: 'api', status: 'up', keys: ['container:c1'] },
    ],
    links: [],
  };
  const k8sInitialSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-old',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = k8sInitialSnap;
  platform.receive(linuxConnId, linuxDownSnap);
  platform.receive(connectorId, k8sInitialSnap);
  await platform.waitForMonitoringIdle();

  const mergedEntity = platform.topology().entities.find((e) => e.id === `${linuxConnId}:container:c1`)!;
  assert.ok(mergedEntity, 'merged entity must use Linux connector root ID');
  assert.equal(mergedEntity.kind, 'workload');
  assert.equal(mergedEntity.status, 'down');

  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const k8sReplacementSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-new',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        keys: ['container:c2'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      // Mid-inspection: original workload:dep-uid-old vanishes and replacement dep-uid-new appears on container:c2!
      currentSnapshot = k8sReplacementSnap;
      store.recordSuccess(connectorId, k8sReplacementSnap, []);
      return makeWorkloadInspection({
        name: 'api',
        uid: 'dep-uid-new',
        clusterUid: 'cluster-uid-test',
        desiredReplicas: 2,
        readyReplicas: 2,
        updatedReplicas: 2,
        availableReplicas: 2,
        unavailableReplicas: 0,
        failingReasons: [],
      });
    },
  };

  const diagPb = platform.createPlaybook({
    name: 'Merged Diagnostic R16 P1-2',
    description: 'Inspect merged Linux+K8s workload',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const inc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: diagPb.id,
    mode: 'dry_run',
  });
  assert.equal(inc.status, 'investigated');
  assert.equal(
    inc.inspectedTarget?.resourceUid,
    'dep-uid-old',
    'original merged K8s member UID must be captured BEFORE inspection even if it vanishes during inspectWorkload',
  );
  assert.notEqual(inc.inspectedTarget?.resourceUid, 'dep-uid-new');

  // Fresh snapshots report linux:container:c1 up AND replacement workload:dep-uid-new up -> MUST NOT auto-resolve!
  const freshUpIso = new Date(Date.parse(inc.updatedAt) + 45_000).toISOString();
  clockMs = Date.parse(freshUpIso) + 5_000;
  platform.receive(linuxConnId, linuxDownSnap);
  platform.receive(connectorId, k8sReplacementSnap);
  await platform.waitForMonitoringIdle();
  const dbFresh = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbFresh.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id IN (?, ?)').run(
      freshUpIso,
      freshUpIso,
      linuxConnId,
      connectorId,
    );
  } finally {
    dbFresh.close();
  }

  const scanAfterDrop = await platform.scanMonitoring();
  assert.equal(
    scanAfterDrop.incidentsResolved,
    0,
    'fresh linux up + replacement workload dep-uid-new up must NOT resolve incident pinned to dep-uid-old',
  );
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');
  await platform.resolveIncident(inc.id);

  // Also verify an investigated K8s incident missing resourceUid fails closed in scan().
  const replacementEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-new`)!;
  assert.ok(replacementEntity);
  assert.equal(replacementEntity.status, 'up');

  const noUidUpdatedIso = new Date(Date.parse(freshUpIso) - 30_000).toISOString();
  store.saveIncident({
    id: 'inc-investigated-no-uid',
    version: 1,
    entityId: replacementEntity.id,
    canonicalTargetKey: `k8s:conn:${connectorId}:prod:Deployment:api`,
    inspectedTarget: {
      entityId: replacementEntity.id,
      connectorId,
      connectorConfigHash: computeConnectorConfigHash(store.get(connectorId)!),
      clusterUid: 'cluster-uid-test',
      resourceKind: 'Deployment',
      namespace: 'prod',
      resourceName: 'api',
    },
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    group: 'prod',
    connectorId,
    connectorType: 'kubernetes',
    playbookId: diagPb.id,
    playbookName: diagPb.name,
    mode: 'dry_run',
    status: 'investigated',
    severity: 'high',
    triggerReason: 'Legacy investigated K8s incident missing resourceUid',
    attemptCount: 0,
    openedAt: noUidUpdatedIso,
    updatedAt: noUidUpdatedIso,
    restored: false,
    timeline: [],
    plannedRemediations: [],
  });

  const noUidScan = await platform.scanMonitoring();
  assert.equal(noUidScan.incidentsResolved, 0, 'investigated K8s incident missing resourceUid must fail closed in scan()');
  assert.equal(store.getIncident('inc-investigated-no-uid')!.status, 'investigated');
});

test('Round 16 / Astra R15 P1-3: scan() requires live Kubernetes health verification before resolving investigated Node (cordoned) and Workload (degraded 1/2) incidents', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  // (a) Ready + cordoned Node (ready: true, unschedulable: true)
  const nodeDownSnap: Snapshot = {
    entities: [
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down', keys: ['k8s-node-uid:node-uid-worker-1'], attributes: { Role: 'worker' } },
    ],
    links: [],
  };
  const nodeUpSnap: Snapshot = {
    entities: [
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'up', keys: ['k8s-node-uid:node-uid-worker-1'], attributes: { Role: 'worker' } },
    ],
    links: [],
  };
  currentSnapshot = nodeDownSnap;
  platform.receive(connectorId, nodeDownSnap);
  await platform.waitForMonitoringIdle();

  const nodeEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:node:worker-1`)!;
  assert.ok(nodeEntity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let liveNodeReady = true;
  let liveNodeUnschedulable = true;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        uid: 'node-uid-worker-1',
        resourceVersion: '20',
        ready: liveNodeReady,
        unschedulable: liveNodeUnschedulable,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: liveNodeReady ? 'True' : 'False' }],
        failingConditions: liveNodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: liveNodeUnschedulable ? ['node.kubernetes.io/unschedulable:NoSchedule'] : [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready=${liveNodeReady}, unschedulable=${liveNodeUnschedulable}`,
      };
    },
  };

  const nodeDiagPb = platform.createPlaybook({
    name: 'Node Diagnostic R16 P1-3a',
    description: 'Inspect Kubernetes node',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect-node', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const nodeInc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: nodeDiagPb.id,
    mode: 'dry_run',
  });
  assert.equal(nodeInc.status, 'investigated', 'Ready + cordoned node must end investigated');
  assert.equal(nodeInc.inspectedTarget?.resourceKind, 'Node');
  assert.equal(nodeInc.inspectedTarget?.resourceUid, 'node-uid-worker-1');
  assert.equal(nodeInc.inspectedTarget?.clusterUid, 'cluster-uid-test');

  // Fresh snapshot reports node:worker-1 as 'up', but live node is STILL unschedulable=true -> MUST NOT resolve!
  const nodeFresh1Iso = new Date(Date.parse(nodeInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(nodeFresh1Iso) + 5_000;
  currentSnapshot = nodeUpSnap;
  platform.receive(connectorId, nodeUpSnap);
  await platform.waitForMonitoringIdle();
  const dbNode1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbNode1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      nodeFresh1Iso,
      nodeFresh1Iso,
      connectorId,
    );
  } finally {
    dbNode1.close();
  }

  const nodeCordonedScan = await platform.scanMonitoring();
  assert.equal(
    nodeCordonedScan.incidentsResolved,
    0,
    'Ready yet cordoned node must stay investigated even when raw snapshot reports node up',
  );
  assert.equal(store.getIncident(nodeInc.id)!.status, 'investigated');

  // Once live inspectNode returns ready=true, unschedulable=false + fresh sync -> scan() resolves!
  liveNodeUnschedulable = false;
  const nodeFresh2Iso = new Date(Date.parse(nodeInc.updatedAt) + 60_000).toISOString();
  clockMs = Date.parse(nodeFresh2Iso) + 5_000;
  platform.receive(connectorId, nodeUpSnap);
  await platform.waitForMonitoringIdle();
  const dbNode2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbNode2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      nodeFresh2Iso,
      nodeFresh2Iso,
      connectorId,
    );
  } finally {
    dbNode2.close();
  }

  const nodeRecoveredScan = await platform.scanMonitoring();
  assert.equal(nodeRecoveredScan.incidentsResolved, 1, 'Ready + schedulable node must resolve via live verification');
  const resolvedNodeInc = store.getIncident(nodeInc.id)!;
  assert.equal(resolvedNodeInc.status, 'resolved');
  assert.equal(resolvedNodeInc.restored, true);

  // (b) Degraded 1/2-ready Deployment where snapshot reports 'up' due to 1 ready pod
  const wlDownSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  const wlUpSnap: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  currentSnapshot = wlDownSnap;
  platform.receive(connectorId, wlDownSnap);
  await platform.waitForMonitoringIdle();

  const wlEntity = platform.topology().entities.find((e) => e.id === `${connectorId}:workload:dep-uid-api`)!;
  assert.ok(wlEntity);
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 1,
    updatedReplicas: 2,
    availableReplicas: 1,
    unavailableReplicas: 1,
    failingReasons: ['CrashLoopBackOff'],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  k8sOps = {
    ...makeFakeK8sOps(() => currentInspection, k8sCalls),
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      const ins = currentInspection;
      const healthy =
        ins.desiredReplicas > 0 &&
        ins.readyReplicas >= ins.desiredReplicas &&
        ins.availableReplicas >= ins.desiredReplicas &&
        ins.updatedReplicas >= ins.desiredReplicas &&
        ins.unavailableReplicas === 0 &&
        ins.failingReasons.length === 0;
      return {
        healthy,
        timedOut: !healthy,
        observedGeneration: ins.observedGeneration ?? ins.generation ?? 2,
        generation: ins.generation ?? 2,
        readyReplicas: ins.readyReplicas,
        updatedReplicas: ins.updatedReplicas,
        desiredReplicas: ins.desiredReplicas,
        resourceUid: ins.uid,
        clusterUid: ins.clusterUid,
        summary: healthy
          ? `Deployment ${ns}/${name} verified healthy (${ins.readyReplicas}/${ins.desiredReplicas} ready)`
          : `Deployment ${ns}/${name} degraded (${ins.readyReplicas}/${ins.desiredReplicas} ready, ${ins.unavailableReplicas} unavailable)`,
        failingReasons: ins.failingReasons,
      };
    },
  };

  const wlDiagPb = platform.createPlaybook({
    name: 'Workload Diagnostic R16 P1-3b',
    description: 'Inspect degraded Deployment',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect-wl', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const wlInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: wlDiagPb.id,
    mode: 'dry_run',
  });
  assert.equal(wlInc.status, 'investigated', '1/2-ready degraded Deployment must end investigated');
  assert.equal(wlInc.inspectedTarget?.resourceUid, 'dep-uid-api');
  assert.equal(wlInc.inspectedTarget?.clusterUid, 'cluster-uid-test');

  // Fresh snapshot reports workload:dep-uid-api as 'up' (1 ready pod), but live verifyWorkloadHealth sees 1/2 degraded -> MUST NOT resolve!
  const wlFresh1Iso = new Date(Date.parse(wlInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(wlFresh1Iso) + 5_000;
  currentSnapshot = wlUpSnap;
  platform.receive(connectorId, wlUpSnap);
  await platform.waitForMonitoringIdle();
  const dbWl1 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbWl1.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      wlFresh1Iso,
      wlFresh1Iso,
      connectorId,
    );
  } finally {
    dbWl1.close();
  }

  const wlDegradedScan = await platform.scanMonitoring();
  assert.equal(
    wlDegradedScan.incidentsResolved,
    0,
    'degraded 1/2-ready Deployment must stay investigated even when snapshot reports workload up',
  );
  assert.equal(store.getIncident(wlInc.id)!.status, 'investigated');

  // Once live inspection reaches 2/2 ready/available/updated, 0 unavailable + matching UID & clusterUid + fresh sync -> scan() resolves!
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    updatedReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  const wlFresh2Iso = new Date(Date.parse(wlInc.updatedAt) + 60_000).toISOString();
  clockMs = Date.parse(wlFresh2Iso) + 5_000;
  platform.receive(connectorId, wlUpSnap);
  await platform.waitForMonitoringIdle();
  const dbWl2 = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    dbWl2.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      wlFresh2Iso,
      wlFresh2Iso,
      connectorId,
    );
  } finally {
    dbWl2.close();
  }

  const wlRecoveredScan = await platform.scanMonitoring();
  assert.equal(
    wlRecoveredScan.incidentsResolved,
    1,
    '2/2 healthy Deployment matching UID & clusterUid must resolve via live verification',
  );
  const resolvedWlInc = store.getIncident(wlInc.id)!;
  assert.equal(resolvedWlInc.status, 'resolved');
  assert.equal(resolvedWlInc.restored, true);
});

test('Round 17 / Astra R16 P0-1: merged Linux+K8s entity pinned to old workload UID refuses autonomous rollback and dry-run auto-resolve on replacement UID with same container key', async () => {
  enableRemediation({ enabled: false });
  makeAutonomousPlaybooks();

  // Disable the default K8s connector so linuxConnId precedes k8sConnId in snapshots(),
  // making the merged entity ID `${linuxConnId}:container:c1` (which stays constant across K8s UID replacement).
  const defConn = store.get(connectorId)!;
  store.update(connectorId, {
    name: defConn.name,
    enabled: false,
    intervalMinutes: defConn.intervalMinutes,
    config: defConn.config,
  });
  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host Agent R17 P0-1',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  const k8sConnId = store.create({
    type: 'kubernetes',
    name: 'K8s Cluster R17 P0-1',
    enabled: true,
    intervalMinutes: 15,
    config: { kubeconfig: 'apiVersion: v1\nclusters:\n- name: r17\n  cluster:\n    server: https://k8s-r17.local:6443\n', path: '', context: '', exclude: '' },
  });

  const makeLinuxSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'container:c1',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status,
        keys: ['container:c1'],
      },
    ],
    links: [],
  });
  const makeK8sSnap = (uid: string, status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: `workload:${uid}`,
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status,
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });

  platform.receive(linuxConnId, makeLinuxSnap('down'));
  platform.receive(k8sConnId, makeK8sSnap('dep-uid-old', 'down'));
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(
    clockMs,
    Date.parse(store.get(k8sConnId)!.lastSuccessAt!) + 60_000,
    Date.parse(store.get(linuxConnId)!.lastSuccessAt!) + 60_000,
  );

  const mergedEntity = platform
    .topology()
    .entities.find((e) => e.name === 'api' && e.sources.includes(linuxConnId) && e.sources.includes(k8sConnId))!;
  assert.ok(mergedEntity, 'Linux and K8s workload must merge via shared container:c1 key');
  assert.equal(mergedEntity.id, `${linuxConnId}:container:c1`, 'merged entity ID must be anchored on linux:container:c1');
  const initialMembers = resolveSources(store.snapshots()).entityMembers.get(mergedEntity.id) ?? [];
  assert.ok(
    initialMembers.some((m) => m.connectorId === k8sConnId && m.foundId === 'workload:dep-uid-old'),
    'initial merged entity must map to workload:dep-uid-old',
  );

  // Part A: Autonomous rollback — right when diagnostics inspect the workload, K8s snapshot rotates to dep-uid-new
  // retaining the exact same container:c1 key, and live K8s returns unhealthy dep-uid-new.
  let patchCount = 0;
  let swapOnInspect = true;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind, signal) {
      if (swapOnInspect) {
        swapOnInspect = false;
        platform.receive(k8sConnId, makeK8sSnap('dep-uid-new', 'down'));
      }
      return baseOps.inspectWorkload(ns, name, kind, signal);
    },
    async rollbackDeployment(ns, name, opts) {
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  const autoInc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(autoInc.status, 'investigated', 'autonomous run must refuse replacement workload and remain investigated');
  assert.equal(autoInc.plannedRemediations.length, 0, 'zero remediations planned on pinned UID mismatch');
  assert.equal(patchCount, 0, 'zero PATCHes sent against replacement workload');
  assert.equal(autoInc.inspectedTarget?.resourceUid, 'dep-uid-old', 'pinned resourceUid must remain dep-uid-old');
  assert.ok(
    autoInc.timeline.some(
      (t) => t.phase === 'decision' && /does not match originally pinned target UID/i.test(t.detail),
    ),
    'decision timeline must explain pinned target UID mismatch',
  );
  await platform.resolveIncident(autoInc.id);

  // Part B: Dry-run with healthy replacement dep-uid-new AND topology flipped 'up' must stay investigated (never resolve original incident).
  platform.receive(linuxConnId, makeLinuxSnap('down'));
  platform.receive(k8sConnId, makeK8sSnap('dep-uid-old', 'down'));
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(
    clockMs + 60_000,
    Date.parse(store.get(k8sConnId)!.lastSuccessAt!) + 60_000,
  );

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-new',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    updatedReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });
  let swapToHealthyOnInspect = true;
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind, signal) {
      if (swapToHealthyOnInspect) {
        swapToHealthyOnInspect = false;
        platform.receive(k8sConnId, makeK8sSnap('dep-uid-new', 'up'));
        platform.receive(linuxConnId, makeLinuxSnap('up'));
      }
      return baseOps.inspectWorkload(ns, name, kind, signal);
    },
  };

  const dryInc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  assert.equal(dryInc.status, 'investigated', 'dry-run seeing healthy replacement UID must stay investigated');
  assert.equal(dryInc.inspectedTarget?.resourceUid, 'dep-uid-old', 'pinned resourceUid must stay dep-uid-old');

  // Even after a fresh sync with dep-uid-new 'up', scan() must NOT resolve the dep-uid-old incident.
  const freshIso = new Date(Date.parse(dryInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshIso) + 5_000;
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id IN (?, ?)').run(
      freshIso,
      freshIso,
      k8sConnId,
      linuxConnId,
    );
  } finally {
    db.close();
  }
  const scanRes = await platform.scanMonitoring();
  assert.equal(scanRes.incidentsResolved, 0, 'scan must not resolve dep-uid-old incident from healthy dep-uid-new');
  assert.equal(store.getIncident(dryInc.id)!.status, 'investigated');
});

test('Round 17 / Astra R16 P0-2: queued Service incident stays pinned to initial backend when blue/green flip or blue vanishes behind maxConcurrentRuns=1', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });
  makeAutonomousPlaybooks();

  const makeBlueGreenSnap = (opts: {
    blueStatus?: 'down' | 'up';
    greenStatus: 'down' | 'up';
    includeBlue?: boolean;
  }): Snapshot => {
    const includeBlue = opts.includeBlue ?? true;
    const entities: Snapshot['entities'] = [
      { id: 'workload:dep-uid-blocker', kind: 'workload', name: 'blocker', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'service:api-svc', kind: 'service', name: 'api-svc', group: 'prod', status: 'down' },
      { id: 'workload:dep-uid-green', kind: 'workload', name: 'green', group: 'prod', status: opts.greenStatus, attributes: { Type: 'Deployment' } },
    ];
    const links: Snapshot['links'] = [
      { from: 'service:api-svc', to: 'workload:dep-uid-green', relation: 'routes_to' },
    ];
    if (includeBlue) {
      entities.push({
        id: 'workload:dep-uid-blue',
        kind: 'workload',
        name: 'blue',
        group: 'prod',
        status: opts.blueStatus ?? 'down',
        attributes: { Type: 'Deployment' },
      });
      links.unshift({ from: 'service:api-svc', to: 'workload:dep-uid-blue', relation: 'routes_to' });
    }
    return { entities, links };
  };

  currentSnapshot = makeBlueGreenSnap({ blueStatus: 'down', greenStatus: 'up' });
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerEntity = platform.topology().entities.find((e) => e.name === 'blocker')!;
  const svcEntity = platform.topology().entities.find((e) => e.name === 'api-svc')!;
  const blueEntity = platform.topology().entities.find((e) => e.name === 'blue')!;

  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  let blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  let blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  const greenPatches: string[] = [];
  const inspectedNames: string[] = [];
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind, signal) {
      inspectedNames.push(name);
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker') {
        markBlockerStarted();
        await blockerGate;
        return makeWorkloadInspection({
          name: 'blocker',
          uid: 'dep-uid-blocker',
          clusterUid: 'cluster-uid-test',
          rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
        });
      }
      if (name === 'blue') {
        return makeWorkloadInspection({
          name: 'blue',
          uid: 'dep-uid-blue',
          clusterUid: 'cluster-uid-test',
          desiredReplicas: 2,
          readyReplicas: 2,
          availableReplicas: 2,
          updatedReplicas: 2,
          unavailableReplicas: 0,
          failingReasons: [],
          rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
        });
      }
      return makeWorkloadInspection({
        name,
        uid: `dep-uid-${name}`,
        clusterUid: 'cluster-uid-test',
        rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
      });
    },
    async rollbackDeployment(ns, name, opts) {
      if (name === 'green') greenPatches.push(`${ns}/${name}`);
      return baseOps.rollbackDeployment(ns, name, opts);
    },
  };

  // Part A: Occupy the single concurrency slot with 'blocker', then queue Service 'api-svc' while blue=down, green=up.
  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const svcRun = platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  // Verify pinned target was captured AT INCIDENT OPEN TIME before the run started.
  const queuedSvc = store.listActiveIncidents().find((i) => i.entityId === svcEntity.id)!;
  assert.ok(queuedSvc, 'queued api-svc incident must exist while blocked behind maxConcurrentRuns=1');
  assert.equal(queuedSvc.inspectedTarget?.entityId, blueEntity.id, 'must pin blue at incident open time');
  assert.equal(queuedSvc.inspectedTarget?.resourceName, 'blue');
  assert.equal(queuedSvc.inspectedTarget?.resourceUid, 'dep-uid-blue');

  // Flip topology while queued: blue -> up, green -> down.
  currentSnapshot = makeBlueGreenSnap({ blueStatus: 'up', greenStatus: 'down' });
  platform.receive(connectorId, currentSnapshot);

  releaseBlocker();
  const [blockerInc, svcInc] = await Promise.all([blockerRun, svcRun]);
  assert.equal(svcInc.inspectedTarget?.entityId, blueEntity.id, 'queued incident must remain pinned to blue');
  assert.equal(svcInc.inspectedTarget?.resourceName, 'blue');
  assert.equal(greenPatches.length, 0, 'must execute ZERO PATCHes against green');
  assert.ok(!inspectedNames.includes('green'), 'must never switch inspection target to green');

  await platform.resolveIncident(blockerInc.id);
  if (svcInc.status !== 'resolved') {
    await platform.resolveIncident(svcInc.id);
  }

  // Part B: If pinned backend 'blue' vanishes from topology while queued, hydrateDiagnosticState fails closed without switching to 'green'.
  currentSnapshot = makeBlueGreenSnap({ blueStatus: 'down', greenStatus: 'up', includeBlue: true });
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  inspectedNames.length = 0;

  blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  const blockerRun2 = platform.triggerTroubleshooting({
    entityId: blockerEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const svcVanishedRun = platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  // Remove blue from topology while queued, leaving only green=down under api-svc.
  currentSnapshot = makeBlueGreenSnap({ greenStatus: 'down', includeBlue: false });
  platform.receive(connectorId, currentSnapshot);

  releaseBlocker();
  const [, svcVanishedInc] = await Promise.all([blockerRun2, svcVanishedRun]);
  assert.equal(svcVanishedInc.status, 'investigated', 'vanished pinned backend must fail closed as investigated');
  assert.equal(svcVanishedInc.inspectedTarget?.entityId, blueEntity.id, 'pinned target must stay blue');
  assert.equal(greenPatches.length, 0, 'must execute ZERO PATCHes against green when blue vanishes');
  assert.ok(!inspectedNames.includes('green'), 'hydrateDiagnosticState must not fall back to sibling green');
});

test('Round 17 / Astra R16 P1-3: pure Linux-only server never gets K8s Node inspectedTarget and auto-resolves on fresh recovery snapshot', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host Only R17 P1-3',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  const linuxDownSnap: Snapshot = {
    entities: [{ id: 'server:web-01', kind: 'server', name: 'web-01', status: 'down' }],
    links: [],
  };
  const linuxUpSnap: Snapshot = {
    entities: [{ id: 'server:web-01', kind: 'server', name: 'web-01', status: 'up' }],
    links: [],
  };

  platform.receive(linuxConnId, linuxDownSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(linuxConnId)!.lastSuccessAt!) + 60_000;

  const linuxServer = platform.topology().entities.find((e) => e.name === 'web-01')!;
  assert.ok(linuxServer && linuxServer.kind === 'server');

  const inc = await platform.triggerTroubleshooting({
    entityId: linuxServer.id,
    playbookId: 'builtin-generic-outage-rca',
    mode: 'dry_run',
  });
  assert.equal(inc.status, 'investigated', 'down Linux server must end in investigated');
  assert.equal(inc.inspectedTarget, undefined, 'pure Linux server must NEVER receive a Kubernetes inspectedTarget');

  const freshIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshIso) + 5_000;
  platform.receive(linuxConnId, linuxUpSnap);
  await platform.waitForMonitoringIdle();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
      freshIso,
      freshIso,
      linuxConnId,
    );
  } finally {
    db.close();
  }

  const scanRes = await platform.scanMonitoring();
  assert.equal(scanRes.incidentsResolved, 1, 'fresh recovery snapshot must auto-resolve Linux-only server incident');
  assert.equal(store.getIncident(inc.id)!.status, 'resolved');
});

test('Round 17 / Astra R16 P1-4: failed k8s_inspect_workload or incomplete rollout health never immediately resolves from raw topology up', async () => {
  enableRemediation();

  const diagPb = platform.createPlaybook({
    name: 'K8s Diagnostic R17 P1-4',
    description: 'Inspect workload and produce RCA',
    instructions: '',
    enabled: true,
    mode: 'dry_run',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 'inspect-wl', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
      { id: 'rca', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const makeWlSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status,
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });

  // (a) k8s_inspect_workload throws/times out while raw topology flips 'up' -> MUST stay investigated (NEVER resolved).
  currentSnapshot = makeWlSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload() {
      currentSnapshot = makeWlSnap('up');
      platform.receive(connectorId, currentSnapshot);
      throw new Error('Kubernetes API timeout');
    },
  };

  const timeoutInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: diagPb.id,
    mode: 'dry_run',
  });
  assert.equal(
    timeoutInc.status,
    'investigated',
    'timed-out k8s_inspect_workload must stay investigated even when raw topology flips up',
  );
  assert.equal(timeoutInc.inspectedTarget?.resourceKind, 'Deployment');
  await platform.resolveIncident(timeoutInc.id);

  // (b) k8s_inspect_workload returns ready=2, available=2, desired=2, updatedReplicas=0 while raw topology is 'up' -> MUST stay investigated.
  currentSnapshot = makeWlSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    updatedReplicas: 0,
    unavailableReplicas: 0,
    generation: 2,
    observedGeneration: 2,
    failingReasons: [],
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const staleRevInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: diagPb.id,
    mode: 'dry_run',
  });
  assert.equal(
    staleRevInc.status,
    'investigated',
    'workload with updatedReplicas=0 must stay investigated even when readyReplicas=desired and topology is up',
  );
  await platform.resolveIncident(staleRevInc.id);

  // (c) k8s_inspect_workload returns generation=3, observedGeneration=2 while raw topology is 'up' -> MUST stay investigated.
  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    updatedReplicas: 2,
    unavailableReplicas: 0,
    generation: 3,
    observedGeneration: 2,
    failingReasons: [],
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const staleGenInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: diagPb.id,
    mode: 'dry_run',
  });
  assert.equal(
    staleGenInc.status,
    'investigated',
    'workload with observedGeneration < generation must stay investigated even when topology is up',
  );
});

test('Round 17 / Fable R16 P1: unsupported K8s Rollout, unbacked Service, and generic-RCA Deployment all recover cleanly on fresh up', async () => {
  enableRemediation();

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  // (a) Unsupported workload kind (Type: 'Rollout') under builtin-k8s-workload-recovery -> investigated -> fresh up -> auto-resolves.
  const makeRolloutSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:rollout-uid-1',
        kind: 'workload',
        name: 'payments-rollout',
        group: 'prod',
        status,
        attributes: { Type: 'Rollout' },
      },
    ],
    links: [],
  });
  currentSnapshot = makeRolloutSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const rolloutEntity = platform.topology().entities.find((e) => e.name === 'payments-rollout')!;

  const rolloutInc = await platform.triggerTroubleshooting({
    entityId: rolloutEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  assert.equal(rolloutInc.status, 'investigated');
  assert.equal(rolloutInc.inspectedTarget?.resourceKind, undefined);
  assert.equal(rolloutInc.inspectedTarget?.connectorId, connectorId);
  assert.deepEqual(rolloutInc.inspectedTarget?.pinnedRawIds, ['workload:rollout-uid-1']);

  const rolloutFreshIso = new Date(Date.parse(rolloutInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(rolloutFreshIso) + 5_000;
  currentSnapshot = makeRolloutSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(rolloutFreshIso);

  const rolloutScan = await platform.scanMonitoring();
  assert.equal(rolloutScan.incidentsResolved, 1, 'unsupported K8s Rollout must auto-resolve on fresh up snapshot');
  assert.equal(store.getIncident(rolloutInc.id)!.status, 'resolved');

  // (b) Service with zero backing workloads under builtin-k8s-service-outage -> investigated -> fresh up -> auto-resolves.
  const makeOrphanSvcSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'service:orphan-svc',
        kind: 'service',
        name: 'orphan-svc',
        group: 'prod',
        status,
      },
    ],
    links: [],
  });
  currentSnapshot = makeOrphanSvcSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(clockMs + 60_000, Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000);
  const orphanSvc = platform.topology().entities.find((e) => e.name === 'orphan-svc')!;

  const svcInc = await platform.triggerTroubleshooting({
    entityId: orphanSvc.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'dry_run',
  });
  assert.equal(svcInc.status, 'investigated');
  assert.equal(svcInc.inspectedTarget?.resourceKind, undefined);
  assert.equal(svcInc.inspectedTarget?.connectorId, connectorId);
  assert.deepEqual(svcInc.inspectedTarget?.pinnedRawIds, ['service:orphan-svc']);

  const svcFreshIso = new Date(Date.parse(svcInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(svcFreshIso) + 5_000;
  currentSnapshot = makeOrphanSvcSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(svcFreshIso);

  const svcScan = await platform.scanMonitoring();
  assert.equal(svcScan.incidentsResolved, 1, 'unbacked K8s Service must auto-resolve on fresh up snapshot');
  assert.equal(store.getIncident(svcInc.id)!.status, 'resolved');

  // (c) Deployment under builtin-generic-outage-rca (no k8s_inspect_workload step) -> proactively captures clusterUid + resourceUid ->
  // stays investigated while live verifyWorkloadHealth is 1/2 degraded, then resolves via live verification once 2/2 healthy.
  const makeDepSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:dep-uid-generic',
        kind: 'workload',
        name: 'generic-api',
        group: 'prod',
        status,
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });
  currentSnapshot = makeDepSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(clockMs + 60_000, Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000);
  const depEntity = platform.topology().entities.find((e) => e.name === 'generic-api')!;

  currentInspection = makeWorkloadInspection({
    name: 'generic-api',
    uid: 'dep-uid-generic',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 1,
    updatedReplicas: 2,
    availableReplicas: 1,
    unavailableReplicas: 1,
    failingReasons: ['CrashLoopBackOff'],
  });
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      const ins = currentInspection;
      const healthy =
        ins.desiredReplicas > 0 &&
        ins.readyReplicas >= ins.desiredReplicas &&
        ins.availableReplicas >= ins.desiredReplicas &&
        ins.updatedReplicas >= ins.desiredReplicas &&
        ins.unavailableReplicas === 0 &&
        ins.failingReasons.length === 0;
      return {
        healthy,
        timedOut: !healthy,
        observedGeneration: ins.observedGeneration ?? ins.generation ?? 2,
        generation: ins.generation ?? 2,
        readyReplicas: ins.readyReplicas,
        updatedReplicas: ins.updatedReplicas,
        desiredReplicas: ins.desiredReplicas,
        resourceUid: ins.uid,
        clusterUid: ins.clusterUid,
        summary: healthy
          ? `Deployment ${ns}/${name} verified healthy (${ins.readyReplicas}/${ins.desiredReplicas} ready)`
          : `Deployment ${ns}/${name} degraded (${ins.readyReplicas}/${ins.desiredReplicas} ready)`,
        failingReasons: ins.failingReasons,
      };
    },
  };

  const genericInc = await platform.triggerTroubleshooting({
    entityId: depEntity.id,
    playbookId: 'builtin-generic-outage-rca',
    mode: 'dry_run',
  });
  assert.equal(genericInc.status, 'investigated');
  assert.equal(genericInc.inspectedTarget?.resourceKind, 'Deployment');
  assert.equal(genericInc.inspectedTarget?.resourceUid, 'dep-uid-generic');
  assert.equal(
    genericInc.inspectedTarget?.clusterUid,
    'cluster-uid-test',
    'must proactively capture clusterUid even when playbook has no k8s_inspect_workload step',
  );

  // Fresh snapshot reports up, but live verifyWorkloadHealth is still 1/2 degraded -> MUST stay investigated!
  const depFresh1Iso = new Date(Date.parse(genericInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(depFresh1Iso) + 5_000;
  currentSnapshot = makeDepSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(depFresh1Iso);

  const degradedScan = await platform.scanMonitoring();
  assert.equal(degradedScan.incidentsResolved, 0, 'generic-RCA Deployment must stay investigated while live health is 1/2 degraded');
  assert.equal(store.getIncident(genericInc.id)!.status, 'investigated');

  // Once live health reaches 2/2 healthy -> scan() resolves via live verification!
  currentInspection = makeWorkloadInspection({
    name: 'generic-api',
    uid: 'dep-uid-generic',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    updatedReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
  });
  const depFresh2Iso = new Date(Date.parse(genericInc.updatedAt) + 60_000).toISOString();
  clockMs = Date.parse(depFresh2Iso) + 5_000;
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(depFresh2Iso);

  const recoveredScan = await platform.scanMonitoring();
  assert.equal(recoveredScan.incidentsResolved, 1, 'generic-RCA Deployment must resolve once live verification confirms 2/2 healthy');
  const resolvedGeneric = store.getIncident(genericInc.id)!;
  assert.equal(resolvedGeneric.status, 'resolved');
  assert.equal(resolvedGeneric.restored, true);
});

test('Round 18 / Astra R17 P0-1: queued incident on unbacked Service stays locked when Deployment is added while queued', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });
  makeAutonomousPlaybooks();

  const makeSnap = (withDeployment: boolean): Snapshot => {
    const entities: Snapshot['entities'] = [
      {
        id: 'workload:dep-uid-blocker',
        kind: 'workload',
        name: 'blocker',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'service:unbacked-svc',
        kind: 'service',
        name: 'unbacked-svc',
        group: 'prod',
        status: 'down',
      },
    ];
    const links: Snapshot['links'] = [];
    if (withDeployment) {
      entities.push({
        id: 'workload:dep-uid-late',
        kind: 'workload',
        name: 'late-api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      });
      links.push({ from: 'service:unbacked-svc', to: 'workload:dep-uid-late', relation: 'routes_to' });
    }
    return { entities, links };
  };

  currentSnapshot = makeSnap(false);
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerEntity = platform.topology().entities.find((e) => e.name === 'blocker')!;
  const svcEntity = platform.topology().entities.find((e) => e.name === 'unbacked-svc')!;

  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  const blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  const blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  let patchCount = 0;
  const inspectedNames: string[] = [];
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind) {
      inspectedNames.push(name);
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker') {
        markBlockerStarted();
        await blockerGate;
        return makeWorkloadInspection({
          name: 'blocker',
          uid: 'dep-uid-blocker',
          clusterUid: 'cluster-uid-test',
          rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
        });
      }
      return makeWorkloadInspection({
        name,
        uid: 'dep-uid-late',
        clusterUid: 'cluster-uid-test',
        rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
      });
    },
    async rollbackDeployment(ns, name, opts) {
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
    async restartWorkload(ns, name, kind, opts) {
      patchCount += 1;
      return baseOps.restartWorkload(ns, name, kind, opts);
    },
  };

  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const svcRun = platform.triggerTroubleshooting({
    entityId: svcEntity.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedSvc = store.listActiveIncidents().find((i) => i.entityId === svcEntity.id)!;
  assert.ok(queuedSvc, 'queued unbacked Service incident must exist behind maxConcurrentRuns=1');
  assert.equal(queuedSvc.inspectedTarget?.entityId, svcEntity.id);
  assert.equal(queuedSvc.inspectedTarget?.resourceKind, undefined);
  assert.deepEqual(queuedSvc.inspectedTarget?.pinnedRawIds, ['service:unbacked-svc']);

  // While queued, a Deployment is introduced behind the Service.
  currentSnapshot = makeSnap(true);
  platform.receive(connectorId, currentSnapshot);

  releaseBlocker();
  const [, svcInc] = await Promise.all([blockerRun, svcRun]);
  assert.equal(svcInc.status, 'investigated', 'queued unbacked Service must stay investigated');
  assert.equal(svcInc.inspectedTarget?.resourceKind, undefined, 'must never upgrade unbacked Service to newly introduced Deployment');
  assert.equal(patchCount, 0, 'must execute 0 PATCHes against newly introduced Deployment');
  assert.ok(!inspectedNames.includes('late-api'), 'must never inspect newly introduced Deployment');
});

test('Round 18 / Astra R17 P0-2: queued Node incident refuses cross-cluster inspection and cordon when connector config changes while queued', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });
  makeAutonomousPlaybooks();

  const origConn = store.get(connectorId)!;
  store.update(connectorId, {
    name: origConn.name,
    enabled: true,
    intervalMinutes: origConn.intervalMinutes,
    config: {
      kubeconfig:
        'apiVersion: v1\nclusters:\n- name: cluster-a\n  cluster:\n    server: https://cluster-a.local:6443\n',
      path: '',
      context: '',
      exclude: '',
    },
  });

  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-blocker',
        kind: 'workload',
        name: 'blocker',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'node:worker-1',
        kind: 'server',
        name: 'worker-1',
        status: 'down',
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerEntity = platform.topology().entities.find((e) => e.name === 'blocker')!;
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;

  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  const blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  const blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  let nodeInspectedCount = 0;
  let cordonPatchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker') {
        markBlockerStarted();
        await blockerGate;
      }
      return makeWorkloadInspection({
        name,
        uid: 'dep-uid-blocker',
        clusterUid: 'cluster-uid-a',
      });
    },
    async inspectNode(nodeName) {
      nodeInspectedCount += 1;
      return baseOps.inspectNode(nodeName);
    },
    async cordonNode(nodeName, opts) {
      cordonPatchCount += 1;
      return baseOps.cordonNode(nodeName, opts);
    },
  };

  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const nodeRun = platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedNode = store.listActiveIncidents().find((i) => i.entityId === nodeEntity.id)!;
  assert.ok(queuedNode, 'queued Node incident must exist');
  const originalConfigHash = queuedNode.inspectedTarget?.connectorConfigHash;
  assert.ok(originalConfigHash, 'Node incident must capture connectorConfigHash at open time');

  // Re-point the connector to cluster B while the Node incident is queued.
  const connBeforeUpdate = store.get(connectorId)!;
  store.update(connectorId, {
    name: connBeforeUpdate.name,
    enabled: true,
    intervalMinutes: connBeforeUpdate.intervalMinutes,
    config: {
      kubeconfig:
        'apiVersion: v1\nclusters:\n- name: cluster-b\n  cluster:\n    server: https://cluster-b.local:6443\n',
      path: '',
      context: '',
      exclude: '',
    },
  });

  releaseBlocker();
  const [, nodeInc] = await Promise.all([blockerRun, nodeRun]);
  assert.equal(nodeInc.status, 'investigated', 'drifted connector config must fail closed as investigated');
  assert.equal(nodeInspectedCount, 0, 'getK8sClient must refuse cross-cluster node inspection');
  assert.equal(cordonPatchCount, 0, 'must execute 0 cordon PATCHes against cluster B');
  assert.equal(
    nodeInc.inspectedTarget?.connectorConfigHash,
    originalConfigHash,
    'original connectorConfigHash must remain preserved',
  );
});

test('Round 18 / Astra R17 P0-3: Deployment with unobserved generation refuses autonomous rollback and does not prematurely resolve', async () => {
  enableRemediation();
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    updatedReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
    generation: 3,
    observedGeneration: 2,
    rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
  });

  let patchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async rollbackDeployment(ns, name, opts) {
      patchCount += 1;
      return baseOps.rollbackDeployment(ns, name, opts);
    },
    async restartWorkload(ns, name, kind, opts) {
      patchCount += 1;
      return baseOps.restartWorkload(ns, name, kind, opts);
    },
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(patchCount, 0, 'unobserved generation must refuse autonomous rollback/restart');
  assert.equal(inc.plannedRemediations.length, 0, 'must plan 0 remediations when observedGeneration < generation');
  assert.equal(inc.status, 'investigated', 'unobserved generation must NOT prematurely resolve');
});

test('Round 18 / Astra R17 P1-4: Deployment with healthy counters but 0 ready current-revision pods stays investigated even when topology is up', async () => {
  enableRemediation();

  currentSnapshot = {
    entities: [
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;

  currentInspection = makeWorkloadInspection({
    name: 'api',
    uid: 'dep-uid-api',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    replicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    updatedReplicas: 2,
    unavailableReplicas: 0,
    generation: 2,
    observedGeneration: 2,
    failingReasons: [],
    pods: [
      {
        name: 'api-old-1',
        uid: 'pod-old-1',
        phase: 'Running',
        ready: true,
        restarts: 0,
        isCurrentRevision: false,
        containers: [{ name: 'api', image: 'api:v1', ready: true, restartCount: 0, state: 'running' }],
        failingReasons: [],
      },
      {
        name: 'api-old-2',
        uid: 'pod-old-2',
        phase: 'Running',
        ready: true,
        restarts: 0,
        isCurrentRevision: false,
        containers: [{ name: 'api', image: 'api:v1', ready: true, restartCount: 0, state: 'running' }],
        failingReasons: [],
      },
    ],
  });
  k8sOps = makeFakeK8sOps(() => currentInspection, k8sCalls);

  const inc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  assert.equal(
    inc.status,
    'investigated',
    'Deployment with 0 ready current-revision pods must stay investigated even when counters are 2/2 and topology is up',
  );
});

test('Round 18 / Astra R17 P1-5 & Fable R17 P2: transient identity lookup failure recovers on next fresh scan for diagnostic Deployment and Node incidents', async () => {
  enableRemediation();

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  // (a) builtin-generic-outage-rca on Deployment where initial getClusterIdentity fails once -> clusterUid undefined ->
  // next fresh healthy scan resolves cleanly and backfills clusterUid.
  const makeDepSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:dep-uid-retry',
        kind: 'workload',
        name: 'retry-api',
        group: 'prod',
        status,
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });
  currentSnapshot = makeDepSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const depEntity = platform.topology().entities.find((e) => e.name === 'retry-api')!;

  let failClusterIdentityOnce = true;
  currentInspection = makeWorkloadInspection({
    name: 'retry-api',
    uid: 'dep-uid-retry',
    clusterUid: 'cluster-uid-test',
    desiredReplicas: 2,
    readyReplicas: 2,
    updatedReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
    failingReasons: [],
  });
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      if (failClusterIdentityOnce) {
        failClusterIdentityOnce = false;
        throw new Error('transient kube-system timeout');
      }
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return {
        healthy: true,
        timedOut: false,
        observedGeneration: 2,
        generation: 2,
        readyReplicas: 2,
        updatedReplicas: 2,
        desiredReplicas: 2,
        resourceUid: 'dep-uid-retry',
        clusterUid: 'cluster-uid-test',
        summary: `Deployment ${ns}/${name} verified healthy (2/2 ready)`,
        failingReasons: [],
      };
    },
  };

  const depInc = await platform.triggerTroubleshooting({
    entityId: depEntity.id,
    playbookId: 'builtin-generic-outage-rca',
    mode: 'dry_run',
  });
  assert.equal(depInc.status, 'investigated');
  assert.equal(depInc.inspectedTarget?.clusterUid, undefined, 'initial transient failure leaves clusterUid undefined');
  assert.equal(depInc.inspectedTarget?.resourceUid, 'dep-uid-retry');

  const depFreshIso = new Date(Date.parse(depInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(depFreshIso) + 5_000;
  currentSnapshot = makeDepSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(depFreshIso);

  const depScan = await platform.scanMonitoring();
  assert.equal(depScan.incidentsResolved, 1, 'recovered getClusterIdentity must resolve diagnostic Deployment incident');
  const resolvedDep = store.getIncident(depInc.id)!;
  assert.equal(resolvedDep.status, 'resolved');
  assert.equal(resolvedDep.inspectedTarget?.clusterUid, 'cluster-uid-test');

  // (b) builtin-k8s-node-triage on Node where inspectNode fails transiently -> resourceUid undefined ->
  // scan when ready=true, unschedulable=true stays investigated -> scan when ready=true, unschedulable=false resolves.
  const makeNodeSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [{ id: 'node:worker-retry', kind: 'server', name: 'worker-retry', status, keys: ['machine-id:m-worker-retry'] }],
    links: [],
  });
  currentSnapshot = makeNodeSnap('down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(clockMs + 60_000, Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000);
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-retry')!;

  let nodeMode: 'fail' | 'cordoned' | 'healthy' = 'fail';
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      if (nodeMode === 'fail') {
        throw new Error('transient node API error');
      }
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        uid: 'node-uid-worker-retry',
        machineId: 'm-worker-retry',
        resourceVersion: '11',
        ready: true,
        unschedulable: nodeMode === 'cordoned',
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: nodeMode === 'cordoned' ? `Node ${nodeName}: Ready (cordoned)` : `Node ${nodeName}: Ready`,
      };
    },
  };

  const nodeInc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'dry_run',
  });
  assert.equal(nodeInc.status, 'investigated');
  assert.equal(nodeInc.inspectedTarget?.resourceUid, undefined, 'transient inspectNode failure leaves resourceUid undefined');

  // Fresh sync reports up, but live node is still cordoned (unschedulable=true) -> MUST stay investigated.
  nodeMode = 'cordoned';
  const nodeFresh1Iso = new Date(Date.parse(nodeInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(nodeFresh1Iso) + 5_000;
  currentSnapshot = makeNodeSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(nodeFresh1Iso);

  const cordonedScan = await platform.scanMonitoring();
  assert.equal(cordonedScan.incidentsResolved, 0, 'cordoned node must stay investigated even when Ready=True');
  assert.equal(store.getIncident(nodeInc.id)!.status, 'investigated');

  // Once node is Ready=True and unschedulable=false -> resolves cleanly and backfills resourceUid!
  nodeMode = 'healthy';
  const nodeFresh2Iso = new Date(Date.parse(nodeInc.updatedAt) + 60_000).toISOString();
  clockMs = Date.parse(nodeFresh2Iso) + 5_000;
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(nodeFresh2Iso);

  const healthyNodeScan = await platform.scanMonitoring();
  assert.equal(healthyNodeScan.incidentsResolved, 1, 'schedulable Ready node must resolve cleanly');
  const resolvedNode = store.getIncident(nodeInc.id)!;
  assert.equal(resolvedNode.status, 'resolved');
  assert.equal(resolvedNode.inspectedTarget?.resourceUid, 'node-uid-worker-retry');
  assert.equal(resolvedNode.inspectedTarget?.clusterUid, 'cluster-uid-test');
});

test('Round 18 / Astra R17 P1-6: merged Linux+K8s Rollout replaced by Deployment on same container key refuses auto-resolve', async () => {
  enableRemediation({ enabled: false });

  const defConn = store.get(connectorId)!;
  store.update(connectorId, {
    name: defConn.name,
    enabled: false,
    intervalMinutes: defConn.intervalMinutes,
    config: defConn.config,
  });
  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host Agent R18 P1-6',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  const k8sConnId = store.create({
    type: 'kubernetes',
    name: 'K8s Cluster R18 P1-6',
    enabled: true,
    intervalMinutes: 15,
    config: {
      kubeconfig:
        'apiVersion: v1\nclusters:\n- name: r18\n  cluster:\n    server: https://k8s-r18.local:6443\n',
      path: '',
      context: '',
      exclude: '',
    },
  });

  const makeLinuxSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'container:c1',
        kind: 'workload',
        name: 'payments',
        group: 'prod',
        status,
        keys: ['container:c1'],
      },
    ],
    links: [],
  });
  const makeRolloutSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:rollout-uid-1',
        kind: 'workload',
        name: 'payments',
        group: 'prod',
        status,
        keys: ['container:c1'],
        attributes: { Type: 'Rollout' },
      },
    ],
    links: [],
  });
  const makeReplacementDepSnap = (status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'workload:dep-uid-2',
        kind: 'workload',
        name: 'payments',
        group: 'prod',
        status,
        keys: ['container:c1'],
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });

  platform.receive(linuxConnId, makeLinuxSnap('down'));
  platform.receive(k8sConnId, makeRolloutSnap('down'));
  await platform.waitForMonitoringIdle();
  clockMs =
    Math.max(
      Date.parse(store.get(linuxConnId)!.lastSuccessAt!),
      Date.parse(store.get(k8sConnId)!.lastSuccessAt!),
    ) + 60_000;

  const mergedEntity = platform.topology().entities.find((e) => e.name === 'payments')!;
  assert.ok(mergedEntity);
  assert.ok(mergedEntity.sources.includes(linuxConnId) && mergedEntity.sources.includes(k8sConnId));

  const inc = await platform.triggerTroubleshooting({
    entityId: mergedEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  assert.equal(inc.status, 'investigated');
  assert.equal(inc.inspectedTarget?.resourceKind, undefined);
  assert.equal(inc.inspectedTarget?.connectorId, k8sConnId);
  assert.deepEqual(inc.inspectedTarget?.pinnedRawIds, ['workload:rollout-uid-1']);

  // Replace the Rollout with a Deployment sharing container:c1, both reporting 'up'.
  const freshIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshIso) + 5_000;
  platform.receive(linuxConnId, makeLinuxSnap('up'));
  platform.receive(k8sConnId, makeReplacementDepSnap('up'));
  await platform.waitForMonitoringIdle();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id IN (?, ?)').run(
      freshIso,
      freshIso,
      linuxConnId,
      k8sConnId,
    );
  } finally {
    db.close();
  }

  const scanRes = await platform.scanMonitoring();
  assert.equal(
    scanRes.incidentsResolved,
    0,
    'scan must refuse to auto-resolve Rollout incident when replaced by Deployment on same container key',
  );
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');
});

test('Round 18 / Fable R17 P1: builtin-k8s-node-triage never immediately resolves while topology is down', async () => {
  enableRemediation();

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host Agent R18 Fable P1',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        uid: `node-uid-${nodeName}`,
        resourceVersion: '20',
        ready: true,
        unschedulable: false,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
  };

  // (a) Merged server where K8s node is up/Ready, but second Linux source reports 'down' -> merged entity is 'down'.
  currentSnapshot = {
    entities: [
      {
        id: 'node:merged-node',
        kind: 'server',
        name: 'merged-node',
        status: 'up',
        keys: ['host:merged-node'],
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  platform.receive(linuxConnId, {
    entities: [
      {
        id: 'server:merged-node',
        kind: 'server',
        name: 'merged-node',
        status: 'down',
        keys: ['host:merged-node'],
      },
    ],
    links: [],
  });
  await platform.waitForMonitoringIdle();
  clockMs =
    Math.max(
      Date.parse(store.get(connectorId)!.lastSuccessAt!),
      Date.parse(store.get(linuxConnId)!.lastSuccessAt!),
    ) + 60_000;

  const mergedNode = platform.topology().entities.find((e) => e.name === 'merged-node')!;
  assert.ok(mergedNode);
  assert.equal(mergedNode.status, 'down');

  const mergedInc = await platform.triggerTroubleshooting({
    entityId: mergedNode.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'dry_run',
  });
  assert.equal(
    mergedInc.status,
    'investigated',
    'merged server with Linux source down must stay investigated even when K8s inspectNode returns Ready',
  );
  await platform.resolveIncident(mergedInc.id);

  // (b) K8s-only node where topology reports 'down' while live inspectNode returns Ready -> MUST stay investigated!
  currentSnapshot = {
    entities: [
      {
        id: 'node:k8s-only-node',
        kind: 'server',
        name: 'k8s-only-node',
        status: 'down',
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(clockMs + 60_000, Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000);

  const k8sNode = platform.topology().entities.find((e) => e.name === 'k8s-only-node')!;
  assert.ok(k8sNode);
  assert.equal(k8sNode.status, 'down');

  const k8sOnlyInc = await platform.triggerTroubleshooting({
    entityId: k8sNode.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'dry_run',
  });
  assert.equal(
    k8sOnlyInc.status,
    'investigated',
    'K8s-only node with topology down must stay investigated even when live inspectNode returns Ready',
  );
});

test('Round 19 / Astra R18 P0-1: queued Node incident pins snapshot clusterUid and refuses cross-cluster cordon when file-path kubeconfig swaps clusters', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });
  makeAutonomousPlaybooks();

  const origConn = store.get(connectorId)!;
  store.update(connectorId, {
    name: origConn.name,
    enabled: true,
    intervalMinutes: origConn.intervalMinutes,
    config: {
      path: '/tmp/kube-r19',
      kubeconfig: '',
      context: '',
      exclude: '',
    },
  });

  currentSnapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'cluster-a',
        status: 'up',
        keys: ['k8s-cluster:cluster-a-uid'],
        attributes: { 'API server': 'https://kube-r19.local:6443' },
      },
      {
        id: 'workload:dep-uid-blocker',
        kind: 'workload',
        name: 'blocker',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'node:worker-r19',
        kind: 'server',
        name: 'worker-r19',
        status: 'down',
      },
    ],
    links: [
      { from: 'workload:dep-uid-blocker', to: 'cluster', relation: 'part_of' },
      { from: 'cluster', to: 'node:worker-r19', relation: 'runs_on' },
    ],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerEntity = platform.topology().entities.find((e) => e.name === 'blocker')!;
  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-r19')!;

  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  const blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  const blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  let activeClusterUid = 'cluster-a-uid';
  let cordonPatchCount = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: activeClusterUid, clusterKey: `k8s-cluster:${activeClusterUid}` };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker') {
        markBlockerStarted();
        await blockerGate;
      }
      return makeWorkloadInspection({
        name,
        uid: 'dep-uid-blocker',
        clusterUid: activeClusterUid,
      });
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: activeClusterUid,
        uid: `node-uid-${activeClusterUid}-${nodeName}`,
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
    async cordonNode(nodeName, opts) {
      cordonPatchCount += 1;
      return baseOps.cordonNode(nodeName, opts);
    },
  };

  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const nodeRun = platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedNode = store.listActiveIncidents().find((i) => i.entityId === nodeEntity.id)!;
  assert.ok(queuedNode, 'queued Node incident must exist');
  assert.equal(
    queuedNode.inspectedTarget?.clusterUid,
    'cluster-a-uid',
    'createIncident must pin snapshot clusterUid from cluster entity',
  );

  // Simulate file contents at /tmp/kube-r19 swapping to Cluster B while connectorConfigHash stays identical.
  activeClusterUid = 'cluster-b-uid';

  releaseBlocker();
  const [, nodeInc] = await Promise.all([blockerRun, nodeRun]);
  assert.equal(cordonPatchCount, 0, 'planRemediations must refuse cross-cluster cordon (0 PATCHes)');
  assert.equal(nodeInc.status, 'investigated', 'cross-cluster drifted Node incident must stay investigated');
  assert.equal(
    nodeInc.inspectedTarget?.clusterUid,
    'cluster-a-uid',
    'pinned clusterUid must remain cluster-a-uid and never be overwritten with cluster-b-uid',
  );
  assert.equal(
    nodeInc.inspectedTarget?.resourceUid,
    undefined,
    'must never adopt Cluster B node UID onto Cluster A pinned target',
  );
});

test('Round 19 / Astra R18 P0-2: merged Linux+K8s server binds Node name strictly to K8s node:<name> member, never Linux hostname', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  // Create Linux connector BEFORE a second K8s connector so resolveSources merges them with Linux name 'other'.
  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host Agent R19 P0-2',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  const k8sConn2Id = store.create({
    type: 'kubernetes',
    name: 'Prod Cluster R19 P0-2',
    enabled: true,
    intervalMinutes: 15,
    config: { path: '/tmp/kube-r19-p02', kubeconfig: '', context: '', exclude: '' },
  });

  const makeLinuxSnap = (status: 'up' | 'down'): Snapshot => ({
    entities: [
      {
        id: 'host:other',
        kind: 'server',
        name: 'other',
        status,
        keys: ['machine-id:m-r19'],
      },
    ],
    links: [],
  });
  const makeK8sNodeSnap = (status: 'up' | 'down'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-r19',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-r19-node'],
        attributes: { 'API server': 'https://k8s-r19-node.local:6443' },
      },
      {
        id: 'node:intended',
        kind: 'server',
        name: 'intended',
        status,
        keys: ['machine-id:m-r19'],
      },
    ],
    links: [{ from: 'cluster', to: 'node:intended', relation: 'runs_on' }],
  });

  platform.receive(linuxConnId, makeLinuxSnap('up'));
  platform.receive(k8sConn2Id, makeK8sNodeSnap('down'));
  await platform.waitForMonitoringIdle();
  clockMs =
    Math.max(
      Date.parse(store.get(linuxConnId)!.lastSuccessAt!),
      Date.parse(store.get(k8sConn2Id)!.lastSuccessAt!),
    ) + 60_000;

  const mergedServer = platform.topology().entities.find((e) => e.id === `${linuxConnId}:host:other`)!;
  assert.ok(mergedServer, 'merged Linux+K8s server entity must exist');
  assert.equal(mergedServer.name, 'other', 'merged server entity.name must be Linux hostname "other"');
  assert.ok(mergedServer.sources.includes(k8sConn2Id), 'merged server must include K8s connector source');

  const inspectedNodeNames: string[] = [];
  const cordonedNodeNames: string[] = [];
  let nodeReady = false;
  let nodeUnschedulable = false;

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return {
        clusterUid: 'cluster-uid-r19-node',
        clusterKey: 'k8s-cluster:cluster-uid-r19-node',
      };
    },
    async inspectNode(nodeName) {
      inspectedNodeNames.push(nodeName);
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-r19-node',
        uid: `node-uid-${nodeName}`,
        machineId: 'm-r19',
        resourceVersion: '10',
        ready: nodeReady,
        unschedulable: nodeUnschedulable,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: nodeReady ? 'True' : 'False' }],
        failingConditions: nodeReady ? [] : [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: ${nodeReady ? 'Ready' : 'NotReady'}`,
      };
    },
    async cordonNode(nodeName, opts) {
      opts.beforeDispatch?.();
      cordonedNodeNames.push(nodeName);
      nodeUnschedulable = true;
      k8sCalls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned ${nodeName}` };
    },
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: mergedServer.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  assert.equal(inc.inspectedTarget?.resourceKind, 'Node');
  assert.equal(
    inc.inspectedTarget?.resourceName,
    'intended',
    'inspectedTarget.resourceName must bind to K8s node:<name> ("intended"), NEVER Linux hostname ("other")',
  );
  assert.ok(inspectedNodeNames.includes('intended'), 'must inspect K8s node "intended"');
  assert.ok(!inspectedNodeNames.includes('other'), 'must NEVER inspect Linux hostname "other"');
  assert.deepEqual(cordonedNodeNames, ['intended'], 'must cordon ONLY "intended" (never "other")');
  assert.equal(inc.status, 'remediated_unverified', 'cordoned NotReady node stays remediated_unverified');

  // Now node recovers (Ready=True) and fresh healthy snapshot arrives -> scan() resolves cleanly!
  nodeReady = true;
  const freshIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(freshIso) + 5_000;
  platform.receive(linuxConnId, makeLinuxSnap('up'));
  platform.receive(k8sConn2Id, makeK8sNodeSnap('up'));
  await platform.waitForMonitoringIdle();
  const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
  try {
    db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id IN (?, ?)').run(
      freshIso,
      freshIso,
      linuxConnId,
      k8sConn2Id,
    );
  } finally {
    db.close();
  }

  const recoveryScan = await platform.scanMonitoring();
  assert.equal(
    recoveryScan.incidentsResolved,
    1,
    'live recovery for merged Linux("other")+K8s("intended") node must resolve cleanly',
  );
  assert.equal(store.getIncident(inc.id)!.status, 'resolved');
});

test('Round 19 / Astra R18 P1-3 & Fable R18 P1: executeRemediationsAndConclude enforces pinnedRawTargetStillHealthy for unsupported/unbacked K8s entities', async () => {
  enableRemediation({ maxConcurrentRuns: 1 });

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Agent R19 P1-3',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  // --- Probe A: Queued dry_run incident on merged Linux + K8s Rollout replaced by healthy Deployment while queued ---
  const makeProbeALinuxSnap = (status: 'up' | 'down'): Snapshot => ({
    entities: [
      {
        id: 'proc:payments',
        kind: 'workload',
        name: 'payments',
        group: 'prod',
        status,
        keys: ['container:payments-r19'],
        attributes: { Type: 'Rollout' },
      },
    ],
    links: [],
  });
  const makeProbeAK8sSnap = (mode: 'rollout-down' | 'deployment-up'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'cluster-a',
        status: 'up',
        keys: ['k8s-cluster:cluster-a-uid'],
      },
      {
        id: 'workload:dep-uid-blocker-a',
        kind: 'workload',
        name: 'blocker-a',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      mode === 'rollout-down'
        ? {
            id: 'workload:rollout-uid-1',
            kind: 'workload',
            name: 'payments',
            group: 'prod',
            status: 'down',
            keys: ['container:payments-r19'],
            attributes: { Type: 'Rollout' },
          }
        : {
            id: 'workload:dep-uid-2',
            kind: 'workload',
            name: 'payments',
            group: 'prod',
            status: 'up',
            keys: ['container:payments-r19'],
            attributes: { Type: 'Deployment' },
          },
    ],
    links: [],
  });

  platform.receive(linuxConnId, makeProbeALinuxSnap('up'));
  platform.receive(connectorId, makeProbeAK8sSnap('rollout-down'));
  await platform.waitForMonitoringIdle();

  const blockerA = platform.topology().entities.find((e) => e.name === 'blocker-a')!;
  const rolloutEntity = platform.topology().entities.find((e) => e.name === 'payments')!;

  let releaseBlockerA!: () => void;
  let markBlockerAStarted!: () => void;
  const blockerAGate = new Promise<void>((resolve) => {
    releaseBlockerA = resolve;
  });
  const blockerAStarted = new Promise<void>((resolve) => {
    markBlockerAStarted = resolve;
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-a') {
        markBlockerAStarted();
        await blockerAGate;
      }
      return makeWorkloadInspection({
        name,
        uid: 'dep-uid-blocker-a',
        clusterUid: 'cluster-a-uid',
      });
    },
  };

  const blockerARun = platform.triggerTroubleshooting({
    entityId: blockerA.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerAStarted;

  const rolloutRun = platform.triggerTroubleshooting({
    entityId: rolloutEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedRollout = store.listActiveIncidents().find((i) => i.entityId === rolloutEntity.id)!;
  assert.ok(queuedRollout, 'queued Rollout incident must exist');
  assert.deepEqual(queuedRollout.inspectedTarget?.pinnedRawIds, ['workload:rollout-uid-1']);

  // While queued, Rollout is replaced by a healthy Deployment on the same container key!
  platform.receive(connectorId, makeProbeAK8sSnap('deployment-up'));

  releaseBlockerA();
  const [blockerAInc, rolloutInc] = await Promise.all([blockerARun, rolloutRun]);
  assert.equal(
    rolloutInc.status,
    'investigated',
    'Probe A: Rollout replaced by healthy Deployment while queued must NOT resolve immediately',
  );
  await platform.resolveIncident(blockerAInc.id);
  await platform.resolveIncident(rolloutInc.id);

  // --- Probe B: Queued dry_run incident on unbacked Service while connector re-points to cluster B reporting same-named Service up ---
  const makeProbeBSnap = (clusterUid: string, svcStatus: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: clusterUid,
        status: 'up',
        keys: [`k8s-cluster:${clusterUid}`],
      },
      {
        id: 'workload:dep-uid-blocker-b',
        kind: 'workload',
        name: 'blocker-b',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'service:orphan-svc',
        kind: 'service',
        name: 'orphan-svc',
        group: 'prod',
        status: svcStatus,
      },
    ],
    links: [],
  });

  platform.receive(connectorId, makeProbeBSnap('cluster-a-uid', 'down'));
  await platform.waitForMonitoringIdle();

  const blockerB = platform.topology().entities.find((e) => e.name === 'blocker-b')!;
  const orphanSvc = platform.topology().entities.find((e) => e.name === 'orphan-svc')!;

  let releaseBlockerB!: () => void;
  let markBlockerBStarted!: () => void;
  const blockerBGate = new Promise<void>((resolve) => {
    releaseBlockerB = resolve;
  });
  const blockerBStarted = new Promise<void>((resolve) => {
    markBlockerBStarted = resolve;
  });

  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-b') {
        markBlockerBStarted();
        await blockerBGate;
      }
      return makeWorkloadInspection({
        name,
        uid: 'dep-uid-blocker-b',
        clusterUid: 'cluster-a-uid',
      });
    },
  };

  const blockerBRun = platform.triggerTroubleshooting({
    entityId: blockerB.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerBStarted;

  const svcRun = platform.triggerTroubleshooting({
    entityId: orphanSvc.id,
    playbookId: 'builtin-k8s-service-outage',
    mode: 'dry_run',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedSvc = store.listActiveIncidents().find((i) => i.entityId === orphanSvc.id)!;
  assert.ok(queuedSvc, 'queued unbacked Service incident must exist');
  assert.deepEqual(queuedSvc.inspectedTarget?.pinnedRawIds, ['service:orphan-svc']);
  assert.equal(queuedSvc.inspectedTarget?.clusterUid, 'cluster-a-uid');

  // While queued, connector is re-pointed to cluster B reporting same-named Service 'up'!
  platform.receive(connectorId, makeProbeBSnap('cluster-b-uid', 'up'));

  releaseBlockerB();
  const [, svcInc] = await Promise.all([blockerBRun, svcRun]);
  assert.equal(
    svcInc.status,
    'investigated',
    'Probe B: unbacked Service re-pointed to cluster B reporting up must NOT resolve immediately',
  );
});

test('Round 19 / Astra R18 P1-4: exclusively-skipped dry-run and skipped-approval Deployment incidents retry transient missing clusterUid and resolve on recovery', async () => {
  enableRemediation();

  const makeDepSnap = (name: string, uid: string, status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: `workload:${uid}`,
        kind: 'workload',
        name,
        group: 'prod',
        status,
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  });

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  let clusterIdentityAvailable = false;
  let workloadHealthy = false;
  let activeName = 'dry-run-api';
  let activeUid = 'dep-uid-r19-dryrun';

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      if (!clusterIdentityAvailable) {
        throw new Error('transient kube-system timeout');
      }
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      return makeWorkloadInspection({
        name,
        uid: activeUid,
        clusterUid: clusterIdentityAvailable ? 'cluster-uid-test' : undefined,
        rolloutAt: new Date(clockMs - 5 * 60_000).toISOString(),
        desiredReplicas: 2,
        readyReplicas: workloadHealthy ? 2 : 0,
        availableReplicas: workloadHealthy ? 2 : 0,
        updatedReplicas: 2,
        unavailableReplicas: workloadHealthy ? 0 : 2,
        failingReasons: workloadHealthy ? [] : ['ImagePullBackOff'],
      });
    },
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return {
        healthy: workloadHealthy,
        timedOut: !workloadHealthy,
        observedGeneration: 2,
        generation: 2,
        readyReplicas: workloadHealthy ? 2 : 0,
        updatedReplicas: 2,
        desiredReplicas: 2,
        resourceUid: activeUid,
        clusterUid: clusterIdentityAvailable ? 'cluster-uid-test' : undefined,
        summary: workloadHealthy
          ? `Deployment ${ns}/${name} verified healthy (2/2 ready)`
          : `Deployment ${ns}/${name} degraded (0/2 ready)`,
        failingReasons: workloadHealthy ? [] : ['ImagePullBackOff'],
      };
    },
  };

  // (a) Dry-run Deployment incident where initial getClusterIdentity fails transiently
  currentSnapshot = makeDepSnap(activeName, activeUid, 'down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;
  const dryRunEntity = platform.topology().entities.find((e) => e.name === activeName)!;

  const dryRunInc = await platform.triggerTroubleshooting({
    entityId: dryRunEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  assert.equal(dryRunInc.status, 'investigated');
  assert.ok(dryRunInc.plannedRemediations.length > 0, 'dry_run must have planned remediations');
  assert.ok(
    dryRunInc.plannedRemediations.every((r) => r.status === 'skipped'),
    'all dry_run planned remediations must be skipped',
  );
  assert.equal(dryRunInc.inspectedTarget?.clusterUid, undefined);

  // Cluster identity and workload health recover -> fresh scan() resolves!
  clusterIdentityAvailable = true;
  workloadHealthy = true;
  const dryRunFreshIso = new Date(Date.parse(dryRunInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(dryRunFreshIso) + 5_000;
  currentSnapshot = makeDepSnap(activeName, activeUid, 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(dryRunFreshIso);

  const dryRunScan = await platform.scanMonitoring();
  assert.equal(dryRunScan.incidentsResolved, 1, '(a) dry-run incident must resolve once cluster identity & health recover');
  const resolvedDryRun = store.getIncident(dryRunInc.id)!;
  assert.equal(resolvedDryRun.status, 'resolved');
  assert.equal(resolvedDryRun.inspectedTarget?.clusterUid, 'cluster-uid-test');

  // (b) Approval-required Deployment incident skipped due to transient missing clusterUid
  clusterIdentityAvailable = false;
  workloadHealthy = false;
  activeName = 'approval-api';
  activeUid = 'dep-uid-r19-approval';

  currentSnapshot = makeDepSnap(activeName, activeUid, 'down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  clockMs = Math.max(clockMs + 60_000, Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000);
  const approvalEntity = platform.topology().entities.find((e) => e.name === activeName)!;

  const approvalInc = await platform.triggerTroubleshooting({
    entityId: approvalEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(approvalInc.status, 'investigated');
  assert.ok(approvalInc.plannedRemediations.length > 0, 'approval_required must have skipped planned remediation');
  assert.ok(
    approvalInc.plannedRemediations.every((r) => r.status === 'skipped'),
    'approval_required remediation skipped due to missing clusterUid must have status=skipped',
  );
  assert.equal(approvalInc.inspectedTarget?.clusterUid, undefined);

  // Cluster identity and workload health recover -> fresh scan() resolves!
  clusterIdentityAvailable = true;
  workloadHealthy = true;
  const approvalFreshIso = new Date(Date.parse(approvalInc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(approvalFreshIso) + 5_000;
  currentSnapshot = makeDepSnap(activeName, activeUid, 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(approvalFreshIso);

  const approvalScan = await platform.scanMonitoring();
  assert.equal(approvalScan.incidentsResolved, 1, '(b) skipped-approval incident must resolve once cluster identity & health recover');
  const resolvedApproval = store.getIncident(approvalInc.id)!;
  assert.equal(resolvedApproval.status, 'resolved');
  assert.equal(resolvedApproval.inspectedTarget?.clusterUid, 'cluster-uid-test');
});

test('Round 20 / Astra R19 P0-1: queued Node incident with unverified snapshot cluster UID on file-path kubeconfig refuses live cluster adoption and mutation when kubeconfig swaps to cluster B', async () => {
  enableRemediation({ maxConcurrentRuns: 1, maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  const filePathConnId = store.create({
    type: 'kubernetes',
    name: 'File Kubeconfig Cluster',
    enabled: true,
    intervalMinutes: 15,
    config: { path: '/tmp/kube-r20-p01', kubeconfig: '', context: '', exclude: '' },
  });

  const makeSnap = (clusterKeys: string[], nodeStatus: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'cluster-file',
        status: 'up',
        keys: clusterKeys,
        attributes: { 'API server': 'https://k8s-file.local:6443' },
      },
      {
        id: 'workload:dep-uid-blocker-p01',
        kind: 'workload',
        name: 'blocker-p01',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'node:worker-p01',
        kind: 'server',
        name: 'worker-p01',
        status: nodeStatus,
        keys: ['k8s-node-uid:node-a-uid', 'machine-id:m-a'],
      },
    ],
    links: [
      { from: 'workload:dep-uid-blocker-p01', to: 'cluster', relation: 'part_of' },
      { from: 'cluster', to: 'node:worker-p01', relation: 'runs_on' },
    ],
  });

  // Optional kube-system lookup failed during collect -> cluster entity has empty keys: []
  store.recordSuccess(filePathConnId, makeSnap([], 'down'), []);
  await platform.waitForMonitoringIdle();

  const blockerEnt = platform.topology().entities.find((e) => e.name === 'blocker-p01')!;
  const nodeEnt = platform.topology().entities.find((e) => e.name === 'worker-p01')!;

  let activeClusterUid = 'cluster-a-uid';
  let activeNodeUid = 'node-a-uid';
  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  const blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  const blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: activeClusterUid, clusterKey: `k8s-cluster:${activeClusterUid}` };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-p01') {
        markBlockerStarted();
        await blockerGate;
      }
      return makeWorkloadInspection({ name, uid: 'dep-uid-blocker-p01', clusterUid: activeClusterUid });
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: activeClusterUid,
        clusterKey: `k8s-cluster:${activeClusterUid}`,
        uid: activeNodeUid,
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
  };

  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEnt.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const nodeRun = platform.triggerTroubleshooting({
    entityId: nodeEnt.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedNode = store.listActiveIncidents().find((i) => i.entityId === nodeEnt.id)!;
  assert.ok(queuedNode, 'queued Node incident must exist');
  assert.equal(queuedNode.inspectedTarget?.clusterUidUnverifiedAtOpen, true);
  assert.equal(queuedNode.inspectedTarget?.clusterUid, undefined);

  // While queued, file-path kubeconfig swaps to cluster B!
  activeClusterUid = 'cluster-b-uid';
  activeNodeUid = 'node-b-uid';

  releaseBlocker();
  const [, nodeInc] = await Promise.all([blockerRun, nodeRun]);

  assert.equal(nodeInc.status, 'investigated', 'unverified cluster UID at open must refuse mutation and stay investigated');
  assert.equal(nodeInc.inspectedTarget?.clusterUidUnverifiedAtOpen, true);
  assert.equal(
    nodeInc.inspectedTarget?.clusterUid,
    undefined,
    'proactive capture and buildInspectedTarget must NEVER adopt cluster-b-uid when unverified at open',
  );
  assert.equal(nodeInc.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), 'must send 0 cordonNode PATCHes');
  assert.ok(
    nodeInc.timeline.some((t) =>
      t.detail.includes('Connector snapshot lacked verified kube-system cluster UID when this incident opened'),
    ),
    'decision timeline must explain clusterUidUnverifiedAtOpen refusal',
  );
});

test('Round 20 / Astra R19 P0-2: queued Node incident pins k8s-node-uid and machine-id and refuses mutation when replaced while queued (with and without k8s-node-uid)', async () => {
  enableRemediation({ maxConcurrentRuns: 1, maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  // Part A: Node with k8s-node-uid + machine-id replaced while queued
  const makeSnap = (
    nodeName: string,
    nodeKeys: string[],
    blockerName: string,
    blockerUid: string,
  ): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: `workload:${blockerUid}`,
        kind: 'workload',
        name: blockerName,
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: `node:${nodeName}`,
        kind: 'server',
        name: nodeName,
        status: 'down',
        keys: nodeKeys,
      },
    ],
    links: [
      { from: `workload:${blockerUid}`, to: 'cluster', relation: 'part_of' },
      { from: 'cluster', to: `node:${nodeName}`, relation: 'runs_on' },
    ],
  });

  currentSnapshot = makeSnap(
    'worker-p02',
    ['k8s-node-uid:node-uid-1', 'machine-id:m-old'],
    'blocker-p02-a',
    'dep-blocker-p02-a',
  );
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerA = platform.topology().entities.find((e) => e.name === 'blocker-p02-a')!;
  const nodeA = platform.topology().entities.find((e) => e.name === 'worker-p02')!;

  let liveNodeUid = 'node-uid-1';
  let releaseBlockerA!: () => void;
  let markBlockerAStarted!: () => void;
  const blockerAGate = new Promise<void>((resolve) => {
    releaseBlockerA = resolve;
  });
  const blockerAStarted = new Promise<void>((resolve) => {
    markBlockerAStarted = resolve;
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-p02-a') {
        markBlockerAStarted();
        await blockerAGate;
      }
      return makeWorkloadInspection({ name, uid: 'dep-blocker-p02-a', clusterUid: 'cluster-uid-test' });
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'k8s-cluster:cluster-uid-test',
        uid: liveNodeUid,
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
  };

  const blockerARun = platform.triggerTroubleshooting({
    entityId: blockerA.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerAStarted;

  const nodeARun = platform.triggerTroubleshooting({
    entityId: nodeA.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedA = store.listActiveIncidents().find((i) => i.entityId === nodeA.id)!;
  assert.equal(queuedA.inspectedTarget?.resourceUid, 'node-uid-1');
  assert.deepEqual(queuedA.inspectedTarget?.pinnedNodeIdentityKeys, ['machine-id:m-old']);

  // While queued, node is replaced by same-name node with node-uid-2 & machine-id:m-new
  liveNodeUid = 'node-uid-2';
  currentSnapshot = makeSnap(
    'worker-p02',
    ['k8s-node-uid:node-uid-2', 'machine-id:m-new'],
    'blocker-p02-a',
    'dep-blocker-p02-a',
  );
  platform.receive(connectorId, currentSnapshot);

  releaseBlockerA();
  const [blockerAInc, nodeAInc] = await Promise.all([blockerARun, nodeARun]);
  assert.equal(nodeAInc.status, 'investigated', 'Part A: replacement node UID must refuse mutation');
  assert.equal(nodeAInc.plannedRemediations.length, 0);
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), 'Part A: 0 cordonNode PATCHes');
  await platform.resolveIncident(blockerAInc.id);
  await platform.resolveIncident(nodeAInc.id);

  // Part B: Even WITHOUT k8s-node-uid:, a changed machine-id: still refuses mutation and refuses UID adoption
  k8sCalls.length = 0;
  currentSnapshot = makeSnap(
    'worker-p02-keyonly',
    ['machine-id:m-old'],
    'blocker-p02-b',
    'dep-blocker-p02-b',
  );
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const blockerB = platform.topology().entities.find((e) => e.name === 'blocker-p02-b')!;
  const nodeB = platform.topology().entities.find((e) => e.name === 'worker-p02-keyonly')!;

  let releaseBlockerB!: () => void;
  let markBlockerBStarted!: () => void;
  const blockerBGate = new Promise<void>((resolve) => {
    releaseBlockerB = resolve;
  });
  const blockerBStarted = new Promise<void>((resolve) => {
    markBlockerBStarted = resolve;
  });

  k8sOps = {
    ...k8sOps,
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-p02-b') {
        markBlockerBStarted();
        await blockerBGate;
      }
      return makeWorkloadInspection({ name, uid: 'dep-blocker-p02-b', clusterUid: 'cluster-uid-test' });
    },
  };

  const blockerBRun = platform.triggerTroubleshooting({
    entityId: blockerB.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerBStarted;

  const nodeBRun = platform.triggerTroubleshooting({
    entityId: nodeB.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });
  await new Promise((r) => setTimeout(r, 10));

  const queuedB = store.listActiveIncidents().find((i) => i.entityId === nodeB.id)!;
  assert.equal(queuedB.inspectedTarget?.resourceUid, undefined);
  assert.deepEqual(queuedB.inspectedTarget?.pinnedNodeIdentityKeys, ['machine-id:m-old']);

  // While queued, snapshot machine-id changes to m-new (replacement node)
  liveNodeUid = 'node-uid-replacement';
  currentSnapshot = makeSnap(
    'worker-p02-keyonly',
    ['machine-id:m-new'],
    'blocker-p02-b',
    'dep-blocker-p02-b',
  );
  platform.receive(connectorId, currentSnapshot);

  releaseBlockerB();
  const [, nodeBInc] = await Promise.all([blockerBRun, nodeBRun]);
  assert.equal(nodeBInc.status, 'investigated', 'Part B: changed machine-id without k8s-node-uid must refuse mutation');
  assert.equal(nodeBInc.plannedRemediations.length, 0);
  assert.equal(
    nodeBInc.inspectedTarget?.resourceUid,
    undefined,
    'Part B: must NOT adopt replacement node UID when pinnedNodeIdentityKeys no longer match',
  );
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), 'Part B: 0 cordonNode PATCHes');
});

test('Round 20 / Astra R19 P1-3: approval revalidation rejects with 409 stale and 0 PATCHes when two Nodes merge under a different entity ID', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });

  const initialSnap: Snapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'node:worker-0',
        kind: 'server',
        name: 'worker-0',
        status: 'up',
        keys: ['k8s-node-uid:uid-w0', 'machine-id:m-0'],
      },
      {
        id: 'node:worker-1',
        kind: 'server',
        name: 'worker-1',
        status: 'down',
        keys: ['k8s-node-uid:uid-w1', 'machine-id:m-1'],
      },
    ],
    links: [
      { from: 'cluster', to: 'node:worker-0', relation: 'runs_on' },
      { from: 'cluster', to: 'node:worker-1', relation: 'runs_on' },
    ],
  };

  currentSnapshot = initialSnap;
  platform.receive(connectorId, initialSnap);
  await platform.waitForMonitoringIdle();

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-1')!;
  assert.equal(nodeEntity.id, `${connectorId}:node:worker-1`);

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'k8s-cluster:cluster-uid-test',
        uid: 'uid-w1',
        machineId: 'm-1',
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
  };

  const paused = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');

  // Now two Nodes share machine-id:m-1 and merge under connectorId:node:worker-0 -> connectorId:node:worker-1 vanishes from entityMembers!
  const mergedSnap: Snapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'node:worker-0',
        kind: 'server',
        name: 'worker-0',
        status: 'up',
        keys: ['k8s-node-uid:uid-w0', 'machine-id:m-1'],
      },
      {
        id: 'node:worker-1',
        kind: 'server',
        name: 'worker-1',
        status: 'down',
        keys: ['k8s-node-uid:uid-w1', 'machine-id:m-1'],
      },
    ],
    links: [
      { from: 'cluster', to: 'node:worker-0', relation: 'runs_on' },
      { from: 'cluster', to: 'node:worker-1', relation: 'runs_on' },
    ],
  };
  currentSnapshot = mergedSnap;
  platform.receive(connectorId, mergedSnap);
  await platform.waitForMonitoringIdle();

  assert.equal(
    extractSnapshotNodeName(store, connectorId, nodeEntity.id),
    undefined,
    'extractSnapshotNodeName must fail closed (return undefined) when entityId vanished from entityMembers',
  );

  const approveRes = await api(`incidents/${paused.id}/approve`, 'POST', { decision: 'approve' });
  assert.equal(approveRes.status, 409, 'approval must reject with 409 stale when node vanished from entityMembers');
  const afterFail = store.getIncident(paused.id)!;
  assert.equal(afterFail.status, 'failed');
  assert.equal(afterFail.plannedRemediations[0]!.status, 'stale');
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), '0 cordonNode PATCHes on stale approval');
});

test('Round 20 / Astra R19 P1-4: healthy Node on cluster A refuses immediate resolution when newer snapshot from cluster B reports same-name Node up', async () => {
  enableRemediation();

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  const snapClusterA: Snapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'cluster-a',
        status: 'up',
        keys: ['k8s-cluster:cluster-a-uid'],
        attributes: { 'API server': 'https://k8s-a.local:6443' },
      },
      {
        id: 'node:worker-p14',
        kind: 'server',
        name: 'worker-p14',
        status: 'down',
        keys: ['k8s-node-uid:uid-w14', 'machine-id:m-14'],
      },
    ],
    links: [{ from: 'cluster', to: 'node:worker-p14', relation: 'runs_on' }],
  };

  const snapClusterBUp: Snapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'cluster-b',
        status: 'up',
        keys: ['k8s-cluster:cluster-b-uid'],
        attributes: { 'API server': 'https://k8s-b.local:6443' },
      },
      {
        id: 'node:worker-p14',
        kind: 'server',
        name: 'worker-p14',
        status: 'up',
        keys: ['k8s-node-uid:uid-w14', 'machine-id:m-14'],
      },
    ],
    links: [{ from: 'cluster', to: 'node:worker-p14', relation: 'runs_on' }],
  };

  currentSnapshot = snapClusterA;
  platform.receive(connectorId, snapClusterA);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-p14')!;

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-a-uid',
        clusterKey: 'k8s-cluster:cluster-a-uid',
        uid: 'uid-w14',
        machineId: 'm-14',
        resourceVersion: '11',
        ready: true,
        unschedulable: false,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
    async collectEvents(ns) {
      k8sCalls.push(`collectEvents:${ns ?? '*'}`);
      // During investigation (after inspectNode baseline), a newer snapshot from cluster B arrives reporting worker-p14 up!
      clockMs += 15_000;
      const freshIso = new Date(clockMs).toISOString();
      currentSnapshot = snapClusterBUp;
      platform.receive(connectorId, snapClusterBUp);
      updateConnSuccess(freshIso);
      clockMs += 5_000;
      return [];
    },
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'dry_run',
  });
  assert.equal(
    inc.status,
    'investigated',
    'cluster B snapshot reporting same-name Node up must prevent immediate resolution',
  );
});

test('Round 20 / Astra R19 P1-5: merged Linux + K8s Rollout incident refuses immediate resolution when only Linux refreshes up and resolves once K8s reports fresh up', async () => {
  enableRemediation({ maxConcurrentRuns: 1, autoResolveOnRecovery: true });

  const linuxConnId = store.create({
    type: 'linux',
    name: 'Linux Host P1-5',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });

  const updateConnSuccess = (connId: string, iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
        iso,
        iso,
        connId,
      );
    } finally {
      db.close();
    }
  };

  const makeK8sSnap = (rolloutStatus: 'up' | 'down'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'workload:dep-blocker-p15',
        kind: 'workload',
        name: 'blocker-p15',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
      {
        id: 'workload:rollout-uid-p15',
        kind: 'workload',
        name: 'payments-rollout',
        group: 'prod',
        status: rolloutStatus,
        keys: ['container:rollout-p15-ctr'],
        attributes: { Type: 'Rollout' },
      },
    ],
    links: [
      { from: 'workload:dep-blocker-p15', to: 'cluster', relation: 'part_of' },
      { from: 'workload:rollout-uid-p15', to: 'cluster', relation: 'part_of' },
    ],
  });

  const makeLinuxSnap = (status: 'up' | 'down'): Snapshot => ({
    entities: [
      {
        id: 'proc:rollout-p15',
        kind: 'workload',
        name: 'payments-rollout',
        status,
        keys: ['container:rollout-p15-ctr'],
      },
    ],
    links: [],
  });

  // T0: K8s reports Rollout 'up' (stale before outage), Linux reports 'down' -> merged entity is 'down'
  currentSnapshot = makeK8sSnap('up');
  platform.receive(connectorId, currentSnapshot);
  platform.receive(linuxConnId, makeLinuxSnap('down'));
  await platform.waitForMonitoringIdle();

  const baseMs = Math.max(Date.now(), Date.parse(store.get(connectorId)!.lastSuccessAt!)) + 60_000;
  const t0Iso = new Date(baseMs).toISOString();
  const t1Iso = new Date(baseMs + 60_000).toISOString();
  const t2Iso = new Date(baseMs + 120_000).toISOString();
  const t3Iso = new Date(baseMs + 180_000).toISOString();
  updateConnSuccess(connectorId, t0Iso);
  updateConnSuccess(linuxConnId, t0Iso);

  // T1: Open Rollout incident (queued behind blocker so we can refresh ONLY Linux at T2 > T1 before Rollout concludes)
  clockMs = Date.parse(t1Iso);
  const blockerEnt = platform.topology().entities.find((e) => e.name === 'blocker-p15')!;
  const rolloutEnt = platform.topology().entities.find((e) => e.name === 'payments-rollout')!;
  assert.equal(rolloutEnt.status, 'down');
  assert.ok(rolloutEnt.sources.includes(connectorId) && rolloutEnt.sources.includes(linuxConnId));

  let releaseBlocker!: () => void;
  let markBlockerStarted!: () => void;
  const blockerGate = new Promise<void>((resolve) => {
    releaseBlocker = resolve;
  });
  const blockerStarted = new Promise<void>((resolve) => {
    markBlockerStarted = resolve;
  });

  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      if (name === 'blocker-p15') {
        markBlockerStarted();
        await blockerGate;
      }
      return makeWorkloadInspection({ name, uid: 'dep-blocker-p15', clusterUid: 'cluster-uid-test' });
    },
  };

  const blockerRun = platform.triggerTroubleshooting({
    entityId: blockerEnt.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await blockerStarted;

  const rolloutRun = platform.triggerTroubleshooting({
    entityId: rolloutEnt.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'dry_run',
  });
  await new Promise((r) => setTimeout(r, 10));

  // T2 > T1: ONLY Linux refreshes to 'up'; K8s lastSuccessAt remains T0 < T1!
  clockMs = Date.parse(t2Iso);
  platform.receive(linuxConnId, makeLinuxSnap('up'));
  updateConnSuccess(linuxConnId, t2Iso);
  updateConnSuccess(connectorId, t0Iso);

  releaseBlocker();
  const [blockerInc, rolloutInc] = await Promise.all([blockerRun, rolloutRun]);
  assert.equal(
    rolloutInc.status,
    'investigated',
    'must refuse immediate resolution when K8s lastSuccessAt (T0) is older than incident openedAt (T1)',
  );
  await platform.resolveIncident(blockerInc.id);

  // T3 > T2: K8s reports fresh 'up' -> scanMonitoring() resolves the Rollout incident!
  clockMs = Date.parse(t3Iso);
  currentSnapshot = makeK8sSnap('up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(connectorId, t3Iso);
  clockMs = Date.parse(t3Iso) + 5_000;

  const scan = await platform.scanMonitoring();
  assert.equal(scan.incidentsResolved, 1, 'Rollout incident must resolve once K8s reports fresh up at T3 > T1');
  assert.equal(store.getIncident(rolloutInc.id)!.status, 'resolved');
});

test('Round 20 / Astra R19 P1-6 & Fable R19 P1: scanMonitoring scales with 150 failing Nodes + 2000 healthy workloads without per-node snapshot reads', async () => {
  enableRemediation({
    enabled: true,
    consecutiveFailuresBeforeOpen: 1,
    massOutageThreshold: 5,
    maxConcurrentRuns: 1,
  });

  const entities: Snapshot['entities'] = [
    {
      id: 'cluster',
      kind: 'cluster',
      name: 'scale-k8s',
      status: 'up',
      keys: ['k8s-cluster:cluster-scale-uid'],
      attributes: { 'API server': 'https://k8s-scale.local:6443' },
    },
  ];
  const links: Snapshot['links'] = [];

  for (let i = 0; i < 150; i += 1) {
    entities.push({
      id: `node:worker-${i}`,
      kind: 'server',
      name: `worker-${i}`,
      status: 'down',
      keys: [`k8s-node-uid:node-uid-${i}`, `machine-id:m-${i}`],
    });
    links.push({ from: 'cluster', to: `node:worker-${i}`, relation: 'runs_on' });
  }
  for (let i = 0; i < 2000; i += 1) {
    entities.push({
      id: `workload:dep-${i}`,
      kind: 'workload',
      name: `app-${i}`,
      group: 'prod',
      status: 'up',
      attributes: { Type: 'Deployment' },
    });
    links.push({ from: `workload:dep-${i}`, to: 'cluster', relation: 'part_of' });
  }

  currentSnapshot = { entities, links };
  store.recordSuccess(connectorId, currentSnapshot, []);

  let snapshotReads = 0;
  const origSnapshot = store.snapshot.bind(store);
  store.snapshot = (id: string) => {
    snapshotReads += 1;
    return origSnapshot(id);
  };

  let scanDurationMs = 0;
  let scanRes: ScanResponse;
  try {
    const startMs = performance.now();
    scanRes = await platform.scanMonitoring();
    scanDurationMs = performance.now() - startMs;
  } finally {
    store.snapshot = origSnapshot;
  }

  assert.equal(scanRes.incidentsOpened, 150, 'must open incidents for all 150 failing Nodes');
  assert.ok(
    snapshotReads <= 10,
    `scanMonitoring() must NOT call store.snapshot per node (got ${snapshotReads} reads, expected <= 10)`,
  );
  assert.ok(
    scanDurationMs < 1500,
    `scanMonitoring() must complete quickly for 150 failing Nodes + 2000 workloads (took ${scanDurationMs.toFixed(1)}ms)`,
  );
});

test('Round 21 / Astra R20 P0-1: legacy Node snapshot without k8s-node-uid refuses replacement UID adoption and cordon when live inspectNode machineId drifts before snapshot refreshes', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'node:worker-r21-p01',
        kind: 'server',
        name: 'worker-r21-p01',
        status: 'down',
        keys: ['machine-id:m-old'],
      },
    ],
    links: [{ from: 'cluster', to: 'node:worker-r21-p01', relation: 'runs_on' }],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-r21-p01')!;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      // Live cluster already replaced worker-r21-p01 with a different machineId before snapshot refreshed!
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'k8s-cluster:cluster-uid-test',
        uid: 'node-uid-replacement',
        machineId: 'm-new',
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
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });

  assert.equal(
    inc.inspectedTarget?.resourceUid,
    undefined,
    'buildInspectedTarget must NOT adopt replacement node UID when live machineId does not match pinnedNodeIdentityKeys',
  );
  assert.deepEqual(inc.inspectedTarget?.pinnedNodeIdentityKeys, ['machine-id:m-old']);
  assert.equal(inc.plannedRemediations.length, 0, 'planRemediations must refuse cordon on replacement node');
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), '0 cordonNode PATCHes on machineId drift');
  assert.equal(inc.status, 'investigated', 'incident must stay investigated when replacement node is detected');
});

test('Round 21 / Astra R20 P1-2: executed Node uncordon passing live verification is contradicted during RCA when newer snapshot drifts node UID or cluster UID', async () => {
  enableRemediation({ sendTelemetryToAi: true, autoResolveOnRecovery: true });
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-test-r21-p1-2' });

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Node Uncordon R21 P1-2',
    description: 'Uncordon node and generate RCA',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
      { id: 's3', action: 'generate_rca', title: 'Generate RCA', continueOnError: true },
    ],
  });

  const makeNodeSnap = (
    nodeName: string,
    clusterUid: string,
    nodeUid: string,
    machineId: string,
    status: 'down' | 'up',
  ): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: [`k8s-cluster:${clusterUid}`],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: `node:${nodeName}`,
        kind: 'server',
        name: nodeName,
        status,
        keys: [`k8s-node-uid:${nodeUid}`, `machine-id:${machineId}`],
      },
    ],
    links: [{ from: 'cluster', to: `node:${nodeName}`, relation: 'runs_on' }],
  });

  const scenarios = [
    {
      label: 'replacement node UID in newer snapshot',
      nodeName: 'worker-r21-p12-a',
      rcaSnap: makeNodeSnap('worker-r21-p12-a', 'cluster-a-uid', 'node-uid-2', 'm-1', 'up'),
    },
    {
      label: 'drifted cluster UID in newer snapshot',
      nodeName: 'worker-r21-p12-b',
      rcaSnap: makeNodeSnap('worker-r21-p12-b', 'cluster-b-uid', 'node-uid-1', 'm-1', 'up'),
    },
  ];

  for (const scenario of scenarios) {
    currentSnapshot = makeNodeSnap(scenario.nodeName, 'cluster-a-uid', 'node-uid-1', 'm-1', 'down');
    platform.receive(connectorId, currentSnapshot);
    await platform.waitForMonitoringIdle();
    const nodeEntity = platform.topology().entities.find((e) => e.name === scenario.nodeName)!;
    clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

    let uncordoned = false;
    let rcaInjected = false;
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
    k8sOps = {
      ...baseOps,
      async getClusterIdentity() {
        return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
      },
      async inspectNode(nodeName) {
        return {
          name: nodeName,
          clusterUid: 'cluster-a-uid',
          clusterKey: 'k8s-cluster:cluster-a-uid',
          uid: 'node-uid-1',
          machineId: 'm-1',
          resourceVersion: uncordoned ? '11' : '10',
          ready: true,
          unschedulable: !uncordoned,
          isControlPlane: false,
          cordonedByPlatformVisualizer: !uncordoned,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      },
      async uncordonNode(nodeName) {
        uncordoned = true;
        return { nodeName, alreadySchedulable: false, summary: `Uncordoned ${nodeName}` };
      },
    };

    aiResponder = () => {
      rcaInjected = true;
      currentSnapshot = scenario.rcaSnap;
      platform.receive(connectorId, scenario.rcaSnap);
      const newerIso = new Date(clockMs + 30_000).toISOString();
      const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
      try {
        db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
          newerIso,
          newerIso,
          connectorId,
        );
      } finally {
        db.close();
      }
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  summary: `Node ${scenario.nodeName} uncordoned. Service health was verified restored.`,
                  rootCause: 'Node remained cordoned after maintenance.',
                  preventiveActions: ['Automate post-maintenance uncordon checks.'],
                }),
              },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const res = await platform.triggerTroubleshooting({
      entityId: nodeEntity.id,
      playbookId: uncordonPb.id,
      mode: 'autonomous',
    });

    assert.equal(uncordoned, true, `${scenario.label}: uncordon must execute`);
    assert.equal(rcaInjected, true, `${scenario.label}: RCA hook must inject drifted snapshot`);
    assert.equal(
      res.status,
      'remediated_unverified',
      `${scenario.label}: getExecutedPlanContradiction must prevent resolved`,
    );
    assert.equal(res.restored, false, `${scenario.label}: restored must be false`);
    assert.equal(res.resolvedAt, undefined, `${scenario.label}: resolvedAt must be undefined`);
    assert.ok(
      res.timeline.some(
        (t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence',
      ),
      `${scenario.label}: timeline must record contradiction warning`,
    );
    await platform.resolveIncident(res.id);
  }
});

test('Round 21 / Fable R20 P1-1: clusterUidUnverifiedAtOpen blocks mutations with warning timeline (even diagnostic-only), stays investigated while cluster UID missing, and auto-resolves once cluster UID & live health recover', async () => {
  enableRemediation({ autoResolveOnRecovery: true, cooldownMinutes: 1 });
  makeAutonomousPlaybooks();

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  const makeWorkloadSnap = (clusterKeys: string[], status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: clusterKeys,
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'workload:dep-uid-api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status,
        attributes: { Type: 'Deployment', 'Pods ready': status === 'up' ? '2 of 2' : '0 of 2' },
      },
    ],
    links: [{ from: 'workload:dep-uid-api', to: 'cluster', relation: 'part_of' }],
  });

  const diagPlaybook = platform.createPlaybook({
    name: 'Diagnostic Only R21 P1-1',
    description: 'Diagnostic-only workload inspection',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 'd1', action: 'k8s_inspect_workload', title: 'Inspect workload', continueOnError: true },
    ],
  });

  // 1. Open incident from snapshot with cluster entity keys: [] -> clusterUidUnverifiedAtOpen: true
  currentSnapshot = makeWorkloadSnap([], 'down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const wlEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let verifyHealthy = false;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectWorkload(ns, name, kind) {
      k8sCalls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      return makeWorkloadInspection({
        namespace: ns,
        name,
        workloadKind: kind,
        uid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
        readyReplicas: verifyHealthy ? 2 : 0,
        availableReplicas: verifyHealthy ? 2 : 0,
        unavailableReplicas: verifyHealthy ? 0 : 2,
        failingReasons: verifyHealthy ? [] : ['CrashLoopBackOff'],
      });
    },
    async verifyWorkloadHealth(ns, name, kind) {
      k8sCalls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return {
        healthy: verifyHealthy,
        timedOut: !verifyHealthy,
        observedGeneration: 3,
        generation: 3,
        readyReplicas: verifyHealthy ? 2 : 0,
        updatedReplicas: 2,
        desiredReplicas: 2,
        summary: verifyHealthy ? 'Deployment prod/api healthy (2/2)' : 'Unhealthy',
        failingReasons: verifyHealthy ? [] : ['CrashLoopBackOff'],
        resourceUid: 'dep-uid-api',
        clusterUid: 'cluster-uid-test',
      };
    },
  };

  // First verify diagnostic-only playbook ALSO records the warning timeline entry
  const diagInc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: diagPlaybook.id,
    mode: 'autonomous',
  });
  assert.equal(diagInc.inspectedTarget?.clusterUidUnverifiedAtOpen, true);
  assert.equal(diagInc.status, 'investigated');
  assert.ok(
    diagInc.timeline.some(
      (t) =>
        t.phase === 'decision' &&
        t.status === 'warning' &&
        t.title === 'Cluster identity unverified at incident open',
    ),
    'diagnostic-only playbook must record Cluster identity unverified at incident open warning',
  );
  await platform.resolveIncident(diagInc.id);

  // Now run full autonomous recovery playbook -> must refuse mutations (0 PATCHes) & record warning
  k8sCalls.length = 0;
  clockMs += 10_000;
  const inc = await platform.triggerTroubleshooting({
    entityId: wlEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(inc.status, 'investigated');
  assert.equal(inc.inspectedTarget?.clusterUidUnverifiedAtOpen, true);
  assert.equal(inc.inspectedTarget?.clusterUid, undefined);
  assert.equal(inc.plannedRemediations.length, 0);
  assert.ok(
    !k8sCalls.some(
      (c) =>
        c.startsWith('rollbackDeployment') ||
        c.startsWith('restartWorkload') ||
        c.startsWith('scaleWorkload'),
    ),
    'must execute 0 mutation PATCHes when clusterUidUnverifiedAtOpen is true',
  );
  assert.ok(
    inc.timeline.some(
      (t) =>
        t.phase === 'decision' &&
        t.status === 'warning' &&
        t.title === 'Cluster identity unverified at incident open',
    ),
    'recovery playbook must record Cluster identity unverified at incident open warning',
  );

  // 2. Fresh sync reporting workload 'up' but STILL lacking k8s-cluster: -> MUST stay investigated!
  verifyHealthy = true;
  const noUidIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(noUidIso) + 5_000;
  currentSnapshot = makeWorkloadSnap([], 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(noUidIso);

  const scanStillMissingUid = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();
  assert.equal(
    scanStillMissingUid.incidentsResolved,
    0,
    'fresh sync still lacking k8s-cluster: must NOT resolve clusterUidUnverifiedAtOpen incident',
  );
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');

  // 3. Fresh sync carrying k8s-cluster:cluster-uid-test + workload 'up' + healthy live verifyWorkloadHealth -> resolves cleanly!
  const withUidIso = new Date(Date.parse(noUidIso) + 30_000).toISOString();
  clockMs = Date.parse(withUidIso) + 5_000;
  currentSnapshot = makeWorkloadSnap(['k8s-cluster:cluster-uid-test'], 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(withUidIso);

  const scanRecovered = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();
  assert.equal(
    scanRecovered.incidentsResolved,
    1,
    'fresh sync with verified k8s-cluster: UID + live health must resolve clusterUidUnverifiedAtOpen incident',
  );
  const resolvedInc = store.getIncident(inc.id)!;
  assert.equal(resolvedInc.status, 'resolved');
  assert.equal(resolvedInc.inspectedTarget?.clusterUid, 'cluster-uid-test');
  assert.equal(resolvedInc.inspectedTarget?.clusterUidUnverifiedAtOpen, undefined);

  // 4. Subsequent outage can now open a brand new incident (not stuck forever!)
  enableRemediation({ autoResolveOnRecovery: true, consecutiveFailuresBeforeOpen: 1, cooldownMinutes: 1 });
  verifyHealthy = false;
  const nextOutageIso = new Date(Date.parse(resolvedInc.resolvedAt!) + 120_000).toISOString();
  clockMs = Date.parse(nextOutageIso) + 5_000;
  currentSnapshot = makeWorkloadSnap(['k8s-cluster:cluster-uid-test'], 'down');
  store.recordSuccess(connectorId, currentSnapshot, []);
  platform.topology();
  updateConnSuccess(nextOutageIso);
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const openedNext = store.listActiveIncidents().find((i) => i.id !== inc.id && i.entityId === wlEntity.id);
  assert.ok(openedNext, 'subsequent outage after safe recovery must open a new incident');
});

test('Round 21 / Astra R20 P1-3: mass recovery of 150 investigated Nodes + 2,000 workloads uses shared versioned resolution cache, bounded concurrency <= 8, and invalidates mid-recovery on snapshotVersion change', async (t) => {
  const NODE_COUNT = 150;
  const WORKLOAD_COUNT = 2000;

  const buildMassSnapshot = (
    nodeStatus: (index: number) => 'up' | 'down',
  ): Snapshot => {
    const entities: Snapshot['entities'] = [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
    ];
    const links: Snapshot['links'] = [];
    for (let i = 0; i < NODE_COUNT; i++) {
      const nodeName = `worker-${i}`;
      entities.push({
        id: `node:${nodeName}`,
        kind: 'server',
        name: nodeName,
        status: nodeStatus(i),
        keys: [`k8s-node-uid:node-uid-${nodeName}`, `machine-id:machine-${nodeName}`],
        attributes: { Role: 'worker' },
      });
      links.push({ from: `node:${nodeName}`, to: 'cluster', relation: 'part_of' });
    }
    for (let i = 0; i < WORKLOAD_COUNT; i++) {
      const wlName = `svc-${i}`;
      entities.push({
        id: `workload:wl-uid-${i}`,
        kind: 'workload',
        name: wlName,
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment', 'Pods ready': '2 of 2' },
      });
      links.push({ from: `workload:wl-uid-${i}`, to: 'cluster', relation: 'part_of' });
    }
    return { entities, links };
  };

  // Seed initial outage snapshot with autoResolveOnRecovery disabled while we populate incidents.
  enableRemediation({ autoResolveOnRecovery: false, enabled: false });
  const initialDownSnap = buildMassSnapshot(() => 'down');
  platform.receive(connectorId, initialDownSnap);
  await platform.waitForMonitoringIdle();

  const initialTopology = platform.topology();
  const initialConnectors = store.list();
  const k8sConn = initialConnectors.find((c) => c.id === connectorId)!;
  const connConfigHash = computeConnectorConfigHash(k8sConn);
  const incidentTimeIso = new Date(Date.parse(k8sConn.lastSuccessAt!) - 60_000).toISOString();

  const seedInvestigatedNodeIncident = (index: number, idPrefix = 'inc-mass-node'): string => {
    const nodeName = `worker-${index}`;
    const entity = initialTopology.entities.find(
      (e) => e.kind === 'server' && e.name === nodeName,
    )!;
    assert.ok(entity, `expected server entity for ${nodeName}`);
    const canonicalTargetKey = computeCanonicalTargetKey(
      entity,
      initialTopology,
      initialConnectors,
      store,
    );
    const id = `${idPrefix}-${index}`;
    store.saveIncident({
      id,
      version: 1,
      entityId: entity.id,
      canonicalTargetKey,
      inspectedTarget: {
        entityId: entity.id,
        sourceEntityId: entity.id,
        connectorId,
        connectorConfigHash: connConfigHash,
        clusterUid: 'cluster-uid-test',
        resourceKind: 'Node',
        resourceName: nodeName,
        resourceUid: `node-uid-${nodeName}`,
        pinnedNodeIdentityKeys: [`machine-id:machine-${nodeName}`],
        pinnedRawIds: [`node:${nodeName}`],
      },
      correlatedEntityIds: [],
      entityName: nodeName,
      entityKind: 'server',
      connectorId,
      connectorType: 'kubernetes',
      playbookId: 'builtin-k8s-node-diagnostics',
      playbookName: 'Kubernetes Node Diagnostics',
      mode: 'autonomous',
      status: 'investigated',
      severity: 'high',
      triggerReason: `${nodeName} NotReady`,
      attemptCount: 0,
      openedAt: incidentTimeIso,
      updatedAt: incidentTimeIso,
      evidenceCapturedAt: incidentTimeIso,
      restored: false,
      timeline: [],
      plannedRemediations: [],
    });
    return id;
  };

  for (let i = 0; i < NODE_COUNT; i++) {
    seedInvestigatedNodeIncident(i);
  }

  // Push fresh recovery snapshot (all 150 Nodes 'up') while autoResolveOnRecovery is still false,
  // then re-enable autoResolveOnRecovery right before benchmarking platform.scanMonitoring().
  const allUpSnap = buildMassSnapshot(() => 'up');
  platform.receive(connectorId, allUpSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 30_000;
  enableRemediation({ autoResolveOnRecovery: true, enabled: false });

  let inFlightInspections = 0;
  let maxConcurrentInspections = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      inFlightInspections += 1;
      if (inFlightInspections > maxConcurrentInspections) {
        maxConcurrentInspections = inFlightInspections;
      }
      try {
        await new Promise<void>((resolve) => setTimeout(resolve, 1));
        return {
          name: nodeName,
          clusterUid: 'cluster-uid-test',
          uid: `node-uid-${nodeName}`,
          machineId: `machine-${nodeName}`,
          resourceVersion: '20',
          ready: true,
          unschedulable: false,
          isControlPlane: false,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      } finally {
        inFlightInspections -= 1;
      }
    },
  };

  let snapshotCalls = 0;
  let snapshotsCalls = 0;
  const origSnapshot = store.snapshot.bind(store);
  const origSnapshots = store.snapshots.bind(store);
  store.snapshot = ((id: string) => {
    snapshotCalls += 1;
    return origSnapshot(id);
  }) as typeof store.snapshot;
  store.snapshots = (() => {
    snapshotsCalls += 1;
    return origSnapshots();
  }) as typeof store.snapshots;

  let recoveryScan: ScanResponse;
  let elapsedMs = 0;
  try {
    const startMs = performance.now();
    recoveryScan = await platform.scanMonitoring();
    elapsedMs = performance.now() - startMs;
  } finally {
    store.snapshot = origSnapshot;
    store.snapshots = origSnapshots;
  }

  t.diagnostic(
    `R21 P1-3 benchmark: resolved=${recoveryScan.incidentsResolved}, elapsedMs=${elapsedMs.toFixed(1)}, snapshotCalls=${snapshotCalls}, snapshotsCalls=${snapshotsCalls}, maxConcurrentInspections=${maxConcurrentInspections}`,
  );
  assert.equal(recoveryScan.incidentsResolved, NODE_COUNT, 'all 150 investigated Nodes must resolve');
  assert.ok(
    maxConcurrentInspections >= 2 && maxConcurrentInspections <= 8,
    `expected bounded concurrency in [2, 8], got ${maxConcurrentInspections}`,
  );
  assert.ok(
    snapshotCalls <= 5,
    `expected store.snapshot() calls <= 5 (was 1,050), got ${snapshotCalls}`,
  );
  assert.ok(
    snapshotsCalls <= 5,
    `expected store.snapshots() calls <= 5 (was 301), got ${snapshotsCalls}`,
  );
  assert.ok(
    elapsedMs < 2000,
    `expected mass recovery elapsedMs < 2000ms (was 4,700ms), got ${elapsedMs.toFixed(1)}ms`,
  );

  // Cache invalidation check: when a fresh snapshot arrives mid-recovery changing a Node back to
  // 'down', getFreshResolutionCache must see the new snapshotVersion() and refuse to resolve it.
  enableRemediation({ autoResolveOnRecovery: false, enabled: false });
  const inc0 = seedInvestigatedNodeIncident(0, 'inc-inv-cache');
  const inc1 = seedInvestigatedNodeIncident(1, 'inc-inv-cache');
  const inc2 = seedInvestigatedNodeIncident(2, 'inc-inv-cache');
  platform.receive(connectorId, allUpSnap);
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 30_000;
  enableRemediation({ autoResolveOnRecovery: true, enabled: false });

  const versionBefore = store.snapshotVersion();
  let injectedWorker0Down = false;
  let injectedWorker1Down = false;
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      await new Promise<void>((resolve) => setTimeout(resolve, 1));
      if (nodeName === 'worker-0' && !injectedWorker0Down) {
        injectedWorker0Down = true;
        // Record directly in store without clearing Platform's topology cache so liveEntity.status
        // remains 'up' and post-verify MUST rely on getFreshResolutionCache invalidating via snapshotVersion().
        store.recordSuccess(
          connectorId,
          buildMassSnapshot((i) => (i === 0 ? 'down' : 'up')),
          [],
        );
      } else if (nodeName === 'worker-1' && !injectedWorker1Down) {
        injectedWorker1Down = true;
        platform.receive(
          connectorId,
          buildMassSnapshot((i) => (i === 0 || i === 1 ? 'down' : 'up')),
        );
      }
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        uid: `node-uid-${nodeName}`,
        machineId: `machine-${nodeName}`,
        resourceVersion: '21',
        ready: true,
        unschedulable: false,
        isControlPlane: false,
        conditions: [{ type: 'Ready', status: 'True' }],
        failingConditions: [],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: Ready`,
      };
    },
  };

  const midRecoveryScan = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();

  assert.ok(
    store.snapshotVersion() > versionBefore,
    'snapshotVersion() must advance when mid-recovery snapshot arrives',
  );
  assert.equal(
    store.getIncident(inc0)?.status,
    'investigated',
    'worker-0 flipped back to down mid-recovery must NOT resolve via stale cache',
  );
  assert.equal(
    store.getIncident(inc1)?.status,
    'investigated',
    'worker-1 flipped back to down mid-recovery via platform.receive must NOT resolve',
  );
  assert.equal(
    store.getIncident(inc2)?.status,
    'resolved',
    'worker-2 remaining healthy must still resolve',
  );
  assert.equal(midRecoveryScan.incidentsResolved, 1);
});

test('Round 22 / Astra R21 P0-1: legacy Node snapshot lacking both k8s-node-uid and machine/system identity keys sets nodeIdentityUnverifiedAtOpen, refuses UID adoption, and blocks Node mutations', async () => {
  enableRemediation({ maxCordonedNodePercent: 50 });
  makeAutonomousPlaybooks();

  currentSnapshot = {
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'node:worker-legacy-nokeys',
        kind: 'server',
        name: 'worker-legacy-nokeys',
        status: 'down',
      },
    ],
    links: [{ from: 'cluster', to: 'node:worker-legacy-nokeys', relation: 'runs_on' }],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const nodeEntity = platform.topology().entities.find((e) => e.name === 'worker-legacy-nokeys')!;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      k8sCalls.push(`inspectNode:${nodeName}`);
      return {
        name: nodeName,
        clusterUid: 'cluster-uid-test',
        clusterKey: 'k8s-cluster:cluster-uid-test',
        uid: 'node-uid-replacement',
        machineId: 'm-replacement',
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
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: nodeEntity.id,
    playbookId: 'builtin-k8s-node-triage',
    mode: 'autonomous',
  });

  assert.equal(
    inc.inspectedTarget?.nodeIdentityUnverifiedAtOpen,
    true,
    'captureInitialInspectedTarget must set nodeIdentityUnverifiedAtOpen when Node snapshot has neither k8s-node-uid nor machine/system keys',
  );
  assert.equal(
    inc.inspectedTarget?.resourceUid,
    undefined,
    'buildInspectedTarget must NOT adopt live node-uid-replacement when nodeIdentityUnverifiedAtOpen is true',
  );
  assert.equal(inc.plannedRemediations.length, 0, 'planRemediations must refuse cordonNode');
  assert.ok(!k8sCalls.some((c) => c.startsWith('cordonNode')), '0 cordonNode PATCHes allowed');
  assert.equal(inc.status, 'investigated', 'incident must remain investigated');
  assert.ok(
    inc.timeline.some(
      (t) =>
        t.phase === 'decision' &&
        t.detail.includes('refusing Node mutation without original node identity evidence'),
    ),
    'decision timeline must explain why Node mutation was refused',
  );
});

test('Round 22 / Astra R21 P1-2: executed Node uncordon is contradicted unconditionally when replacement node UID or drifted cluster UID snapshot arrives during PATCH / same ms as planBaselineMs', async () => {
  enableRemediation({ autoResolveOnRecovery: true });

  const uncordonPb = platform.createPlaybook({
    name: 'Autonomous Node Uncordon R22 P1-2',
    description: 'Uncordon node without RCA delay',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });

  const makeNodeSnap = (
    nodeName: string,
    clusterUid: string,
    nodeUid: string,
    machineId: string,
    status: 'down' | 'up',
  ): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: [`k8s-cluster:${clusterUid}`],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: `node:${nodeName}`,
        kind: 'server',
        name: nodeName,
        status,
        keys: [`k8s-node-uid:${nodeUid}`, `machine-id:${machineId}`],
      },
    ],
    links: [{ from: 'cluster', to: `node:${nodeName}`, relation: 'runs_on' }],
  });

  const scenarios = [
    {
      label: 'replacement node UID arriving during PATCH (same-ms timestamp)',
      nodeName: 'worker-r22-p12-a',
      patchSnap: makeNodeSnap('worker-r22-p12-a', 'cluster-a-uid', 'node-uid-replacement', 'm-1', 'up'),
    },
    {
      label: 'drifted cluster UID arriving during PATCH (same-ms timestamp)',
      nodeName: 'worker-r22-p12-b',
      patchSnap: makeNodeSnap('worker-r22-p12-b', 'cluster-b-uid', 'node-uid-1', 'm-1', 'up'),
    },
  ];

  for (const scenario of scenarios) {
    currentSnapshot = makeNodeSnap(scenario.nodeName, 'cluster-a-uid', 'node-uid-1', 'm-1', 'down');
    platform.receive(connectorId, currentSnapshot);
    await platform.waitForMonitoringIdle();
    const nodeEntity = platform.topology().entities.find((e) => e.name === scenario.nodeName)!;
    const baselineIso = store.get(connectorId)!.lastSuccessAt!;
    clockMs = Date.parse(baselineIso) + 60_000;

    let uncordoned = false;
    let injectedDuringPatch = false;
    const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
    k8sOps = {
      ...baseOps,
      async getClusterIdentity() {
        return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
      },
      async inspectNode(nodeName) {
        return {
          name: nodeName,
          clusterUid: 'cluster-a-uid',
          clusterKey: 'k8s-cluster:cluster-a-uid',
          uid: 'node-uid-1',
          machineId: 'm-1',
          resourceVersion: uncordoned ? '11' : '10',
          ready: true,
          unschedulable: !uncordoned,
          isControlPlane: false,
          cordonedByPlatformVisualizer: !uncordoned,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      },
      async uncordonNode(nodeName, opts) {
        opts.beforeDispatch?.();
        uncordoned = true;
        injectedDuringPatch = true;
        // Snapshot with drifted identity lands DURING PATCH with the exact same timestamp as planBaselineMs
        // (i.e. planSuccessMs <= planBaselineMs, so timestamp-gated checks would miss it!).
        currentSnapshot = scenario.patchSnap;
        platform.receive(connectorId, scenario.patchSnap);
        const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
        try {
          db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ? WHERE id = ?').run(
            baselineIso,
            baselineIso,
            connectorId,
          );
        } finally {
          db.close();
        }
        return { nodeName, alreadySchedulable: false, summary: `Uncordoned ${nodeName}` };
      },
    };

    const res = await platform.triggerTroubleshooting({
      entityId: nodeEntity.id,
      playbookId: uncordonPb.id,
      mode: 'autonomous',
    });

    assert.equal(uncordoned, true, `${scenario.label}: uncordon must execute`);
    assert.equal(injectedDuringPatch, true, `${scenario.label}: snapshot must be injected during PATCH`);
    assert.equal(
      res.status,
      'remediated_unverified',
      `${scenario.label}: getExecutedPlanContradiction must fire unconditionally regardless of planSuccessMs <= planBaselineMs`,
    );
    assert.equal(res.restored, false, `${scenario.label}: restored must be false`);
    assert.equal(res.resolvedAt, undefined, `${scenario.label}: resolvedAt must be undefined`);
    assert.ok(
      res.timeline.some(
        (t) => t.status === 'warning' && t.title === 'Recovery contradicted by newer topology evidence',
      ),
      `${scenario.label}: timeline must record contradiction warning`,
    );
    await platform.resolveIncident(res.id);
  }
});

test('Round 22 / Astra R21 P1-3: unsupported Rollout with clusterUidUnverifiedAtOpen requires live getClusterIdentity match before scan() auto-resolves', async () => {
  enableRemediation({ autoResolveOnRecovery: true, enabled: false });
  makeAutonomousPlaybooks();

  const updateConnSuccess = (iso: string) => {
    const db = new DatabaseSync(join(directory, 'platform-visualizer.db'));
    try {
      db.prepare('UPDATE connectors SET last_success_at = ?, last_attempt_at = ?, last_error = NULL WHERE id = ?').run(
        iso,
        iso,
        connectorId,
      );
    } finally {
      db.close();
    }
  };

  const makeRolloutSnap = (clusterKeys: string[], status: 'down' | 'up'): Snapshot => ({
    entities: [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: clusterKeys,
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
      {
        id: 'workload:rollout-uid-1',
        kind: 'workload',
        name: 'payments-rollout',
        group: 'prod',
        status,
        attributes: { Type: 'Rollout', 'Pods ready': status === 'up' ? '2 of 2' : '0 of 2' },
      },
    ],
    links: [{ from: 'workload:rollout-uid-1', to: 'cluster', relation: 'part_of' }],
  });

  // 1. Open Rollout incident with cluster entity missing k8s-cluster: -> clusterUidUnverifiedAtOpen: true
  currentSnapshot = makeRolloutSnap([], 'down');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  const rolloutEntity = platform.topology().entities.find((e) => e.name === 'payments-rollout')!;
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 60_000;

  let liveClusterMode: 'cluster-a' | 'throw' = 'cluster-a';
  let identityChecks = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity(_signal, opts) {
      if (opts?.forceFresh) identityChecks += 1;
      if (liveClusterMode === 'throw') {
        throw new Error('cluster API unreachable');
      }
      return { clusterUid: 'cluster-a-uid', clusterKey: 'k8s-cluster:cluster-a-uid' };
    },
  };

  const inc = await platform.triggerTroubleshooting({
    entityId: rolloutEntity.id,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'autonomous',
  });
  assert.equal(inc.status, 'investigated');
  assert.equal(inc.inspectedTarget?.resourceKind, undefined);
  assert.equal(inc.inspectedTarget?.clusterUidUnverifiedAtOpen, true);
  assert.equal(inc.inspectedTarget?.clusterUid, undefined);

  // 2. Fresh snapshot carries cluster-b-uid while live getClusterIdentity returns cluster-a-uid -> MUST NOT resolve!
  const snapBIso = new Date(Date.parse(inc.updatedAt) + 30_000).toISOString();
  clockMs = Date.parse(snapBIso) + 5_000;
  currentSnapshot = makeRolloutSnap(['k8s-cluster:cluster-b-uid'], 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(snapBIso);

  identityChecks = 0;
  const mismatchScan = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();
  assert.equal(mismatchScan.incidentsResolved, 0, 'mismatched live vs snapshot cluster UID must NOT resolve');
  assert.ok(identityChecks >= 2, 'must perform live pre/post forceFresh getClusterIdentity check');
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');

  // 3. Fresh snapshot carries cluster-a-uid while live getClusterIdentity throws -> MUST NOT resolve!
  liveClusterMode = 'throw';
  const throwIso = new Date(Date.parse(snapBIso) + 30_000).toISOString();
  clockMs = Date.parse(throwIso) + 5_000;
  currentSnapshot = makeRolloutSnap(['k8s-cluster:cluster-a-uid'], 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(throwIso);

  const throwScan = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();
  assert.equal(throwScan.incidentsResolved, 0, 'getClusterIdentity failure must fail closed and NOT resolve');
  assert.equal(store.getIncident(inc.id)!.status, 'investigated');

  // 4. Fresh snapshot carries cluster-a-uid matching live getClusterIdentity ('cluster-a-uid') -> resolves cleanly!
  liveClusterMode = 'cluster-a';
  identityChecks = 0;
  const matchIso = new Date(Date.parse(throwIso) + 30_000).toISOString();
  clockMs = Date.parse(matchIso) + 5_000;
  currentSnapshot = makeRolloutSnap(['k8s-cluster:cluster-a-uid'], 'up');
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();
  updateConnSuccess(matchIso);

  const okScan = await platform.scanMonitoring();
  await platform.waitForMonitoringIdle();
  assert.equal(okScan.incidentsResolved, 1, 'matching live cluster identity must resolve Rollout incident');
  assert.ok(identityChecks >= 2, 'must perform live pre/post forceFresh getClusterIdentity check');
  const resolved = store.getIncident(inc.id)!;
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.restored, true);
  assert.equal(resolved.inspectedTarget?.clusterUid, 'cluster-a-uid');
  assert.equal(resolved.inspectedTarget?.clusterUidUnverifiedAtOpen, undefined);
  assert.ok(
    resolved.timeline.some(
      (t) => t.phase === 'verification' && t.status === 'ok' && t.title === 'Live cluster identity verified',
    ),
    'timeline must record Live cluster identity verified entry',
  );
});

test('Round 22 / Astra R21 P1-4: 5 overlapping scanMonitoring() calls share engine-wide recovery semaphore (maxConcurrentInspections <= 8) with zero duplicate verifications', async (t) => {
  const NODE_COUNT = 150;
  const WORKLOAD_COUNT = 2000;

  const buildMassSnapshot = (nodeStatus: (index: number) => 'up' | 'down'): Snapshot => {
    const entities: Snapshot['entities'] = [
      {
        id: 'cluster',
        kind: 'cluster',
        name: 'prod-k8s',
        status: 'up',
        keys: ['k8s-cluster:cluster-uid-test'],
        attributes: { 'API server': 'https://k8s.prod:6443' },
      },
    ];
    const links: Snapshot['links'] = [];
    for (let i = 0; i < NODE_COUNT; i++) {
      const nodeName = `worker-ov-${i}`;
      entities.push({
        id: `node:${nodeName}`,
        kind: 'server',
        name: nodeName,
        status: nodeStatus(i),
        keys: [`k8s-node-uid:node-uid-${nodeName}`, `machine-id:machine-${nodeName}`],
        attributes: { Role: 'worker' },
      });
      links.push({ from: `node:${nodeName}`, to: 'cluster', relation: 'part_of' });
    }
    for (let i = 0; i < WORKLOAD_COUNT; i++) {
      entities.push({
        id: `workload:wl-ov-uid-${i}`,
        kind: 'workload',
        name: `svc-ov-${i}`,
        group: 'prod',
        status: 'up',
        attributes: { Type: 'Deployment', 'Pods ready': '2 of 2' },
      });
      links.push({ from: `workload:wl-ov-uid-${i}`, to: 'cluster', relation: 'part_of' });
    }
    return { entities, links };
  };

  enableRemediation({ autoResolveOnRecovery: false, enabled: false });
  platform.receive(connectorId, buildMassSnapshot(() => 'down'));
  await platform.waitForMonitoringIdle();

  const initialTopology = platform.topology();
  const initialConnectors = store.list();
  const k8sConn = initialConnectors.find((c) => c.id === connectorId)!;
  const connConfigHash = computeConnectorConfigHash(k8sConn);
  const incidentTimeIso = new Date(Date.parse(k8sConn.lastSuccessAt!) - 60_000).toISOString();

  const seedNodeIncident = (index: number, idPrefix: string): string => {
    const nodeName = `worker-ov-${index}`;
    const entity = initialTopology.entities.find(
      (e) => e.kind === 'server' && e.name === nodeName,
    )!;
    const canonicalTargetKey = computeCanonicalTargetKey(
      entity,
      initialTopology,
      initialConnectors,
      store,
    );
    const id = `${idPrefix}-${index}`;
    store.saveIncident({
      id,
      version: 1,
      entityId: entity.id,
      canonicalTargetKey,
      inspectedTarget: {
        entityId: entity.id,
        sourceEntityId: entity.id,
        connectorId,
        connectorConfigHash: connConfigHash,
        clusterUid: 'cluster-uid-test',
        resourceKind: 'Node',
        resourceName: nodeName,
        resourceUid: `node-uid-${nodeName}`,
        pinnedNodeIdentityKeys: [`machine-id:machine-${nodeName}`],
        pinnedRawIds: [`node:${nodeName}`],
      },
      correlatedEntityIds: [],
      entityName: nodeName,
      entityKind: 'server',
      connectorId,
      connectorType: 'kubernetes',
      playbookId: 'builtin-k8s-node-diagnostics',
      playbookName: 'Kubernetes Node Diagnostics',
      mode: 'autonomous',
      status: 'investigated',
      severity: 'high',
      triggerReason: `${nodeName} NotReady`,
      attemptCount: 0,
      openedAt: incidentTimeIso,
      updatedAt: incidentTimeIso,
      evidenceCapturedAt: incidentTimeIso,
      restored: false,
      timeline: [],
      plannedRemediations: [],
    });
    return id;
  };

  const incidentIds: string[] = [];
  for (let i = 0; i < NODE_COUNT; i++) {
    incidentIds.push(seedNodeIncident(i, 'inc-r22-overlap'));
  }

  platform.receive(connectorId, buildMassSnapshot(() => 'up'));
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 30_000;
  enableRemediation({ autoResolveOnRecovery: true, enabled: false });

  let inFlightInspections = 0;
  let maxConcurrentInspections = 0;
  let totalInspections = 0;
  const baseOps = makeFakeK8sOps(() => currentInspection, k8sCalls);
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      inFlightInspections += 1;
      totalInspections += 1;
      if (inFlightInspections > maxConcurrentInspections) {
        maxConcurrentInspections = inFlightInspections;
      }
      try {
        await new Promise<void>((resolve) => setTimeout(resolve, 2));
        return {
          name: nodeName,
          clusterUid: 'cluster-uid-test',
          uid: `node-uid-${nodeName}`,
          machineId: `machine-${nodeName}`,
          resourceVersion: '20',
          ready: true,
          unschedulable: false,
          isControlPlane: false,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      } finally {
        inFlightInspections -= 1;
      }
    },
  };

  // Phase 1: 5 simultaneous overlapping scanMonitoring() calls against all 150 Nodes
  const scans = await Promise.all(Array.from({ length: 5 }, () => platform.scanMonitoring()));
  const totalResolved = scans.reduce((sum, s) => sum + s.incidentsResolved, 0);

  t.diagnostic(
    `R22 P1-4 overlapping scans: totalResolved=${totalResolved}, totalInspections=${totalInspections}, maxConcurrentInspections=${maxConcurrentInspections}`,
  );
  assert.equal(totalResolved, NODE_COUNT, 'all 150 incidents must resolve across the 5 overlapping scans');
  assert.equal(totalInspections, NODE_COUNT, 'overlapping scans must not duplicate live inspectNode calls');
  assert.ok(
    maxConcurrentInspections >= 2 && maxConcurrentInspections <= 8,
    `expected engine-wide maxConcurrentInspections in [2, 8], got ${maxConcurrentInspections}`,
  );
  for (const id of incidentIds) {
    assert.equal(store.getIncident(id)?.status, 'resolved', `incident ${id} must be resolved`);
  }

  // Phase 2: Two overlapping scans recovering DISJOINT sets of 20 Nodes concurrently -> engine-wide semaphore still caps <= 8!
  enableRemediation({ autoResolveOnRecovery: false, enabled: false });
  const batchAIds: string[] = [];
  const batchBIds: string[] = [];
  for (let i = 0; i < 20; i++) batchAIds.push(seedNodeIncident(i, 'inc-r22-disjoint-a'));
  for (let i = 20; i < 40; i++) batchBIds.push(seedNodeIncident(i, 'inc-r22-disjoint-b'));
  // Only batch A (0..19) is initially up; batch B (20..39) is still down.
  platform.receive(connectorId, buildMassSnapshot((i) => (i >= 20 && i < 40 ? 'down' : 'up')));
  await platform.waitForMonitoringIdle();
  clockMs = Date.parse(store.get(connectorId)!.lastSuccessAt!) + 30_000;
  enableRemediation({ autoResolveOnRecovery: true, enabled: false });

  inFlightInspections = 0;
  maxConcurrentInspections = 0;
  let disjointInspections = 0;
  let triggeredBatchB = false;
  let scanBPromise: Promise<ScanResponse> | undefined;
  k8sOps = {
    ...baseOps,
    async getClusterIdentity() {
      return { clusterUid: 'cluster-uid-test', clusterKey: 'k8s-cluster:cluster-uid-test' };
    },
    async inspectNode(nodeName) {
      inFlightInspections += 1;
      disjointInspections += 1;
      if (inFlightInspections > maxConcurrentInspections) {
        maxConcurrentInspections = inFlightInspections;
      }
      if (!triggeredBatchB) {
        triggeredBatchB = true;
        // Mid-flight during scan A, flip batch B nodes to 'up' (which triggers onTopologyChanged scan)
        // AND launch an explicit overlapping scanMonitoring() call simultaneously!
        platform.receive(connectorId, buildMassSnapshot(() => 'up'));
        scanBPromise = platform.scanMonitoring();
      }
      try {
        await new Promise<void>((resolve) => setTimeout(resolve, 4));
        return {
          name: nodeName,
          clusterUid: 'cluster-uid-test',
          uid: `node-uid-${nodeName}`,
          machineId: `machine-${nodeName}`,
          resourceVersion: '21',
          ready: true,
          unschedulable: false,
          isControlPlane: false,
          conditions: [{ type: 'Ready', status: 'True' }],
          failingConditions: [],
          taints: [],
          capacity: {},
          allocatable: {},
          pods: [],
          summary: `Node ${nodeName}: Ready`,
        };
      } finally {
        inFlightInspections -= 1;
      }
    },
  };

  await platform.scanMonitoring();
  assert.ok(scanBPromise, 'overlapping disjoint scan B must have launched mid-flight');
  await scanBPromise!;
  await platform.waitForMonitoringIdle();
  assert.equal(disjointInspections, 40, 'both disjoint batches (40 nodes) must each be verified exactly once');
  assert.ok(
    maxConcurrentInspections >= 2 && maxConcurrentInspections <= 8,
    `expected engine-wide semaphore to cap disjoint overlapping scans <= 8, got ${maxConcurrentInspections}`,
  );
  for (const id of [...batchAIds, ...batchBIds]) {
    assert.equal(store.getIncident(id)?.status, 'resolved', `disjoint incident ${id} must be resolved`);
  }
});
