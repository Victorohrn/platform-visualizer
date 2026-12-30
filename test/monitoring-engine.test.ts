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
  type Incident,
  type Playbook,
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

function makeWorkloadInspection(overrides: Partial<WorkloadInspection> = {}): WorkloadInspection {
  return {
    namespace: 'prod',
    name: 'api',
    workloadKind: 'Deployment',
    desiredReplicas: 2,
    readyReplicas: 0,
    availableReplicas: 0,
    unavailableReplicas: 2,
    currentRevision: 2,
    previousRevision: 1,
    replicaSets: [
      { name: 'api-rs2', revision: 2, replicas: 2, readyReplicas: 0, images: ['api:v2'] },
      { name: 'api-rs1', revision: 1, replicas: 0, readyReplicas: 0, images: ['api:v1'] },
    ],
    revisionDiff: {
      fromRevision: 1,
      toRevision: 2,
      fromReplicaSet: 'api-rs1',
      toReplicaSet: 'api-rs2',
      actor: 'ci-bot',
      changedAt: '2026-12-30T19:00:00Z',
      changes: ['Container "api" image changed: api:v1 -> api:v2'],
    },
    pods: [
      {
        name: 'api-rs2-abc',
        phase: 'Pending',
        ready: false,
        restarts: 0,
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
  verifyResult: VerifyHealthResult = {
    healthy: true,
    readyReplicas: 2,
    desiredReplicas: 2,
    summary: 'Deployment prod/api verified healthy (2/2 ready)',
    failingReasons: [],
  },
): KubernetesOperations {
  return {
    async inspectWorkload(ns, name, kind) {
      calls.push(`inspectWorkload:${ns}/${name}:${kind}`);
      return getInspection();
    },
    async collectEvents(ns, obj) {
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
        ready: false,
        unschedulable: false,
        conditions: [{ type: 'Ready', status: 'False' }],
        failingConditions: [{ type: 'Ready', status: 'False' }],
        taints: [],
        capacity: {},
        allocatable: {},
        pods: [],
        summary: `Node ${nodeName}: NotReady`,
      };
    },
    async rollbackDeployment(ns, name, targetRev) {
      calls.push(`rollbackDeployment:${ns}/${name}:${targetRev ?? 'prev'}`);
      return {
        rolledBackFrom: 2,
        rolledBackTo: targetRev ?? 1,
        targetReplicaSet: `${name}-rs1`,
        restoredImages: ['api:v1'],
        summary: `Rolled back Deployment ${ns}/${name} from revision 2 to revision ${targetRev ?? 1}`,
      };
    },
    async restartWorkload(ns, name, kind) {
      calls.push(`restartWorkload:${ns}/${name}:${kind}`);
      return {
        workloadKind: kind,
        name,
        namespace: ns,
        restartedAt: new Date(clockMs).toISOString(),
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
        summary: `Scaled ${kind} ${ns}/${name} to ${replicas}`,
      };
    },
    async cordonNode(nodeName) {
      calls.push(`cordonNode:${nodeName}`);
      return { nodeName, alreadyCordoned: false, summary: `Cordoned node ${nodeName}` };
    },
    async verifyWorkloadHealth(ns, name, kind) {
      calls.push(`verifyWorkloadHealth:${ns}/${name}:${kind}`);
      return verifyResult;
    },
  };
}

function api(path: string, method = 'GET', body?: unknown) {
  return app.request(`http://localhost/api/monitoring/${path}`, {
    method,
    headers: { host: 'localhost', 'content-type': 'application/json' },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

let k8sCalls: string[];
let currentInspection: WorkloadInspection;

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
  await platform.stop();
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

test('monitoring config and playbook CRUD (create, update, built-in override & reset, delete)', async () => {
  // Config GET / PUT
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

  // List built-ins
  const listRes = await api('playbooks');
  assert.equal(listRes.status, 200);
  const initialPlaybooks = (await listRes.json()) as Playbook[];
  assert.equal(initialPlaybooks.length, BUILTIN_PLAYBOOKS.length);

  // Create custom playbook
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

  // Edit custom playbook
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

  // Override built-in playbook and then reset it via DELETE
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
  const overridden = (await overrideRes.json()) as Playbook;
  assert.equal(overridden.id, builtinId);
  assert.equal(overridden.builtin, true);
  assert.equal(overridden.mode, 'autonomous');

  const resetRes = await api(`playbooks/${builtinId}`, 'DELETE');
  assert.equal(resetRes.status, 204);
  const afterReset = (await (await api('playbooks')).json()) as Playbook[];
  const restoredBuiltin = afterReset.find((p) => p.id === builtinId)!;
  assert.equal(restoredBuiltin.mode, BUILTIN_PLAYBOOKS[0]!.mode);
  assert.equal(restoredBuiltin.name, BUILTIN_PLAYBOOKS[0]!.name);

  // Delete custom playbook & 404 on unknown
  assert.equal((await api(`playbooks/${created.id}`, 'DELETE')).status, 204);
  assert.equal((await api(`playbooks/${created.id}`, 'DELETE')).status, 404);
  assert.equal((await api('playbooks/nonexistent', 'PUT', {
    name: 'Nope',
    mode: 'dry_run',
    match: { triggerStatus: ['down'] },
    steps: [{ action: 'generate_rca', title: 'RCA' }],
  })).status, 404);
});

test('automatic outage detection, cooldown suppression, entity changes, and auto-resolve on recovery', async () => {
  // Seed baseline (up)
  const baselineRes = await api('scan', 'POST');
  assert.equal(baselineRes.status, 200);
  const baseline = (await baselineRes.json()) as { changes: unknown[]; opened: Incident[]; resolved: Incident[] };
  assert.equal(baseline.changes.length, 0);
  assert.equal(baseline.opened.length, 0);

  // Transition workload up -> down
  clockMs += 60_000;
  currentSnapshot = {
    entities: [
      {
        id: 'workload:api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', Image: 'api:v2' },
      },
    ],
    links: [],
  };
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  // Changes endpoint records status_changed and attributes_changed
  const changesRes = await api('changes?limit=20');
  assert.equal(changesRes.status, 200);
  const changes = (await changesRes.json()) as { changeType: string; entityName: string }[];
  assert.ok(changes.some((c) => c.changeType === 'status_changed' && c.entityName === 'api'));
  assert.ok(changes.some((c) => c.changeType === 'attributes_changed' && c.entityName === 'api'));

  // Built-in k8s workload recovery playbook uses approval_required -> pauses at awaiting_approval
  const incidents = (await (await api('incidents')).json()) as Incident[];
  assert.equal(incidents.length, 1);
  assert.equal(incidents[0]!.status, 'awaiting_approval');

  // Manually resolve, then scan again within cooldown window -> suppressed!
  const resolveRes = await api(`incidents/${incidents[0]!.id}/resolve`, 'POST');
  assert.equal(resolveRes.status, 200);
  assert.equal(((await resolveRes.json()) as Incident).status, 'resolved');

  clockMs += 2 * 60_000; // only 2 minutes later (< 15 min cooldown)
  const suppressedScan = (await (await api('scan', 'POST')).json()) as { opened: Incident[] };
  assert.equal(suppressedScan.opened.length, 0);

  // Advance past cooldown window -> opens a new incident
  clockMs += 20 * 60_000;
  const reopenedScan = (await (await api('scan', 'POST')).json()) as { opened: Incident[] };
  assert.equal(reopenedScan.opened.length, 1);
  await platform.waitForMonitoringIdle();

  // Recover entity down -> up -> auto-resolves active incident!
  clockMs += 60_000;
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
  platform.receive(connectorId, currentSnapshot);
  await platform.waitForMonitoringIdle();

  const updated = (await (await api(`incidents/${reopenedScan.opened[0]!.id}`)).json()) as Incident;
  assert.equal(updated.status, 'resolved');
  assert.equal(updated.restored, true);
  assert.ok(updated.timeline.some((t) => t.title === 'Recovered automatically'));
});

test('approval_required workflow supports approve (remediates + verifies + RCA) and skip (RCA only)', async () => {
  currentSnapshot = {
    entities: [
      {
        id: 'workload:api',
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
  const entityId = platform.topology().entities[0]!.id;

  // 1. Trigger in approval_required -> pauses at awaiting_approval without calling rollback yet
  const trigRes = await api('troubleshoot', 'POST', { entityId, mode: 'approval_required' });
  assert.equal(trigRes.status, 201);
  const paused = (await trigRes.json()) as Incident;
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.plannedRemediations.length, 1);
  assert.equal(paused.plannedRemediations[0]!.action, 'k8s_rollback_deployment');
  assert.equal(paused.plannedRemediations[0]!.status, 'pending_approval');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));

  // 2. Approve -> executes rollback, verifies health, generates RCA, resolves
  const approveRes = await api(`incidents/${paused.id}/approve`, 'POST', {
    decision: 'approve',
    note: 'Rollback approved by on-call',
  });
  assert.equal(approveRes.status, 200);
  const approved = (await approveRes.json()) as Incident;
  assert.equal(approved.status, 'resolved');
  assert.equal(approved.restored, true);
  assert.equal(approved.plannedRemediations[0]!.status, 'executed');
  assert.ok(k8sCalls.includes('rollbackDeployment:prod/api:1'));
  assert.ok(k8sCalls.includes('verifyWorkloadHealth:prod/api:Deployment'));
  assert.ok(approved.rca);

  // Approving again when already resolved returns 400; unknown incident returns 404
  assert.equal((await api(`incidents/${paused.id}/approve`, 'POST', { decision: 'approve' })).status, 400);
  assert.equal((await api('incidents/inc-missing/approve', 'POST', { decision: 'approve' })).status, 404);

  // 3. Skip workflow -> skips mutation and still generates RCA
  k8sCalls.length = 0;
  const paused2 = (await (await api('troubleshoot', 'POST', { entityId, mode: 'approval_required' })).json()) as Incident;
  assert.equal(paused2.status, 'awaiting_approval');

  const skipRes = await api(`incidents/${paused2.id}/approve`, 'POST', {
    decision: 'skip',
    note: 'Waiting for developer hotfix',
  });
  assert.equal(skipRes.status, 200);
  const skipped = (await skipRes.json()) as Incident;
  assert.equal(skipped.status, 'resolved');
  assert.equal(skipped.restored, false);
  assert.equal(skipped.plannedRemediations[0]!.status, 'skipped');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment')));
  assert.ok(skipped.rca);

  // Delete incident
  assert.equal((await api(`incidents/${skipped.id}`, 'DELETE')).status, 204);
  assert.equal((await api(`incidents/${skipped.id}`)).status, 404);
});

test('autonomous mode uses AI RCA when configured and falls back cleanly to heuristic RCA on error', async () => {
  currentSnapshot = {
    entities: [
      {
        id: 'workload:api',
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
  const entityId = platform.topology().entities[0]!.id;

  // Configure AI provider with mocked OpenAI response
  platform.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'test-key' });
  aiResponder = () =>
    Response.json({
      choices: [
        {
          message: {
            content: JSON.stringify({
              summary: 'AI RCA: api failed after rollout of broken image api:v2.',
              rootCauseCategory: 'image_pull',
              rootCause: 'Revision 2 switched container image to api:v2 which could not be pulled.',
              confidence: 'high',
              changeCorrelation: {
                changeDetected: true,
                summary: 'ci-bot updated api from api:v1 to api:v2 in revision 2.',
                suspectedChange: {
                  source: 'kubernetes_revision',
                  description: 'Deployment revision 1 -> 2',
                  actor: 'ci-bot',
                  diff: ['Container "api" image changed: api:v1 -> api:v2'],
                },
              },
              evidence: ['ImagePullBackOff on pod api-rs2-abc', 'Revision 2 changed image to api:v2'],
              restorationActions: ['Rolled back Deployment prod/api to revision 1'],
              preventiveActions: ['Verify image tags in CI before deployment'],
            }),
          },
        },
      ],
    });

  const aiIncident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(aiIncident.status, 'resolved');
  assert.equal(aiIncident.rca?.generatedBy, 'ai');
  assert.match(aiIncident.rca?.summary ?? '', /^AI RCA:/);
  assert.equal(aiRequests.length, 1);

  // Now simulate AI provider HTTP 500 -> must NOT fail incident; gracefully falls back to heuristic RCA
  aiResponder = () => new Response('upstream error', { status: 500 });
  const fallbackIncident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(fallbackIncident.status, 'resolved');
  assert.equal(fallbackIncident.rca?.generatedBy, 'heuristic');
  assert.equal(fallbackIncident.rca?.rootCauseCategory, 'image_pull');
  assert.ok(fallbackIncident.timeline.some((t) => t.title.includes('AI RCA unavailable')));
});

test('Service and Ingress outages trace routes_to links to backing Kubernetes workload and recover it', async () => {
  currentSnapshot = {
    entities: [
      { id: 'ingress:web', kind: 'ingress', name: 'shop.example.com', group: 'prod', status: 'down' },
      { id: 'service:web', kind: 'service', name: 'web-svc', group: 'prod', status: 'down' },
      {
        id: 'workload:web',
        kind: 'workload',
        name: 'web-deploy',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', Image: 'web:v2' },
      },
    ],
    links: [
      { from: 'ingress:web', to: 'service:web', relation: 'routes_to' },
      { from: 'service:web', to: 'workload:web', relation: 'routes_to' },
    ],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);
  currentInspection = makeWorkloadInspection({ name: 'web-deploy', summary: 'Deployment prod/web-deploy: 0/2 ready' });

  const ingress = platform.topology().entities.find((e) => e.kind === 'ingress')!;
  const incident = await platform.triggerTroubleshooting({ entityId: ingress.id, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.restored, true);
  assert.ok(k8sCalls.includes('inspectWorkload:prod/web-deploy:Deployment'));
  assert.ok(k8sCalls.includes('rollbackDeployment:prod/web-deploy:1'));
  assert.ok(k8sCalls.includes('verifyWorkloadHealth:prod/web-deploy:Deployment'));
  assert.ok(incident.rca?.evidence.some((e) => e.includes('backing Deployment prod/web-deploy')));
});

test('upstream dependency outage skips blind workload restart and identifies dependency_outage in RCA', async () => {
  currentSnapshot = {
    entities: [
      {
        id: 'workload:api',
        kind: 'workload',
        name: 'api',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', Image: 'api:v1' },
      },
      {
        id: 'db:orders',
        kind: 'database',
        name: 'orders-postgres',
        group: 'prod',
        status: 'down',
      },
    ],
    links: [{ from: 'workload:api', to: 'db:orders', relation: 'connects_to', evidence: 'configured' }],
  };
  store.recordSuccess(connectorId, currentSnapshot, []);

  // Workload has NO revision diff and NO local image/config failure — only unready pods failing health check because DB is down
  currentInspection = makeWorkloadInspection({
    currentRevision: 1,
    previousRevision: undefined,
    revisionDiff: undefined,
    failingReasons: [],
    pods: [
      {
        name: 'api-rs1-1',
        phase: 'Running',
        ready: false,
        restarts: 1,
        containers: [{ name: 'api', image: 'api:v1', ready: false, restartCount: 1, state: 'running' }],
        failingReasons: [],
      },
    ],
    summary: 'Deployment prod/api: 0/2 pods ready',
  });

  const apiEntity = platform.topology().entities.find((e) => e.name === 'api')!;
  const incident = await platform.triggerTroubleshooting({ entityId: apiEntity.id, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.plannedRemediations.length, 0, 'should not mutate workload when upstream DB is down');
  assert.ok(!k8sCalls.some((c) => c.startsWith('rollbackDeployment') || c.startsWith('restartWorkload')));
  assert.equal(incident.rca?.rootCauseCategory, 'dependency_outage');
  assert.equal(incident.rca?.changeCorrelation.suspectedChange?.source, 'dependency');
  assert.ok(incident.rca?.rootCause.includes('orders-postgres'));
});

test('crash recovery on start reconciles stale in-progress incidents while preserving awaiting_approval', async () => {
  const baseIncident = (id: string, status: Incident['status']): Incident => ({
    id,
    version: 1,
    entityId: 'workload:api',
    correlatedEntityIds: [],
    entityName: 'api',
    entityKind: 'workload',
    playbookId: BUILTIN_PLAYBOOKS[0]!.id,
    playbookName: BUILTIN_PLAYBOOKS[0]!.name,
    mode: 'approval_required',
    status,
    severity: 'high',
    triggerReason: 'Outage',
    attemptCount: 0,
    openedAt: '2026-12-30T18:00:00Z',
    updatedAt: '2026-12-30T18:01:00Z',
    restored: false,
    timeline: [],
    plannedRemediations: [],
  });

  store.saveIncident(baseIncident('inc-inv', 'investigating'));
  store.saveIncident(baseIncident('inc-rem', 'remediating'));
  store.saveIncident(baseIncident('inc-wait', 'awaiting_approval'));

  platform.start();

  const inv = store.getIncident('inc-inv')!;
  const rem = store.getIncident('inc-rem')!;
  const wait = store.getIncident('inc-wait')!;

  assert.equal(inv.status, 'failed');
  assert.equal(inv.lastError, 'Interrupted by server restart');
  assert.ok(inv.timeline.some((t) => t.title === 'Recovered interrupted incident'));

  assert.equal(rem.status, 'failed');
  assert.equal(rem.lastError, 'Interrupted by server restart');

  assert.equal(wait.status, 'awaiting_approval', 'awaiting_approval must survive server restart');
});
