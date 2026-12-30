import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import { connectionFromConnectorConfig, createKubernetesClient } from '../src/server/monitoring/kubernetes.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';

interface MockPatch {
  method: string;
  url: string;
  contentType?: string;
  body: Record<string, any>;
}

interface MockClusterState {
  forbidPatches: boolean;
  deployment: Record<string, any>;
  replicaSets: Record<string, any>[];
  pods: Record<string, any>[];
  events: Record<string, any>[];
  logsByPod: Record<string, { current?: string; previous?: string }>;
  nodes: Record<string, any>[];
  patches: MockPatch[];
}

function makeKubeconfig(serverUrl: string): string {
  return `apiVersion: v1
kind: Config
current-context: test-cluster
clusters:
  - name: test-cluster
    cluster:
      server: ${serverUrl}
contexts:
  - name: test-cluster
    context:
      cluster: test-cluster
      user: test-user
users:
  - name: test-user
    user:
      token: fake-k8s-token
`;
}

async function startMockK8sServer(state: MockClusterState): Promise<{ server: http.Server; url: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = parsedUrl.pathname;
      const method = req.method ?? 'GET';

      const sendJson = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      if (method === 'PATCH') {
        const body = rawBody ? (JSON.parse(rawBody) as Record<string, any>) : {};
        state.patches.push({
          method,
          url: path,
          contentType: req.headers['content-type'],
          body,
        });

        if (state.forbidPatches) {
          sendJson(403, { kind: 'Status', status: 'Failure', message: 'Forbidden by RBAC policy', code: 403 });
          return;
        }

        if (path === `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/deployments/${state.deployment.metadata.name}`) {
          if (body.metadata?.annotations) {
            state.deployment.metadata.annotations = {
              ...state.deployment.metadata.annotations,
              ...body.metadata.annotations,
            };
          }
          if (body.spec?.template) {
            if (body.spec.template.spec?.containers) {
              state.deployment.spec.template = body.spec.template;
            } else if (body.spec.template.metadata?.annotations) {
              state.deployment.spec.template.metadata = {
                ...state.deployment.spec.template.metadata,
                annotations: {
                  ...(state.deployment.spec.template.metadata?.annotations ?? {}),
                  ...body.spec.template.metadata.annotations,
                },
              };
            }
          }
          // Simulate healthy rollout after rollback or restart patch.
          const desired = state.deployment.spec.replicas ?? 2;
          const restoredImage = state.deployment.spec.template.spec.containers[0]?.image ?? 'nginx:1.25';
          state.deployment.status = {
            replicas: desired,
            readyReplicas: desired,
            availableReplicas: desired,
            unavailableReplicas: 0,
          };
          state.pods = [
            {
              metadata: {
                name: `${state.deployment.metadata.name}-healthy-1`,
                namespace: state.deployment.metadata.namespace,
                labels: { app: state.deployment.metadata.name },
              },
              spec: {
                nodeName: 'worker-1',
                containers: [{ name: 'app', image: restoredImage }],
              },
              status: {
                phase: 'Running',
                containerStatuses: [
                  {
                    name: 'app',
                    image: restoredImage,
                    ready: true,
                    restartCount: 0,
                    state: { running: { startedAt: '2026-12-30T19:00:00Z' } },
                  },
                ],
              },
            },
            {
              metadata: {
                name: `${state.deployment.metadata.name}-healthy-2`,
                namespace: state.deployment.metadata.namespace,
                labels: { app: state.deployment.metadata.name },
              },
              spec: {
                nodeName: 'worker-1',
                containers: [{ name: 'app', image: restoredImage }],
              },
              status: {
                phase: 'Running',
                containerStatuses: [
                  {
                    name: 'app',
                    image: restoredImage,
                    ready: true,
                    restartCount: 0,
                    state: { running: { startedAt: '2026-12-30T19:00:00Z' } },
                  },
                ],
              },
            },
          ];
          sendJson(200, state.deployment);
          return;
        }

        const nodeMatch = /^\/api\/v1\/nodes\/([^/]+)$/.exec(path);
        if (nodeMatch) {
          const node = state.nodes.find((n) => n.metadata.name === decodeURIComponent(nodeMatch[1]!));
          if (!node) {
            sendJson(404, { message: 'Node not found' });
            return;
          }
          node.spec = { ...(node.spec ?? {}), ...(body.spec ?? {}) };
          sendJson(200, node);
          return;
        }

        sendJson(404, { message: `Unhandled PATCH ${path}` });
        return;
      }

      // GET handlers
      if (path === `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/deployments/${state.deployment.metadata.name}`) {
        sendJson(200, state.deployment);
        return;
      }
      if (path === `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/replicasets`) {
        sendJson(200, { items: state.replicaSets });
        return;
      }
      if (path === `/api/v1/namespaces/${state.deployment.metadata.namespace}/pods`) {
        sendJson(200, { items: state.pods });
        return;
      }
      if (path === `/api/v1/namespaces/${state.deployment.metadata.namespace}/events` || path === '/api/v1/events') {
        sendJson(200, { items: state.events });
        return;
      }
      const logMatch = /^\/api\/v1\/namespaces\/[^/]+\/pods\/([^/]+)\/log$/.exec(path);
      if (logMatch) {
        const podName = decodeURIComponent(logMatch[1]!);
        const wantPrev = parsedUrl.searchParams.get('previous') === 'true';
        const entry = state.logsByPod[podName];
        if (!entry) {
          sendJson(404, { message: 'No logs' });
          return;
        }
        const text = wantPrev ? entry.previous : entry.current;
        if (text === undefined) {
          sendJson(400, { message: 'previous terminated container not found' });
          return;
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(text);
        return;
      }
      const nodeGet = /^\/api\/v1\/nodes\/([^/]+)$/.exec(path);
      if (nodeGet) {
        const node = state.nodes.find((n) => n.metadata.name === decodeURIComponent(nodeGet[1]!));
        if (!node) {
          sendJson(404, { message: 'Node not found' });
          return;
        }
        sendJson(200, node);
        return;
      }
      if (path === '/api/v1/pods') {
        const fieldSelector = parsedUrl.searchParams.get('fieldSelector') ?? '';
        const nodeFilter = /^spec\.nodeName=(.+)$/.exec(fieldSelector)?.[1];
        const items = nodeFilter ? state.pods.filter((p) => p.spec?.nodeName === nodeFilter) : state.pods;
        sendJson(200, { items });
        return;
      }

      sendJson(404, { message: `Unhandled GET ${path}` });
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, url: `http://127.0.0.1:${port}` };
}

function createBadImageRolloutState(): MockClusterState {
  const rev1Template = {
    metadata: {
      labels: { app: 'checkout', 'pod-template-hash': 'abc111' },
    },
    spec: {
      containers: [
        {
          name: 'app',
          image: 'registry.example/checkout:v1.4.2',
          env: [{ name: 'DB_PASSWORD', value: 'super-secret-value-123' }],
        },
      ],
    },
  };
  const rev2Template = {
    metadata: {
      labels: { app: 'checkout', 'pod-template-hash': 'def222' },
    },
    spec: {
      containers: [
        {
          name: 'app',
          image: 'registry.example/checkout:v1.5.0-broken',
          env: [{ name: 'DB_PASSWORD', value: 'rotated-secret-value-456' }],
        },
      ],
    },
  };

  return {
    forbidPatches: false,
    patches: [],
    deployment: {
      metadata: {
        name: 'checkout',
        namespace: 'prod',
        uid: 'dep-uid-1',
        annotations: {
          'deployment.kubernetes.io/revision': '2',
          'kubernetes.io/change-cause': 'Release v1.5.0-broken',
        },
        managedFields: [
          {
            manager: 'argocd-application-controller',
            operation: 'Apply',
            time: '2026-12-30T18:55:00Z',
          },
        ],
      },
      spec: {
        replicas: 2,
        selector: { matchLabels: { app: 'checkout' } },
        template: rev2Template,
      },
      status: {
        replicas: 2,
        readyReplicas: 0,
        availableReplicas: 0,
        unavailableReplicas: 2,
      },
    },
    replicaSets: [
      {
        metadata: {
          name: 'checkout-def222',
          namespace: 'prod',
          uid: 'rs-2',
          creationTimestamp: '2026-12-30T18:55:05Z',
          annotations: { 'deployment.kubernetes.io/revision': '2' },
          ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'dep-uid-1', controller: true }],
        },
        spec: { replicas: 2, template: rev2Template },
        status: { replicas: 2, readyReplicas: 0 },
      },
      {
        metadata: {
          name: 'checkout-abc111',
          namespace: 'prod',
          uid: 'rs-1',
          creationTimestamp: '2026-12-29T10:00:00Z',
          annotations: { 'deployment.kubernetes.io/revision': '1' },
          ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'dep-uid-1', controller: true }],
        },
        spec: { replicas: 0, template: rev1Template },
        status: { replicas: 0, readyReplicas: 0 },
      },
    ],
    pods: [
      {
        metadata: {
          name: 'checkout-def222-x9k1',
          namespace: 'prod',
          labels: { app: 'checkout' },
        },
        spec: {
          nodeName: 'worker-1',
          containers: [{ name: 'app', image: 'registry.example/checkout:v1.5.0-broken' }],
        },
        status: {
          phase: 'Pending',
          containerStatuses: [
            {
              name: 'app',
              image: 'registry.example/checkout:v1.5.0-broken',
              ready: false,
              restartCount: 0,
              state: {
                waiting: {
                  reason: 'ImagePullBackOff',
                  message: 'Back-off pulling image "registry.example/checkout:v1.5.0-broken"',
                },
              },
            },
          ],
        },
      },
    ],
    events: [
      {
        metadata: { name: 'ev-1', creationTimestamp: '2026-12-30T18:55:20Z' },
        type: 'Warning',
        reason: 'Failed',
        message: 'Failed to pull image "registry.example/checkout:v1.5.0-broken": manifest unknown',
        count: 3,
        lastTimestamp: '2026-12-30T18:56:00Z',
        involvedObject: { kind: 'Pod', name: 'checkout-def222-x9k1', namespace: 'prod' },
      },
    ],
    logsByPod: {
      'checkout-def222-x9k1': {
        current: 'starting checkout\nAuthorization: Bearer topsecret-jwt-token\nconnecting with password=my-db-pass',
      },
    },
    nodes: [
      {
        metadata: { name: 'worker-2' },
        spec: { unschedulable: false, taints: [] },
        status: {
          conditions: [
            { type: 'Ready', status: 'False', reason: 'KubeletNotReady', message: 'kubelet stopped posting node status' },
            { type: 'MemoryPressure', status: 'True', reason: 'KubeletHasInsufficientMemory', message: 'memory low' },
          ],
          capacity: { cpu: '4', memory: '16Gi' },
          allocatable: { cpu: '3800m', memory: '15Gi' },
        },
      },
    ],
  };
}

let directory: string;
let store: Store;
let activeServer: http.Server | undefined;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), 'pv-mon-k8s-'));
  store = new Store(directory);
});

afterEach(async () => {
  if (activeServer) {
    await new Promise<void>((resolve) => activeServer!.close(() => resolve()));
    activeServer = undefined;
  }
  store.close();
  rmSync(directory, { recursive: true, force: true });
});

function setupPlatformWithSnapshot(kubeconfigPath: string, snapshot: Snapshot): Platform {
  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snapshot,
  };
  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]));
  const id = store.create({
    type: 'kubernetes',
    name: 'Test Cluster',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kubeconfigPath, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(id, snapshot, []);
  return platform;
}

test('bad image rollout: inspects revision diff without leaking env values, rolls back, verifies health, and produces grounded RCA', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;

  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-1',
        kind: 'workload',
        name: 'checkout',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', 'Pods ready': '0 of 2', Image: 'registry.example/checkout:v1.5.0-broken' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;

  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.restored, true);

  // Verify PATCH restored rev 1 template and stripped pod-template-hash
  assert.equal(state.patches.length, 1);
  const patch = state.patches[0]!;
  assert.equal(patch.url, '/apis/apps/v1/namespaces/prod/deployments/checkout');
  assert.equal(patch.contentType, 'application/strategic-merge-patch+json');
  assert.equal(patch.body.metadata.annotations['platform-visualizer/rolled-back-to-revision'], '1');
  assert.ok(patch.body.metadata.annotations['platform-visualizer/rolled-back-at']);
  assert.equal(patch.body.spec.template.spec.containers[0].image, 'registry.example/checkout:v1.4.2');
  assert.equal('pod-template-hash' in (patch.body.spec.template.metadata.labels ?? {}), false);

  // Verify RCA content and change attribution
  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'image_pull');
  assert.equal(incident.rca.changeCorrelation.changeDetected, true);
  assert.equal(incident.rca.changeCorrelation.suspectedChange?.source, 'kubernetes_revision');
  assert.equal(incident.rca.changeCorrelation.suspectedChange?.actor, 'argocd-application-controller');
  assert.ok(
    incident.rca.changeCorrelation.suspectedChange?.diff?.some((line) =>
      line.includes('registry.example/checkout:v1.4.2 -> registry.example/checkout:v1.5.0-broken'),
    ),
  );
  assert.ok(
    incident.rca.changeCorrelation.suspectedChange?.diff?.some((line) =>
      line.includes('env var "DB_PASSWORD" value modified'),
    ),
  );

  // CRITICAL: verify env var secret values and log tokens are NEVER stored or leaked anywhere in the incident
  const serialized = JSON.stringify(incident);
  assert.ok(!serialized.includes('super-secret-value-123'), 'old env var value must not leak');
  assert.ok(!serialized.includes('rotated-secret-value-456'), 'new env var value must not leak');
  assert.ok(!serialized.includes('topsecret-jwt-token'), 'Bearer token in logs must be redacted');
  assert.ok(!serialized.includes('my-db-pass'), 'password in logs must be redacted');
  assert.ok(serialized.includes('[REDACTED]'), 'redacted marker should appear for sanitized logs');
});

test('transient CrashLoopBackOff without revision change triggers rolling restart and verifies recovery', async () => {
  const state = createBadImageRolloutState();
  // Only revision 1 exists — no rollout diff
  state.deployment.metadata.annotations = { 'deployment.kubernetes.io/revision': '1' };
  state.replicaSets = [state.replicaSets[1]!];
  state.replicaSets[0]!.spec.replicas = 2;
  state.pods = [
    {
      metadata: { name: 'checkout-abc111-crash', namespace: 'prod', labels: { app: 'checkout' } },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'registry.example/checkout:v1.4.2' }] },
      status: {
        phase: 'Running',
        containerStatuses: [
          {
            name: 'app',
            image: 'registry.example/checkout:v1.4.2',
            ready: false,
            restartCount: 6,
            state: { waiting: { reason: 'CrashLoopBackOff', message: 'back-off 5m0s restarting failed container' } },
            lastState: { terminated: { reason: 'Error', exitCode: 1 } },
          },
        ],
      },
    },
  ];
  state.events = [
    {
      metadata: { name: 'ev-crash', creationTimestamp: '2026-12-30T18:57:00Z' },
      type: 'Warning',
      reason: 'BackOff',
      message: 'Back-off restarting failed container app in pod checkout-abc111-crash',
      count: 6,
      lastTimestamp: '2026-12-30T18:58:00Z',
      involvedObject: { kind: 'Pod', name: 'checkout-abc111-crash', namespace: 'prod' },
    },
  ];
  state.logsByPod = {
    'checkout-abc111-crash': {
      previous: 'fatal: unhandled panic in worker pool',
      current: 'starting worker pool',
    },
  };

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-1',
        kind: 'workload',
        name: 'checkout',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment', 'Pods ready': '0 of 2' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;
  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.restored, true);
  assert.equal(incident.plannedRemediations.length, 1);
  assert.equal(incident.plannedRemediations[0]!.action, 'k8s_restart_workload');
  assert.equal(incident.plannedRemediations[0]!.status, 'executed');

  assert.equal(state.patches.length, 1);
  const restartedAt = state.patches[0]!.body.spec?.template?.metadata?.annotations?.['platform-visualizer/restartedAt'];
  assert.ok(typeof restartedAt === 'string' && restartedAt.length > 0);
  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'transient_failure');
  assert.equal(incident.rca.changeCorrelation.changeDetected, false);
});

test('Node NotReady inspects node conditions and cordons node with spec.unschedulable=true', async () => {
  const state = createBadImageRolloutState();
  state.pods = [
    {
      metadata: { name: 'payments-1', namespace: 'prod' },
      spec: { nodeName: 'worker-2', containers: [{ name: 'payments', image: 'payments:1' }] },
      status: { phase: 'Running', containerStatuses: [{ name: 'payments', ready: true, restartCount: 0 }] },
    },
  ];
  state.events = [
    {
      metadata: { name: 'ev-node', creationTimestamp: '2026-12-30T18:59:00Z' },
      type: 'Warning',
      reason: 'NodeNotReady',
      message: 'Node worker-2 status is now: NodeNotReady',
      count: 1,
      lastTimestamp: '2026-12-30T18:59:00Z',
      involvedObject: { kind: 'Node', name: 'worker-2' },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [
      {
        id: 'node:worker-2',
        kind: 'server',
        name: 'worker-2',
        status: 'down',
        attributes: { Kubelet: 'v1.31.0' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;
  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.plannedRemediations.length, 1);
  assert.equal(incident.plannedRemediations[0]!.action, 'k8s_cordon_node');
  assert.equal(incident.plannedRemediations[0]!.status, 'executed');

  assert.equal(state.patches.length, 1);
  assert.equal(state.patches[0]!.url, '/api/v1/nodes/worker-2');
  assert.deepEqual(state.patches[0]!.body, { spec: { unschedulable: true } });

  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'node_failure');
  assert.ok(incident.rca.evidence.some((e) => e.includes('MemoryPressure=True')));
});

test('RBAC 403 Forbidden on PATCH reports actionable RBAC error without crashing diagnostics or RCA', async () => {
  const state = createBadImageRolloutState();
  state.forbidPatches = true;
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;

  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  // Direct client check
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);
  await assert.rejects(
    () => client.rollbackDeployment('prod', 'checkout', 1),
    /Kubernetes RBAC denied "patch" on "deployments" in API group "apps" \(HTTP 403\)/,
  );

  // Full agent run check: diagnostics and RCA still succeed even when PATCH returns 403
  const snapshot: Snapshot = {
    entities: [
      {
        id: 'workload:dep-uid-1',
        kind: 'workload',
        name: 'checkout',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;
  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  assert.equal(incident.status, 'failed');
  assert.equal(incident.restored, false);
  assert.match(incident.lastError ?? '', /Kubernetes RBAC denied "patch" on "deployments" in API group "apps"/);
  assert.equal(incident.plannedRemediations[0]!.status, 'failed');
  assert.ok(incident.rca, 'RCA should still be generated even when remediation fails with RBAC 403');
  assert.equal(incident.rca.rootCauseCategory, 'image_pull');
});
