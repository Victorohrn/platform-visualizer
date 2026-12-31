import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import { computeConnectorConfigHash } from '../src/server/monitoring/agent.ts';
import {
  KubernetesClientError,
  KubernetesConflictError,
  KubernetesTruncationError,
  buildRestoredPodTemplate,
  computeNormalizedTemplateHash,
  computeSubmittedPayloadHash,
  connectionFromConnectorConfig,
  createKubernetesClient,
  diffPodTemplates,
  parseWorkloadKind,
  truncateLogs,
} from '../src/server/monitoring/kubernetes.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import { BUILTIN_PLAYBOOKS, DEFAULT_MONITORING_CONFIG } from '../src/shared/monitoring.ts';

interface JsonPatchOp {
  op: 'test' | 'add' | 'replace' | 'remove';
  path: string;
  value?: unknown;
}

interface MockPatch {
  method: string;
  url: string;
  query: Record<string, string>;
  contentType?: string;
  userAgent?: string;
  body: unknown;
}

interface MockClusterState {
  authStatus?: 401 | 403;
  forbidPatches: boolean;
  dropNextPatch?: boolean;
  hpaStatus?: number;
  hpaV1Status?: number;
  hpasV1?: Record<string, any>[];
  controllerRevisionsStatus?: number;
  alwaysContinuePaths?: Set<string>;
  delayMsByPath?: Record<string, number>;
  onGet?: (path: string) => void | Promise<void>;
  getStatusOverride?: (path: string) => number | undefined;
  onPatch?: (path: string) => void | Promise<void>;
  nodePatchConflictCount?: number;
  kubeSystemUid?: string;
  kubeSystemStatus?: number;
  deployment: Record<string, any>;
  statefulSets: Record<string, any>[];
  daemonSets?: Record<string, any>[];
  replicaSets: Record<string, any>[];
  controllerRevisions: Record<string, any>[];
  hpas: Record<string, any>[];
  pods: Record<string, any>[];
  events: Record<string, any>[];
  logsByPod: Record<string, { current?: string; previous?: string }>;
  nodes: Record<string, any>[];
  patches: MockPatch[];
  rolloutMode: 'immediate_healthy' | 'delayed_healthy' | 'stuck';
  delayedPollsRemaining: number;
}

function unescapePointer(token: string): string {
  return token.replace(/~1/g, '/').replace(/~0/g, '~');
}

function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Real RFC 6902 JSON Patch applier supporting test, add, replace, remove. */
function applyJsonPatch(target: Record<string, any>, ops: JsonPatchOp[]): { ok: true; value: Record<string, any> } | { ok: false; message: string } {
  const doc = structuredClone(target);
  for (const op of ops) {
    const segments = op.path.split('/').slice(1).map(unescapePointer);
    if (segments.length === 0) {
      return { ok: false, message: 'Root path not supported in test mock' };
    }
    let parent: any = doc;
    for (let i = 0; i < segments.length - 1; i++) {
      const key = segments[i]!;
      if (parent == null || typeof parent !== 'object' || !(key in parent)) {
        return { ok: false, message: `Parent path missing for ${op.path} at "${key}"` };
      }
      parent = parent[key];
    }
    const leaf = segments[segments.length - 1]!;

    switch (op.op) {
      case 'test': {
        if (!deepEqual(parent[leaf], op.value)) {
          return {
            ok: false,
            message: `JSON Patch test failed at ${op.path}: expected ${JSON.stringify(op.value)}, got ${JSON.stringify(parent[leaf])}`,
          };
        }
        break;
      }
      case 'add': {
        parent[leaf] = structuredClone(op.value);
        break;
      }
      case 'replace': {
        if (!(leaf in parent)) {
          return { ok: false, message: `JSON Patch replace path missing: ${op.path}` };
        }
        parent[leaf] = structuredClone(op.value);
        break;
      }
      case 'remove': {
        if (!(leaf in parent)) {
          return { ok: false, message: `JSON Patch remove path missing: ${op.path}` };
        }
        delete parent[leaf];
        break;
      }
    }
  }
  return { ok: true, value: doc };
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

function simulateHealthyDeploymentRollout(state: MockClusterState): void {
  const dep = state.deployment;
  const desired = dep.spec.replicas ?? 2;
  const gen = dep.metadata.generation ?? 1;
  const nextRev = Number(dep.metadata.annotations?.['deployment.kubernetes.io/revision'] ?? '2') + 1;
  const restoredContainers = dep.spec.template.spec.containers ?? [];
  const rsUid = `rs-rolled-${nextRev}`;
  const rsName = `${dep.metadata.name}-rev${nextRev}`;

  dep.metadata.annotations = {
    ...(dep.metadata.annotations ?? {}),
    'deployment.kubernetes.io/revision': String(nextRev),
  };
  dep.status = {
    observedGeneration: gen,
    replicas: desired,
    updatedReplicas: desired,
    readyReplicas: desired,
    availableReplicas: desired,
    unavailableReplicas: 0,
    conditions: [
      {
        type: 'Progressing',
        status: 'True',
        reason: 'NewReplicaSetAvailable',
        lastUpdateTime: '2026-12-30T19:00:00Z',
      },
    ],
  };

  state.replicaSets.unshift({
    metadata: {
      name: rsName,
      namespace: dep.metadata.namespace,
      uid: rsUid,
      creationTimestamp: '2026-12-30T19:00:00Z',
      annotations: { 'deployment.kubernetes.io/revision': String(nextRev) },
      ownerReferences: [{ kind: 'Deployment', name: dep.metadata.name, uid: dep.metadata.uid, controller: true }],
    },
    spec: { replicas: desired, template: structuredClone(dep.spec.template) },
    status: { replicas: desired, readyReplicas: desired },
  });

  state.pods = Array.from({ length: desired }, (_, idx) => ({
    metadata: {
      name: `${rsName}-pod-${idx + 1}`,
      namespace: dep.metadata.namespace,
      uid: `pod-healthy-${idx + 1}`,
      labels: { app: dep.metadata.name },
      ownerReferences: [{ kind: 'ReplicaSet', name: rsName, uid: rsUid, controller: true }],
    },
    spec: {
      nodeName: 'worker-1',
      containers: structuredClone(restoredContainers),
    },
    status: {
      phase: 'Running',
      containerStatuses: restoredContainers.map((c: { name: string; image: string }) => ({
        name: c.name,
        image: c.image,
        ready: true,
        restartCount: 0,
        state: { running: { startedAt: '2026-12-30T19:00:00Z' } },
      })),
    },
  }));
}

async function startMockK8sServer(state: MockClusterState): Promise<{ server: http.Server; url: string }> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', async () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
      const path = parsedUrl.pathname;
      const method = req.method ?? 'GET';
      const query = Object.fromEntries(parsedUrl.searchParams.entries());

      const sendJson = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      const delayMs = state.delayMsByPath?.[path];
      if (delayMs && delayMs > 0) {
        const timer = setTimeout(() => {
          if (!res.destroyed && !res.writableEnded) {
            sendJson(200, state.deployment);
          }
        }, delayMs);
        timer.unref();
        res.on('close', () => clearTimeout(timer));
        return;
      }

      if (state.authStatus) {
        sendJson(state.authStatus, {
          kind: 'Status',
          status: 'Failure',
          message: state.authStatus === 401 ? 'Unauthorized: token expired' : 'Forbidden by RBAC policy',
          code: state.authStatus,
        });
        return;
      }

      if (method === 'PATCH') {
        const body = rawBody ? JSON.parse(rawBody) : {};
        state.patches.push({
          method,
          url: path,
          query,
          contentType: req.headers['content-type'],
          userAgent: req.headers['user-agent'],
          body,
        });

        if (state.onPatch) {
          await state.onPatch(path);
          if (res.destroyed || res.writableEnded) return;
        }

        if (state.dropNextPatch) {
          state.dropNextPatch = false;
          // Apply the patch on the server side to simulate an ambiguous drop after server acceptance, then destroy socket!
          const depBase = `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/deployments/${state.deployment.metadata.name}`;
          if (path === depBase && Array.isArray(body)) {
            const applied = applyJsonPatch(state.deployment, body as JsonPatchOp[]);
            if (applied.ok) {
              state.deployment = applied.value;
            }
          }
          res.destroy();
          return;
        }

        if (state.forbidPatches) {
          sendJson(403, { kind: 'Status', status: 'Failure', message: 'Forbidden by RBAC policy', code: 403 });
          return;
        }

        const depBase = `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/deployments/${state.deployment.metadata.name}`;
        if (path === depBase) {
          if (req.headers['content-type'] !== 'application/json-patch+json' || !Array.isArray(body)) {
            sendJson(415, { message: 'Expected application/json-patch+json array' });
            return;
          }
          const applied = applyJsonPatch(state.deployment, body as JsonPatchOp[]);
          if (!applied.ok) {
            sendJson(422, { kind: 'Status', status: 'Failure', message: applied.message, code: 422 });
            return;
          }
          const patched = applied.value;
          patched.metadata.generation = (patched.metadata.generation ?? 1) + 1;
          patched.metadata.resourceVersion = String(Number(patched.metadata.resourceVersion ?? '100') + 1);
          if (query.dryRun !== 'All') {
            state.deployment = patched;
            if (state.rolloutMode === 'immediate_healthy') {
              simulateHealthyDeploymentRollout(state);
            }
          }
          sendJson(200, patched);
          return;
        }

        if (path === `${depBase}/scale`) {
          const ops = Array.isArray(body) ? (body as JsonPatchOp[]) : [];
          const applied = applyJsonPatch(state.deployment, ops);
          if (!applied.ok) {
            sendJson(422, { message: applied.message });
            return;
          }
          applied.value.metadata.generation = (applied.value.metadata.generation ?? 1) + 1;
          applied.value.metadata.resourceVersion = String(Number(applied.value.metadata.resourceVersion ?? '100') + 1);
          state.deployment = applied.value;
          sendJson(200, state.deployment);
          return;
        }

        const stsMatch = /^\/apis\/apps\/v1\/namespaces\/([^/]+)\/statefulsets\/([^/]+)$/.exec(path);
        if (stsMatch) {
          const ns = decodeURIComponent(stsMatch[1]!);
          const name = decodeURIComponent(stsMatch[2]!);
          const idx = state.statefulSets.findIndex(
            (s) => s.metadata.namespace === ns && s.metadata.name === name,
          );
          if (idx < 0) {
            sendJson(404, { message: 'StatefulSet not found' });
            return;
          }
          const applied = applyJsonPatch(state.statefulSets[idx]!, body as JsonPatchOp[]);
          if (!applied.ok) {
            sendJson(422, { message: applied.message });
            return;
          }
          applied.value.metadata.generation = (applied.value.metadata.generation ?? 1) + 1;
          state.statefulSets[idx] = applied.value;
          sendJson(200, applied.value);
          return;
        }

        const nodeMatch = /^\/api\/v1\/nodes\/([^/]+)$/.exec(path);
        if (nodeMatch) {
          const idx = state.nodes.findIndex((n) => n.metadata.name === decodeURIComponent(nodeMatch[1]!));
          if (idx < 0) {
            sendJson(404, { message: 'Node not found' });
            return;
          }
          if (state.nodePatchConflictCount && state.nodePatchConflictCount > 0) {
            state.nodePatchConflictCount -= 1;
            state.nodes[idx]!.metadata.resourceVersion = String(
              Number(state.nodes[idx]!.metadata.resourceVersion ?? '10') + 1,
            );
            sendJson(409, {
              kind: 'Status',
              status: 'Failure',
              message: 'Operation cannot be fulfilled on nodes: the object has been modified',
              code: 409,
            });
            return;
          }
          const applied = applyJsonPatch(state.nodes[idx]!, body as JsonPatchOp[]);
          if (!applied.ok) {
            sendJson(422, { message: applied.message });
            return;
          }
          applied.value.metadata.resourceVersion = String(Number(applied.value.metadata.resourceVersion ?? '10') + 1);
          state.nodes[idx] = applied.value;
          sendJson(200, applied.value);
          return;
        }

        sendJson(404, { message: `Unhandled PATCH ${path}` });
        return;
      }

      // GET handlers
      if (state.onGet) {
        await state.onGet(path);
        if (res.destroyed || res.writableEnded) return;
      }
      const overrideStatus = state.getStatusOverride?.(path);
      if (overrideStatus !== undefined) {
        sendJson(overrideStatus, {
          kind: 'Status',
          status: 'Failure',
          message: `Injected HTTP ${overrideStatus} on ${path}`,
          code: overrideStatus,
        });
        return;
      }
      if (
        path ===
        `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/deployments/${state.deployment.metadata.name}`
      ) {
        if (state.rolloutMode === 'delayed_healthy' && state.patches.length > 0) {
          if (state.delayedPollsRemaining > 0) {
            state.delayedPollsRemaining -= 1;
          } else {
            simulateHealthyDeploymentRollout(state);
            state.rolloutMode = 'immediate_healthy';
          }
        }
        sendJson(200, state.deployment);
        return;
      }

      const stsGet = /^\/apis\/apps\/v1\/namespaces\/([^/]+)\/statefulsets\/([^/]+)$/.exec(path);
      if (stsGet) {
        const ns = decodeURIComponent(stsGet[1]!);
        const name = decodeURIComponent(stsGet[2]!);
        const found = state.statefulSets.find((s) => s.metadata.namespace === ns && s.metadata.name === name);
        if (!found) {
          sendJson(404, { message: 'StatefulSet not found' });
          return;
        }
        sendJson(200, found);
        return;
      }

      const dsGet = /^\/apis\/apps\/v1\/namespaces\/([^/]+)\/daemonsets\/([^/]+)$/.exec(path);
      if (dsGet) {
        const ns = decodeURIComponent(dsGet[1]!);
        const name = decodeURIComponent(dsGet[2]!);
        const found = (state.daemonSets ?? []).find((d) => d.metadata.namespace === ns && d.metadata.name === name);
        if (!found) {
          sendJson(404, { message: 'DaemonSet not found' });
          return;
        }
        sendJson(200, found);
        return;
      }

      const sendList = (items: unknown[]) => {
        if (state.alwaysContinuePaths?.has(path)) {
          sendJson(200, { items, metadata: { continue: 'more-pages-token' } });
        } else {
          sendJson(200, { items });
        }
      };

      if (path === `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/replicasets`) {
        sendList(state.replicaSets);
        return;
      }
      if (path === `/apis/apps/v1/namespaces/${state.deployment.metadata.namespace}/controllerrevisions`) {
        if (state.controllerRevisionsStatus && state.controllerRevisionsStatus !== 200) {
          sendJson(state.controllerRevisionsStatus, {
            kind: 'Status',
            status: 'Failure',
            message: `controllerrevisions error ${state.controllerRevisionsStatus}`,
            code: state.controllerRevisionsStatus,
          });
          return;
        }
        sendList(state.controllerRevisions);
        return;
      }
      if (path === '/api/v1/namespaces/kube-system') {
        if (state.kubeSystemStatus && state.kubeSystemStatus !== 200) {
          sendJson(state.kubeSystemStatus, {
            kind: 'Status',
            status: 'Failure',
            message: `kube-system access error (${state.kubeSystemStatus})`,
            code: state.kubeSystemStatus,
          });
        } else if (state.kubeSystemUid) {
          sendJson(200, { metadata: { name: 'kube-system', uid: state.kubeSystemUid } });
        } else {
          sendJson(404, { message: 'kube-system not mocked' });
        }
        return;
      }
      if (path === `/apis/autoscaling/v2/namespaces/${state.deployment.metadata.namespace}/horizontalpodautoscalers`) {
        if (state.hpaStatus && state.hpaStatus !== 200) {
          sendJson(state.hpaStatus, { kind: 'Status', status: 'Failure', message: `HPA error ${state.hpaStatus}`, code: state.hpaStatus });
          return;
        }
        sendList(state.hpas);
        return;
      }
      if (path === `/apis/autoscaling/v1/namespaces/${state.deployment.metadata.namespace}/horizontalpodautoscalers`) {
        if (state.hpaV1Status && state.hpaV1Status !== 200) {
          sendJson(state.hpaV1Status, { kind: 'Status', status: 'Failure', message: `HPA v1 error ${state.hpaV1Status}`, code: state.hpaV1Status });
          return;
        }
        if (state.hpasV1 !== undefined) {
          sendList(state.hpasV1);
        } else {
          sendJson(404, { kind: 'Status', status: 'Failure', message: 'autoscaling/v1 not mocked', code: 404 });
        }
        return;
      }
      if (path === `/api/v1/namespaces/${state.deployment.metadata.namespace}/pods`) {
        sendList(state.pods);
        return;
      }
      if (path === `/api/v1/namespaces/${state.deployment.metadata.namespace}/events` || path === '/api/v1/events') {
        const fieldSelector = parsedUrl.searchParams.get('fieldSelector') ?? '';
        const nameFilter = /^involvedObject\.name=(.+)$/.exec(fieldSelector)?.[1];
        const items = nameFilter
          ? state.events.filter((e) => e.involvedObject?.name === nameFilter)
          : state.events;
        sendList(items);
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
        const textVal = wantPrev ? entry.previous : entry.current;
        if (textVal === undefined) {
          sendJson(400, { message: 'previous terminated container not found' });
          return;
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(textVal);
        return;
      }
      if (path === '/api/v1/nodes') {
        sendList(state.nodes);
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
      annotations: { 'checksum/config': 'sha-v1' },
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
      annotations: { 'checksum/config': 'sha-v2', 'extra/bad-annotation': 'should-be-removed' },
    },
    spec: {
      containers: [
        {
          name: 'app',
          image: 'registry.example/checkout:v1.5.0-broken',
          env: [
            { name: 'DB_PASSWORD', value: 'rotated-secret-value-456' },
            { name: 'BROKEN_FLAG', value: 'true' },
          ],
        },
        {
          name: 'bad-sidecar',
          image: 'registry.example/sidecar:broken',
        },
      ],
    },
  };

  return {
    forbidPatches: false,
    kubeSystemUid: 'cluster-uid-default',
    rolloutMode: 'immediate_healthy',
    delayedPollsRemaining: 0,
    patches: [],
    statefulSets: [],
    controllerRevisions: [],
    hpas: [],
    deployment: {
      metadata: {
        name: 'checkout',
        namespace: 'prod',
        uid: 'dep-uid-1',
        resourceVersion: '200',
        generation: 2,
        annotations: {
          'deployment.kubernetes.io/revision': '2',
          'kubernetes.io/change-cause': 'Release v1.5.0-broken',
        },
        managedFields: [
          {
            manager: 'kube-controller-manager',
            operation: 'Update',
            subresource: 'status',
            time: '2026-12-30T18:56:00Z',
          },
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
        observedGeneration: 2,
        replicas: 2,
        updatedReplicas: 2,
        readyReplicas: 0,
        availableReplicas: 0,
        unavailableReplicas: 2,
        conditions: [
          {
            type: 'Progressing',
            status: 'True',
            lastUpdateTime: '2026-12-30T18:55:05Z',
          },
        ],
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
          uid: 'pod-bad-1',
          labels: { app: 'checkout' },
          ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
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
        involvedObject: { kind: 'Pod', name: 'checkout-def222-x9k1', uid: 'pod-bad-1', namespace: 'prod' },
      },
    ],
    logsByPod: {
      'checkout-def222-x9k1': {
        current: 'starting checkout\nAuthorization: Bearer topsecret-jwt-token\nconnecting with password=my-db-pass',
      },
    },
    nodes: [
      {
        metadata: { name: 'worker-1', uid: 'node-uid-1', resourceVersion: '10' },
        spec: { unschedulable: false, taints: [] },
        status: { conditions: [{ type: 'Ready', status: 'True' }] },
      },
      {
        metadata: { name: 'worker-2', uid: 'node-uid-2', resourceVersion: '20' },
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
      {
        metadata: { name: 'worker-3', uid: 'node-uid-3', resourceVersion: '30' },
        spec: { unschedulable: false, taints: [] },
        status: { conditions: [{ type: 'Ready', status: 'True' }] },
      },
      {
        metadata: { name: 'worker-4', uid: 'node-uid-4', resourceVersion: '40' },
        spec: { unschedulable: false, taints: [] },
        status: { conditions: [{ type: 'Ready', status: 'True' }] },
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

function setupPlatformWithSnapshot(
  kubeconfigPath: string,
  snapshot: Snapshot,
  options: {
    now?: () => Date;
    remediationEnabled?: boolean;
    collectPodLogs?: boolean;
    autonomousPlaybook?: boolean;
    verifyOptions?: { timeoutMs: number; pollIntervalMs: number };
  } = {},
): Platform {
  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snapshot,
  };
  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
    monitoring: {
      now: options.now ?? (() => new Date('2026-12-30T19:00:00Z')),
      verifyOptions: options.verifyOptions ?? { timeoutMs: 200, pollIntervalMs: 10 },
    },
  });
  const id = store.create({
    type: 'kubernetes',
    name: 'Test Cluster',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kubeconfigPath, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(id, snapshot, []);
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: options.remediationEnabled ?? true,
    collectPodLogs: options.collectPodLogs ?? false,
  });
  if (options.autonomousPlaybook !== false) {
    for (const bp of BUILTIN_PLAYBOOKS) {
      store.savePlaybook({ ...bp, mode: 'autonomous' });
    }
  }
  return platform;
}

test('bad image + added sidecar rollback uses JSON Patch with preconditions, removes sidecar/env completely, and never leaks secrets', async () => {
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

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { collectPodLogs: true });
  const entityId = platform.topology().entities[0]!.id;

  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });

  assert.equal(incident.status, 'resolved');
  assert.equal(incident.restored, true);
  assert.ok(incident.recoveredAt, 'recoveredAt must be set when restored');

  // Verify JSON Patch with test preconditions, fieldManager, User-Agent, and complete sidecar/env removal
  assert.equal(state.patches.length, 1);
  const patch = state.patches[0]!;
  assert.equal(patch.url, '/apis/apps/v1/namespaces/prod/deployments/checkout');
  assert.equal(patch.contentType, 'application/json-patch+json');
  assert.equal(patch.query.fieldManager, 'platform-visualizer');
  assert.equal(patch.userAgent, 'platform-visualizer/monitoring');

  const ops = patch.body as JsonPatchOp[];
  assert.ok(ops.some((o) => o.op === 'test' && o.path === '/metadata/uid' && o.value === 'dep-uid-1'));
  assert.ok(ops.some((o) => o.op === 'test' && o.path === '/metadata/resourceVersion' && o.value === '200'));
  assert.ok(ops.some((o) => o.op === 'replace' && o.path === '/spec/template'));

  // Applied Deployment MUST have removed bad-sidecar, BROKEN_FLAG, extra/bad-annotation, and pod-template-hash!
  const containers = state.deployment.spec.template.spec.containers as { name: string; image: string; env?: { name: string }[] }[];
  assert.equal(containers.length, 1);
  assert.equal(containers[0]!.name, 'app');
  assert.equal(containers[0]!.image, 'registry.example/checkout:v1.4.2');
  assert.ok(!containers[0]!.env?.some((e) => e.name === 'BROKEN_FLAG'), 'added broken env var must be removed');
  assert.equal('pod-template-hash' in (state.deployment.spec.template.metadata.labels ?? {}), false);
  assert.equal('extra/bad-annotation' in (state.deployment.spec.template.metadata.annotations ?? {}), false);

  // Audit annotations + anti-oscillation bad template hash recorded on Deployment
  const ann = state.deployment.metadata.annotations as Record<string, string>;
  assert.equal(ann['platform-visualizer/rolled-back-from-revision'], '2');
  assert.equal(ann['platform-visualizer/rolled-back-to-revision'], '1');
  assert.ok(ann['platform-visualizer/rolled-back-bad-template-hash']?.length === 64);
  assert.ok(ann['platform-visualizer/operation-id']);
  assert.equal(ann['platform-visualizer/incident-id'], incident.id);
  assert.ok(ann['platform-visualizer/approved-by']);

  // Verify fieldManager ignored kube-controller-manager status subresource
  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'image_pull');
  assert.equal(incident.rca.changeCorrelation.changeDetected, true);
  assert.equal(incident.rca.changeCorrelation.suspectedChange?.actor, 'fieldManager:argocd-application-controller');

  // Secrets must NEVER leak
  const serialized = JSON.stringify(incident);
  assert.ok(!serialized.includes('super-secret-value-123'));
  assert.ok(!serialized.includes('rotated-secret-value-456'));
  assert.ok(!serialized.includes('topsecret-jwt-token'));
  assert.ok(!serialized.includes('my-db-pass'));
  assert.ok(serialized.includes('[REDACTED]'));
});

test('strict controller UID ownership rejects ReplicaSet with conflicting UID even when name matches', async () => {
  const state = createBadImageRolloutState();
  // Inject a rogue higher-revision RS claiming Deployment name "checkout" but DIFFERENT controller UID
  state.replicaSets.unshift({
    metadata: {
      name: 'checkout-rogue999',
      namespace: 'prod',
      uid: 'rs-rogue',
      creationTimestamp: '2026-12-30T18:59:00Z',
      annotations: { 'deployment.kubernetes.io/revision': '99' },
      ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'different-dep-uid', controller: true }],
    },
    spec: {
      replicas: 2,
      template: { spec: { containers: [{ name: 'app', image: 'evil:latest' }] } },
    },
    status: { replicas: 2, readyReplicas: 0 },
  });

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'checkout', 'Deployment');
  assert.ok(!inspected.replicaSets.some((rs) => rs.name === 'checkout-rogue999'));
  assert.equal(inspected.currentRevision, 2);
  assert.equal(inspected.previousRevision, 1);
});

test('revisions differing only by config checksum annotation are detected as distinct revisions (does not skip rev 2 to rev 1)', async () => {
  const state = createBadImageRolloutState();
  const baseTemplate = (checksum: string) => ({
    metadata: {
      labels: { app: 'checkout', 'pod-template-hash': checksum },
      annotations: { 'checksum/config': checksum },
    },
    spec: {
      containers: [{ name: 'app', image: 'registry.example/checkout:v1.4.2' }],
    },
  });

  state.deployment.metadata.annotations = { 'deployment.kubernetes.io/revision': '3' };
  state.deployment.spec.template = baseTemplate('cfg-v3-broken');
  state.replicaSets = [
    {
      metadata: {
        name: 'checkout-rs3',
        namespace: 'prod',
        uid: 'rs-3',
        creationTimestamp: '2026-12-30T18:55:00Z',
        annotations: { 'deployment.kubernetes.io/revision': '3' },
        ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'dep-uid-1', controller: true }],
      },
      spec: { replicas: 2, template: baseTemplate('cfg-v3-broken') },
      status: { replicas: 2, readyReplicas: 0 },
    },
    {
      metadata: {
        name: 'checkout-rs2',
        namespace: 'prod',
        uid: 'rs-2',
        creationTimestamp: '2026-12-30T18:00:00Z',
        annotations: { 'deployment.kubernetes.io/revision': '2' },
        ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'dep-uid-1', controller: true }],
      },
      spec: { replicas: 0, template: baseTemplate('cfg-v2-good') },
      status: { replicas: 0, readyReplicas: 0 },
    },
    {
      metadata: {
        name: 'checkout-rs1',
        namespace: 'prod',
        uid: 'rs-1',
        creationTimestamp: '2026-12-29T10:00:00Z',
        annotations: { 'deployment.kubernetes.io/revision': '1' },
        ownerReferences: [{ kind: 'Deployment', name: 'checkout', uid: 'dep-uid-1', controller: true }],
      },
      spec: { replicas: 0, template: baseTemplate('cfg-v1-old') },
      status: { replicas: 0, readyReplicas: 0 },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'checkout', 'Deployment');
  assert.equal(inspected.currentRevision, 3);
  assert.equal(inspected.previousRevision, 2, 'must select rev 2, not skip to rev 1');
  assert.ok(inspected.revisionDiff?.changes.some((c) => c.includes('checksum/config')));
});

test('anti-oscillation refuses to roll back to a previously rolled-back bad template hash', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // First rollback rev 2 -> rev 1 (records rev 2's template hash in rolled-back-bad-template-hash)
  const first = await client.rollbackDeployment('prod', 'checkout', {
    operationId: 'op-1',
    incidentId: 'inc-1',
    actor: 'alice',
  });
  assert.equal(first.rolledBackTo, 1);

  // Now rev 3 (current) has rev 1's template, and rev 2's hash is blacklisted -> rolling back to rev 2 MUST fail!
  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        targetRevision: 2,
        operationId: 'op-2',
        incidentId: 'inc-2',
        actor: 'alice',
      }),
    /anti-oscillation/i,
  );
  // Auto-selection also finds NO safe revision (rev 1 matches current template, rev 2 is blacklisted)
  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        operationId: 'op-3',
        incidentId: 'inc-3',
        actor: 'alice',
      }),
    /No safe previous ReplicaSet/,
  );
});

test('stale rollout age (90-day-old Deployment revision) does NOT trigger rollback', async () => {
  const state = createBadImageRolloutState();
  // Rollout happened 90 days ago
  state.deployment.status.conditions = [
    { type: 'Progressing', status: 'True', lastUpdateTime: '2026-09-30T10:00:00Z' },
  ];
  state.replicaSets[0]!.metadata.creationTimestamp = '2026-09-30T10:00:00Z';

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
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };
  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, {
    now: () => new Date('2026-12-30T19:00:00Z'),
  });
  const entityId = platform.topology().entities[0]!.id;

  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.ok(!incident.plannedRemediations.some((r) => r.action === 'k8s_rollback_deployment'));
  assert.equal(incident.plannedRemediations[0]?.action, 'k8s_restart_workload');
});

test('verifyWorkloadHealth polls until observedGeneration and updatedReplicas complete, and stuck rollout yields remediated_unverified', async () => {
  const state = createBadImageRolloutState();
  state.rolloutMode = 'delayed_healthy';
  state.delayedPollsRemaining = 2;

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const rolled = await client.rollbackDeployment('prod', 'checkout', {
    operationId: 'op-delay',
    incidentId: 'inc-delay',
    actor: 'alice',
  });
  const verified = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    expectedGeneration: rolled.patchedGeneration,
    timeoutMs: 1000,
    pollIntervalMs: 10,
  });
  assert.equal(verified.healthy, true);
  assert.equal(verified.timedOut, false);
  assert.equal(verified.observedGeneration, rolled.patchedGeneration);
  assert.equal(verified.updatedReplicas, 2);

  // Now test stuck rollout -> agent MUST mark incident remediated_unverified (NOT resolved!)
  const stuckState = createBadImageRolloutState();
  stuckState.rolloutMode = 'stuck';
  const stuckMock = await startMockK8sServer(stuckState);
  try {
    const stuckKube = join(directory, 'kube-stuck.yaml');
    writeFileSync(stuckKube, makeKubeconfig(stuckMock.url));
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
    const platform = setupPlatformWithSnapshot(stuckKube, snapshot, {
      verifyOptions: { timeoutMs: 40, pollIntervalMs: 10 },
    });
    const entityId = platform.topology().entities[0]!.id;
    const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
    assert.equal(incident.status, 'remediated_unverified');
    assert.equal(incident.restored, false);
    assert.ok(incident.rca);
    assert.equal(incident.rca.impact.durationSeconds, undefined);
  } finally {
    await new Promise<void>((resolve) => stuckMock.server.close(() => resolve()));
  }
});

test('healthy running container with historical lastState.terminated is NOT flagged, and events do not prefix-collide', async () => {
  const state = createBadImageRolloutState();
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 1,
    updatedReplicas: 1,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 0,
  };
  state.deployment.spec.replicas = 1;
  state.pods = [
    {
      metadata: {
        name: 'checkout-def222-ok',
        namespace: 'prod',
        uid: 'pod-ok-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
      },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'checkout:v1' }] },
      status: {
        phase: 'Running',
        containerStatuses: [
          {
            name: 'app',
            image: 'checkout:v1',
            ready: true,
            restartCount: 1,
            state: { running: { startedAt: '2026-12-30T18:59:00Z' } },
            lastState: { terminated: { reason: 'OOMKilled', exitCode: 137 } },
          },
        ],
      },
    },
  ];
  state.events = [
    {
      metadata: { name: 'ev-other', creationTimestamp: '2026-12-30T18:58:00Z' },
      type: 'Warning',
      reason: 'Unhealthy',
      message: 'Should NOT match checkout',
      involvedObject: { kind: 'Pod', name: 'checkout-gateway-xyz', uid: 'other-uid', namespace: 'prod' },
    },
    {
      metadata: { name: 'ev-exact', creationTimestamp: '2026-12-30T18:59:00Z' },
      type: 'Normal',
      reason: 'Started',
      message: 'Started container app',
      involvedObject: { kind: 'Pod', name: 'checkout-def222-ok', uid: 'pod-ok-1', namespace: 'prod' },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'checkout', 'Deployment');
  assert.deepEqual(inspected.failingReasons, []);

  const events = await client.collectEvents('prod', {
    involvedObjectName: 'checkout',
    exactNames: ['checkout', 'checkout-def222', 'checkout-def222-ok'],
    involvedUids: ['dep-uid-1', 'rs-2', 'pod-ok-1'],
  });
  assert.equal(events.length, 1);
  assert.equal(events[0]!.involvedName, 'checkout-def222-ok');
});

test('StatefulSet with OnDelete refuses rolling restart and inspects ControllerRevisions', async () => {
  const state = createBadImageRolloutState();
  state.statefulSets = [
    {
      metadata: { name: 'db', namespace: 'prod', uid: 'sts-uid-1', resourceVersion: '50', generation: 2 },
      spec: {
        replicas: 1,
        updateStrategy: { type: 'OnDelete' },
        selector: { matchLabels: { app: 'db' } },
        template: { spec: { containers: [{ name: 'pg', image: 'postgres:16.2' }] } },
      },
      status: { observedGeneration: 2, replicas: 1, updatedReplicas: 1, readyReplicas: 0 },
    },
  ];
  state.controllerRevisions = [
    {
      metadata: {
        name: 'db-rev2',
        namespace: 'prod',
        uid: 'cr-2',
        creationTimestamp: '2026-12-30T18:55:00Z',
        ownerReferences: [{ kind: 'StatefulSet', name: 'db', uid: 'sts-uid-1', controller: true }],
      },
      revision: 2,
      data: { spec: { template: { spec: { containers: [{ name: 'pg', image: 'postgres:16.2' }] } } } },
    },
    {
      metadata: {
        name: 'db-rev1',
        namespace: 'prod',
        uid: 'cr-1',
        creationTimestamp: '2026-12-29T10:00:00Z',
        ownerReferences: [{ kind: 'StatefulSet', name: 'db', uid: 'sts-uid-1', controller: true }],
      },
      revision: 1,
      data: { spec: { template: { spec: { containers: [{ name: 'pg', image: 'postgres:16.1' }] } } } },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'db', 'StatefulSet');
  assert.equal(inspected.updateStrategyType, 'OnDelete');
  assert.equal(inspected.controllerRevisions?.length, 2);
  assert.equal(inspected.currentRevision, 2);
  assert.equal(inspected.previousRevision, 1);

  await assert.rejects(
    () =>
      client.restartWorkload('prod', 'db', 'StatefulSet', {
        operationId: 'op-sts',
        incidentId: 'inc-sts',
        actor: 'alice',
      }),
    /OnDelete/,
  );
  assert.equal(state.patches.length, 0);
});

test('scaleWorkload refuses scaling down and refuses HPA-managed workloads', async () => {
  const state = createBadImageRolloutState();
  state.deployment.spec.replicas = 2;
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  await assert.rejects(() => client.scaleWorkload('prod', 'checkout', 'Deployment', 1), /scaling down/i);
  await assert.rejects(() => client.scaleWorkload('prod', 'checkout', 'Deployment', 2), /scaling down/i);

  state.hpas = [
    {
      metadata: { name: 'checkout-hpa', namespace: 'prod' },
      spec: { scaleTargetRef: { kind: 'Deployment', name: 'checkout' } },
    },
  ];
  await assert.rejects(
    () => client.scaleWorkload('prod', 'checkout', 'Deployment', 4),
    /HorizontalPodAutoscaler "checkout-hpa"/,
  );

  // Removing HPA permits scale-up
  state.hpas = [];
  const scaled = await client.scaleWorkload('prod', 'checkout', 'Deployment', 4);
  assert.equal(scaled.previousReplicas, 2);
  assert.equal(scaled.replicas, 4);
  assert.equal(state.deployment.spec.replicas, 4);
});

test('cordonNode enforces capacity, last-ready-node, and control-plane guards, and uncordonNode restores scheduling', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // Control-plane node refused
  state.nodes.push({
    metadata: {
      name: 'cp-1',
      uid: 'cp-uid-1',
      resourceVersion: '90',
      labels: { 'node-role.kubernetes.io/control-plane': '' },
    },
    spec: { unschedulable: false },
    status: { conditions: [{ type: 'Ready', status: 'False' }] },
  });
  await assert.rejects(
    () => client.cordonNode('cp-1', { operationId: 'op-cp', incidentId: 'inc-cp', actor: 'alice' }),
    /control-plane/i,
  );

  // Remove cp-1 so 4 nodes remain: cordoning worker-2 = 1/4 = 25% -> allowed!
  state.nodes.pop();
  const cordoned = await client.cordonNode('worker-2', {
    operationId: 'op-c1',
    incidentId: 'inc-c1',
    actor: 'alice',
    maxCordonedNodePercent: 25,
  });
  assert.equal(cordoned.alreadyCordoned, false);
  assert.equal(state.nodes.find((n) => n.metadata.name === 'worker-2')!.spec.unschedulable, true);

  // Cordoning a second node = 2/4 = 50% > 25% -> refused!
  await assert.rejects(
    () =>
      client.cordonNode('worker-3', {
        operationId: 'op-c2',
        incidentId: 'inc-c2',
        actor: 'alice',
        maxCordonedNodePercent: 25,
      }),
    /maxCordonedNodePercent/,
  );

  // Uncordon works once node is Ready
  state.nodes.find((n) => n.metadata.name === 'worker-2')!.status.conditions = [{ type: 'Ready', status: 'True' }];
  const uncordoned = await client.uncordonNode('worker-2', {
    operationId: 'op-u1',
    incidentId: 'inc-u1',
    actor: 'alice',
  });
  assert.equal(uncordoned.alreadySchedulable, false);
  assert.equal(state.nodes.find((n) => n.metadata.name === 'worker-2')!.spec.unschedulable, false);

  // Last Ready node guard: leave only 1 Ready node
  state.nodes = [
    {
      metadata: { name: 'solo-node', uid: 'solo-1', resourceVersion: '1' },
      spec: { unschedulable: false },
      status: { conditions: [{ type: 'Ready', status: 'True' }] },
    },
  ];
  await assert.rejects(
    () =>
      client.cordonNode('solo-node', {
        operationId: 'op-solo',
        incidentId: 'inc-solo',
        actor: 'alice',
        maxCordonedNodePercent: 100,
      }),
    /at least one other Ready, schedulable node/i,
  );
});

test('unknown workload kinds (Rollout, CronJob) are never coerced to Deployment and execute zero mutations', async () => {
  assert.equal(parseWorkloadKind('Rollout'), undefined);
  assert.equal(parseWorkloadKind('CronJob'), undefined);
  assert.equal(parseWorkloadKind('Job'), undefined);
  assert.equal(parseWorkloadKind('Pod'), undefined);
  assert.equal(parseWorkloadKind('Deployment'), 'Deployment');

  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [
      {
        id: 'workload:rollout-1',
        kind: 'workload',
        name: 'checkout',
        group: 'prod',
        status: 'down',
        attributes: { Type: 'Rollout' },
      },
    ],
    links: [],
  };
  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;

  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(state.patches.length, 0);
  assert.equal(incident.plannedRemediations.length, 0);
  assert.ok(incident.timeline.some((t) => t.detail.includes('not supported')));
});

test('HTTP 401 authentication failure vs HTTP 403 RBAC denial produce distinct actionable messages', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  state.authStatus = 401;
  await assert.rejects(
    () => client.inspectWorkload('prod', 'checkout', 'Deployment'),
    /Kubernetes authentication failed \(HTTP 401\)\. Check expired token or client certificate\./,
  );

  state.authStatus = undefined;
  state.forbidPatches = true;
  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        targetRevision: 1,
        operationId: 'op-403',
        incidentId: 'inc-403',
        actor: 'alice',
      }),
    /Kubernetes RBAC denied "patch" on "deployments" in API group "apps" \(HTTP 403\)/,
  );

  // Full agent run still produces RCA even when PATCH returns 403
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
  assert.match(incident.lastError ?? '', /Kubernetes RBAC denied "patch" on "deployments"/);
  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'image_pull');
});

test('transient CrashLoopBackOff without revision change triggers rolling restart via JSON Patch and verifies recovery', async () => {
  const state = createBadImageRolloutState();
  state.deployment.metadata.annotations = { 'deployment.kubernetes.io/revision': '1' };
  state.replicaSets = [state.replicaSets[1]!];
  state.replicaSets[0]!.spec.replicas = 2;
  state.pods = [
    {
      metadata: {
        name: 'checkout-abc111-crash',
        namespace: 'prod',
        uid: 'pod-crash-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-abc111', uid: 'rs-1', controller: true }],
      },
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
      involvedObject: { kind: 'Pod', name: 'checkout-abc111-crash', uid: 'pod-crash-1', namespace: 'prod' },
    },
  ];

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
        attributes: { Type: 'Deployment' },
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
  assert.equal(state.patches[0]!.contentType, 'application/json-patch+json');
  const restartedAt = state.deployment.spec.template.metadata.annotations['platform-visualizer/restartedAt'];
  assert.ok(typeof restartedAt === 'string' && restartedAt.length > 0);
  assert.ok(incident.rca);
  assert.equal(incident.rca.rootCauseCategory, 'transient_failure');
});

test('MONITORING_DISALLOW_EXEC_KUBECONFIG=true rejects kubeconfigs with exec credential plugins', async () => {
  const execKubeconfig = `apiVersion: v1
kind: Config
current-context: exec-ctx
clusters:
  - name: c1
    cluster:
      server: http://127.0.0.1:6443
contexts:
  - name: exec-ctx
    context:
      cluster: c1
      user: u1
users:
  - name: u1
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1beta1
        command: /bin/echo
`;
  process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG = 'true';
  try {
    await assert.rejects(
      () => connectionFromConnectorConfig({ kubeconfig: execKubeconfig, path: '', context: '' }),
      /MONITORING_DISALLOW_EXEC_KUBECONFIG=true/,
    );
  } finally {
    delete process.env.MONITORING_DISALLOW_EXEC_KUBECONFIG;
  }
});

test('P0-A: tampered historical ReplicaSet template after approval plan capture returns 409 with zero PATCHes', async () => {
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
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  const entityId = platform.topology().entities[0]!.id;

  const paused = await platform.triggerTroubleshooting({ entityId });
  assert.equal(paused.status, 'awaiting_approval');
  const plan = paused.plannedRemediations[0]!.executionPlan!;
  assert.equal(plan.targetReplicaSetUid, 'rs-1');
  assert.ok(plan.targetTemplateHash);

  // Tamper with historical rev 1 ReplicaSet template after plan was captured!
  state.replicaSets[1]!.spec.template.spec.containers[0].image = 'evil.registry/backdoor:latest';

  await assert.rejects(
    () => platform.approveRemediation(paused.id, { decision: 'approve' }),
    /changed since approval was requested|templateHash/i,
  );
  assert.equal(state.patches.length, 0, 'tampered RS template must send ZERO PATCH requests');
  const failed = store.getIncident(paused.id)!;
  assert.equal(failed.status, 'failed');
  assert.equal(failed.plannedRemediations[0]!.status, 'stale');

  // Direct client rollbackDeployment also refuses mismatched targetReplicaSetUid or targetTemplateHash with KubernetesConflictError
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);
  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        targetRevision: 1,
        expectedTargetReplicaSetUid: 'rs-1',
        expectedTargetTemplateHash: plan.targetTemplateHash,
        operationId: 'op-tamper',
        incidentId: 'inc-tamper',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 0);
});

test('P0-B: scaleWorkload uses atomic JSON Patch preconditions, rejects drifted replicas/UID with 409, and fails closed on HPA HTTP 500', async () => {
  const state = createBadImageRolloutState();
  state.deployment.spec.replicas = 2;
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // Drifted UID -> KubernetesConflictError, zero PATCHes
  await assert.rejects(
    () =>
      client.scaleWorkload('prod', 'checkout', 'Deployment', 4, {
        expectedUid: 'wrong-uid',
        expectedReplicas: 2,
        operationId: 'op-s1',
        incidentId: 'inc-s1',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 0);

  // Drifted replica count -> KubernetesConflictError, zero PATCHes
  await assert.rejects(
    () =>
      client.scaleWorkload('prod', 'checkout', 'Deployment', 4, {
        expectedUid: 'dep-uid-1',
        expectedReplicas: 1,
        operationId: 'op-s2',
        incidentId: 'inc-s2',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 0);

  // HPA 500 error -> FAILS CLOSED (refuses scaling), zero PATCHes!
  state.hpaStatus = 500;
  await assert.rejects(
    () =>
      client.scaleWorkload('prod', 'checkout', 'Deployment', 4, {
        expectedUid: 'dep-uid-1',
        expectedReplicas: 2,
        operationId: 'op-s3',
        incidentId: 'inc-s3',
        actor: 'alice',
      }),
    /Cannot verify HPA ownership.*refusing to scale/i,
  );
  assert.equal(state.patches.length, 0);

  // HPA 403 error -> ALSO FAILS CLOSED!
  state.hpaStatus = 403;
  await assert.rejects(
    () =>
      client.scaleWorkload('prod', 'checkout', 'Deployment', 4, {
        expectedUid: 'dep-uid-1',
        expectedReplicas: 2,
        operationId: 'op-s4',
        incidentId: 'inc-s4',
        actor: 'alice',
      }),
    /Cannot verify HPA ownership.*refusing to scale/i,
  );
  assert.equal(state.patches.length, 0);

  // HPA 404 (autoscaling/v2 not installed) -> allowed, sends atomic JSON Patch with test ops & audit annotations!
  state.hpaStatus = 404;
  const scaled = await client.scaleWorkload('prod', 'checkout', 'Deployment', 4, {
    expectedUid: 'dep-uid-1',
    expectedResourceVersion: '200',
    expectedReplicas: 2,
    operationId: 'op-s5',
    incidentId: 'inc-s5',
    actor: 'alice',
  });
  assert.equal(scaled.replicas, 4);
  assert.equal(state.patches.length, 1);
  assert.equal(state.patches[0]!.url, '/apis/apps/v1/namespaces/prod/deployments/checkout');
  const ops = state.patches[0]!.body as JsonPatchOp[];
  assert.ok(ops.some((o) => o.op === 'test' && o.path === '/metadata/uid' && o.value === 'dep-uid-1'));
  assert.ok(ops.some((o) => o.op === 'test' && o.path === '/metadata/resourceVersion' && o.value === '200'));
  assert.ok(ops.some((o) => o.op === 'test' && o.path === '/spec/replicas' && o.value === 2));
  assert.ok(ops.some((o) => o.op === 'replace' && o.path === '/spec/replicas' && o.value === 4));
  assert.equal(state.deployment.metadata.annotations['platform-visualizer/operation-id'], 'op-s5');
});

test('P0-D & Fable P0-4: normal progressing rollout, months-old RS with recent ProgressDeadlineExceeded, GitOps known-bad re-apply, and post-rollback walk-back are NEVER rolled back', async () => {
  const runCase = async (name: string, state: MockClusterState, check: (inc: Awaited<ReturnType<Platform['triggerTroubleshooting']>>) => void) => {
    const subDir = mkdtempSync(join(directory, `${name}-`));
    const subStore = new Store(subDir);
    const srv = await startMockK8sServer(state);
    try {
      const kube = join(subDir, 'kube.yaml');
      writeFileSync(kube, makeKubeconfig(srv.url));
      const snapshot: Snapshot = {
        entities: [{ id: 'workload:dep-uid-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } }],
        links: [],
      };
      const staticK8sConnector: ConnectorDefinition = { ...kubernetes, collect: async () => snapshot };
      const platform = new Platform(subStore, new Map([['kubernetes', staticK8sConnector]]), {
        monitoring: {
          now: () => new Date('2026-12-30T19:00:00Z'),
          verifyOptions: { timeoutMs: 200, pollIntervalMs: 10 },
        },
      });
      const id = subStore.create({
        type: 'kubernetes',
        name: 'Test Cluster',
        enabled: true,
        intervalMinutes: 15,
        config: { path: kube, kubeconfig: '', context: 'test-cluster', exclude: '' },
      });
      subStore.recordSuccess(id, snapshot, []);
      subStore.saveMonitoringConfig({ ...DEFAULT_MONITORING_CONFIG, remediationEnabled: true, consecutiveFailuresBeforeOpen: 1 });
      for (const bp of BUILTIN_PLAYBOOKS) subStore.savePlaybook({ ...bp, mode: 'autonomous' });
      const inc = await platform.triggerTroubleshooting({ entityId: platform.topology().entities[0]!.id, mode: 'autonomous' });
      check(inc);
    } finally {
      subStore.close();
      await new Promise<void>((resolve) => srv.server.close(() => resolve()));
    }
  };

  // Case 1: Normal progressing rollout (1/2 ready, no failure reasons) -> zero mutations!
  const progState = createBadImageRolloutState();
  progState.deployment.status = {
    observedGeneration: 2,
    replicas: 2,
    updatedReplicas: 1,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 1,
    conditions: [{ type: 'Progressing', status: 'True', reason: 'ReplicaSetUpdated', lastUpdateTime: '2026-12-30T18:59:00Z' }],
  };
  progState.pods = [
    {
      metadata: {
        name: 'checkout-def222-starting',
        namespace: 'prod',
        uid: 'pod-prog-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
      },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'registry.example/checkout:v1.5.0' }] },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'app', image: 'registry.example/checkout:v1.5.0', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
  ];
  await runCase('prog', progState, (inc) => {
    assert.equal(progState.patches.length, 0, 'normal progressing rollout must not be mutated');
    assert.equal(inc.status, 'investigated');
    assert.ok(inc.timeline.some((t) => t.detail.includes('progressing normally')));
  });

  // Case 2: Months-old RS with recent ProgressDeadlineExceeded condition -> NOT rolled back!
  const oldRsState = createBadImageRolloutState();
  oldRsState.replicaSets[0]!.metadata.creationTimestamp = '2026-08-01T00:00:00Z';
  oldRsState.deployment.status.conditions = [
    { type: 'Progressing', status: 'False', reason: 'ProgressDeadlineExceeded', lastUpdateTime: '2026-12-30T18:59:00Z' },
  ];
  await runCase('oldrs', oldRsState, (inc) => {
    assert.ok(!inc.plannedRemediations.some((r) => r.action === 'k8s_rollback_deployment'), 'months-old RS must not be rolled back due to recent ProgressDeadlineExceeded');
  });

  // Case 3: GitOps re-applied known-bad template -> currentTemplateIsKnownBad -> zero mutations & escalate!
  const gitopsState = createBadImageRolloutState();
  const badHash = computeNormalizedTemplateHash(gitopsState.deployment.spec.template);
  gitopsState.deployment.metadata.annotations['platform-visualizer/rolled-back-bad-template-hash'] = badHash;
  await runCase('gitops', gitopsState, (inc) => {
    assert.equal(gitopsState.patches.length, 0, 'GitOps re-applied known-bad template must NOT thrash');
    assert.equal(inc.status, 'investigated');
    assert.ok(inc.timeline.some((t) => /known-bad|previously rolled-back broken revision/i.test(t.detail)));
  });

  // Case 4: Already rolled back by Platform Visualizer (with even older rev available) -> NO walk-back!
  const walkbackState = createBadImageRolloutState();
  const curHash = computeNormalizedTemplateHash(walkbackState.deployment.spec.template);
  walkbackState.deployment.metadata.annotations['platform-visualizer/rolled-back-good-template-hash'] = curHash;
  await runCase('walkback', walkbackState, (inc) => {
    assert.equal(walkbackState.patches.length, 0, 'must not walk backwards after Platform Visualizer rollback');
    assert.ok(inc.timeline.some((t) => /walk back/i.test(t.detail)));
  });
});

test('P0-F: verifyWorkloadHealth requires explicit updatedReplicas, non-empty ready current-RS pods, fresh observedGeneration, and matching UID', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // Ready pod on current RS
  const readyPod = {
    metadata: {
      name: 'checkout-def222-ready',
      namespace: 'prod',
      uid: 'pod-ready-1',
      labels: { app: 'checkout' },
      ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
    },
    spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'checkout:v1.5.0' }] },
    status: {
      phase: 'Running',
      containerStatuses: [{ name: 'app', image: 'checkout:v1.5.0', ready: true, restartCount: 0, state: { running: {} } }],
    },
  };

  // 1. Omitted updatedReplicas -> healthy: false!
  state.deployment.spec.replicas = 1;
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 1,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 0,
  };
  state.pods = [readyPod];
  const omittedUpdated = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 10,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(omittedUpdated.healthy, false);
  assert.equal(omittedUpdated.updatedReplicas, 0);

  // 2. All counters 1/1, observedGeneration ok, BUT 0 returned pods -> healthy: false!
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 1,
    updatedReplicas: 1,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 0,
  };
  state.pods = [];
  const zeroPods = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 10,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(zeroPods.healthy, false);
  assert.ok(zeroPods.failingReasons.some((r) => r.includes('no ready current-revision pods')));

  // 3. Stale observedGeneration (1 < generation 2) -> healthy: false!
  state.pods = [readyPod];
  state.deployment.status.observedGeneration = 1;
  const staleGen = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 10,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(staleGen.healthy, false);
  assert.ok(staleGen.failingReasons.some((r) => r.includes('observedGeneration')));

  // 4. UID mismatch -> healthy: false!
  state.deployment.status.observedGeneration = 2;
  const wrongUid = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 10,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'different-uid',
  });
  assert.equal(wrongUid.healthy, false);
  assert.ok(wrongUid.failingReasons.some((r) => r.includes('UID changed')));

  // 5. All affirmative conditions met -> healthy: true!
  const ok = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 10,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(ok.healthy, true);
});

test('P0-H: network-dropped PATCH marks remediation & ledger uncertain, attempts live reconciliation, ends remediated_unverified, and refuses deletion (409)', async () => {
  const state = createBadImageRolloutState();
  state.dropNextPatch = true;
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
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot);
  const entityId = platform.topology().entities[0]!.id;

  const incident = await platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  assert.equal(incident.status, 'remediated_unverified', 'ambiguous network-dropped PATCH must NEVER be marked failed');
  assert.equal(incident.plannedRemediations[0]!.status, 'uncertain');
  assert.ok(incident.timeline.some((t) => /Live reconciliation confirmed operation .* IS present/.test(t.detail)));

  const ledger = store.listRemediationAttempts(incident.reconciledBudgetKey ?? incident.canonicalTargetKey!, 10);
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0]!.outcome, 'uncertain');

  // Even if manually resolved later, incident with uncertain remediation MUST NOT be deletable (409)!
  await platform.resolveIncident(incident.id);
  await assert.rejects(() => platform.deleteIncident(incident.id), /executed or uncertain remediation/);
});

test('Astra P1: restart-only revision with empty annotations produces identical hash & zero diff, uncordon preserves manual cordon, strict pod/event attribution, complete template diff, and separate remediationKubeconfig', async () => {
  // 1. Restart-only revision normalizing empty annotations
  const baseTpl = {
    metadata: { labels: { app: 'web' } },
    spec: {
      serviceAccountName: 'web-sa',
      restartPolicy: 'Always',
      containers: [{ name: 'web', image: 'web:v1', ports: [{ containerPort: 8080, protocol: 'TCP' }] }],
    },
  };
  const restartedTpl = {
    metadata: {
      labels: { app: 'web', 'pod-template-hash': 'xyz' },
      annotations: {
        'kubectl.kubernetes.io/restartedAt': '2026-12-30T18:00:00Z',
        'platform-visualizer/restartedAt': '2026-12-30T18:00:00Z',
      },
    },
    spec: structuredClone(baseTpl.spec),
  };
  assert.equal(computeNormalizedTemplateHash(baseTpl), computeNormalizedTemplateHash(restartedTpl));
  assert.deepEqual(diffPodTemplates(baseTpl, restartedTpl), []);

  // 2. Complete sanitized template diff (serviceAccountName, restartPolicy, ports)
  const changedTpl = {
    metadata: { labels: { app: 'web' } },
    spec: {
      serviceAccountName: 'admin-sa',
      restartPolicy: 'OnFailure',
      containers: [{ name: 'web', image: 'web:v1', ports: [{ containerPort: 9090, protocol: 'TCP' }] }],
    },
  };
  const diffs = diffPodTemplates(baseTpl, changedTpl);
  assert.ok(diffs.some((d) => d.includes('serviceAccountName')));
  assert.ok(diffs.some((d) => d.includes('restartPolicy')));
  assert.ok(diffs.some((d) => d.includes('ports changed')));

  // 3. Uncordon refuses manual maintenance cordon without platform-visualizer annotations
  const state = createBadImageRolloutState();
  state.nodes[0]!.spec.unschedulable = true;
  state.nodes[0]!.metadata.annotations = { 'maintenance/owner': 'sre-human' };
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  await assert.rejects(
    () =>
      client.uncordonNode('worker-1', {
        operationId: 'op-u-manual',
        incidentId: 'inc-u-manual',
        actor: 'alice',
      }),
    /not cordoned by Platform Visualizer/i,
  );
  assert.equal(state.patches.length, 0);

  // 4. Strict event attribution rejects matching name with conflicting UID
  state.events = [
    {
      metadata: { name: 'ev-spoof' },
      type: 'Warning',
      reason: 'Fake',
      message: 'Conflicting UID event',
      involvedObject: { kind: 'Pod', name: 'checkout', uid: 'wrong-uid-999', namespace: 'prod' },
    },
  ];
  const filteredEvents = await client.collectEvents('prod', {
    exactNames: ['checkout'],
    involvedUids: ['dep-uid-1'],
  });
  assert.equal(filteredEvents.length, 0);

  // 5. Deployment with 0 owned ReplicaSets returns 0 pods (never matches arbitrary namespace pods)
  state.replicaSets = [];
  const noRsInspected = await client.inspectWorkload('prod', 'checkout', 'Deployment');
  assert.equal(noRsInspected.pods.length, 0);

  // 6. Separate remediationKubeconfig & MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true
  const readKube = makeKubeconfig('http://127.0.0.1:16443');
  const writeKube = makeKubeconfig('http://127.0.0.1:26443');
  const readConn = await connectionFromConnectorConfig(
    { kubeconfig: readKube, remediationKubeconfig: writeKube, path: '', context: '' },
    undefined,
    'read',
  );
  const writeConn = await connectionFromConnectorConfig(
    { kubeconfig: readKube, remediationKubeconfig: writeKube, path: '', context: '' },
    undefined,
    'write',
  );
  assert.equal(readConn.server, 'http://127.0.0.1:16443');
  assert.equal(writeConn.server, 'http://127.0.0.1:26443');

  process.env.MONITORING_REQUIRE_SEPARATE_KUBECONFIG = 'true';
  try {
    await assert.rejects(
      () => connectionFromConnectorConfig({ kubeconfig: readKube, path: '', context: '' }, undefined, 'write'),
      /MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true/,
    );
  } finally {
    delete process.env.MONITORING_REQUIRE_SEPARATE_KUBECONFIG;
  }
});

test('Unit 4 / Astra P0-A: historical RS operational annotation tampering is rejected with 409 via submittedPayloadHash, and restored template strips operational annotations', async () => {
  const state = createBadImageRolloutState();
  // Seed rev1 historical RS with operational annotations alongside a normal config annotation
  state.replicaSets[1]!.spec.template.metadata.annotations = {
    'checksum/config': 'sha-v1',
    'platform-visualizer/restartedAt': '2026-12-29T10:05:00Z',
    'kubectl.kubernetes.io/restartedAt': '2026-12-29T10:04:00Z',
  };

  // Unit check: buildRestoredPodTemplate strips pod-template-hash and operational annotations
  const restoredPreview = buildRestoredPodTemplate(state.replicaSets[1]!.spec.template);
  assert.equal('pod-template-hash' in (restoredPreview.metadata?.labels ?? {}), false);
  assert.equal('platform-visualizer/restartedAt' in (restoredPreview.metadata?.annotations ?? {}), false);
  assert.equal('kubectl.kubernetes.io/restartedAt' in (restoredPreview.metadata?.annotations ?? {}), false);
  assert.equal(restoredPreview.metadata?.annotations?.['checksum/config'], 'sha-v1');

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
        attributes: { Type: 'Deployment' },
      },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  const entityId = platform.topology().entities[0]!.id;

  const paused = await platform.triggerTroubleshooting({ entityId });
  assert.equal(paused.status, 'awaiting_approval');
  const plan = paused.plannedRemediations[0]!.executionPlan!;
  assert.ok(plan.targetTemplateHash);
  assert.ok(plan.targetSubmittedPayloadHash);

  const originalNormalizedHash = computeNormalizedTemplateHash(state.replicaSets[1]!.spec.template);
  const originalSubmittedHash = computeSubmittedPayloadHash(state.replicaSets[1]!.spec.template);
  assert.equal(plan.targetSubmittedPayloadHash, originalSubmittedHash);

  // Tamper ONLY with a platform-visualizer/* annotation on historical rev 1 RS!
  state.replicaSets[1]!.spec.template.metadata.annotations['platform-visualizer/tampered'] = 'injected';
  assert.equal(
    computeNormalizedTemplateHash(state.replicaSets[1]!.spec.template),
    originalNormalizedHash,
    'normalized templateHash intentionally ignores operational annotations',
  );
  assert.notEqual(
    computeSubmittedPayloadHash(state.replicaSets[1]!.spec.template),
    originalSubmittedHash,
    'submittedPayloadHash MUST change when operational annotations on historical RS are tampered',
  );

  // End-to-end approval rejects with 409/conflict and ZERO PATCHes
  await assert.rejects(
    () => platform.approveRemediation(paused.id, { decision: 'approve' }),
    /submittedPayloadHash|changed since approval was requested/i,
  );
  assert.equal(state.patches.length, 0);

  // Direct client rollbackDeployment also rejects with KubernetesConflictError (409)
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);
  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        targetRevision: 1,
        expectedTargetReplicaSetUid: 'rs-1',
        expectedTargetTemplateHash: originalNormalizedHash,
        expectedTargetSubmittedPayloadHash: originalSubmittedHash,
        operationId: 'op-tamper-ann',
        incidentId: 'inc-tamper-ann',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 0);

  // Untampered rollback succeeds and strips operational annotations from submitted /spec/template
  delete state.replicaSets[1]!.spec.template.metadata.annotations['platform-visualizer/tampered'];
  await client.rollbackDeployment('prod', 'checkout', {
    targetRevision: 1,
    expectedTargetReplicaSetUid: 'rs-1',
    expectedTargetTemplateHash: originalNormalizedHash,
    expectedTargetSubmittedPayloadHash: originalSubmittedHash,
    operationId: 'op-clean-rb',
    incidentId: 'inc-clean-rb',
    actor: 'alice',
  });
  assert.equal(state.patches.length, 1);
  const appliedAnn = state.deployment.spec.template.metadata?.annotations ?? {};
  assert.equal(appliedAnn['checksum/config'], 'sha-v1');
  assert.equal('platform-visualizer/restartedAt' in appliedAnn, false);
  assert.equal('kubectl.kubernetes.io/restartedAt' in appliedAnn, false);
});

test('Unit 4 / Astra P0-B & Fable P1: fail-closed pagination throws KubernetesTruncationError on safety reads (not events) and scaleWorkload falls back to autoscaling/v1', async () => {
  const state = createBadImageRolloutState();
  state.alwaysContinuePaths = new Set();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // 1. Truncated HPA list -> KubernetesTruncationError, zero PATCHes
  state.alwaysContinuePaths.add('/apis/autoscaling/v2/namespaces/prod/horizontalpodautoscalers');
  await assert.rejects(
    () => client.scaleWorkload('prod', 'checkout', 'Deployment', 4),
    (err) => err instanceof KubernetesTruncationError,
  );
  assert.equal(state.patches.length, 0);
  state.alwaysContinuePaths.clear();

  // 2. Truncated node list in cordonNode -> KubernetesTruncationError, zero PATCHes
  state.alwaysContinuePaths.add('/api/v1/nodes');
  await assert.rejects(
    () =>
      client.cordonNode('worker-2', {
        operationId: 'op-trunc-node',
        incidentId: 'inc-trunc-node',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesTruncationError,
  );
  assert.equal(state.patches.length, 0);
  state.alwaysContinuePaths.clear();

  // 3. Truncated ReplicaSet list -> KubernetesTruncationError
  state.alwaysContinuePaths.add('/apis/apps/v1/namespaces/prod/replicasets');
  await assert.rejects(
    () => client.inspectWorkload('prod', 'checkout', 'Deployment'),
    (err) => err instanceof KubernetesTruncationError,
  );
  state.alwaysContinuePaths.clear();

  // 4. Truncated events list -> best-effort diagnostic does NOT throw
  state.alwaysContinuePaths.add('/api/v1/namespaces/prod/events');
  const events = await client.collectEvents('prod');
  assert.ok(events.length > 0);
  state.alwaysContinuePaths.clear();

  // 5. autoscaling/v2 returns 404 -> falls back to autoscaling/v1 and refuses scaling when v1 HPA manages workload
  state.hpaStatus = 404;
  state.hpasV1 = [
    {
      metadata: { name: 'checkout-v1-hpa', namespace: 'prod' },
      spec: { scaleTargetRef: { kind: 'Deployment', name: 'checkout' } },
    },
  ];
  await assert.rejects(
    () => client.scaleWorkload('prod', 'checkout', 'Deployment', 4),
    /HorizontalPodAutoscaler "checkout-v1-hpa"/,
  );
  assert.equal(state.patches.length, 0);

  // 6. autoscaling/v2 returns 404 AND autoscaling/v1 returns 403 -> fails closed!
  state.hpaV1Status = 403;
  await assert.rejects(
    () => client.scaleWorkload('prod', 'checkout', 'Deployment', 4),
    /Cannot verify HPA ownership.*refusing to scale/i,
  );
  assert.equal(state.patches.length, 0);

  // 7. BOTH autoscaling/v2 and autoscaling/v1 return 404 -> allowed!
  state.hpaV1Status = 404;
  const scaled = await client.scaleWorkload('prod', 'checkout', 'Deployment', 4);
  assert.equal(scaled.replicas, 4);
  assert.equal(state.patches.length, 1);
});

test('Unit 4 / Astra P0-D: ContainerCreating and PodInitializing are excluded from failingReasons, and paused Deployments refuse rollback and restart', async () => {
  const state = createBadImageRolloutState();
  state.pods = [
    {
      metadata: {
        name: 'checkout-def222-init',
        namespace: 'prod',
        uid: 'pod-init-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
      },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'registry.example/checkout:v1.5.0' }] },
      status: {
        phase: 'Pending',
        initContainerStatuses: [
          {
            name: 'init-migrations',
            image: 'registry.example/migrations:v1',
            ready: false,
            restartCount: 0,
            state: { waiting: { reason: 'PodInitializing' } },
          },
        ],
        containerStatuses: [
          {
            name: 'app',
            image: 'registry.example/checkout:v1.5.0',
            ready: false,
            restartCount: 0,
            state: { waiting: { reason: 'ContainerCreating' } },
          },
        ],
      },
    },
  ];
  state.deployment.spec.paused = true;

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'checkout', 'Deployment');
  assert.deepEqual(inspected.failingReasons, []);
  assert.deepEqual(inspected.pods[0]!.failingReasons, []);
  assert.equal(inspected.paused, true);

  await assert.rejects(
    () =>
      client.rollbackDeployment('prod', 'checkout', {
        targetRevision: 1,
        operationId: 'op-paused-rb',
        incidentId: 'inc-paused-rb',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesClientError && /paused Deployment/i.test(err.message),
  );
  await assert.rejects(
    () =>
      client.restartWorkload('prod', 'checkout', 'Deployment', {
        operationId: 'op-paused-rs',
        incidentId: 'inc-paused-rs',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesClientError && /paused Deployment/i.test(err.message),
  );
  assert.equal(state.patches.length, 0);
});

test('Unit 4 / Astra P0-F: verifyWorkloadHealth rejects lingering old-revision replicas, rejects insufficient ready current-revision pods, and enforces overall deadline on stalled HTTP', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const makeReadyCurrentPod = (idx: number) => ({
    metadata: {
      name: `checkout-def222-ready-${idx}`,
      namespace: 'prod',
      uid: `pod-cur-${idx}`,
      labels: { app: 'checkout' },
      ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
    },
    spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'checkout:v1.5.0' }] },
    status: {
      phase: 'Running',
      containerStatuses: [{ name: 'app', image: 'checkout:v1.5.0', ready: true, restartCount: 0, state: { running: {} } }],
    },
  });

  // 1. Lingering old-revision replica (status.replicas=3 > desired=2) -> healthy: false!
  state.deployment.spec.replicas = 2;
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 3,
    updatedReplicas: 2,
    readyReplicas: 2,
    availableReplicas: 2,
    unavailableReplicas: 0,
  };
  state.pods = [makeReadyCurrentPod(1), makeReadyCurrentPod(2)];
  const lingering = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 15,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(lingering.healthy, false);
  assert.ok(lingering.failingReasons.some((r) => r.includes('total replicas 3 !== desired 2')));

  // 2. status.replicas === desired (2), BUT only 1 ready current-revision pod (< desired 2) -> healthy: false!
  state.deployment.status.replicas = 2;
  state.pods = [makeReadyCurrentPod(1)];
  const partialPods = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 15,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(partialPods.healthy, false);
  assert.ok(partialPods.failingReasons.some((r) => r.includes('only 1/2 ready current-revision pods')));

  // 3. All 2 current-revision pods ready AND status.replicas === 2 -> healthy: true!
  state.pods = [makeReadyCurrentPod(1), makeReadyCurrentPod(2)];
  const healthy = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 15,
    pollIntervalMs: 5,
    expectedGeneration: 2,
    expectedUid: 'dep-uid-1',
  });
  assert.equal(healthy.healthy, true);

  // 4. Stalled HTTP response (> timeoutMs) is aborted promptly by overall deadline signal and returns healthy: false!
  state.delayMsByPath = { '/apis/apps/v1/namespaces/prod/deployments/checkout': 1500 };
  const startedAt = Date.now();
  const stalled = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 80,
    pollIntervalMs: 10,
  });
  const elapsedMs = Date.now() - startedAt;
  assert.equal(stalled.healthy, false);
  assert.equal(stalled.timedOut, true);
  assert.ok(elapsedMs < 700, `expected overall deadline abort well under 1500ms stall, took ${elapsedMs}ms`);

  // 5. Caller AbortSignal cancellation still throws 'Health verification cancelled'
  const callerAbort = new AbortController();
  setTimeout(() => callerAbort.abort(), 20);
  await assert.rejects(
    () =>
      client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
        timeoutMs: 5000,
        pollIntervalMs: 10,
        signal: callerAbort.signal,
      }),
    /Health verification cancelled/,
  );
});

test('Unit 4 / Astra P0-K: separate remediationKubeconfig with mismatched or unreadable kube-system UID is rejected with 409 and zero PATCHes', async () => {
  const readState = createBadImageRolloutState();
  readState.kubeSystemUid = 'cluster-uid-read-111';
  const writeState = createBadImageRolloutState();
  writeState.kubeSystemUid = 'cluster-uid-wrong-999';

  const readSrv = await startMockK8sServer(readState);
  const writeSrv = await startMockK8sServer(writeState);
  try {
    // 1. Direct client write rejects mismatched expectedClusterUid with KubernetesConflictError (409)
    const writeConn = await connectionFromConnectorConfig(
      { kubeconfig: makeKubeconfig(writeSrv.url), path: '', context: '' },
      undefined,
      'read',
    );
    const writeClient = createKubernetesClient(writeConn);
    await assert.rejects(
      () =>
        writeClient.rollbackDeployment('prod', 'checkout', {
          targetRevision: 1,
          expectedClusterUid: 'cluster-uid-read-111',
          operationId: 'op-uid-mismatch',
          incidentId: 'inc-uid-mismatch',
          actor: 'alice',
        }),
      (err) => err instanceof KubernetesConflictError && /Cluster identity mismatch/i.test(err.message),
    );
    assert.equal(writeState.patches.length, 0);

    // 2. Direct client write rejects unreadable kube-system UID with KubernetesConflictError (409)
    writeState.kubeSystemUid = undefined;
    await assert.rejects(
      () =>
        writeClient.rollbackDeployment('prod', 'checkout', {
          targetRevision: 1,
          expectedClusterUid: 'cluster-uid-read-111',
          operationId: 'op-uid-unreadable',
          incidentId: 'inc-uid-unreadable',
          actor: 'alice',
        }),
      (err) => err instanceof KubernetesConflictError && /Cannot verify target cluster identity/i.test(err.message),
    );
    assert.equal(writeState.patches.length, 0);

    // 3. End-to-end Platform approval with separate remediationKubeconfig pointing to DIFFERENT cluster UID -> 409, zero PATCHes
    writeState.kubeSystemUid = 'cluster-uid-wrong-999';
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
    const staticK8sConnector: ConnectorDefinition = { ...kubernetes, collect: async () => snapshot };
    const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
      monitoring: {
        now: () => new Date('2026-12-30T19:00:00Z'),
        verifyOptions: { timeoutMs: 200, pollIntervalMs: 10 },
      },
    });
    const connectorId = store.create({
      type: 'kubernetes',
      name: 'Split Cluster',
      enabled: true,
      intervalMinutes: 15,
      config: {
        path: '',
        kubeconfig: makeKubeconfig(readSrv.url),
        remediationKubeconfig: makeKubeconfig(writeSrv.url),
        context: 'test-cluster',
        remediationContext: 'test-cluster',
        exclude: '',
      },
    });
    store.recordSuccess(connectorId, snapshot, []);
    store.saveMonitoringConfig({ ...DEFAULT_MONITORING_CONFIG, remediationEnabled: true });

    const entityId = platform.topology().entities[0]!.id;
    const paused = await platform.triggerTroubleshooting({ entityId });
    assert.equal(paused.status, 'awaiting_approval');
    assert.equal(paused.plannedRemediations[0]!.executionPlan!.clusterUid, 'cluster-uid-read-111');

    await assert.rejects(
      () => platform.approveRemediation(paused.id, { decision: 'approve' }),
      /different cluster|cluster identity mismatch/i,
    );
    assert.equal(readState.patches.length, 0);
    assert.equal(writeState.patches.length, 0);

    // 4. Separate remediationKubeconfig with unreadable kube-system -> ALSO rejected with 409 and zero PATCHes
    writeState.kubeSystemUid = undefined;
    const paused2 = await platform.triggerTroubleshooting({ entityId });
    assert.equal(paused2.status, 'awaiting_approval');
    await assert.rejects(
      () => platform.approveRemediation(paused2.id, { decision: 'approve' }),
      /Cannot verify kube-system UID on separate remediationKubeconfig/i,
    );
    assert.equal(readState.patches.length, 0);
    assert.equal(writeState.patches.length, 0);
  } finally {
    await new Promise<void>((resolve) => readSrv.server.close(() => resolve()));
    await new Promise<void>((resolve) => writeSrv.server.close(() => resolve()));
  }
});

test('Unit 4 / Astra P1 & Fable P1: uncordonNode removes PV cordon ownership annotations and cordon/uncordon perform bounded 409 retry when resourceVersion is unpinned', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // 1. Benign 409 resourceVersion bumps (2 conflicts) retry cleanly when expectedResourceVersion is unpinned
  state.nodePatchConflictCount = 2;
  const cordoned = await client.cordonNode('worker-2', {
    expectedUid: 'node-uid-2',
    operationId: 'op-cordon-retry',
    incidentId: 'inc-cordon-retry',
    actor: 'alice',
    maxCordonedNodePercent: 25,
  });
  assert.equal(cordoned.alreadyCordoned, false);
  assert.equal(state.patches.length, 3, '1 initial + 2 retries');
  const node2 = state.nodes.find((n) => n.metadata.name === 'worker-2')!;
  assert.equal(node2.spec.unschedulable, true);
  assert.ok(node2.metadata.annotations['platform-visualizer/cordoned-at']);
  assert.equal(node2.metadata.annotations['platform-visualizer/operation-id'], 'op-cordon-retry');

  // 2. Uncordon with 1 benign 409 retry removes PV cordon ownership annotations and writes uncordon audit trail
  state.patches.length = 0;
  node2.status.conditions = [{ type: 'Ready', status: 'True' }];
  state.nodePatchConflictCount = 1;
  const uncordoned = await client.uncordonNode('worker-2', {
    expectedUid: 'node-uid-2',
    operationId: 'op-uncordon-retry',
    incidentId: 'inc-uncordon-retry',
    actor: 'bob',
  });
  assert.equal(uncordoned.alreadySchedulable, false);
  assert.equal(state.patches.length, 2, '1 initial + 1 retry');
  const node2After = state.nodes.find((n) => n.metadata.name === 'worker-2')!;
  assert.equal(node2After.spec.unschedulable, false);
  assert.equal('platform-visualizer/cordoned-at' in node2After.metadata.annotations, false);
  assert.equal('platform-visualizer/incident-id' in node2After.metadata.annotations, false);
  assert.equal('platform-visualizer/operation-id' in node2After.metadata.annotations, false);
  assert.ok(node2After.metadata.annotations['platform-visualizer/last-uncordoned-at']);
  assert.equal(node2After.metadata.annotations['platform-visualizer/last-uncordon-operation-id'], 'op-uncordon-retry');
  assert.equal(node2After.metadata.annotations['platform-visualizer/approved-by'], 'bob');

  const inspectedAfterUncordon = await client.inspectNode('worker-2');
  assert.equal(inspectedAfterUncordon.cordonedByPlatformVisualizer, false);

  // 3. Subsequent manual human `kubectl cordon` (without PV cordon annotations) MUST be refused by a second uncordonNode!
  state.patches.length = 0;
  node2After.spec.unschedulable = true;
  await assert.rejects(
    () =>
      client.uncordonNode('worker-2', {
        operationId: 'op-uncordon-manual',
        incidentId: 'inc-uncordon-manual',
        actor: 'bob',
      }),
    /not cordoned by Platform Visualizer/i,
  );
  assert.equal(state.patches.length, 0);

  // 4. Pinned expectedResourceVersion does NOT retry on 409
  node2After.spec.unschedulable = false;
  state.nodePatchConflictCount = 1;
  await assert.rejects(
    () =>
      client.cordonNode('worker-2', {
        expectedUid: 'node-uid-2',
        expectedResourceVersion: node2After.metadata.resourceVersion,
        operationId: 'op-pinned-409',
        incidentId: 'inc-pinned-409',
        actor: 'alice',
        maxCordonedNodePercent: 25,
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 1, 'pinned resourceVersion must NOT retry on 409');

  // 5. Unpinned retry is bounded at 3 attempts (initial + 2 retries)
  state.patches.length = 0;
  state.nodePatchConflictCount = 5;
  await assert.rejects(
    () =>
      client.cordonNode('worker-2', {
        expectedUid: 'node-uid-2',
        operationId: 'op-bounded-409',
        incidentId: 'inc-bounded-409',
        actor: 'alice',
        maxCordonedNodePercent: 25,
      }),
    (err) => err instanceof KubernetesConflictError,
  );
  assert.equal(state.patches.length, 3, 'bounded retry must stop after 1 initial + 2 retries');
});

test('Unit 5 / Astra P0-C: beforeDispatch synchronously blocks HTTP PATCH if emergencyStop flips after preparatory GETs', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p0c.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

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

  const paused = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(state.patches.length, 0);

  // Count replicasets GETs during approve:
  //   1st GET = revalidateExecutionPlan -> inspectWorkload
  //   2nd GET = rollbackDeployment -> fetchWorkloadAndHistory (immediately before beforeDispatch & patchJson!)
  let rsGetCount = 0;
  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGetCount += 1;
      if (rsGetCount === 2) {
        platform.saveMonitoringConfig({ ...platform.monitoringConfig(), emergencyStop: true });
      }
    }
  };

  await assert.rejects(
    () => platform.approveRemediation(paused.id, { decision: 'approve' }),
    /Emergency stop is active/i,
  );
  assert.equal(rsGetCount, 2, 'emergencyStop flipped during rollbackDeployment preparatory GET');
  assert.equal(state.patches.length, 0, 'beforeDispatch must synchronously block HTTP PATCH with zero PATCHes sent');

  const afterBlock = store.getIncident(paused.id)!;
  assert.equal(afterBlock.status, 'failed');
  assert.equal(afterBlock.plannedRemediations[0]!.status, 'skipped');
  const budgetKey = afterBlock.reconciledBudgetKey ?? afterBlock.canonicalTargetKey!;
  const ledger = store.listRemediationAttempts(budgetKey, 10);
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0]!.outcome, 'skipped', 'ledger must mark skipped so pre-PATCH block releases budget');
  assert.equal(
    store.countRecentRemediations(new Date(0).toISOString(), budgetKey),
    0,
    'pre-PATCH block must NOT consume entity hourly remediation budget',
  );
  const blockAudits = store.listAuditEvents(50);
  const blockOpId = afterBlock.plannedRemediations[0]!.executionPlan!.operationId;
  const blockIntent = blockAudits.find(
    (e) => e.action === 'monitoring.remediation.intent' && e.metadata?.operationId === blockOpId,
  );
  const blockOutcome = blockAudits.find(
    (e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === blockOpId,
  );
  assert.ok(blockIntent, 'pre-PATCH block must emit monitoring.remediation.intent');
  assert.equal(blockIntent.outcome, 'allowed');
  assert.ok(blockOutcome, 'pre-PATCH block must emit matching monitoring.remediation.outcome');
  assert.equal(blockOutcome.outcome, 'failed');
  assert.equal(blockOutcome.metadata?.remediationStatus, 'skipped');
  assert.equal(blockOutcome.metadata?.patchDispatched, false);
  assert.equal(store.verifyAuditLogChain().valid, true);
  await platform.stop();
});

test('Unit 5 / Astra P0-H & Fable P1: mid-PATCH cancellation marks remediation & ledger uncertain and incident remediated_unverified', async () => {
  const state = createBadImageRolloutState();
  let patchArrivedResolve!: () => void;
  const patchArrived = new Promise<void>((resolve) => {
    patchArrivedResolve = resolve;
  });
  let releasePatch!: () => void;
  const patchGate = new Promise<void>((resolve) => {
    releasePatch = resolve;
  });

  state.onPatch = async (path) => {
    if (path.endsWith('/deployments/checkout')) {
      patchArrivedResolve();
      await patchGate;
    }
  };

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p0h.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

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

  const runPromise = platform.triggerTroubleshooting({ entityId, mode: 'autonomous' });
  await patchArrived;

  // Abort mid-PATCH via platform.stop() while the PATCH request is in flight on the server!
  const stopPromise = platform.stop();
  await new Promise((r) => setTimeout(r, 30));
  releasePatch();
  await stopPromise;
  await runPromise;

  assert.equal(state.patches.length, 1, 'PATCH was dispatched before cancellation');
  const inc = store.listIncidents(10).find((i) => i.entityId === entityId)!;
  assert.equal(
    inc.status,
    'remediated_unverified',
    'mid-PATCH cancellation must persist remediated_unverified (never executing or resolved)',
  );
  assert.equal(inc.restored, false);
  assert.equal(inc.plannedRemediations[0]!.status, 'uncertain');
  assert.match(inc.plannedRemediations[0]!.result ?? '', /in flight|uncertain/i);

  const ledger = store.listRemediationAttempts(inc.reconciledBudgetKey ?? inc.canonicalTargetKey!, 10);
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0]!.outcome, 'uncertain', 'ledger outcome must be uncertain on mid-PATCH cancellation');

  const cancelOpId = inc.plannedRemediations[0]!.executionPlan!.operationId;
  const cancelAudits = store.listAuditEvents(50);
  const cancelIntent = cancelAudits.find(
    (e) => e.action === 'monitoring.remediation.intent' && e.metadata?.operationId === cancelOpId,
  );
  const cancelOutcome = cancelAudits.find(
    (e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === cancelOpId,
  );
  assert.ok(cancelIntent, 'mid-PATCH cancellation must have matching intent audit event');
  assert.equal(cancelIntent.metadata?.mode, 'autonomous');
  assert.ok(cancelOutcome, 'mid-PATCH cancellation must emit uncertain outcome audit event');
  assert.equal(cancelOutcome.outcome, 'failed');
  assert.equal(cancelOutcome.metadata?.remediationStatus, 'uncertain');
  assert.equal(cancelOutcome.metadata?.uncertain, true);
  assert.equal(cancelOutcome.metadata?.patchDispatched, true);
  assert.equal(store.verifyAuditLogChain().valid, true);
});

test('Unit 6 / Astra P0-E: two K8s connectors with different API server URL aliases targeting the same kube-system UID share ONE transactional SQLite budget', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'shared-uid-alias-test';
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;

  const port = new URL(url).port;
  const urlAlias1 = `http://127.0.0.1:${port}`;
  const urlAlias2 = `http://localhost:${port}`;
  const kube1Path = join(directory, 'kubeconfig-alias-1.yaml');
  const kube2Path = join(directory, 'kubeconfig-alias-2.yaml');
  writeFileSync(kube1Path, makeKubeconfig(urlAlias1));
  writeFileSync(kube2Path, makeKubeconfig(urlAlias2));

  const snap1: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'alias-1', status: 'up', attributes: { 'API server': urlAlias1 } },
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-uid-1', to: 'cluster', relation: 'part_of' }],
  };
  const snap2: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'alias-2', status: 'up', attributes: { 'API server': urlAlias2 } },
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-uid-1', to: 'cluster', relation: 'part_of' }],
  };

  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snap1,
  };
  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
    monitoring: {
      now: () => new Date('2026-12-30T19:00:00Z'),
      verifyOptions: { timeoutMs: 200, pollIntervalMs: 10 },
    },
  });

  const conn1 = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias 127',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube1Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  const conn2 = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias Localhost',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube2Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(conn1, snap1, []);
  store.recordSuccess(conn2, snap2, []);

  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    maxAttemptsPerEntity: 1,
    maxMutationsPerHour: 10,
  });
  for (const bp of BUILTIN_PLAYBOOKS) {
    store.savePlaybook({ ...bp, mode: 'autonomous' });
  }

  const entities = platform.topology().entities.filter((e) => e.kind === 'workload');
  assert.equal(entities.length, 2, 'two separate connector aliases without shared keys produce 2 distinct topology entities');
  const ent1 = entities.find((e) => e.sources.includes(conn1))!;
  const ent2 = entities.find((e) => e.sources.includes(conn2))!;

  // 1. Remediate via Connector 1 (127.0.0.1) -> succeeds and reconciles budget key to kube-system UID + Deployment UID
  const inc1 = await platform.triggerTroubleshooting({ entityId: ent1.id, mode: 'autonomous' });
  assert.equal(inc1.status, 'resolved');
  assert.equal(inc1.reconciledBudgetKey, 'k8s:shared-uid-alias-test:deployment:dep-uid-1');
  assert.notEqual(inc1.canonicalTargetKey, inc1.reconciledBudgetKey, 'canonicalTargetKey must remain stable');
  assert.equal(state.patches.length, 1);

  // Reset deployment back to unhealthy bad-image state for Connector 2 attempt
  const freshBad = createBadImageRolloutState();
  state.deployment = freshBad.deployment;
  state.replicaSets = freshBad.replicaSets;
  state.pods = freshBad.pods;

  // 2. Remediate via Connector 2 (localhost) -> MUST hit the SAME reconciled per-entity budget (1/1) with zero additional PATCHes!
  const inc2 = await platform.triggerTroubleshooting({ entityId: ent2.id, mode: 'autonomous' });
  assert.equal(inc2.status, 'failed');
  assert.match(inc2.lastError ?? '', /Per-entity remediation budget exceeded.*k8s:shared-uid-alias-test:deployment:dep-uid-1/i);
  assert.equal(state.patches.length, 1, 'second alias connector must NOT send a second PATCH once shared UID budget is exhausted');

  const ledger = store.listRemediationAttempts('k8s:shared-uid-alias-test:deployment:dep-uid-1', 10);
  assert.equal(ledger.length, 1);
  assert.equal(ledger[0]!.outcome, 'executed');
  await platform.stop();
});

test('Unit 6 / Astra P0-E: beforeDispatch mass-outage gate is cluster-scoped (allows unrelated connector VM surge, blocks same-cluster surge)', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'cluster-uid-dispatch-scope';
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;

  const kubeconfigPath = join(directory, 'kubeconfig-dispatch-scope.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const baseK8sSnap: Snapshot = {
    entities: [
      { id: 'cluster', kind: 'cluster', name: 'prod', status: 'up', keys: ['k8s-cluster:cluster-uid-dispatch-scope'], attributes: { 'API server': url } },
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-2', kind: 'workload', name: 'billing', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
      { id: 'workload:dep-3', kind: 'workload', name: 'orders', group: 'prod', status: 'up', attributes: { Type: 'Deployment' } },
    ],
    links: [
      { from: 'workload:dep-uid-1', to: 'cluster', relation: 'part_of' },
      { from: 'workload:dep-2', to: 'cluster', relation: 'part_of' },
      { from: 'workload:dep-3', to: 'cluster', relation: 'part_of' },
    ],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, baseK8sSnap);
  const k8sConnId = store.list().find((c) => c.type === 'kubernetes')!.id;
  const vmConnId = store.create({
    type: 'proxmox',
    name: 'Proxmox Unrelated',
    enabled: true,
    intervalMinutes: 15,
    config: {},
  });
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    massOutageThreshold: 3,
    maxAttemptsPerEntity: 5,
  });

  const checkoutEntityId = platform.topology().entities.find((e) => e.name === 'checkout')!.id;

  // Part 1: During rollbackDeployment preparatory GET (3rd replicasets GET, immediately before beforeDispatch),
  // 5 VMs go down on unrelated proxmox connector -> K8s beforeDispatch MUST ALLOW the PATCH!
  let rsGets = 0;
  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGets += 1;
      if (rsGets === 3) {
        store.recordSuccess(
          vmConnId,
          {
            entities: [
              { id: 'vm:1', kind: 'vm', name: 'vm-1', status: 'down' },
              { id: 'vm:2', kind: 'vm', name: 'vm-2', status: 'down' },
              { id: 'vm:3', kind: 'vm', name: 'vm-3', status: 'down' },
              { id: 'vm:4', kind: 'vm', name: 'vm-4', status: 'down' },
              { id: 'vm:5', kind: 'vm', name: 'vm-5', status: 'down' },
            ],
            links: [],
          },
          [],
        );
        (platform as unknown as { cached?: unknown }).cached = undefined;
      }
    }
  };

  const incAllowed = await platform.triggerTroubleshooting({ entityId: checkoutEntityId, mode: 'autonomous' });
  assert.equal(rsGets >= 3, true, 'expected rollbackDeployment preparatory GET to trigger');
  assert.equal(incAllowed.status, 'resolved', 'unrelated connector VM outage must NOT block K8s beforeDispatch');
  assert.equal(state.patches.length, 1);

  // Part 2: Reset deployment & simulate 2 more workloads going down on the SAME K8s cluster right before beforeDispatch -> MUST block PATCH!
  const freshBad = createBadImageRolloutState();
  state.deployment = freshBad.deployment;
  state.replicaSets = freshBad.replicaSets;
  state.pods = freshBad.pods;
  state.patches.length = 0;
  rsGets = 0;
  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGets += 1;
      if (rsGets === 3) {
        store.recordSuccess(
          k8sConnId,
          {
            ...baseK8sSnap,
            entities: baseK8sSnap.entities.map((e) => (e.kind === 'workload' ? { ...e, status: 'down' as const } : e)),
          },
          [],
        );
        (platform as unknown as { cached?: unknown }).cached = undefined;
      }
    }
  };

  const incBlocked = await platform.triggerTroubleshooting({ entityId: checkoutEntityId, mode: 'autonomous' });
  assert.equal(rsGets, 3, 'mass-outage surge injected immediately before beforeDispatch');
  assert.equal(incBlocked.status, 'failed');
  assert.match(incBlocked.lastError ?? '', /Mass outage circuit breaker is active/i);
  assert.equal(state.patches.length, 0, 'same-cluster mass outage at beforeDispatch must block HTTP PATCH');
  await platform.stop();
});

test('Astra P1-8 / Fable P1-4: 100KB single-line secret log and oversized multi-line log never leak secret tails through truncateLogs or collectPodLogs', async () => {
  const secretToken = 'ULTRA_SECRET_TAIL_MARKER_987654321';
  const oversizedSingleLine = `{"name":"DB_PASSWORD","value":"${'S'.repeat(100_000)}${secretToken}"}`;

  // 1. Direct truncateLogs check on 100KB single-line secret (with and without trailing newline)
  const startDirect = performance.now();
  const singleRes = truncateLogs(oversizedSingleLine);
  const singleNewlineRes = truncateLogs(`${oversizedSingleLine}\n`);
  const elapsedDirect = performance.now() - startDirect;
  assert.ok(elapsedDirect < 200, `truncateLogs should bound 100KB input in <200ms, took ${elapsedDirect.toFixed(2)}ms`);
  assert.equal(singleRes.truncated, true);
  assert.equal(singleRes.lines, '[TRUNCATED_OVERSIZED_LOG_LINE]');
  assert.ok(!singleRes.lines.includes(secretToken), '100KB single-line secret tail must never leak');
  assert.equal(singleNewlineRes.truncated, true);
  assert.equal(singleNewlineRes.lines, '[TRUNCATED_OVERSIZED_LOG_LINE]');
  assert.ok(!singleNewlineRes.lines.includes(secretToken), '100KB single-line secret with trailing newline must never leak');

  // 2. Multi-line log with 100KB secret line followed by normal lines drops partial leading secret line & redacts trailing lines
  const multiLineLog = `${oversizedSingleLine}\nservice booted ok\nDB_PASSWORD=trailing-secret-42\n`;
  const multiRes = truncateLogs(multiLineLog);
  assert.equal(multiRes.truncated, true);
  assert.ok(!multiRes.lines.includes(secretToken), 'partial leading secret line must be discarded');
  assert.ok(!multiRes.lines.includes('SSSS'), 'oversized secret body must not appear');
  assert.ok(!multiRes.lines.includes('trailing-secret-42'), 'trailing line secret must be redacted');
  assert.ok(multiRes.lines.includes('service booted ok'));
  assert.ok(multiRes.lines.includes('DB_PASSWORD=[REDACTED]'));

  // 3. End-to-end collectPodLogs through HTTP against mock K8s server
  const state = createBadImageRolloutState();
  state.logsByPod['checkout-def222-x9k1'] = {
    current: oversizedSingleLine,
  };
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;

  const kubeconfigPath = join(directory, 'kubeconfig-logs.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const startHttp = performance.now();
  const collected = await client.collectPodLogs('prod', 'checkout-def222-x9k1');
  const elapsedHttp = performance.now() - startHttp;
  assert.ok(elapsedHttp < 500, `collectPodLogs on 100KB log should stay fast, took ${elapsedHttp.toFixed(2)}ms`);
  assert.equal(collected.truncated, true);
  assert.equal(collected.lines, '[TRUNCATED_OVERSIZED_LOG_LINE]');
  assert.ok(!collected.lines.includes(secretToken));
});

test('Round 5 / Astra P0-3: uncordonNode write-side GET refuses NotReady node with KubernetesConflictError and zero PATCHes', async () => {
  const state = createBadImageRolloutState();
  const node2 = state.nodes.find((n) => n.metadata.name === 'worker-2')!;
  node2.spec.unschedulable = true;
  node2.metadata.annotations = {
    'platform-visualizer/cordoned-at': '2026-12-30T18:50:00Z',
    'platform-visualizer/incident-id': 'inc-prev',
    'platform-visualizer/operation-id': 'op-prev',
  };
  node2.status.conditions = [{ type: 'Ready', status: 'False' }];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-uncordon-notready.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  await assert.rejects(
    () =>
      client.uncordonNode('worker-2', {
        expectedUid: 'node-uid-2',
        operationId: 'op-uncordon-notready',
        incidentId: 'inc-uncordon-notready',
        actor: 'alice',
      }),
    (err) => err instanceof KubernetesConflictError && /not Ready/i.test(err.message),
  );
  assert.equal(state.patches.length, 0, 'NotReady node must never receive uncordon PATCH');
});

test('Round 5 / Astra P1-4: beforeDispatch unconditionally blocks PATCH if connector is disabled or built-in playbook receives its first override during preparatory GETs', async () => {
  const state = createBadImageRolloutState();
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p14.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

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

  // Part 1: Creating the VERY FIRST override on a built-in playbook (playbookUpdatedAt was undefined -> becomes defined)
  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  // Ensure NO stored override exists for the built-in playbook at capture time (updatedAt === undefined)
  store.deletePlaybook('builtin-k8s-workload-recovery');
  const entityId = platform.topology().entities[0]!.id;

  const paused1 = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused1.status, 'awaiting_approval');
  assert.equal(paused1.plannedRemediations[0]!.executionPlan?.playbookUpdatedAt, undefined);
  assert.ok(paused1.plannedRemediations[0]!.executionPlan?.playbookFingerprint);
  assert.ok(paused1.plannedRemediations[0]!.executionPlan?.connectorConfigHash);

  let rsGetCount = 0;
  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGetCount += 1;
      // 1st GET = revalidateExecutionPlan, 2nd GET = rollbackDeployment preparatory GET right before beforeDispatch!
      if (rsGetCount === 2) {
        const builtin = BUILTIN_PLAYBOOKS.find((b) => b.id === 'builtin-k8s-workload-recovery')!;
        platform.updatePlaybook(builtin.id, {
          name: builtin.name,
          description: 'First override created mid-flight',
          instructions: builtin.instructions,
          enabled: true,
          mode: 'approval_required',
          match: builtin.match,
          steps: builtin.steps,
        });
      }
    }
  };

  await assert.rejects(
    () => platform.approveRemediation(paused1.id, { decision: 'approve' }),
    /Playbook .* changed before dispatch/i,
  );
  assert.equal(rsGetCount, 2);
  assert.equal(state.patches.length, 0, 'first override of built-in playbook during preparatory GET must block PATCH');

  // Part 2: Disabling the connector during preparatory GETs blocks PATCH in beforeDispatch!
  state.onGet = undefined;
  const paused2 = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused2.status, 'awaiting_approval');

  const connId = paused2.plannedRemediations[0]!.executionPlan!.connectorId;
  const storedConn = store.get(connId)!;
  rsGetCount = 0;
  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGetCount += 1;
      if (rsGetCount === 2) {
        store.update(connId, {
          name: storedConn.name,
          enabled: false,
          intervalMinutes: storedConn.intervalMinutes,
          config: storedConn.config,
        });
      }
    }
  };

  await assert.rejects(
    () => platform.approveRemediation(paused2.id, { decision: 'approve' }),
    /Connector .* is disabled; dispatch blocked before PATCH/i,
  );
  assert.equal(rsGetCount, 2);
  assert.equal(state.patches.length, 0, 'disabled connector during preparatory GET must block PATCH');
  await platform.stop();
});

test('Round 5 / Astra P1-6: single-credential connector with unreadable kube-system UID (403) fails closed as stale without sending PATCH', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = undefined;
  state.kubeSystemStatus = 403;
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p16.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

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

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  const entityId = platform.topology().entities[0]!.id;

  // Round 8 / Astra P1-1: unreadable kube-system UID during planning refuses to enter awaiting_approval (falls back to investigated/skipped).
  const blockedAtPlan = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(blockedAtPlan.status, 'investigated');
  assert.equal(blockedAtPlan.plannedRemediations[0]!.status, 'skipped');
  assert.match(blockedAtPlan.plannedRemediations[0]!.result ?? '', /cluster UID and resource UID/i);
  assert.equal(state.patches.length, 0);
  await platform.resolveIncident(blockedAtPlan.id);

  // If kube-system UID was readable during planning and later returns 403 at approval time, approval still fails closed as stale with zero PATCHes.
  state.kubeSystemUid = 'cluster-uid-p16';
  state.kubeSystemStatus = 200;
  const paused = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused.status, 'awaiting_approval');
  assert.equal(paused.plannedRemediations[0]!.executionPlan?.clusterUid, 'cluster-uid-p16');

  state.kubeSystemUid = undefined;
  state.kubeSystemStatus = 403;
  await assert.rejects(
    () => platform.approveRemediation(paused.id, { decision: 'approve' }),
    /cluster UID mismatch|Cannot verify kube-system namespace UID/i,
  );
  assert.equal(state.patches.length, 0, 'single-credential unreadable kube-system UID must fail closed with zero PATCHes');

  const afterFail = store.getIncident(paused.id)!;
  assert.equal(afterFail.status, 'failed');
  assert.equal(afterFail.plannedRemediations[0]!.status, 'stale');
  await platform.stop();
});

test('Round 5 / Astra P1-7: DaemonSet verification matches controller-revision-hash and fails during surge rollout until new-revision pods are Ready', async () => {
  const state = createBadImageRolloutState();
  state.daemonSets = [
    {
      metadata: {
        name: 'node-agent',
        namespace: 'prod',
        uid: 'ds-uid-1',
        resourceVersion: '40',
        generation: 2,
      },
      spec: {
        selector: { matchLabels: { app: 'node-agent' } },
        template: { spec: { containers: [{ name: 'agent', image: 'agent:v2' }] } },
      },
      status: {
        observedGeneration: 2,
        currentNumberScheduled: 2,
        desiredNumberScheduled: 2,
        updatedNumberScheduled: 2,
        numberReady: 2,
        numberAvailable: 2,
        numberUnavailable: 0,
      },
    },
  ];
  state.controllerRevisions = [
    {
      metadata: {
        name: 'node-agent-new222',
        namespace: 'prod',
        uid: 'cr-ds-2',
        creationTimestamp: '2026-12-30T18:55:00Z',
        labels: { 'controller-revision-hash': 'new222' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      revision: 2,
      data: { spec: { template: { spec: { containers: [{ name: 'agent', image: 'agent:v2' }] } } } },
    },
    {
      metadata: {
        name: 'node-agent-old111',
        namespace: 'prod',
        uid: 'cr-ds-1',
        creationTimestamp: '2026-12-29T10:00:00Z',
        labels: { 'controller-revision-hash': 'old111' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      revision: 1,
      data: { spec: { template: { spec: { containers: [{ name: 'agent', image: 'agent:v1' }] } } } },
    },
  ];
  // Surge rollout: 2 old-revision Ready pods + 2 new-revision Unready pods!
  state.pods = [
    {
      metadata: {
        name: 'node-agent-old-1',
        namespace: 'prod',
        uid: 'pod-old-1',
        labels: { app: 'node-agent', 'controller-revision-hash': 'old111' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v1', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
    {
      metadata: {
        name: 'node-agent-old-2',
        namespace: 'prod',
        uid: 'pod-old-2',
        labels: { app: 'node-agent', 'controller-revision-hash': 'old111' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v1', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
    {
      metadata: {
        name: 'node-agent-new-1',
        namespace: 'prod',
        uid: 'pod-new-1',
        labels: { app: 'node-agent', 'controller-revision-hash': 'new222' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v2', ready: false, restartCount: 0, state: { running: {} } }],
      },
    },
    {
      metadata: {
        name: 'node-agent-new-2',
        namespace: 'prod',
        uid: 'pod-new-2',
        labels: { app: 'node-agent', 'controller-revision-hash': 'new222' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-1', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v2', ready: false, restartCount: 0, state: { running: {} } }],
      },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-ds.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspectedSurge = await client.inspectWorkload('prod', 'node-agent', 'DaemonSet');
  assert.equal(inspectedSurge.pods.filter((p) => p.isCurrentRevision).length, 2);
  assert.deepEqual(
    inspectedSurge.pods.filter((p) => p.isCurrentRevision).map((p) => p.name).sort(),
    ['node-agent-new-1', 'node-agent-new-2'],
  );

  // Verification MUST fail while only old-revision pods are Ready!
  const surgeVerify = await client.verifyWorkloadHealth('prod', 'node-agent', 'DaemonSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'ds-uid-1',
  });
  assert.equal(surgeVerify.healthy, false, 'old-revision Ready pods must NOT mask unready new-revision DaemonSet pods');
  assert.equal(surgeVerify.timedOut, true);

  // Once new-revision pods become Ready, verification MUST pass!
  for (const pod of state.pods) {
    if (pod.metadata.labels['controller-revision-hash'] === 'new222') {
      pod.status.containerStatuses[0].ready = true;
    }
  }
  const healthyVerify = await client.verifyWorkloadHealth('prod', 'node-agent', 'DaemonSet', {
    timeoutMs: 200,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'ds-uid-1',
  });
  assert.equal(healthyVerify.healthy, true);
  assert.equal(healthyVerify.timedOut, false);
});

test('Round 5 / Fable P2: pre-PATCH block releases hourly budget so a subsequent remediation succeeds with maxAttemptsPerEntity=1', async () => {
  const state = createBadImageRolloutState();
  let rsGetCount = 0;

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-budget-release.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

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
  store.saveMonitoringConfig({
    ...store.getMonitoringConfig(),
    maxAttemptsPerEntity: 1,
    maxMutationsPerHour: 1,
  });
  const entityId = platform.topology().entities[0]!.id;

  const paused1 = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused1.status, 'awaiting_approval');

  state.onGet = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGetCount += 1;
      if (rsGetCount === 2) {
        const cfg = store.getMonitoringConfig();
        store.saveMonitoringConfig({ ...cfg, emergencyStop: true });
      }
    }
  };

  await assert.rejects(
    () => platform.approveRemediation(paused1.id, { decision: 'approve' }),
    /Emergency stop is active/i,
  );
  assert.equal(state.patches.length, 0);

  // Clear emergencyStop & hook: budget must still be 0/1 so the retry executes and resolves!
  state.onGet = undefined;
  const cfg = store.getMonitoringConfig();
  store.saveMonitoringConfig({ ...cfg, emergencyStop: false });

  const paused2 = await platform.triggerTroubleshooting({ entityId, mode: 'approval_required' });
  assert.equal(paused2.status, 'awaiting_approval');
  const resolved = await platform.approveRemediation(paused2.id, { decision: 'approve' });
  assert.equal(resolved.status, 'resolved');
  assert.equal(resolved.plannedRemediations[0]!.status, 'executed');
  assert.equal(state.patches.length, 1);

  const budgetKey = resolved.reconciledBudgetKey ?? resolved.canonicalTargetKey!;
  assert.equal(store.countRecentRemediations(new Date(0).toISOString(), budgetKey), 1);
  assert.equal(store.verifyAuditLogChain().valid, true);
  await platform.stop();
});

test('Round 6 / Astra P1-8: dangling PEM private key tail is redacted unconditionally on short (<16KB) and oversized (>16KB) pod logs', async () => {
  const shortDanglingPem =
    'MIIEpAIBAAKCAQEA1234567890abcdefSUPERSECRETKEYBODY\n-----END RSA PRIVATE KEY-----\nnormal log';
  const shortResult = truncateLogs(shortDanglingPem);
  assert.equal(shortResult.lines, '[REDACTED_PRIVATE_KEY]\nnormal log');
  assert.equal(shortResult.truncated, false);
  assert.ok(!shortResult.lines.includes('SUPERSECRETKEYBODY'));

  // Dangling PEM tail followed by a second complete PEM block in a short (<16KB) log window
  const danglingPlusComplete =
    'MIIEpAIBAAKCAQEAFIRSTSECRET\n-----END RSA PRIVATE KEY-----\nmiddle line\n-----BEGIN PRIVATE KEY-----\nSECONDSECRET\n-----END PRIVATE KEY-----\nafter line';
  const mixedResult = truncateLogs(danglingPlusComplete);
  assert.equal(mixedResult.lines, '[REDACTED_PRIVATE_KEY]\nmiddle line\n[REDACTED_PRIVATE_KEY]\nafter line');
  assert.ok(!mixedResult.lines.includes('FIRSTSECRET'));
  assert.ok(!mixedResult.lines.includes('SECONDSECRET'));

  // Oversized (>16KB) log where slicing lands mid-PEM private key
  const oversizedDangling =
    `${'prefix-noise-line\n'.repeat(1200)}-----BEGIN RSA PRIVATE KEY-----\n${'A'.repeat(2000)}\n-----END RSA PRIVATE KEY-----\ntail line`;
  const oversizedResult = truncateLogs(oversizedDangling);
  assert.equal(oversizedResult.truncated, true);
  assert.ok(oversizedResult.lines.includes('[REDACTED_PRIVATE_KEY]'));
  assert.ok(oversizedResult.lines.includes('tail line'));
  assert.ok(!oversizedResult.lines.includes('AAAA'));

  // End-to-end through collectPodLogs (simulating Kubernetes tailLines truncating before BEGIN)
  const state = createBadImageRolloutState();
  state.logsByPod['checkout-rs3-pod1'] = { current: shortDanglingPem };
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-pem-tail.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const logs = await client.collectPodLogs('prod', 'checkout-rs3-pod1', 'app', false);
  assert.equal(logs.lines, '[REDACTED_PRIVATE_KEY]\nnormal log');
  assert.ok(!logs.lines.includes('SUPERSECRETKEYBODY'));
});

test('Round 6 / Astra P1-5: DaemonSet and StatefulSet verification fails closed when controllerrevisions returns HTTP 403 and updateRevision is absent', async () => {
  const state = createBadImageRolloutState();
  state.controllerRevisionsStatus = 403;
  state.daemonSets = [
    {
      metadata: {
        name: 'node-agent',
        namespace: 'prod',
        uid: 'ds-uid-403',
        resourceVersion: '41',
        generation: 2,
      },
      spec: {
        selector: { matchLabels: { app: 'node-agent' } },
        template: { spec: { containers: [{ name: 'agent', image: 'agent:v2' }] } },
      },
      status: {
        observedGeneration: 2,
        currentNumberScheduled: 2,
        desiredNumberScheduled: 2,
        updatedNumberScheduled: 2,
        numberReady: 2,
        numberAvailable: 2,
        numberUnavailable: 0,
      },
    },
  ];
  state.pods = [
    {
      metadata: {
        name: 'node-agent-old-1',
        namespace: 'prod',
        uid: 'pod-ds-403-1',
        labels: { app: 'node-agent', 'controller-revision-hash': 'old111' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-403', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v1', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
    {
      metadata: {
        name: 'node-agent-old-2',
        namespace: 'prod',
        uid: 'pod-ds-403-2',
        labels: { app: 'node-agent', 'controller-revision-hash': 'old111' },
        ownerReferences: [{ kind: 'DaemonSet', name: 'node-agent', uid: 'ds-uid-403', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'agent', image: 'agent:v1', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-ds-403.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const inspected = await client.inspectWorkload('prod', 'node-agent', 'DaemonSet');
  assert.equal(inspected.revisionVerified, false);
  assert.equal(
    inspected.pods.every((p) => p.isCurrentRevision === false),
    true,
    'pods must not be marked isCurrentRevision=true when expected revision hash is unavailable',
  );

  const verification = await client.verifyWorkloadHealth('prod', 'node-agent', 'DaemonSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'ds-uid-403',
  });
  assert.equal(verification.healthy, false, 'DaemonSet verification must fail closed on controllerrevisions HTTP 403');
  assert.ok(
    verification.failingReasons.some((r) => /ControllerRevision discovery unavailable/i.test(r)),
    `expected ControllerRevision unavailable reason, got: ${JSON.stringify(verification.failingReasons)}`,
  );

  // StatefulSet also fails closed when controllerrevisions is 403 and status.updateRevision is absent,
  // and passes once status.updateRevision matches the pod controller-revision-hash.
  state.statefulSets = [
    {
      metadata: { name: 'db', namespace: 'prod', uid: 'sts-uid-403', resourceVersion: '51', generation: 2 },
      spec: {
        replicas: 1,
        selector: { matchLabels: { app: 'db' } },
        template: { spec: { containers: [{ name: 'pg', image: 'postgres:16.2' }] } },
      },
      status: {
        observedGeneration: 2,
        replicas: 1,
        updatedReplicas: 1,
        readyReplicas: 1,
        availableReplicas: 1,
        unavailableReplicas: 0,
      },
    },
  ];
  state.pods.push({
    metadata: {
      name: 'db-0',
      namespace: 'prod',
      uid: 'pod-db-0',
      labels: { app: 'db', 'controller-revision-hash': 'db-rev2' },
      ownerReferences: [{ kind: 'StatefulSet', name: 'db', uid: 'sts-uid-403', controller: true }],
    },
    status: {
      phase: 'Running',
      containerStatuses: [{ name: 'pg', image: 'postgres:16.2', ready: true, restartCount: 0, state: { running: {} } }],
    },
  });

  const stsFail = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-403',
  });
  assert.equal(stsFail.healthy, false, 'StatefulSet verification must fail closed when updateRevision and ControllerRevisions are both unavailable');

  state.statefulSets[0]!.status.currentRevision = 'db-rev2';
  state.statefulSets[0]!.status.updateRevision = 'db-rev2';
  const stsPass = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 200,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-403',
  });
  assert.equal(stsPass.healthy, true);
});

test('Round 6 / Astra P0-1: cross-alias active remediated_unverified incident atomically blocks second URL-alias connector with 409 even when budget remains', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-1';
  state.deployment.metadata.uid = 'dep-1';
  for (const rs of state.replicaSets) {
    rs.metadata.ownerReferences[0].uid = 'dep-1';
  }
  state.rolloutMode = 'stuck';

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const aliasUrl = url.replace('127.0.0.1', 'localhost');
  assert.notEqual(aliasUrl, url);

  const kube1Path = join(directory, 'kube-p01-alias-1.yaml');
  const kube2Path = join(directory, 'kube-p01-alias-2.yaml');
  writeFileSync(kube1Path, makeKubeconfig(url));
  writeFileSync(kube2Path, makeKubeconfig(aliasUrl));

  const snap1: Snapshot = {
    entities: [
      { id: 'cluster:alias-1', kind: 'cluster', name: 'Prod A', status: 'up', attributes: { 'API server': url } },
      { id: 'workload:dep-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-1', to: 'cluster:alias-1', relation: 'part_of' }],
  };
  const snap2: Snapshot = {
    entities: [
      { id: 'cluster:alias-2', kind: 'cluster', name: 'Prod B', status: 'up', attributes: { 'API server': aliasUrl } },
      { id: 'workload:dep-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-1', to: 'cluster:alias-2', relation: 'part_of' }],
  };

  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snap1,
  };

  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
    monitoring: {
      now: () => new Date('2026-12-30T19:00:00Z'),
      verifyOptions: { timeoutMs: 80, pollIntervalMs: 10 },
    },
  });

  const connA = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias A',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube1Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  const connB = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias B',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube2Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(connA, snap1, []);
  store.recordSuccess(connB, snap2, []);

  // Ample budget (maxAttemptsPerEntity=5) so budget alone would NOT block Connector B!
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    maxAttemptsPerEntity: 5,
    maxMutationsPerHour: 20,
  });

  const entities = platform.topology().entities.filter((e) => e.kind === 'workload');
  const entA = entities.find((e) => e.sources.includes(connA))!;
  const entB = entities.find((e) => e.sources.includes(connB))!;

  // 1. Connector A runs approval -> PATCH succeeds, stuck rollout leaves active remediated_unverified incident claiming k8s:uid-1:deployment:dep-1
  const pausedA = await platform.triggerTroubleshooting({ entityId: entA.id, mode: 'approval_required' });
  assert.equal(pausedA.status, 'awaiting_approval');
  const incA = await platform.approveRemediation(pausedA.id, { decision: 'approve' });
  assert.equal(incA.status, 'remediated_unverified');
  assert.equal(incA.reconciledBudgetKey, 'k8s:uid-1:deployment:dep-1');
  assert.equal(state.patches.length, 1);

  // Reset deployment to bad-image state for Connector B attempt
  const freshBad = createBadImageRolloutState();
  freshBad.deployment.metadata.uid = 'dep-1';
  for (const rs of freshBad.replicaSets) {
    rs.metadata.ownerReferences[0].uid = 'dep-1';
  }
  state.deployment = freshBad.deployment;
  state.replicaSets = freshBad.replicaSets;
  state.pods = freshBad.pods;
  state.rolloutMode = 'immediate_healthy';

  // 2. Connector B (different URL alias to same cluster UID uid-1) tries to open approval against dep-1 -> blocked at planning time (investigated + skipped, ZERO second PATCH!)
  const blockedB = await platform.triggerTroubleshooting({ entityId: entB.id, mode: 'approval_required' });
  assert.equal(blockedB.status, 'investigated', 'planning-time UID claim conflict must prevent awaiting_approval');
  assert.equal(blockedB.plannedRemediations[0]!.status, 'skipped');
  assert.match(blockedB.plannedRemediations[0]!.result ?? '', new RegExp(incA.id));
  assert.equal(state.patches.length, 1, 'second alias connector must NOT send a second PATCH while active incident claims UID');

  // 3. Defense-in-depth: even a pre-existing unclaimed awaiting_approval incident on Connector B is blocked at dispatch time (409 active_incident_conflict, ZERO second PATCH, ZERO extra ledger row)
  await platform.resolveIncident(blockedB.id);
  const legacyUnclaimed = store.createIncident({
    ...pausedA,
    id: 'inc-legacy-unclaimed-b',
    version: 1,
    entityId: entB.id,
    canonicalTargetKey: `k8s:api:${aliasUrl}:prod:Deployment:checkout`,
    reconciledBudgetKey: undefined,
    inspectedTarget: undefined,
    connectorId: connB,
    status: 'awaiting_approval',
    plannedRemediations: [
      {
        ...pausedA.plannedRemediations[0]!,
        status: 'pending_approval',
        executionPlan: {
          ...pausedA.plannedRemediations[0]!.executionPlan!,
          operationId: 'op-legacy-unclaimed-b',
          connectorId: connB,
          clusterName: 'Cluster Alias B',
          targetEntityId: entB.id,
          connectorConfigHash: computeConnectorConfigHash(store.get(connB)!),
        },
      },
    ],
  });
  await assert.rejects(
    () => platform.approveRemediation(legacyUnclaimed.id, { decision: 'approve' }),
    (err) => err instanceof Error && /Another active incident .* already claims target k8s:uid-1:deployment:dep-1/i.test(err.message),
  );
  assert.equal(state.patches.length, 1, 'dispatch-time defense-in-depth must NOT send a second PATCH');
  assert.equal(store.getIncident(legacyUnclaimed.id)?.status, 'awaiting_approval', 'conflict must leave Connector B incident unmutated');
  assert.equal(store.getIncident(legacyUnclaimed.id)?.plannedRemediations[0]?.status, 'pending_approval');
  const ledger = store.listRemediationAttempts('k8s:uid-1:deployment:dep-1', 10);
  assert.equal(ledger.length, 1, 'blocked cross-alias conflict must NOT consume budget or add ledger row');
  await platform.stop();
});

test('Round 6 / Astra P1-3 & Fable minor: pre-PATCH conflict, HPA refusal, and preparatory GET 503 record skipped in ledger without consuming budget or marking uncertain; no-op uncordon records patchDispatched=false', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-p13';
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p13.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [
      { id: 'workload:dep-uid-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
      { id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down' },
    ],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    maxAttemptsPerEntity: 1,
    maxMutationsPerHour: 10,
  });

  const wlEntityId = platform.topology().entities.find((e) => e.kind === 'workload')!.id;
  const nodeEntityId = platform.topology().entities.find((e) => e.kind === 'server')!.id;
  const targetBudgetKey = 'k8s:uid-p13:deployment:dep-uid-1';

  // Case 1: Write-side KubernetesConflictError BEFORE beforeDispatch (UID drifts during rollbackDeployment's preparatory GET)
  const paused1 = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
  assert.equal(paused1.status, 'awaiting_approval');
  let depGets = 0;
  state.onGet = (path) => {
    if (path.endsWith('/deployments/checkout')) {
      depGets += 1;
      // 1st GET = revalidateExecutionPlan, 2nd GET = rollbackDeployment preparatory GET before beforeDispatch
      if (depGets === 2) {
        state.deployment.metadata.uid = 'dep-uid-drifted';
      }
    }
  };
  await assert.rejects(() => platform.approveRemediation(paused1.id, { decision: 'approve' }), /UID/i);
  state.onGet = undefined;
  state.deployment.metadata.uid = 'dep-uid-1';

  const inc1 = store.getIncident(paused1.id)!;
  assert.equal(inc1.status, 'failed');
  assert.equal(inc1.plannedRemediations[0]!.status, 'stale');
  assert.equal(state.patches.length, 0);
  const op1 = inc1.plannedRemediations[0]!.executionPlan!.operationId;
  assert.equal(store.getRemediationLedgerOutcome(op1), 'skipped', 'pre-PATCH KubernetesConflictError must record skipped in ledger');
  assert.equal(store.countRecentRemediations('2026-12-30T18:00:00Z', targetBudgetKey), 0, 'budget must not be consumed');

  // Case 2: HPA refusal KubernetesClientError BEFORE beforeDispatch
  const scalePb = platform.createPlaybook({
    name: 'Scale Deployment',
    description: 'Scale unhealthy deployment',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_workload', title: 'Inspect', continueOnError: true },
      { id: 's2', action: 'k8s_scale_replicas', title: 'Scale', continueOnError: true, params: { replicas: 3 } },
    ],
  });
  state.hpas = [
    {
      metadata: { name: 'checkout-hpa', namespace: 'prod' },
      spec: { scaleTargetRef: { kind: 'Deployment', name: 'checkout' } },
    },
  ];
  const paused2 = await platform.triggerTroubleshooting({
    entityId: wlEntityId,
    playbookId: scalePb.id,
    mode: 'approval_required',
  });
  assert.equal(paused2.status, 'awaiting_approval');
  const res2 = await platform.approveRemediation(paused2.id, { decision: 'approve' });
  state.hpas = [];
  assert.equal(res2.status, 'failed');
  assert.equal(res2.plannedRemediations[0]!.status, 'failed');
  assert.equal(state.patches.length, 0);
  const op2 = res2.plannedRemediations[0]!.executionPlan!.operationId;
  assert.equal(store.getRemediationLedgerOutcome(op2), 'skipped', 'pre-PATCH HPA refusal must record skipped in ledger');
  assert.equal(store.countRecentRemediations('2026-12-30T18:00:00Z', targetBudgetKey), 0, 'budget must not be consumed');
  platform.deletePlaybook(scalePb.id);

  // Case 3: Preparatory GET HTTP 503 BEFORE beforeDispatch -> status 'failed' (NOT 'uncertain'), ledger 'skipped'!
  const paused3 = await platform.triggerTroubleshooting({
    entityId: wlEntityId,
    playbookId: 'builtin-k8s-workload-recovery',
    mode: 'approval_required',
  });
  assert.equal(paused3.status, 'awaiting_approval');
  let rsGets = 0;
  state.getStatusOverride = (path) => {
    if (path.endsWith('/replicasets')) {
      rsGets += 1;
      // 1st GET = revalidateExecutionPlan, 2nd GET = rollbackDeployment preparatory GET before beforeDispatch
      if (rsGets === 2) return 503;
    }
    return undefined;
  };
  const res3 = await platform.approveRemediation(paused3.id, { decision: 'approve' });
  state.getStatusOverride = undefined;
  assert.equal(res3.status, 'failed', 'confirmed pre-PATCH 503 must end failed, NEVER remediated_unverified');
  assert.equal(res3.plannedRemediations[0]!.status, 'failed', 'confirmed pre-PATCH 503 must NOT mark remediation uncertain');
  assert.equal(state.patches.length, 0);
  const op3 = res3.plannedRemediations[0]!.executionPlan!.operationId;
  assert.equal(store.getRemediationLedgerOutcome(op3), 'skipped', 'pre-PATCH GET 503 must record skipped in ledger');
  assert.equal(store.countRecentRemediations('2026-12-30T18:00:00Z', targetBudgetKey), 0, 'budget must remain 0/1 after all pre-PATCH failures');
  const audit3 = store
    .listAuditEvents(50)
    .find((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === op3);
  assert.equal(audit3?.metadata?.patchDispatched, false);
  assert.equal(audit3?.metadata?.uncertain, false);

  // Case 4: Budget is still available (0/1) so a real rollback now succeeds!
  const paused4 = await platform.triggerTroubleshooting({ entityId: wlEntityId, mode: 'approval_required' });
  const res4 = await platform.approveRemediation(paused4.id, { decision: 'approve' });
  assert.equal(res4.status, 'resolved');
  assert.equal(state.patches.length, 1);

  // Case 5 (Fable minor): No-op uncordon ("already schedulable") where beforeDispatch is never reached records ledger 'skipped' & audit patchDispatched: false
  state.nodes = [
    {
      metadata: {
        name: 'worker-1',
        uid: 'node-uid-w1',
        resourceVersion: '20',
        annotations: {
          'platform-visualizer/cordoned-at': '2026-12-30T18:00:00Z',
          'platform-visualizer/operation-id': 'op-cordon-prior',
        },
      },
      spec: { unschedulable: true },
      status: { conditions: [{ type: 'Ready', status: 'True' }] },
    },
  ];
  const uncordonPb = platform.createPlaybook({
    name: 'Uncordon Node',
    description: 'Uncordon cordoned Ready node',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_uncordon_node', title: 'Uncordon node', continueOnError: true },
    ],
  });
  const pausedNode = await platform.triggerTroubleshooting({
    entityId: nodeEntityId,
    playbookId: uncordonPb.id,
    mode: 'approval_required',
  });
  assert.equal(pausedNode.status, 'awaiting_approval');

  let nodeGets = 0;
  state.onGet = (path) => {
    if (path === '/api/v1/nodes/worker-1') {
      nodeGets += 1;
      // 1st GET = revalidateExecutionPlan (still unschedulable=true), 2nd GET = uncordonNode preparatory GET (already schedulable!)
      if (nodeGets === 2) {
        state.nodes[0]!.spec.unschedulable = false;
      }
    }
  };
  const patchesBeforeNoop = state.patches.length;
  const noopRes = await platform.approveRemediation(pausedNode.id, { decision: 'approve' });
  state.onGet = undefined;
  assert.equal(noopRes.status, 'resolved');
  assert.equal(state.patches.length, patchesBeforeNoop, 'already-schedulable no-op must send zero PATCHes');
  const opNoop = noopRes.plannedRemediations[0]!.executionPlan!.operationId;
  assert.equal(store.getRemediationLedgerOutcome(opNoop), 'skipped', 'no-op uncordon must record skipped in ledger');
  const noopAudit = store
    .listAuditEvents(50)
    .find((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === opNoop);
  assert.equal(noopAudit?.metadata?.patchDispatched, false, 'no-op uncordon audit must record patchDispatched=false');
  await platform.stop();
});

test('Round 7 / Astra P1-4: StatefulSet verifyWorkloadHealth requires availableReplicas === desiredReplicas and unavailableReplicas === 0', async () => {
  const state = createBadImageRolloutState();
  state.statefulSets = [
    {
      metadata: { name: 'db', namespace: 'prod', uid: 'sts-uid-avail', resourceVersion: '60', generation: 2 },
      spec: {
        replicas: 2,
        selector: { matchLabels: { app: 'db' } },
        template: { spec: { containers: [{ name: 'pg', image: 'postgres:16.2' }] } },
      },
      status: {
        observedGeneration: 2,
        replicas: 2,
        updatedReplicas: 2,
        readyReplicas: 2,
        currentRevision: 'db-rev2',
        updateRevision: 'db-rev2',
      },
    },
  ];
  state.pods.push(
    {
      metadata: {
        name: 'db-0',
        namespace: 'prod',
        uid: 'pod-db-avail-0',
        labels: { app: 'db', 'controller-revision-hash': 'db-rev2' },
        ownerReferences: [{ kind: 'StatefulSet', name: 'db', uid: 'sts-uid-avail', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'pg', image: 'postgres:16.2', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
    {
      metadata: {
        name: 'db-1',
        namespace: 'prod',
        uid: 'pod-db-avail-1',
        labels: { app: 'db', 'controller-revision-hash': 'db-rev2' },
        ownerReferences: [{ kind: 'StatefulSet', name: 'db', uid: 'sts-uid-avail', controller: true }],
      },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'pg', image: 'postgres:16.2', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
  );

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-sts-avail.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  // Case 1: availableReplicas omitted (undefined) -> must NOT default to readyReplicas; verification fails
  const inspectedMissing = await client.inspectWorkload('prod', 'db', 'StatefulSet');
  assert.equal(inspectedMissing.availableReplicas, 0);
  assert.equal(inspectedMissing.unavailableReplicas, 2);
  const resMissing = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-avail',
  });
  assert.equal(resMissing.healthy, false, 'omitted availableReplicas must fail StatefulSet verification');
  assert.ok(resMissing.failingReasons.some((r) => r.includes('available replicas 0/2')));

  // Case 2: availableReplicas < desiredReplicas (1 < 2) -> fails
  state.statefulSets[0]!.status.availableReplicas = 1;
  state.statefulSets[0]!.status.unavailableReplicas = 1;
  const resPartial = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-avail',
  });
  assert.equal(resPartial.healthy, false, 'availableReplicas < desiredReplicas must fail StatefulSet verification');
  assert.ok(resPartial.failingReasons.some((r) => r.includes('available replicas 1/2')));
  assert.ok(resPartial.failingReasons.some((r) => r.includes('unavailable replicas 1 > 0')));

  // Case 3: availableReplicas === desiredReplicas BUT unavailableReplicas > 0 -> fails
  state.statefulSets[0]!.status.availableReplicas = 2;
  state.statefulSets[0]!.status.unavailableReplicas = 1;
  const resUnavailable = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 80,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-avail',
  });
  assert.equal(resUnavailable.healthy, false, 'unavailableReplicas > 0 must fail StatefulSet verification');
  assert.ok(resUnavailable.failingReasons.some((r) => r.includes('unavailable replicas 1 > 0')));

  // Case 4: availableReplicas === desiredReplicas && unavailableReplicas === 0 -> passes
  state.statefulSets[0]!.status.availableReplicas = 2;
  state.statefulSets[0]!.status.unavailableReplicas = 0;
  const resHealthy = await client.verifyWorkloadHealth('prod', 'db', 'StatefulSet', {
    timeoutMs: 200,
    pollIntervalMs: 20,
    expectedGeneration: 2,
    expectedUid: 'sts-uid-avail',
  });
  assert.equal(resHealthy.healthy, true, 'StatefulSet with availableReplicas === desired and unavailableReplicas === 0 must verify healthy');
});

test('Round 7 / Astra P1-5: lowering maxCordonedNodePercent during cordonNode /api/v1/nodes discovery blocks PATCH inside beforeDispatch with zero PATCHes and skipped ledger', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-p15-cordon';
  state.nodes = [
    {
      metadata: { name: 'worker-1', uid: 'node-uid-w1', resourceVersion: '30' },
      spec: { unschedulable: false },
      status: { conditions: [{ type: 'Ready', status: 'False', reason: 'KubeletNotReady' }] },
    },
    {
      metadata: { name: 'worker-2', uid: 'node-uid-w2', resourceVersion: '31' },
      spec: { unschedulable: false },
      status: { conditions: [{ type: 'Ready', status: 'True' }] },
    },
    {
      metadata: { name: 'worker-3', uid: 'node-uid-w3', resourceVersion: '32' },
      spec: { unschedulable: false },
      status: { conditions: [{ type: 'Ready', status: 'True' }] },
    },
    {
      metadata: { name: 'worker-4', uid: 'node-uid-w4', resourceVersion: '33' },
      spec: { unschedulable: false },
      status: { conditions: [{ type: 'Ready', status: 'True' }] },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-p15-cordon.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));

  const snapshot: Snapshot = {
    entities: [{ id: 'node:worker-1', kind: 'server', name: 'worker-1', status: 'down' }],
    links: [],
  };

  const platform = setupPlatformWithSnapshot(kubeconfigPath, snapshot, { autonomousPlaybook: false });
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    maxCordonedNodePercent: 50,
    maxAttemptsPerEntity: 3,
    maxMutationsPerHour: 10,
  });

  const cordonPb = platform.createPlaybook({
    name: 'Cordon NotReady Node',
    description: 'Cordon an unhealthy node',
    instructions: '',
    enabled: true,
    mode: 'approval_required',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['server'], triggerStatus: ['down'] },
    steps: [
      { id: 's1', action: 'k8s_inspect_node', title: 'Inspect node', continueOnError: true },
      { id: 's2', action: 'k8s_cordon_node', title: 'Cordon node', continueOnError: true },
    ],
  });

  const nodeEntityId = platform.topology().entities.find((e) => e.kind === 'server')!.id;
  const paused = await platform.triggerTroubleshooting({
    entityId: nodeEntityId,
    playbookId: cordonPb.id,
    mode: 'approval_required',
  });
  assert.equal(paused.status, 'awaiting_approval');
  const opId = paused.plannedRemediations[0]!.executionPlan!.operationId;

  // Lower live maxCordonedNodePercent from 50 -> 20 while cordonNode awaits GET /api/v1/nodes.
  // Projected cordoned ratio is 1/4 = 25% (allowed by stale 50%, forbidden by live 20%).
  let nodesListSeen = 0;
  state.onGet = (path) => {
    if (path === '/api/v1/nodes') {
      nodesListSeen += 1;
      store.saveMonitoringConfig({
        ...store.getMonitoringConfig(),
        maxCordonedNodePercent: 20,
      });
    }
  };

  await assert.rejects(
    () => platform.approveRemediation(paused.id, { decision: 'approve' }),
    /maxCordonedNodePercent.*20%/i,
  );
  state.onGet = undefined;

  assert.equal(nodesListSeen, 1, 'cordonNode must have queried /api/v1/nodes before beforeDispatch');
  assert.equal(state.patches.length, 0, 'beforeDispatch must block cordon PATCH with zero PATCHes sent');
  assert.equal(store.getRemediationLedgerOutcome(opId), 'skipped', 'blocked cordon must record skipped in ledger');

  const stored = store.getIncident(paused.id)!;
  assert.equal(stored.status, 'failed', 'pre-PATCH cordon block must NOT mark incident remediated_unverified');
  assert.equal(stored.plannedRemediations[0]!.status, 'skipped', 'pre-PATCH cordon block must NOT mark remediation uncertain');
  const audit = store
    .listAuditEvents(50)
    .find((e) => e.action === 'monitoring.remediation.outcome' && e.metadata?.operationId === opId);
  assert.equal(audit?.metadata?.patchDispatched, false);
  assert.equal(audit?.metadata?.uncertain, false);
  await platform.stop();
});

test('Round 7 / Astra P1-2: awaiting_approval claims live UID atomically at planning time and blocks cross-alias approval plans and autonomous runs with ZERO PATCH', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-1';
  state.deployment.metadata.uid = 'dep-1';
  for (const rs of state.replicaSets) {
    rs.metadata.ownerReferences[0].uid = 'dep-1';
  }

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const aliasUrl = url.replace('127.0.0.1', 'localhost');
  assert.notEqual(aliasUrl, url);

  const kube1Path = join(directory, 'kube-r7-p12-a.yaml');
  const kube2Path = join(directory, 'kube-r7-p12-b.yaml');
  writeFileSync(kube1Path, makeKubeconfig(url));
  writeFileSync(kube2Path, makeKubeconfig(aliasUrl));

  const snap1: Snapshot = {
    entities: [
      { id: 'cluster:r7-a', kind: 'cluster', name: 'Prod A', status: 'up', attributes: { 'API server': url } },
      { id: 'workload:dep-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-1', to: 'cluster:r7-a', relation: 'part_of' }],
  };
  const snap2: Snapshot = {
    entities: [
      { id: 'cluster:r7-b', kind: 'cluster', name: 'Prod B', status: 'up', attributes: { 'API server': aliasUrl } },
      { id: 'workload:dep-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-1', to: 'cluster:r7-b', relation: 'part_of' }],
  };

  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snap1,
  };

  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
    monitoring: {
      now: () => new Date('2026-12-30T19:00:00Z'),
      verifyOptions: { timeoutMs: 80, pollIntervalMs: 10 },
    },
  });

  const connA = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias A',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube1Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  const connB = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias B',
    enabled: true,
    intervalMinutes: 15,
    config: { path: kube2Path, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(connA, snap1, []);
  store.recordSuccess(connB, snap2, []);

  // Ample budget (maxAttemptsPerEntity=5) so budget alone would never block Connector B
  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    remediationEnabled: true,
    maxAttemptsPerEntity: 5,
    maxMutationsPerHour: 20,
  });

  const autoPb = platform.createPlaybook({
    name: 'Autonomous K8s Recovery',
    description: 'Autonomous workload recovery',
    instructions: '',
    enabled: true,
    mode: 'autonomous',
    match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
    steps: BUILTIN_PLAYBOOKS[0]!.steps,
  });

  const entities = platform.topology().entities.filter((e) => e.kind === 'workload');
  const entA = entities.find((e) => e.sources.includes(connA))!;
  const entB = entities.find((e) => e.sources.includes(connB))!;

  // 1. Connector A opens an awaiting_approval incident -> claims k8s:uid-1:deployment:dep-1 IMMEDIATELY at planning time!
  const pausedA = await platform.triggerTroubleshooting({ entityId: entA.id, mode: 'approval_required' });
  assert.equal(pausedA.status, 'awaiting_approval');
  assert.equal(pausedA.reconciledBudgetKey, 'k8s:uid-1:deployment:dep-1');
  assert.equal(state.patches.length, 0);

  // 2. Connector B (different API URL alias to SAME cluster UID uid-1) tries to open an approval_required plan -> blocked at planning time with ZERO PATCH!
  const blockedApprovalB = await platform.triggerTroubleshooting({ entityId: entB.id, mode: 'approval_required' });
  assert.equal(blockedApprovalB.status, 'investigated', 'conflicting approval plan must transition to investigated instead of awaiting_approval');
  assert.equal(blockedApprovalB.plannedRemediations[0]!.status, 'skipped');
  assert.match(blockedApprovalB.plannedRemediations[0]!.result ?? '', new RegExp(pausedA.id));
  assert.equal(blockedApprovalB.reconciledBudgetKey, undefined);
  assert.equal(state.patches.length, 0, 'planning-time conflict must send ZERO PATCHes');

  // Resolve Connector B's investigated incident so Connector B can attempt autonomous execution while Connector A is STILL awaiting_approval
  await platform.resolveIncident(blockedApprovalB.id);

  // 3. Connector B tries to execute autonomous remediation against dep-1 -> blocked by Connector A's pending claim with ZERO PATCH and ZERO ledger rows!
  const blockedAutoB = await platform.triggerTroubleshooting({
    entityId: entB.id,
    playbookId: autoPb.id,
    mode: 'autonomous',
  });
  assert.equal(blockedAutoB.status, 'failed');
  assert.match(blockedAutoB.lastError ?? '', new RegExp(`Another active incident \\(${pausedA.id}, status=awaiting_approval\\) already claims target k8s:uid-1:deployment:dep-1`));
  assert.equal(state.patches.length, 0, 'autonomous remediation must send ZERO PATCHes while Connector A holds awaiting_approval claim');
  assert.equal(store.listRemediationAttempts('k8s:uid-1:deployment:dep-1', 10).length, 0, 'blocked autonomous attempt must create ZERO ledger rows');
  await platform.stop();
});

test('Round 8 / Fable P2-4: scan() sweeps expired awaiting_approval incidents to failed/expired and releases live UID claim for alias remediation', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-expire-1';
  state.deployment!.metadata.uid = 'dep-expire-1';
  state.deployment!.metadata.name = 'checkout';
  state.deployment!.metadata.namespace = 'prod';
  for (const rs of state.replicaSets) {
    rs.metadata.ownerReferences[0].uid = 'dep-expire-1';
  }

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const altUrl = url.replace('127.0.0.1', 'localhost');

  const kcA = join(directory, 'kc-expire-a.yaml');
  const kcB = join(directory, 'kc-expire-b.yaml');
  writeFileSync(kcA, makeKubeconfig(url));
  writeFileSync(kcB, makeKubeconfig(altUrl));

  const snapA: Snapshot = {
    entities: [
      { id: 'cluster:alias-a', kind: 'cluster', name: 'alias-a', status: 'up', attributes: { 'API server': url } },
      { id: 'workload:dep-expire-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-expire-1', to: 'cluster:alias-a', relation: 'part_of' }],
  };
  const snapB: Snapshot = {
    entities: [
      { id: 'cluster:alias-b', kind: 'cluster', name: 'alias-b', status: 'up', attributes: { 'API server': altUrl } },
      { id: 'workload:dep-expire-1', kind: 'workload', name: 'checkout', group: 'prod', status: 'down', attributes: { Type: 'Deployment' } },
    ],
    links: [{ from: 'workload:dep-expire-1', to: 'cluster:alias-b', relation: 'part_of' }],
  };

  let nowMs = Date.parse('2026-12-30T19:00:00.000Z');
  const staticK8sConnector: ConnectorDefinition = {
    ...kubernetes,
    collect: async () => snapA,
  };
  const platform = new Platform(store, new Map([['kubernetes', staticK8sConnector]]), {
    monitoring: {
      now: () => new Date(nowMs),
      verifyOptions: { timeoutMs: 80, pollIntervalMs: 10 },
    },
  });

  const connA = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias A',
    enabled: true,
    intervalMinutes: 5,
    config: { path: kcA, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  const connB = store.create({
    type: 'kubernetes',
    name: 'Cluster Alias B',
    enabled: true,
    intervalMinutes: 5,
    config: { path: kcB, kubeconfig: '', context: 'test-cluster', exclude: '' },
  });
  store.recordSuccess(connA, snapA, []);
  store.recordSuccess(connB, snapB, []);

  store.saveMonitoringConfig({
    ...DEFAULT_MONITORING_CONFIG,
    enabled: false,
    remediationEnabled: true,
    maxAttemptsPerEntity: 5,
    maxMutationsPerHour: 20,
  });

  const entities = platform.topology().entities.filter((e) => e.kind === 'workload');
  const entA = entities.find((e) => e.sources.includes(connA))!;
  const entB = entities.find((e) => e.sources.includes(connB))!;

  // 1. Connector A opens an awaiting_approval incident claiming k8s:uid-expire-1:deployment:dep-expire-1
  const pausedA = await platform.triggerTroubleshooting({ entityId: entA.id, mode: 'approval_required' });
  assert.equal(pausedA.status, 'awaiting_approval');
  assert.equal(pausedA.reconciledBudgetKey, 'k8s:uid-expire-1:deployment:dep-expire-1');
  assert.ok(pausedA.approvalExpiresAt, 'awaiting_approval incident must have approvalExpiresAt');

  // 2. While still unexpired, Connector B is blocked by Connector A's live UID claim
  const blockedB = await platform.triggerTroubleshooting({ entityId: entB.id, mode: 'approval_required' });
  assert.equal(blockedB.status, 'investigated');
  assert.equal(blockedB.plannedRemediations[0]!.status, 'skipped');
  await platform.resolveIncident(blockedB.id);

  // 3. Advance clock past approvalExpiresAt and run scan() -> sweeps Connector A's incident to failed/expired and releases its UID claim!
  nowMs = Date.parse(pausedA.approvalExpiresAt!) + 60_000;
  await platform.scanMonitoring();

  const sweptA = store.getIncident(pausedA.id)!;
  assert.equal(sweptA.status, 'failed', 'expired awaiting_approval incident must be swept to failed');
  assert.equal(sweptA.lastError, 'Approval plan expired');
  assert.equal(sweptA.plannedRemediations[0]!.status, 'expired');
  assert.equal(sweptA.plannedRemediations[0]!.result, 'Approval plan expired before operator decision');
  assert.ok(sweptA.timeline.some((t) => t.status === 'warning' && t.title === 'Approval plan expired'));

  // 4. Now Connector B can claim the target UID cleanly!
  const pausedB = await platform.triggerTroubleshooting({ entityId: entB.id, mode: 'approval_required' });
  assert.equal(pausedB.status, 'awaiting_approval', 'Connector B must be able to claim target UID after expired approval is swept');
  assert.equal(pausedB.reconciledBudgetKey, 'k8s:uid-expire-1:deployment:dep-expire-1');
  assert.equal(pausedB.plannedRemediations[0]!.status, 'pending_approval');

  await platform.stop();
});

test('Round 9 / Astra R8 P1-2: verifyWorkloadHealth returns resourceUid and clusterUid and fails closed when expectedUid is set but workload uid is missing', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-verify-meta-1';
  state.deployment.metadata.uid = 'dep-uid-meta-1';
  state.deployment.metadata.generation = 2;
  state.deployment.spec.replicas = 1;
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 1,
    updatedReplicas: 1,
    readyReplicas: 1,
    availableReplicas: 1,
    unavailableReplicas: 0,
  };
  state.replicaSets[0]!.metadata.ownerReferences = [
    { kind: 'Deployment', name: 'checkout', uid: 'dep-uid-meta-1', controller: true },
  ];
  state.pods = [
    {
      metadata: {
        name: 'checkout-def222-p1',
        namespace: 'prod',
        uid: 'pod-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
      },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'checkout:v1.5.0' }] },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'app', image: 'checkout:v1.5.0', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
  ];

  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-verify-meta.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const client = createKubernetesClient(conn);

  const healthy = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 200,
    pollIntervalMs: 20,
    expectedUid: 'dep-uid-meta-1',
    expectedGeneration: 2,
  });
  assert.equal(healthy.healthy, true);
  assert.equal(healthy.resourceUid, 'dep-uid-meta-1');
  assert.equal(healthy.clusterUid, 'uid-verify-meta-1');

  // Missing metadata.uid with expectedUid MUST fail closed!
  state.deployment.metadata.uid = '';
  const missingUid = await client.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 200,
    pollIntervalMs: 20,
    expectedUid: 'dep-uid-meta-1',
    expectedGeneration: 2,
  });
  assert.equal(missingUid.healthy, false, 'missing metadata.uid must fail closed when expectedUid is provided');
  assert.ok(missingUid.failingReasons.some((r) => r.includes('workload UID unreadable')));
});

test('Round 14 / Astra R13 P1-2: real verifyWorkloadHealth invokes onBeforePoll before each inspectWorkload GET so down observation during final healthy poll contradicts recovery', async () => {
  const state = createBadImageRolloutState();
  state.kubeSystemUid = 'uid-r13-p12';
  state.deployment.metadata.uid = 'dep-r13-p12';
  state.deployment.metadata.generation = 2;
  state.deployment.spec.replicas = 1;
  state.deployment.status = {
    observedGeneration: 2,
    replicas: 1,
    updatedReplicas: 1,
    readyReplicas: 0,
    availableReplicas: 0,
    unavailableReplicas: 1,
  };
  for (const rs of state.replicaSets) {
    rs.metadata.ownerReferences = [
      { kind: 'Deployment', name: 'checkout', uid: 'dep-r13-p12', controller: true },
    ];
  }
  state.pods = [
    {
      metadata: {
        name: 'checkout-def222-p1',
        namespace: 'prod',
        uid: 'pod-1',
        labels: { app: 'checkout' },
        ownerReferences: [{ kind: 'ReplicaSet', name: 'checkout-def222', uid: 'rs-2', controller: true }],
      },
      spec: { nodeName: 'worker-1', containers: [{ name: 'app', image: 'checkout:v1.5.0' }] },
      status: {
        phase: 'Running',
        containerStatuses: [{ name: 'app', image: 'checkout:v1.5.0', ready: true, restartCount: 0, state: { running: {} } }],
      },
    },
  ];

  let pollEvents: string[] = [];
  let depGetCount = 0;
  const { server, url } = await startMockK8sServer(state);
  activeServer = server;
  const kubeconfigPath = join(directory, 'kubeconfig-r13-p12.yaml');
  writeFileSync(kubeconfigPath, makeKubeconfig(url));
  const conn = await connectionFromConnectorConfig({ path: kubeconfigPath, kubeconfig: '', context: 'test-cluster' });
  const rawClient = createKubernetesClient(conn);

  // Wrap inspectWorkload on the real verifyWorkloadHealth? No — test real verifyWorkloadHealth directly!
  // On poll 1 deployment is unhealthy (readyReplicas=0); between poll 1 and poll 2 it becomes healthy,
  // and onBeforePoll fires synchronously before EACH inspectWorkload GET!
  const result = await rawClient.verifyWorkloadHealth('prod', 'checkout', 'Deployment', {
    timeoutMs: 1_000,
    pollIntervalMs: 15,
    expectedUid: 'dep-r13-p12',
    expectedGeneration: 2,
    onBeforePoll: () => {
      depGetCount += 1;
      pollEvents.push(`before-poll-${depGetCount}`);
      if (depGetCount === 2) {
        state.deployment.status = {
          observedGeneration: 2,
          replicas: 1,
          updatedReplicas: 1,
          readyReplicas: 1,
          availableReplicas: 1,
          unavailableReplicas: 0,
        };
      }
    },
  });
  assert.equal(result.healthy, true);
  assert.deepEqual(pollEvents, ['before-poll-1', 'before-poll-2'], 'onBeforePoll must run synchronously before each poll');
});
