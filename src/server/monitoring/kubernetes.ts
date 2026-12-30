import { readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { text, type Config } from '../connectors/contract.ts';
import { readKubeconfig } from '../connectors/kubernetes.ts';
import { HttpError, request, requestJson, type RequestOptions } from '../io.ts';

const DEFAULT_KUBECONFIG = join(homedir(), '.kube', 'config');
const MAX_EVENTS = 20;
const MAX_LOG_BYTES = 4096;

export const WORKLOAD_KINDS = ['Deployment', 'StatefulSet', 'DaemonSet'] as const;
export type WorkloadKind = (typeof WORKLOAD_KINDS)[number];

export interface KubernetesConnection {
  server: string;
  tls: RequestOptions['tls'];
  headers: Record<string, string>;
  name: string;
}

export interface ContainerStateSummary {
  name: string;
  image: string;
  ready: boolean;
  restartCount: number;
  state: 'running' | 'waiting' | 'terminated' | 'unknown';
  reason?: string;
  message?: string;
  lastTerminationReason?: string;
  exitCode?: number;
}

export interface PodInspection {
  name: string;
  phase: string;
  ready: boolean;
  restarts: number;
  nodeName?: string;
  createdAt?: string;
  containers: ContainerStateSummary[];
  failingReasons: string[];
}

export interface ReplicaSetSummary {
  name: string;
  revision: number;
  replicas: number;
  readyReplicas: number;
  createdAt?: string;
  images: string[];
  changeCause?: string;
  manager?: string;
  managedAt?: string;
}

export interface RevisionDiff {
  fromRevision: number;
  toRevision: number;
  fromReplicaSet: string;
  toReplicaSet: string;
  changedAt?: string;
  actor?: string;
  changeCause?: string;
  changes: string[];
}

export interface WorkloadInspection {
  namespace: string;
  name: string;
  workloadKind: WorkloadKind;
  desiredReplicas: number;
  readyReplicas: number;
  availableReplicas: number;
  unavailableReplicas: number;
  currentRevision?: number;
  previousRevision?: number;
  replicaSets: ReplicaSetSummary[];
  revisionDiff?: RevisionDiff;
  pods: PodInspection[];
  failingReasons: string[];
  images: string[];
  manager?: string;
  managedAt?: string;
  changeCause?: string;
  summary: string;
}

export interface K8sEventSummary {
  type: string;
  reason: string;
  message: string;
  count: number;
  involvedKind: string;
  involvedName: string;
  timestamp?: string;
}

export interface PodLogCollection {
  podName: string;
  containerName?: string;
  previous: boolean;
  lines: string;
  truncated: boolean;
}

export interface NodeConditionSummary {
  type: string;
  status: string;
  reason?: string;
  message?: string;
  lastTransitionTime?: string;
}

export interface NodeInspection {
  name: string;
  ready: boolean;
  unschedulable: boolean;
  conditions: NodeConditionSummary[];
  failingConditions: NodeConditionSummary[];
  taints: string[];
  capacity: Record<string, string>;
  allocatable: Record<string, string>;
  pods: { name: string; namespace: string; phase: string; ready: boolean }[];
  summary: string;
}

export interface RollbackResult {
  rolledBackFrom: number;
  rolledBackTo: number;
  targetReplicaSet: string;
  restoredImages: string[];
  summary: string;
}

export interface RestartResult {
  workloadKind: WorkloadKind;
  name: string;
  namespace: string;
  restartedAt: string;
  summary: string;
}

export interface ScaleResult {
  workloadKind: 'Deployment' | 'StatefulSet';
  name: string;
  namespace: string;
  previousReplicas?: number;
  replicas: number;
  summary: string;
}

export interface CordonResult {
  nodeName: string;
  alreadyCordoned: boolean;
  summary: string;
}

export interface VerifyHealthResult {
  healthy: boolean;
  readyReplicas: number;
  desiredReplicas: number;
  summary: string;
  failingReasons: string[];
}

export interface KubernetesOperations {
  inspectWorkload(namespace: string, name: string, workloadKind: WorkloadKind, signal?: AbortSignal): Promise<WorkloadInspection>;
  collectEvents(namespace: string | undefined, involvedObjectName?: string, signal?: AbortSignal): Promise<K8sEventSummary[]>;
  collectPodLogs(
    namespace: string,
    podName: string,
    containerName?: string,
    preferPrevious?: boolean,
    signal?: AbortSignal,
  ): Promise<PodLogCollection>;
  inspectNode(nodeName: string, signal?: AbortSignal): Promise<NodeInspection>;
  rollbackDeployment(namespace: string, name: string, targetRevision?: number, signal?: AbortSignal): Promise<RollbackResult>;
  restartWorkload(namespace: string, name: string, workloadKind: WorkloadKind, signal?: AbortSignal): Promise<RestartResult>;
  scaleWorkload(namespace: string, name: string, workloadKind: WorkloadKind, replicas: number, signal?: AbortSignal): Promise<ScaleResult>;
  cordonNode(nodeName: string, signal?: AbortSignal): Promise<CordonResult>;
  verifyWorkloadHealth(namespace: string, name: string, workloadKind: WorkloadKind, signal?: AbortSignal): Promise<VerifyHealthResult>;
}

interface K8sManagedField {
  manager?: string;
  operation?: string;
  time?: string;
}

interface K8sMeta {
  name: string;
  namespace?: string;
  uid?: string;
  creationTimestamp?: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
  ownerReferences?: { kind: string; name: string; uid?: string; controller?: boolean }[];
  managedFields?: K8sManagedField[];
}

interface K8sEnvVar {
  name: string;
  value?: string;
  valueFrom?: {
    secretKeyRef?: { name?: string; key?: string };
    configMapKeyRef?: { name?: string; key?: string };
    fieldRef?: { fieldPath?: string };
    resourceFieldRef?: { resource?: string };
  };
}

interface K8sProbe {
  httpGet?: { path?: string; port?: string | number; scheme?: string };
  tcpSocket?: { port?: string | number };
  exec?: { command?: string[] };
  initialDelaySeconds?: number;
  periodSeconds?: number;
  timeoutSeconds?: number;
  failureThreshold?: number;
  successThreshold?: number;
}

interface K8sContainerSpec {
  name: string;
  image?: string;
  command?: string[];
  args?: string[];
  env?: K8sEnvVar[];
  envFrom?: { configMapRef?: { name?: string }; secretRef?: { name?: string } }[];
  resources?: {
    limits?: Record<string, string>;
    requests?: Record<string, string>;
  };
  livenessProbe?: K8sProbe;
  readinessProbe?: K8sProbe;
  startupProbe?: K8sProbe;
}

interface K8sPodTemplateSpec {
  metadata?: {
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
  };
  spec?: {
    containers?: K8sContainerSpec[];
    initContainers?: K8sContainerSpec[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

interface K8sWorkloadResource {
  metadata: K8sMeta;
  spec?: {
    replicas?: number;
    selector?: { matchLabels?: Record<string, string> };
    template?: K8sPodTemplateSpec;
  };
  status?: {
    replicas?: number;
    readyReplicas?: number;
    availableReplicas?: number;
    unavailableReplicas?: number;
    desiredNumberScheduled?: number;
    numberReady?: number;
    numberAvailable?: number;
    numberUnavailable?: number;
  };
}

interface K8sReplicaSet {
  metadata: K8sMeta;
  spec?: {
    replicas?: number;
    template?: K8sPodTemplateSpec;
  };
  status?: {
    replicas?: number;
    readyReplicas?: number;
  };
}

interface K8sContainerState {
  running?: { startedAt?: string };
  waiting?: { reason?: string; message?: string };
  terminated?: { reason?: string; message?: string; exitCode?: number };
}

interface K8sContainerStatus {
  name: string;
  image?: string;
  ready?: boolean;
  restartCount?: number;
  state?: K8sContainerState;
  lastState?: K8sContainerState;
}

interface K8sPod {
  metadata: K8sMeta;
  spec?: {
    nodeName?: string;
    containers?: K8sContainerSpec[];
  };
  status?: {
    phase?: string;
    containerStatuses?: K8sContainerStatus[];
    initContainerStatuses?: K8sContainerStatus[];
  };
}

interface K8sEvent {
  metadata: K8sMeta;
  type?: string;
  reason?: string;
  message?: string;
  count?: number;
  eventTime?: string;
  lastTimestamp?: string;
  firstTimestamp?: string;
  involvedObject?: { kind?: string; name?: string; namespace?: string };
}

interface K8sNode {
  metadata: K8sMeta;
  spec?: {
    unschedulable?: boolean;
    taints?: { key: string; value?: string; effect: string }[];
  };
  status?: {
    conditions?: {
      type: string;
      status: string;
      reason?: string;
      message?: string;
      lastTransitionTime?: string;
    }[];
    capacity?: Record<string, string>;
    allocatable?: Record<string, string>;
  };
}

interface K8sList<T> {
  items: T[];
}

export async function connectionFromConnectorConfig(
  config: Config,
  signal?: AbortSignal,
): Promise<KubernetesConnection> {
  const path = (text(config, 'path') || DEFAULT_KUBECONFIG).replace(/^~(?=\/)/, homedir());
  const source = text(config, 'kubeconfig') || (await readFile(path, 'utf8'));
  return readKubeconfig(source, text(config, 'context'), dirname(path), signal);
}

export function parseWorkloadKind(raw: unknown): WorkloadKind {
  if (raw === 'StatefulSet' || raw === 'DaemonSet' || raw === 'Deployment') return raw;
  return 'Deployment';
}

function workloadResourcePlural(workloadKind: WorkloadKind): 'deployments' | 'statefulsets' | 'daemonsets' {
  switch (workloadKind) {
    case 'Deployment':
      return 'deployments';
    case 'StatefulSet':
      return 'statefulsets';
    case 'DaemonSet':
      return 'daemonsets';
    default: {
      const _exhaustive: never = workloadKind;
      throw new Error(`Unsupported workload kind: ${String(_exhaustive)}`);
    }
  }
}

function workloadPath(namespace: string, name: string, workloadKind: WorkloadKind): string {
  const plural = workloadResourcePlural(workloadKind);
  return `/apis/apps/v1/namespaces/${encodeURIComponent(namespace)}/${plural}/${encodeURIComponent(name)}`;
}

function wrapRbacError(error: unknown, verb: string, resource: string, apiGroup?: string): never {
  if (error instanceof HttpError && (error.status === 401 || error.status === 403)) {
    const groupText = apiGroup ? ` in API group "${apiGroup}"` : '';
    throw new Error(
      `Kubernetes RBAC denied "${verb}" on "${resource}"${groupText} (HTTP ${error.status}). Grant the connector ServiceAccount or user "${verb}" permission on "${resource}"${groupText}.`,
    );
  }
  throw error;
}

function extractRevision(meta: K8sMeta | undefined): number {
  const raw = meta?.annotations?.['deployment.kubernetes.io/revision'];
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  return Number.isFinite(parsed) ? parsed : 0;
}

function extractManager(meta: K8sMeta | undefined): { manager?: string; managedAt?: string } {
  const fields = meta?.managedFields ?? [];
  if (fields.length === 0) return {};
  const candidates = fields.filter((f) => f.manager && (f.operation === 'Update' || f.operation === 'Apply'));
  const pool = candidates.length > 0 ? candidates : fields.filter((f) => f.manager);
  const sorted = [...pool].sort((a, b) => (b.time ?? '').localeCompare(a.time ?? ''));
  const latest = sorted[0];
  return latest ? { manager: latest.manager, managedAt: latest.time } : {};
}

function envSignature(env: K8sEnvVar): string {
  if (env.valueFrom?.secretKeyRef) {
    return `secret:${env.valueFrom.secretKeyRef.name ?? '?'}/${env.valueFrom.secretKeyRef.key ?? '?'}`;
  }
  if (env.valueFrom?.configMapKeyRef) {
    return `configMap:${env.valueFrom.configMapKeyRef.name ?? '?'}/${env.valueFrom.configMapKeyRef.key ?? '?'}`;
  }
  if (env.valueFrom?.fieldRef) {
    return `fieldRef:${env.valueFrom.fieldRef.fieldPath ?? '?'}`;
  }
  if (env.valueFrom?.resourceFieldRef) {
    return `resourceFieldRef:${env.valueFrom.resourceFieldRef.resource ?? '?'}`;
  }
  return 'literal';
}

function envChanged(prev: K8sEnvVar, curr: K8sEnvVar): boolean {
  const prevSig = envSignature(prev);
  const currSig = envSignature(curr);
  if (prevSig !== currSig) return true;
  if (prevSig === 'literal') return (prev.value ?? '') !== (curr.value ?? '');
  return false;
}

function probeSignature(probe: K8sProbe | undefined): string {
  if (!probe) return '';
  return JSON.stringify({
    httpGet: probe.httpGet,
    tcpSocket: probe.tcpSocket,
    exec: probe.exec?.command ? { argc: probe.exec.command.length, cmd: probe.exec.command[0] } : undefined,
    initialDelaySeconds: probe.initialDelaySeconds,
    periodSeconds: probe.periodSeconds,
    timeoutSeconds: probe.timeoutSeconds,
    failureThreshold: probe.failureThreshold,
    successThreshold: probe.successThreshold,
  });
}

function diffPodTemplates(previous: K8sPodTemplateSpec | undefined, current: K8sPodTemplateSpec | undefined): string[] {
  const diffs: string[] = [];
  const prevContainers = new Map((previous?.spec?.containers ?? []).map((c) => [c.name, c]));
  const currContainers = new Map((current?.spec?.containers ?? []).map((c) => [c.name, c]));
  const allNames = [...new Set([...prevContainers.keys(), ...currContainers.keys()])].sort();

  for (const name of allNames) {
    const prev = prevContainers.get(name);
    const curr = currContainers.get(name);
    if (!prev && curr) {
      diffs.push(`Container "${name}" added (${curr.image ?? 'unknown image'})`);
      continue;
    }
    if (prev && !curr) {
      diffs.push(`Container "${name}" removed`);
      continue;
    }
    if (!prev || !curr) continue;

    if ((prev.image ?? '') !== (curr.image ?? '')) {
      diffs.push(`Container "${name}" image changed: ${prev.image ?? '(none)'} -> ${curr.image ?? '(none)'}`);
    }

    const prevEnvs = new Map((prev.env ?? []).map((e) => [e.name, e]));
    const currEnvs = new Map((curr.env ?? []).map((e) => [e.name, e]));
    const envNames = [...new Set([...prevEnvs.keys(), ...currEnvs.keys()])].sort();
    for (const envName of envNames) {
      const pEnv = prevEnvs.get(envName);
      const cEnv = currEnvs.get(envName);
      if (!pEnv && cEnv) {
        const src = envSignature(cEnv);
        diffs.push(`Container "${name}" env var "${envName}" added (${src === 'literal' ? 'value set' : src})`);
      } else if (pEnv && !cEnv) {
        diffs.push(`Container "${name}" env var "${envName}" removed`);
      } else if (pEnv && cEnv && envChanged(pEnv, cEnv)) {
        const prevSrc = envSignature(pEnv);
        const currSrc = envSignature(cEnv);
        if (prevSrc !== currSrc) {
          diffs.push(`Container "${name}" env var "${envName}" source changed (${prevSrc} -> ${currSrc})`);
        } else {
          diffs.push(`Container "${name}" env var "${envName}" value modified`);
        }
      }
    }

    for (const section of ['limits', 'requests'] as const) {
      const prevRes = prev.resources?.[section] ?? {};
      const currRes = curr.resources?.[section] ?? {};
      const keys = [...new Set([...Object.keys(prevRes), ...Object.keys(currRes)])].sort();
      for (const key of keys) {
        if (prevRes[key] !== currRes[key]) {
          diffs.push(`Container "${name}" resources.${section}.${key} changed: ${prevRes[key] ?? 'unset'} -> ${currRes[key] ?? 'unset'}`);
        }
      }
    }

    for (const probeKey of ['livenessProbe', 'readinessProbe', 'startupProbe'] as const) {
      const prevSig = probeSignature(prev[probeKey]);
      const currSig = probeSignature(curr[probeKey]);
      if (prevSig !== currSig) {
        if (!prevSig) diffs.push(`Container "${name}" ${probeKey} added`);
        else if (!currSig) diffs.push(`Container "${name}" ${probeKey} removed`);
        else diffs.push(`Container "${name}" ${probeKey} configuration changed`);
      }
    }

    if (JSON.stringify(prev.command ?? []) !== JSON.stringify(curr.command ?? [])) {
      diffs.push(`Container "${name}" command changed`);
    }
    if (JSON.stringify(prev.args ?? []) !== JSON.stringify(curr.args ?? [])) {
      diffs.push(`Container "${name}" args changed`);
    }
  }

  return diffs;
}

function summarizeContainerStatus(
  spec: K8sContainerSpec | undefined,
  status: K8sContainerStatus | undefined,
): ContainerStateSummary {
  const name = status?.name ?? spec?.name ?? 'unknown';
  const image = status?.image ?? spec?.image ?? '';
  const ready = status?.ready === true;
  const restartCount = status?.restartCount ?? 0;

  let state: ContainerStateSummary['state'] = 'unknown';
  let reason: string | undefined;
  let message: string | undefined;
  let exitCode: number | undefined;

  if (status?.state?.waiting) {
    state = 'waiting';
    reason = status.state.waiting.reason;
    message = status.state.waiting.message;
  } else if (status?.state?.terminated) {
    state = 'terminated';
    reason = status.state.terminated.reason;
    message = status.state.terminated.message;
    exitCode = status.state.terminated.exitCode;
  } else if (status?.state?.running) {
    state = 'running';
  }

  const lastTerminationReason = status?.lastState?.terminated?.reason;
  return {
    name,
    image,
    ready,
    restartCount,
    state,
    ...(reason ? { reason } : {}),
    ...(message ? { message: redactSecrets(message).slice(0, 300) } : {}),
    ...(lastTerminationReason ? { lastTerminationReason } : {}),
    ...(exitCode !== undefined ? { exitCode } : {}),
  };
}

function inspectPod(pod: K8sPod): PodInspection {
  const specContainers = pod.spec?.containers ?? [];
  const statuses = [...(pod.status?.initContainerStatuses ?? []), ...(pod.status?.containerStatuses ?? [])];
  const byName = new Map(statuses.map((s) => [s.name, s]));
  const seen = new Set<string>();
  const containers: ContainerStateSummary[] = [];

  for (const status of statuses) {
    seen.add(status.name);
    const spec = specContainers.find((c) => c.name === status.name);
    containers.push(summarizeContainerStatus(spec, status));
  }
  for (const spec of specContainers) {
    if (!seen.has(spec.name)) {
      containers.push(summarizeContainerStatus(spec, byName.get(spec.name)));
    }
  }

  const failingReasons = new Set<string>();
  let restarts = 0;
  for (const container of containers) {
    restarts += container.restartCount;
    if (container.reason && container.reason !== 'Completed') {
      failingReasons.add(container.reason);
    }
    if (container.lastTerminationReason && container.lastTerminationReason !== 'Completed') {
      failingReasons.add(container.lastTerminationReason);
    }
  }

  const phase = pod.status?.phase ?? 'Unknown';
  const mainStatuses = pod.status?.containerStatuses ?? [];
  const ready = phase === 'Running' && mainStatuses.length > 0 && mainStatuses.every((c) => c.ready === true);
  if (phase === 'Failed') failingReasons.add('PodFailed');

  return {
    name: pod.metadata.name,
    phase,
    ready,
    restarts,
    ...(pod.spec?.nodeName ? { nodeName: pod.spec.nodeName } : {}),
    ...(pod.metadata.creationTimestamp ? { createdAt: pod.metadata.creationTimestamp } : {}),
    containers,
    failingReasons: [...failingReasons],
  };
}

export function redactSecrets(raw: string): string {
  return raw
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{4,}/gi, 'Bearer [REDACTED]')
    .replace(
      /\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(\s*[=:]\s*)(["']?)([^\s,"';]+)\3/gi,
      '$1$2$3[REDACTED]$3',
    )
    .replace(/:\/\/[^:@/\s]+:[^@/\s]+@/g, '://[REDACTED]@');
}

function truncateLogs(textValue: string): { lines: string; truncated: boolean } {
  const sanitized = redactSecrets(textValue);
  const bytes = Buffer.byteLength(sanitized, 'utf8');
  if (bytes <= MAX_LOG_BYTES) return { lines: sanitized, truncated: false };
  const tail = Buffer.from(sanitized, 'utf8').subarray(bytes - MAX_LOG_BYTES).toString('utf8');
  return { lines: tail, truncated: true };
}

function matchesOwnedReplicaSet(rs: K8sReplicaSet, deployment: K8sWorkloadResource): boolean {
  const owners = rs.metadata.ownerReferences ?? [];
  return owners.some(
    (owner) =>
      owner.kind === 'Deployment' &&
      ((deployment.metadata.uid && owner.uid === deployment.metadata.uid) || owner.name === deployment.metadata.name),
  );
}

function stripPodTemplateHash(template: K8sPodTemplateSpec): K8sPodTemplateSpec {
  const cloned = structuredClone(template);
  if (cloned.metadata?.labels && 'pod-template-hash' in cloned.metadata.labels) {
    delete cloned.metadata.labels['pod-template-hash'];
  }
  return cloned;
}

export function createKubernetesClient(connection: KubernetesConnection): KubernetesOperations {
  const getJson = <T>(path: string, signal?: AbortSignal) =>
    requestJson<T>(`${connection.server}${path}`, {
      headers: connection.headers,
      tls: connection.tls,
      signal,
    });

  const patchJson = <T>(path: string, body: unknown, contentType: string, signal?: AbortSignal) =>
    requestJson<T>(`${connection.server}${path}`, {
      method: 'PATCH',
      headers: { ...connection.headers, 'content-type': contentType },
      tls: connection.tls,
      body,
      signal,
    });

  const fetchWorkloadAndReplicaSets = async (
    namespace: string,
    name: string,
    workloadKind: WorkloadKind,
    signal?: AbortSignal,
  ): Promise<{ workload: K8sWorkloadResource; ownedReplicaSets: K8sReplicaSet[] }> => {
    const workload = await getJson<K8sWorkloadResource>(workloadPath(namespace, name, workloadKind), signal);
    let ownedReplicaSets: K8sReplicaSet[] = [];
    if (workloadKind === 'Deployment') {
      const rsList = await getJson<K8sList<K8sReplicaSet>>(
        `/apis/apps/v1/namespaces/${encodeURIComponent(namespace)}/replicasets`,
        signal,
      );
      ownedReplicaSets = rsList.items
        .filter((rs) => matchesOwnedReplicaSet(rs, workload))
        .sort((a, b) => extractRevision(b.metadata) - extractRevision(a.metadata));
    }
    return { workload, ownedReplicaSets };
  };

  const client: KubernetesOperations = {
    async inspectWorkload(namespace, name, workloadKind, signal) {
      const { workload, ownedReplicaSets } = await fetchWorkloadAndReplicaSets(namespace, name, workloadKind, signal);

      const matchLabels = workload.spec?.selector?.matchLabels;
      const selectorQuery =
        matchLabels && Object.keys(matchLabels).length > 0
          ? `?labelSelector=${encodeURIComponent(
              Object.entries(matchLabels)
                .map(([k, v]) => `${k}=${v}`)
                .join(','),
            )}`
          : '';
      const podList = await getJson<K8sList<K8sPod>>(
        `/api/v1/namespaces/${encodeURIComponent(namespace)}/pods${selectorQuery}`,
        signal,
      );

      let matchingPods = podList.items;
      if (!selectorQuery) {
        const rsNames = new Set(ownedReplicaSets.map((rs) => rs.metadata.name));
        const rsUids = new Set(ownedReplicaSets.map((rs) => rs.metadata.uid).filter(Boolean));
        matchingPods = podList.items.filter((pod) =>
          (pod.metadata.ownerReferences ?? []).some(
            (owner) =>
              owner.name === name ||
              (workload.metadata.uid && owner.uid === workload.metadata.uid) ||
              rsNames.has(owner.name) ||
              (owner.uid && rsUids.has(owner.uid)),
          ),
        );
      }

      const pods = matchingPods.map(inspectPod);
      const failingReasons = [...new Set(pods.flatMap((p) => p.failingReasons))];

      const isDaemonSet = workloadKind === 'DaemonSet';
      const desiredReplicas = isDaemonSet
        ? (workload.status?.desiredNumberScheduled ?? pods.length)
        : (workload.spec?.replicas ?? workload.status?.replicas ?? 0);
      const readyReplicas = isDaemonSet
        ? (workload.status?.numberReady ?? pods.filter((p) => p.ready).length)
        : (workload.status?.readyReplicas ?? pods.filter((p) => p.ready).length);
      const availableReplicas = isDaemonSet
        ? (workload.status?.numberAvailable ?? readyReplicas)
        : (workload.status?.availableReplicas ?? readyReplicas);
      const unavailableReplicas = isDaemonSet
        ? (workload.status?.numberUnavailable ?? Math.max(0, desiredReplicas - readyReplicas))
        : (workload.status?.unavailableReplicas ?? Math.max(0, desiredReplicas - readyReplicas));

      const replicaSets: ReplicaSetSummary[] = ownedReplicaSets.map((rs) => {
        const mgr = extractManager(rs.metadata);
        return {
          name: rs.metadata.name,
          revision: extractRevision(rs.metadata),
          replicas: rs.spec?.replicas ?? rs.status?.replicas ?? 0,
          readyReplicas: rs.status?.readyReplicas ?? 0,
          ...(rs.metadata.creationTimestamp ? { createdAt: rs.metadata.creationTimestamp } : {}),
          images: (rs.spec?.template?.spec?.containers ?? []).map((c) => c.image).filter((img): img is string => Boolean(img)),
          ...(rs.metadata.annotations?.['kubernetes.io/change-cause']
            ? { changeCause: rs.metadata.annotations['kubernetes.io/change-cause'] }
            : {}),
          ...(mgr.manager ? { manager: mgr.manager } : {}),
          ...(mgr.managedAt ? { managedAt: mgr.managedAt } : {}),
        };
      });

      const deploymentMgr = extractManager(workload.metadata);
      const currentRs = ownedReplicaSets[0];
      const currentRevision =
        workloadKind === 'Deployment'
          ? extractRevision(workload.metadata) || (currentRs ? extractRevision(currentRs.metadata) : undefined)
          : undefined;
      const previousRs =
        currentRevision !== undefined
          ? ownedReplicaSets.find((rs) => {
              const rev = extractRevision(rs.metadata);
              return rev > 0 && rev < currentRevision && diffPodTemplates(rs.spec?.template, currentRs?.spec?.template).length > 0;
            }) ?? ownedReplicaSets.find((rs) => {
              const rev = extractRevision(rs.metadata);
              return rev > 0 && rev < currentRevision;
            })
          : undefined;

      const previousRevision = previousRs ? extractRevision(previousRs.metadata) : undefined;
      let revisionDiff: RevisionDiff | undefined;
      if (currentRs && previousRs && currentRevision !== undefined && previousRevision !== undefined) {
        const changes = diffPodTemplates(previousRs.spec?.template, currentRs.spec?.template);
        const currentRsMgr = extractManager(currentRs.metadata);
        const actor = deploymentMgr.manager ?? currentRsMgr.manager;
        const changedAt = currentRs.metadata.creationTimestamp ?? deploymentMgr.managedAt ?? currentRsMgr.managedAt;
        const changeCause =
          workload.metadata.annotations?.['kubernetes.io/change-cause'] ??
          currentRs.metadata.annotations?.['kubernetes.io/change-cause'];
        revisionDiff = {
          fromRevision: previousRevision,
          toRevision: currentRevision,
          fromReplicaSet: previousRs.metadata.name,
          toReplicaSet: currentRs.metadata.name,
          ...(changedAt ? { changedAt } : {}),
          ...(actor ? { actor } : {}),
          ...(changeCause ? { changeCause } : {}),
          changes,
        };
      }

      const images = [
        ...new Set(
          (workload.spec?.template?.spec?.containers ?? [])
            .map((c) => c.image)
            .filter((img): img is string => Boolean(img)),
        ),
      ];
      const changeCause = workload.metadata.annotations?.['kubernetes.io/change-cause'];
      const reasonSuffix = failingReasons.length > 0 ? ` (${failingReasons.join(', ')})` : '';
      const summary = `${workloadKind} ${namespace}/${name}: ${readyReplicas}/${desiredReplicas} pods ready${reasonSuffix}`;

      return {
        namespace,
        name,
        workloadKind,
        desiredReplicas,
        readyReplicas,
        availableReplicas,
        unavailableReplicas,
        ...(currentRevision !== undefined ? { currentRevision } : {}),
        ...(previousRevision !== undefined ? { previousRevision } : {}),
        replicaSets,
        ...(revisionDiff ? { revisionDiff } : {}),
        pods,
        failingReasons,
        images,
        ...(deploymentMgr.manager ? { manager: deploymentMgr.manager } : {}),
        ...(deploymentMgr.managedAt ? { managedAt: deploymentMgr.managedAt } : {}),
        ...(changeCause ? { changeCause } : {}),
        summary,
      };
    },

    async collectEvents(namespace, involvedObjectName, signal) {
      const path = namespace
        ? `/api/v1/namespaces/${encodeURIComponent(namespace)}/events`
        : '/api/v1/events';
      const list = await getJson<K8sList<K8sEvent>>(path, signal);
      const filtered = involvedObjectName
        ? list.items.filter((event) => {
            const target = event.involvedObject?.name ?? '';
            return target === involvedObjectName || target.startsWith(`${involvedObjectName}-`);
          })
        : list.items;

      const withTimestamp = filtered.map((event) => ({
        type: event.type ?? 'Normal',
        reason: event.reason ?? 'Unknown',
        message: redactSecrets(event.message ?? ''),
        count: event.count ?? 1,
        involvedKind: event.involvedObject?.kind ?? 'Unknown',
        involvedName: event.involvedObject?.name ?? '',
        timestamp: event.eventTime ?? event.lastTimestamp ?? event.metadata.creationTimestamp ?? event.firstTimestamp,
      }));

      withTimestamp.sort((a, b) => (b.timestamp ?? '').localeCompare(a.timestamp ?? ''));
      return withTimestamp.slice(0, MAX_EVENTS);
    },

    async collectPodLogs(namespace, podName, containerName, preferPrevious = false, signal) {
      const fetchLog = async (previous: boolean): Promise<string> => {
        const query = new URLSearchParams({ tailLines: '40' });
        if (containerName) query.set('container', containerName);
        if (previous) query.set('previous', 'true');
        const reply = await request(
          `${connection.server}/api/v1/namespaces/${encodeURIComponent(namespace)}/pods/${encodeURIComponent(podName)}/log?${query}`,
          {
            headers: { ...connection.headers, accept: 'text/plain' },
            tls: connection.tls,
            signal,
          },
        );
        return reply.body.toString('utf8');
      };

      let raw = '';
      let usedPrevious = false;
      if (preferPrevious) {
        try {
          raw = await fetchLog(true);
          usedPrevious = true;
        } catch (error) {
          if (error instanceof HttpError && (error.status === 400 || error.status === 404)) {
            raw = await fetchLog(false);
          } else {
            throw error;
          }
        }
      } else {
        raw = await fetchLog(false);
      }

      const { lines, truncated } = truncateLogs(raw);
      return {
        podName,
        ...(containerName ? { containerName } : {}),
        previous: usedPrevious,
        lines,
        truncated,
      };
    },

    async inspectNode(nodeName, signal) {
      const node = await getJson<K8sNode>(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, signal);
      const podList = await getJson<K8sList<K8sPod>>(
        `/api/v1/pods?fieldSelector=${encodeURIComponent(`spec.nodeName=${nodeName}`)}`,
        signal,
      );

      const conditions: NodeConditionSummary[] = (node.status?.conditions ?? []).map((c) => ({
        type: c.type,
        status: c.status,
        ...(c.reason ? { reason: c.reason } : {}),
        ...(c.message ? { message: c.message } : {}),
        ...(c.lastTransitionTime ? { lastTransitionTime: c.lastTransitionTime } : {}),
      }));

      const readyCondition = conditions.find((c) => c.type === 'Ready');
      const ready = readyCondition?.status === 'True';
      const failingConditions = conditions.filter((c) => (c.type === 'Ready' ? c.status !== 'True' : c.status === 'True'));
      const unschedulable = node.spec?.unschedulable === true;
      const taints = (node.spec?.taints ?? []).map((t) => `${t.key}${t.value ? `=${t.value}` : ''}:${t.effect}`);
      const pods = podList.items.map((p) => {
        const inspected = inspectPod(p);
        return {
          name: inspected.name,
          namespace: p.metadata.namespace ?? 'default',
          phase: inspected.phase,
          ready: inspected.ready,
        };
      });

      const conditionSummary =
        failingConditions.length > 0
          ? failingConditions.map((c) => `${c.type}=${c.status}${c.reason ? ` (${c.reason})` : ''}`).join(', ')
          : 'Ready=True';
      const summary = `Node ${nodeName}: ${ready ? 'Ready' : 'NotReady'}${unschedulable ? ' (cordoned)' : ''}; ${conditionSummary}; ${pods.length} scheduled pod(s)`;

      return {
        name: nodeName,
        ready,
        unschedulable,
        conditions,
        failingConditions,
        taints,
        capacity: node.status?.capacity ?? {},
        allocatable: node.status?.allocatable ?? {},
        pods,
        summary,
      };
    },

    async rollbackDeployment(namespace, name, targetRevision, signal) {
      const { workload, ownedReplicaSets } = await fetchWorkloadAndReplicaSets(namespace, name, 'Deployment', signal);
      const currentRs = ownedReplicaSets[0];
      const currentRevision = extractRevision(workload.metadata) || (currentRs ? extractRevision(currentRs.metadata) : 0);

      let targetRs: K8sReplicaSet | undefined;
      if (targetRevision !== undefined) {
        targetRs = ownedReplicaSets.find((rs) => extractRevision(rs.metadata) === targetRevision);
      } else {
        targetRs =
          ownedReplicaSets.find((rs) => {
            const rev = extractRevision(rs.metadata);
            return rev > 0 && rev < currentRevision && diffPodTemplates(rs.spec?.template, currentRs?.spec?.template).length > 0;
          }) ??
          ownedReplicaSets.find((rs) => {
            const rev = extractRevision(rs.metadata);
            return rev > 0 && rev < currentRevision;
          });
      }

      if (!targetRs?.spec?.template) {
        throw new Error(`No previous ReplicaSet revision is available to roll back Deployment ${namespace}/${name}.`);
      }

      const targetRev = extractRevision(targetRs.metadata);
      const restoredTemplate = stripPodTemplateHash(targetRs.spec.template);
      const rolledBackAt = new Date().toISOString();

      try {
        await patchJson(
          workloadPath(namespace, name, 'Deployment'),
          {
            metadata: {
              annotations: {
                'platform-visualizer/rolled-back-to-revision': String(targetRev),
                'platform-visualizer/rolled-back-at': rolledBackAt,
              },
            },
            spec: {
              template: restoredTemplate,
            },
          },
          'application/strategic-merge-patch+json',
          signal,
        );
      } catch (error) {
        wrapRbacError(error, 'patch', 'deployments', 'apps');
      }

      const restoredImages = (restoredTemplate.spec?.containers ?? [])
        .map((c) => c.image)
        .filter((img): img is string => Boolean(img));

      return {
        rolledBackFrom: currentRevision,
        rolledBackTo: targetRev,
        targetReplicaSet: targetRs.metadata.name,
        restoredImages,
        summary: `Rolled back Deployment ${namespace}/${name} from revision ${currentRevision} to revision ${targetRev} (${restoredImages.join(', ') || targetRs.metadata.name})`,
      };
    },

    async restartWorkload(namespace, name, workloadKind, signal) {
      const restartedAt = new Date().toISOString();
      const plural = workloadResourcePlural(workloadKind);
      try {
        await patchJson(
          workloadPath(namespace, name, workloadKind),
          {
            spec: {
              template: {
                metadata: {
                  annotations: {
                    'platform-visualizer/restartedAt': restartedAt,
                  },
                },
              },
            },
          },
          'application/strategic-merge-patch+json',
          signal,
        );
      } catch (error) {
        wrapRbacError(error, 'patch', plural, 'apps');
      }

      return {
        workloadKind,
        name,
        namespace,
        restartedAt,
        summary: `Triggered rolling restart of ${workloadKind} ${namespace}/${name} at ${restartedAt}`,
      };
    },

    async scaleWorkload(namespace, name, workloadKind, replicas, signal) {
      if (workloadKind === 'DaemonSet') {
        throw new Error(`DaemonSet ${namespace}/${name} cannot be scaled by replica count.`);
      }
      const plural = workloadResourcePlural(workloadKind);
      const current = await getJson<K8sWorkloadResource>(workloadPath(namespace, name, workloadKind), signal);
      const previousReplicas = current.spec?.replicas;
      try {
        await patchJson(
          `${workloadPath(namespace, name, workloadKind)}/scale`,
          { spec: { replicas } },
          'application/merge-patch+json',
          signal,
        );
      } catch (error) {
        wrapRbacError(error, 'patch', `${plural}/scale`, 'apps');
      }

      return {
        workloadKind,
        name,
        namespace,
        ...(previousReplicas !== undefined ? { previousReplicas } : {}),
        replicas,
        summary: `Scaled ${workloadKind} ${namespace}/${name} from ${previousReplicas ?? '?'} to ${replicas} replica(s)`,
      };
    },

    async cordonNode(nodeName, signal) {
      const node = await getJson<K8sNode>(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, signal);
      if (node.spec?.unschedulable === true) {
        return {
          nodeName,
          alreadyCordoned: true,
          summary: `Node ${nodeName} is already cordoned (unschedulable)`,
        };
      }
      try {
        await patchJson(
          `/api/v1/nodes/${encodeURIComponent(nodeName)}`,
          { spec: { unschedulable: true } },
          'application/strategic-merge-patch+json',
          signal,
        );
      } catch (error) {
        wrapRbacError(error, 'patch', 'nodes');
      }

      return {
        nodeName,
        alreadyCordoned: false,
        summary: `Cordoned node ${nodeName} (spec.unschedulable=true)`,
      };
    },

    async verifyWorkloadHealth(namespace, name, workloadKind, signal) {
      const inspected = await client.inspectWorkload(namespace, name, workloadKind, signal);
      const healthy =
        inspected.desiredReplicas > 0 &&
        inspected.readyReplicas >= inspected.desiredReplicas &&
        inspected.unavailableReplicas === 0 &&
        inspected.failingReasons.length === 0;
      const summary = healthy
        ? `${workloadKind} ${namespace}/${name} verified healthy (${inspected.readyReplicas}/${inspected.desiredReplicas} ready)`
        : `${workloadKind} ${namespace}/${name} still unhealthy (${inspected.readyReplicas}/${inspected.desiredReplicas} ready${inspected.failingReasons.length > 0 ? `: ${inspected.failingReasons.join(', ')}` : ''})`;

      return {
        healthy,
        readyReplicas: inspected.readyReplicas,
        desiredReplicas: inspected.desiredReplicas,
        summary,
        failingReasons: inspected.failingReasons,
      };
    },
  };

  return client;
}
