import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { messageOf, text, type Config } from '../connectors/contract.ts';
import { readKubeconfig } from '../connectors/kubernetes.ts';
import { isEnterpriseMode } from '../crypto.ts';
import {
  isExecKubeconfigDisallowed,
  isKubeconfigFileRefsDisallowed,
  safeReadLocalFile,
} from '../egress.ts';
import { HttpError, request, requestJson, type RequestOptions } from '../io.ts';
import { parseYaml } from '../parse.ts';
import { redactText, sha256Hex } from './redact.ts';

const DEFAULT_KUBECONFIG = join(homedir(), '.kube', 'config');
const MAX_EVENTS = 20;
const MAX_LOG_BYTES = 4096;
const MAX_RAW_LOG_WINDOW_BYTES = 16_384;
const MAX_FIELD_REDACT_CHARS = 4096;
const MONITORING_MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const MAX_LIST_PAGES = 5;
const LIST_PAGE_LIMIT = 500;
const FIELD_MANAGER = 'platform-visualizer';
const USER_AGENT = 'platform-visualizer/monitoring';

export const WORKLOAD_KINDS = ['Deployment', 'StatefulSet', 'DaemonSet'] as const;
export type WorkloadKind = (typeof WORKLOAD_KINDS)[number];

export class KubernetesConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KubernetesConflictError';
  }
}

export class KubernetesClientError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'KubernetesClientError';
    this.status = status;
  }
}

export class KubernetesTruncationError extends KubernetesClientError {
  constructor(message: string) {
    super(message);
    this.name = 'KubernetesTruncationError';
  }
}

export interface KubernetesConnection {
  server: string;
  tls: RequestOptions['tls'];
  headers: Record<string, string>;
  name: string;
  clusterUid?: string;
}

export interface BeforeDispatchContext {
  projectedCordonedPercent?: number;
  cordonedAfter?: number;
  totalNodes?: number;
}

export interface MutationOptions {
  expectedUid?: string;
  expectedResourceVersion?: string;
  expectedClusterUid?: string;
  operationId: string;
  incidentId: string;
  actor: string;
  dryRun?: boolean;
  signal?: AbortSignal;
  beforeDispatch?: (context?: BeforeDispatchContext) => void;
}

export interface RollbackOptions extends MutationOptions {
  targetRevision?: number;
  expectedTargetReplicaSetUid?: string;
  expectedTargetTemplateHash?: string;
  expectedTargetSubmittedPayloadHash?: string;
}

export interface RestartOptions extends MutationOptions {}

export interface ScaleOptions extends Partial<MutationOptions> {
  expectedReplicas?: number;
  signal?: AbortSignal;
}

export interface CordonOptions extends MutationOptions {
  maxCordonedNodePercent?: number;
  allowControlPlane?: boolean;
}

export interface UncordonOptions extends MutationOptions {}

export interface VerifyHealthOptions {
  timeoutMs?: number;
  pollIntervalMs?: number;
  signal?: AbortSignal;
  expectedGeneration?: number;
  expectedUid?: string;
  onBeforePoll?: () => void;
}

export interface EventFilter {
  involvedObjectName?: string;
  involvedUids?: string[];
  exactNames?: string[];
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
  uid?: string;
  phase: string;
  ready: boolean;
  restarts: number;
  nodeName?: string;
  createdAt?: string;
  ownerUid?: string;
  isCurrentRevision?: boolean;
  terminating?: boolean;
  containers: ContainerStateSummary[];
  failingReasons: string[];
}

export interface ReplicaSetSummary {
  name: string;
  uid?: string;
  revision: number;
  replicas: number;
  readyReplicas: number;
  createdAt?: string;
  images: string[];
  templateHash?: string;
  submittedPayloadHash?: string;
  changeCause?: string;
  fieldManager?: string;
  managedAt?: string;
}

export interface ControllerRevisionSummary {
  name: string;
  uid?: string;
  revision: number;
  createdAt?: string;
  images: string[];
  templateHash?: string;
}

export interface RevisionDiff {
  fromRevision: number;
  toRevision: number;
  fromReplicaSet: string;
  toReplicaSet: string;
  targetReplicaSetUid?: string;
  changedAt?: string;
  fieldManager?: string;
  actor?: string;
  changeCause?: string;
  changes: string[];
}

export interface WorkloadInspection {
  namespace: string;
  name: string;
  workloadKind: WorkloadKind;
  clusterUid?: string;
  clusterKey?: string;
  uid?: string;
  resourceVersion?: string;
  generation?: number;
  observedGeneration?: number;
  updateStrategyType?: string;
  partition?: number;
  rolloutAt?: string;
  currentTemplateHash?: string;
  previousTemplateHash?: string;
  previousSubmittedPayloadHash?: string;
  badTemplateHashes: string[];
  currentTemplateIsKnownBad?: boolean;
  rolledBackByPlatformVisualizer?: boolean;
  progressingNormally?: boolean;
  paused?: boolean;
  lastOperationId?: string;
  replicas?: number;
  desiredReplicas: number;
  updatedReplicas: number;
  readyReplicas: number;
  availableReplicas: number;
  unavailableReplicas: number;
  currentRevision?: number;
  previousRevision?: number;
  previousReplicaSetName?: string;
  previousReplicaSetUid?: string;
  targetReplicaSetUid?: string;
  previousRestoredImages?: string[];
  currentRevisionName?: string;
  updateRevisionName?: string;
  revisionVerified?: boolean;
  progressDeadlineExceeded?: boolean;
  replicaSets: ReplicaSetSummary[];
  controllerRevisions?: ControllerRevisionSummary[];
  revisionDiff?: RevisionDiff;
  pods: PodInspection[];
  failingReasons: string[];
  images: string[];
  fieldManager?: string;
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
  involvedUid?: string;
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
  clusterUid?: string;
  clusterKey?: string;
  uid?: string;
  machineId?: string;
  systemUuid?: string;
  resourceVersion?: string;
  ready: boolean;
  unschedulable: boolean;
  isControlPlane: boolean;
  cordonedByPlatformVisualizer?: boolean;
  lastOperationId?: string;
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
  patchedGeneration?: number;
  badTemplateHash?: string;
  targetTemplateHash?: string;
  summary: string;
}

export interface RestartResult {
  workloadKind: WorkloadKind;
  name: string;
  namespace: string;
  restartedAt: string;
  patchedGeneration?: number;
  summary: string;
}

export interface ScaleResult {
  workloadKind: 'Deployment' | 'StatefulSet';
  name: string;
  namespace: string;
  previousReplicas?: number;
  replicas: number;
  patchedGeneration?: number;
  summary: string;
}

export interface CordonResult {
  nodeName: string;
  alreadyCordoned: boolean;
  summary: string;
}

export interface UncordonResult {
  nodeName: string;
  alreadySchedulable: boolean;
  summary: string;
}

export interface VerifyHealthResult {
  healthy: boolean;
  timedOut: boolean;
  observedGeneration?: number;
  generation?: number;
  readyReplicas: number;
  updatedReplicas: number;
  desiredReplicas: number;
  summary: string;
  failingReasons: string[];
  resourceUid?: string;
  clusterUid?: string;
}

export interface KubernetesOperations {
  readonly supportsBeforeDispatchHook?: boolean;
  getClusterKey?(signal?: AbortSignal): Promise<string>;
  getClusterIdentity?(
    signal?: AbortSignal,
    options?: { forceFresh?: boolean },
  ): Promise<{ clusterUid?: string; clusterKey: string }>;
  inspectWorkload(namespace: string, name: string, workloadKind: WorkloadKind, signal?: AbortSignal): Promise<WorkloadInspection>;
  collectEvents(namespace: string | undefined, filter?: string | EventFilter, signal?: AbortSignal): Promise<K8sEventSummary[]>;
  collectPodLogs(
    namespace: string,
    podName: string,
    containerName?: string,
    preferPrevious?: boolean,
    signal?: AbortSignal,
    tailLines?: number,
  ): Promise<PodLogCollection>;
  inspectNode(nodeName: string, signal?: AbortSignal): Promise<NodeInspection>;
  rollbackDeployment(namespace: string, name: string, options: RollbackOptions): Promise<RollbackResult>;
  restartWorkload(namespace: string, name: string, workloadKind: WorkloadKind, options: RestartOptions): Promise<RestartResult>;
  scaleWorkload(
    namespace: string,
    name: string,
    workloadKind: WorkloadKind,
    replicas: number,
    options?: ScaleOptions,
  ): Promise<ScaleResult>;
  cordonNode(nodeName: string, options: CordonOptions): Promise<CordonResult>;
  uncordonNode(nodeName: string, options: UncordonOptions): Promise<UncordonResult>;
  verifyWorkloadHealth(
    namespace: string,
    name: string,
    workloadKind: WorkloadKind,
    options?: VerifyHealthOptions,
  ): Promise<VerifyHealthResult>;
}

interface K8sManagedField {
  manager?: string;
  operation?: string;
  time?: string;
  subresource?: string;
}

interface K8sOwnerReference {
  kind: string;
  name: string;
  uid?: string;
  controller?: boolean;
}

interface K8sMeta {
  name: string;
  namespace?: string;
  uid?: string;
  resourceVersion?: string;
  generation?: number;
  creationTimestamp?: string;
  deletionTimestamp?: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
  ownerReferences?: K8sOwnerReference[];
  managedFields?: K8sManagedField[];
}

interface K8sLabelSelectorRequirement {
  key: string;
  operator: 'In' | 'NotIn' | 'Exists' | 'DoesNotExist';
  values?: string[];
}

interface K8sLabelSelector {
  matchLabels?: Record<string, string>;
  matchExpressions?: K8sLabelSelectorRequirement[];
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
  ports?: { name?: string; containerPort?: number; hostPort?: number; protocol?: string }[];
  env?: K8sEnvVar[];
  envFrom?: { configMapRef?: { name?: string }; secretRef?: { name?: string } }[];
  resources?: {
    limits?: Record<string, string>;
    requests?: Record<string, string>;
  };
  livenessProbe?: K8sProbe;
  readinessProbe?: K8sProbe;
  startupProbe?: K8sProbe;
  securityContext?: Record<string, unknown>;
  [key: string]: unknown;
}

interface K8sPodTemplateSpec {
  metadata?: {
    labels?: Record<string, string>;
    annotations?: Record<string, string>;
    [key: string]: unknown;
  };
  spec?: {
    containers?: K8sContainerSpec[];
    initContainers?: K8sContainerSpec[];
    ephemeralContainers?: K8sContainerSpec[];
    volumes?: { name?: string; [key: string]: unknown }[];
    serviceAccountName?: string;
    serviceAccount?: string;
    restartPolicy?: string;
    securityContext?: Record<string, unknown>;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

interface K8sCondition {
  type: string;
  status: string;
  reason?: string;
  message?: string;
  lastUpdateTime?: string;
  lastTransitionTime?: string;
}

interface K8sWorkloadResource {
  metadata: K8sMeta;
  spec?: {
    replicas?: number;
    paused?: boolean;
    selector?: K8sLabelSelector;
    template?: K8sPodTemplateSpec;
    updateStrategy?: {
      type?: string;
      rollingUpdate?: {
        partition?: number;
        maxUnavailable?: string | number;
      };
    };
  };
  status?: {
    observedGeneration?: number;
    replicas?: number;
    updatedReplicas?: number;
    readyReplicas?: number;
    availableReplicas?: number;
    unavailableReplicas?: number;
    currentRevision?: string;
    updateRevision?: string;
    currentNumberScheduled?: number;
    desiredNumberScheduled?: number;
    updatedNumberScheduled?: number;
    numberReady?: number;
    numberAvailable?: number;
    numberUnavailable?: number;
    conditions?: K8sCondition[];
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

interface K8sControllerRevision {
  metadata: K8sMeta;
  revision: number;
  data?: {
    spec?: {
      template?: K8sPodTemplateSpec;
    };
  };
}

interface K8sHorizontalPodAutoscaler {
  metadata: K8sMeta;
  spec?: {
    scaleTargetRef?: {
      kind?: string;
      name?: string;
    };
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
  involvedObject?: { kind?: string; name?: string; namespace?: string; uid?: string };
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
    nodeInfo?: {
      machineID?: string;
      systemUUID?: string;
    };
  };
}

interface K8sList<T> {
  items: T[];
  metadata?: {
    continue?: string;
    resourceVersion?: string;
  };
}

interface K8sNamespace {
  metadata: K8sMeta;
}

interface JsonPatchOp {
  op: 'test' | 'add' | 'replace' | 'remove';
  path: string;
  value?: unknown;
}

export function normalizeClusterServerUrl(server: string): string {
  const trimmed = server.trim().replace(/\/+$/, '');
  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    const port =
      parsed.port &&
      !((protocol === 'https:' && parsed.port === '443') || (protocol === 'http:' && parsed.port === '80'))
        ? `:${parsed.port}`
        : '';
    const pathname = parsed.pathname.replace(/\/+$/, '');
    return `${protocol}//${host}${port}${pathname}`;
  } catch {
    return trimmed.toLowerCase();
  }
}

function assertExecAllowed(
  source: string,
  contextName: string,
  options?: { inlineSource?: boolean },
): void {
  const disallowAll = isExecKubeconfigDisallowed();
  const disallowInline =
    options?.inlineSource === true && process.env.KUBECONFIG_ALLOW_EXEC !== 'true';
  if (!disallowAll && !disallowInline) return;
  const parsed = parseYaml<{
    'current-context'?: string;
    contexts?: { name: string; context: { user: string } }[];
    users?: { name: string; user?: { exec?: unknown } }[];
  } | null>('The kubeconfig', source);
  if (!parsed) return;
  const wanted = contextName || parsed['current-context'];
  const ctx = parsed.contexts?.find((c) => c.name === wanted)?.context;
  const user = ctx ? parsed.users?.find((u) => u.name === ctx.user)?.user : undefined;
  if (user?.exec) {
    if (disallowAll) {
      throw new Error(
        'Kubeconfig exec credential plugins are disabled by default (MONITORING_DISALLOW_EXEC_KUBECONFIG=true; set MONITORING_DISALLOW_EXEC_KUBECONFIG=false only in non-enterprise environments).',
      );
    }
    throw new Error(
      'Kubeconfig exec credential plugins are disabled for inline kubeconfigs by default. Set KUBECONFIG_ALLOW_EXEC=true to allow them, or use a file-based kubeconfig.',
    );
  }
}

export async function connectionFromConnectorConfig(
  config: Config,
  signal?: AbortSignal,
  mode: 'read' | 'write' = 'read',
): Promise<KubernetesConnection> {
  if (mode === 'write') {
    const remediationKubeconfig = text(config, 'remediationKubeconfig');
    const remediationContext = text(config, 'remediationContext');
    if (remediationKubeconfig) {
      assertExecAllowed(remediationKubeconfig, remediationContext, { inlineSource: true });
      try {
        return await readKubeconfig(
          remediationKubeconfig,
          remediationContext,
          dirname(DEFAULT_KUBECONFIG),
          signal,
          { inlineSource: true },
        );
      } catch (error) {
        throw new Error(redactText(messageOf(error)));
      }
    }
    if (process.env.MONITORING_REQUIRE_SEPARATE_KUBECONFIG === 'true' || isEnterpriseMode()) {
      throw new KubernetesClientError(
        'MONITORING_REQUIRE_SEPARATE_KUBECONFIG=true requires a dedicated remediationKubeconfig on the Kubernetes connector before executing cluster mutations.',
      );
    }
  }

  const inlineKubeconfig = text(config, 'kubeconfig');
  const inlineSource = Boolean(inlineKubeconfig);
  const path = (text(config, 'path') || DEFAULT_KUBECONFIG).replace(/^~(?=\/)/, homedir());
  if (!inlineKubeconfig && isKubeconfigFileRefsDisallowed()) {
    throw new Error(
      'Local kubeconfig file path loading is disabled by KUBECONFIG_DISALLOW_FILE_REFS (default). Provide an inline kubeconfig (or env:PV_* reference) instead.',
    );
  }
  const source = inlineKubeconfig || (await safeReadLocalFile(path, 'Local kubeconfig file reading'));
  const contextName = text(config, 'context');
  assertExecAllowed(source, contextName, { inlineSource });
  try {
    return await readKubeconfig(source, contextName, dirname(path), signal, {
      inlineSource,
    });
  } catch (error) {
    throw new Error(redactText(messageOf(error)));
  }
}

export async function remediationConnectionFromConnectorConfig(
  config: Config,
  signal?: AbortSignal,
): Promise<KubernetesConnection> {
  return connectionFromConnectorConfig(config, signal, 'write');
}

export function parseWorkloadKind(raw: unknown): WorkloadKind | undefined {
  if (raw === 'Deployment' || raw === 'StatefulSet' || raw === 'DaemonSet') return raw;
  return undefined;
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

function escapeJsonPointer(segment: string): string {
  return segment.replace(/~/g, '~0').replace(/\//g, '~1');
}

function buildAnnotationOps(
  existing: Record<string, string> | undefined,
  updates: Record<string, string>,
  basePath = '/metadata/annotations',
): JsonPatchOp[] {
  const ops: JsonPatchOp[] = [];
  if (!existing) {
    ops.push({ op: 'add', path: basePath, value: {} });
  }
  for (const [key, value] of Object.entries(updates)) {
    ops.push({ op: 'add', path: `${basePath}/${escapeJsonPointer(key)}`, value });
  }
  return ops;
}

function isOperationalAnnotation(key: string): boolean {
  return key.startsWith('platform-visualizer/') || key === 'kubectl.kubernetes.io/restartedAt';
}

function hasPlatformVisualizerCordonAnnotation(annotations: Record<string, string> | undefined): boolean {
  if (!annotations) return false;
  return Boolean(
    annotations['platform-visualizer/cordoned-at'] ||
      annotations['platform-visualizer/incident-id'] ||
      annotations['platform-visualizer/operation-id'],
  );
}

function wrapK8sError(error: unknown, verb: string, resource: string, apiGroup?: string): never {
  if (error instanceof HttpError) {
    if (error.status === 401) {
      throw new KubernetesClientError(
        'Kubernetes authentication failed (HTTP 401). Check expired token or client certificate.',
        401,
      );
    }
    if (error.status === 403) {
      const groupText = apiGroup ? ` in API group "${apiGroup}"` : '';
      throw new KubernetesClientError(
        `Kubernetes RBAC denied "${verb}" on "${resource}"${groupText} (HTTP 403). Grant the connector ServiceAccount or user "${verb}" permission on "${resource}"${groupText}.`,
        403,
      );
    }
    if (error.status === 409 || error.status === 422) {
      throw new KubernetesConflictError(
        `Kubernetes precondition or version conflict on ${resource} (HTTP ${error.status}): ${redactText(error.message)}`,
      );
    }
    if (error.status >= 400 && error.status < 500) {
      throw new KubernetesClientError(redactText(error.message), error.status);
    }
    throw new HttpError(error.status, redactText(error.message));
  }
  if (error instanceof Error) {
    if (error instanceof KubernetesConflictError || error instanceof KubernetesClientError) {
      throw error;
    }
    throw new Error(redactText(error.message));
  }
  throw error;
}

function extractRevision(meta: K8sMeta | undefined): number {
  const raw = meta?.annotations?.['deployment.kubernetes.io/revision'];
  const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
  return Number.isFinite(parsed) ? parsed : 0;
}

function extractBadTemplateHashes(meta: K8sMeta | undefined): string[] {
  const raw = meta?.annotations?.['platform-visualizer/rolled-back-bad-template-hash'];
  if (!raw) return [];
  return [...new Set(raw.split(',').map((s) => s.trim()).filter(Boolean))];
}

function extractFieldManager(meta: K8sMeta | undefined): { fieldManager?: string; managedAt?: string } {
  const fields = (meta?.managedFields ?? []).filter(
    (f) => f.manager && f.subresource !== 'status' && f.manager !== 'kube-controller-manager',
  );
  if (fields.length === 0) return {};
  const candidates = fields.filter((f) => f.operation === 'Update' || f.operation === 'Apply');
  const pool = candidates.length > 0 ? candidates : fields;
  const sorted = [...pool].sort((a, b) => (b.time ?? '').localeCompare(a.time ?? ''));
  const latest = sorted[0];
  return latest ? { fieldManager: latest.manager, managedAt: latest.time } : {};
}

function canonicalValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalValue);
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        out[key] = canonicalValue(entry);
      }
    }
    return out;
  }
  return value;
}

function normalizeContainerForHash(container: K8sContainerSpec): Record<string, unknown> {
  const cloned = structuredClone(container) as Record<string, unknown>;
  if (Array.isArray(container.env)) {
    cloned.env = container.env.map((e) => {
      if (e.value !== undefined) {
        const { value, ...rest } = e;
        return { ...rest, valueDigest: sha256Hex(value) };
      }
      return e;
    });
  }
  return cloned;
}

function normalizeTemplateForHash(template: K8sPodTemplateSpec | undefined): unknown {
  if (!template) return null;
  const cloned = structuredClone(template);
  if (cloned.metadata?.labels && 'pod-template-hash' in cloned.metadata.labels) {
    delete cloned.metadata.labels['pod-template-hash'];
    if (Object.keys(cloned.metadata.labels).length === 0) {
      delete cloned.metadata.labels;
    }
  }
  if (cloned.metadata?.annotations) {
    for (const key of Object.keys(cloned.metadata.annotations)) {
      if (isOperationalAnnotation(key)) {
        delete cloned.metadata.annotations[key];
      }
    }
    if (Object.keys(cloned.metadata.annotations).length === 0) {
      delete cloned.metadata.annotations;
    }
  }
  if (cloned.metadata && Object.keys(cloned.metadata).length === 0) {
    delete cloned.metadata;
  }
  if (cloned.spec) {
    if (Array.isArray(cloned.spec.containers)) {
      cloned.spec.containers = cloned.spec.containers.map((c) => normalizeContainerForHash(c) as unknown as K8sContainerSpec);
    }
    if (Array.isArray(cloned.spec.initContainers)) {
      cloned.spec.initContainers = cloned.spec.initContainers.map(
        (c) => normalizeContainerForHash(c) as unknown as K8sContainerSpec,
      );
    }
    if (Array.isArray(cloned.spec.ephemeralContainers)) {
      cloned.spec.ephemeralContainers = cloned.spec.ephemeralContainers.map(
        (c) => normalizeContainerForHash(c) as unknown as K8sContainerSpec,
      );
    }
  }
  return canonicalValue(cloned);
}

export function computeNormalizedTemplateHash(template: K8sPodTemplateSpec | undefined): string {
  return sha256Hex(JSON.stringify(normalizeTemplateForHash(template)));
}

export function buildRestoredPodTemplate(template: K8sPodTemplateSpec): K8sPodTemplateSpec {
  const cloned = structuredClone(template);
  if (cloned.metadata?.labels && 'pod-template-hash' in cloned.metadata.labels) {
    delete cloned.metadata.labels['pod-template-hash'];
    if (Object.keys(cloned.metadata.labels).length === 0) {
      delete cloned.metadata.labels;
    }
  }
  if (cloned.metadata?.annotations) {
    for (const key of Object.keys(cloned.metadata.annotations)) {
      if (isOperationalAnnotation(key)) {
        delete cloned.metadata.annotations[key];
      }
    }
    if (Object.keys(cloned.metadata.annotations).length === 0) {
      delete cloned.metadata.annotations;
    }
  }
  if (cloned.metadata && Object.keys(cloned.metadata).length === 0) {
    delete cloned.metadata;
  }
  return cloned;
}

export function computeSubmittedPayloadHash(rawTemplate: K8sPodTemplateSpec | undefined): string {
  return sha256Hex(
    JSON.stringify(
      canonicalValue({
        restoredTemplate: rawTemplate ? buildRestoredPodTemplate(rawTemplate) : null,
        rawAnnotations: rawTemplate?.metadata?.annotations ?? {},
      }),
    ),
  );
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
  return JSON.stringify(
    canonicalValue({
      httpGet: probe.httpGet,
      tcpSocket: probe.tcpSocket,
      exec: probe.exec?.command ? { argc: probe.exec.command.length, cmd: probe.exec.command[0] } : undefined,
      initialDelaySeconds: probe.initialDelaySeconds,
      periodSeconds: probe.periodSeconds,
      timeoutSeconds: probe.timeoutSeconds,
      failureThreshold: probe.failureThreshold,
      successThreshold: probe.successThreshold,
    }),
  );
}

function diffContainerList(
  label: string,
  prevList: K8sContainerSpec[] | undefined,
  currList: K8sContainerSpec[] | undefined,
  diffs: string[],
): void {
  const prevContainers = new Map((prevList ?? []).map((c) => [c.name, c]));
  const currContainers = new Map((currList ?? []).map((c) => [c.name, c]));
  const allNames = [...new Set([...prevContainers.keys(), ...currContainers.keys()])].sort();

  for (const name of allNames) {
    const prev = prevContainers.get(name);
    const curr = currContainers.get(name);
    if (!prev && curr) {
      diffs.push(`${label} "${name}" added (${curr.image ?? 'unknown image'})`);
      continue;
    }
    if (prev && !curr) {
      diffs.push(`${label} "${name}" removed`);
      continue;
    }
    if (!prev || !curr) continue;

    if ((prev.image ?? '') !== (curr.image ?? '')) {
      diffs.push(`${label} "${name}" image changed: ${prev.image ?? '(none)'} -> ${curr.image ?? '(none)'}`);
    }

    const prevEnvs = new Map((prev.env ?? []).map((e) => [e.name, e]));
    const currEnvs = new Map((curr.env ?? []).map((e) => [e.name, e]));
    const envNames = [...new Set([...prevEnvs.keys(), ...currEnvs.keys()])].sort();
    for (const envName of envNames) {
      const pEnv = prevEnvs.get(envName);
      const cEnv = currEnvs.get(envName);
      if (!pEnv && cEnv) {
        const src = envSignature(cEnv);
        diffs.push(`${label} "${name}" env var "${envName}" added (${src === 'literal' ? 'value set' : src})`);
      } else if (pEnv && !cEnv) {
        diffs.push(`${label} "${name}" env var "${envName}" removed`);
      } else if (pEnv && cEnv && envChanged(pEnv, cEnv)) {
        const prevSrc = envSignature(pEnv);
        const currSrc = envSignature(cEnv);
        if (prevSrc !== currSrc) {
          diffs.push(`${label} "${name}" env var "${envName}" source changed (${prevSrc} -> ${currSrc})`);
        } else {
          diffs.push(`${label} "${name}" env var "${envName}" value modified`);
        }
      }
    }

    if (JSON.stringify(canonicalValue(prev.envFrom ?? [])) !== JSON.stringify(canonicalValue(curr.envFrom ?? []))) {
      diffs.push(`${label} "${name}" envFrom references changed`);
    }

    for (const section of ['limits', 'requests'] as const) {
      const prevRes = prev.resources?.[section] ?? {};
      const currRes = curr.resources?.[section] ?? {};
      const keys = [...new Set([...Object.keys(prevRes), ...Object.keys(currRes)])].sort();
      for (const key of keys) {
        if (prevRes[key] !== currRes[key]) {
          diffs.push(
            `${label} "${name}" resources.${section}.${key} changed: ${prevRes[key] ?? 'unset'} -> ${currRes[key] ?? 'unset'}`,
          );
        }
      }
    }

    for (const probeKey of ['livenessProbe', 'readinessProbe', 'startupProbe'] as const) {
      const prevSig = probeSignature(prev[probeKey]);
      const currSig = probeSignature(curr[probeKey]);
      if (prevSig !== currSig) {
        if (!prevSig) diffs.push(`${label} "${name}" ${probeKey} added`);
        else if (!currSig) diffs.push(`${label} "${name}" ${probeKey} removed`);
        else diffs.push(`${label} "${name}" ${probeKey} configuration changed`);
      }
    }

    if (JSON.stringify(prev.command ?? []) !== JSON.stringify(curr.command ?? [])) {
      diffs.push(`${label} "${name}" command changed`);
    }
    if (JSON.stringify(prev.args ?? []) !== JSON.stringify(curr.args ?? [])) {
      diffs.push(`${label} "${name}" args changed`);
    }
    if (JSON.stringify(canonicalValue(prev.ports ?? [])) !== JSON.stringify(canonicalValue(curr.ports ?? []))) {
      diffs.push(`${label} "${name}" ports changed`);
    }
    if (
      JSON.stringify(canonicalValue(prev.securityContext ?? {})) !==
      JSON.stringify(canonicalValue(curr.securityContext ?? {}))
    ) {
      diffs.push(`${label} "${name}" securityContext changed`);
    }
  }
}

export function diffPodTemplates(
  previous: K8sPodTemplateSpec | undefined,
  current: K8sPodTemplateSpec | undefined,
): string[] {
  const diffs: string[] = [];
  diffContainerList('Container', previous?.spec?.containers, current?.spec?.containers, diffs);
  diffContainerList('Init container', previous?.spec?.initContainers, current?.spec?.initContainers, diffs);

  const prevSa = previous?.spec?.serviceAccountName ?? previous?.spec?.serviceAccount ?? '';
  const currSa = current?.spec?.serviceAccountName ?? current?.spec?.serviceAccount ?? '';
  if (prevSa !== currSa) {
    diffs.push(`Pod serviceAccountName changed: ${prevSa || 'default'} -> ${currSa || 'default'}`);
  }

  const prevRestart = previous?.spec?.restartPolicy ?? '';
  const currRestart = current?.spec?.restartPolicy ?? '';
  if (prevRestart !== currRestart) {
    diffs.push(`Pod restartPolicy changed: ${prevRestart || 'Always'} -> ${currRestart || 'Always'}`);
  }

  const prevAnnotations = Object.fromEntries(
    Object.entries(previous?.metadata?.annotations ?? {}).filter(([k]) => !isOperationalAnnotation(k)),
  );
  const currAnnotations = Object.fromEntries(
    Object.entries(current?.metadata?.annotations ?? {}).filter(([k]) => !isOperationalAnnotation(k)),
  );
  for (const key of [...new Set([...Object.keys(prevAnnotations), ...Object.keys(currAnnotations)])].sort()) {
    if (prevAnnotations[key] !== currAnnotations[key]) {
      if (!(key in prevAnnotations)) diffs.push(`Pod template annotation "${key}" added`);
      else if (!(key in currAnnotations)) diffs.push(`Pod template annotation "${key}" removed`);
      else diffs.push(`Pod template annotation "${key}" changed`);
    }
  }

  const prevLabels = Object.fromEntries(
    Object.entries(previous?.metadata?.labels ?? {}).filter(([k]) => k !== 'pod-template-hash'),
  );
  const currLabels = Object.fromEntries(
    Object.entries(current?.metadata?.labels ?? {}).filter(([k]) => k !== 'pod-template-hash'),
  );
  for (const key of [...new Set([...Object.keys(prevLabels), ...Object.keys(currLabels)])].sort()) {
    if (prevLabels[key] !== currLabels[key]) {
      diffs.push(`Pod template label "${key}" changed: ${prevLabels[key] ?? 'unset'} -> ${currLabels[key] ?? 'unset'}`);
    }
  }

  const prevVolumes = new Map((previous?.spec?.volumes ?? []).map((v, i) => [v.name ?? String(i), v]));
  const currVolumes = new Map((current?.spec?.volumes ?? []).map((v, i) => [v.name ?? String(i), v]));
  for (const name of [...new Set([...prevVolumes.keys(), ...currVolumes.keys()])].sort()) {
    const pv = prevVolumes.get(name);
    const cv = currVolumes.get(name);
    if (!pv && cv) diffs.push(`Volume "${name}" added`);
    else if (pv && !cv) diffs.push(`Volume "${name}" removed`);
    else if (JSON.stringify(canonicalValue(pv)) !== JSON.stringify(canonicalValue(cv))) {
      diffs.push(`Volume "${name}" changed`);
    }
  }

  if (
    JSON.stringify(canonicalValue(previous?.spec?.securityContext ?? {})) !==
    JSON.stringify(canonicalValue(current?.spec?.securityContext ?? {}))
  ) {
    diffs.push('Pod securityContext changed');
  }

  if (diffs.length === 0 && computeNormalizedTemplateHash(previous) !== computeNormalizedTemplateHash(current)) {
    diffs.push('Pod template specification changed');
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
    ...(message ? { message: redactBoundedField(message, MAX_FIELD_REDACT_CHARS).slice(0, 300) } : {}),
    ...(lastTerminationReason ? { lastTerminationReason } : {}),
    ...(exitCode !== undefined ? { exitCode } : {}),
  };
}

const NON_FAILURE_CONTAINER_REASONS = new Set(['Completed', 'ContainerCreating', 'PodInitializing']);

function inspectPod(
  pod: K8sPod,
  currentOwnerUid?: string,
  expectedRevisionHash?: string,
  requireRevisionHash = false,
): PodInspection {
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
    const isCurrentlyHealthy = container.ready && container.state === 'running';
    if (container.reason && !NON_FAILURE_CONTAINER_REASONS.has(container.reason)) {
      failingReasons.add(container.reason);
    }
    // Do NOT flag a currently running & ready container for historical lastState.terminated reasons.
    if (
      !isCurrentlyHealthy &&
      container.lastTerminationReason &&
      !NON_FAILURE_CONTAINER_REASONS.has(container.lastTerminationReason)
    ) {
      failingReasons.add(container.lastTerminationReason);
    }
  }

  const phase = pod.status?.phase ?? 'Unknown';
  const mainStatuses = pod.status?.containerStatuses ?? [];
  const ready = phase === 'Running' && mainStatuses.length > 0 && mainStatuses.every((c) => c.ready === true);
  if (phase === 'Failed') failingReasons.add('PodFailed');

  const controllerRef = (pod.metadata.ownerReferences ?? []).find((o) => o.controller === true);
  const ownerUid = controllerRef?.uid;
  const ownerMatches = currentOwnerUid ? ownerUid === currentOwnerUid : true;
  const podRevisionHash = pod.metadata.labels?.['controller-revision-hash'];
  const revisionMatches = expectedRevisionHash
    ? podRevisionHash === expectedRevisionHash
    : !requireRevisionHash;
  const isCurrentRevision = ownerMatches && revisionMatches;
  const terminating = Boolean(pod.metadata.deletionTimestamp);

  return {
    name: pod.metadata.name,
    ...(pod.metadata.uid ? { uid: pod.metadata.uid } : {}),
    phase,
    ready,
    restarts,
    ...(pod.spec?.nodeName ? { nodeName: pod.spec.nodeName } : {}),
    ...(pod.metadata.creationTimestamp ? { createdAt: pod.metadata.creationTimestamp } : {}),
    ...(ownerUid ? { ownerUid } : {}),
    isCurrentRevision,
    ...(terminating ? { terminating } : {}),
    containers,
    failingReasons: [...failingReasons],
  };
}

const PEM_BEGIN_PRIVATE_KEY_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/;

const PEM_END_WITHOUT_BEGIN_RE =
  /^[\s\S]*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/;

function redactBoundedField(value: string, maxChars: number): string {
  if (value.length <= maxChars) return redactText(value);
  let end = maxChars;
  if (end > 0 && value.charCodeAt(end - 1) >= 0xd800 && value.charCodeAt(end - 1) <= 0xdbff) {
    end -= 1;
  }
  return `${redactText(value.slice(0, end))}...[TRUNCATED]`;
}

export function redactSecrets(raw: string): string {
  return redactText(raw);
}

export function truncateLogs(textValue: string): { lines: string; truncated: boolean } {
  const rawBuf = Buffer.from(textValue, 'utf8');
  let rawWindow = textValue;
  let preSliced = false;

  if (rawBuf.byteLength > MAX_RAW_LOG_WINDOW_BYTES) {
    preSliced = true;
    let start = rawBuf.byteLength - MAX_RAW_LOG_WINDOW_BYTES;
    while (start < rawBuf.byteLength && (rawBuf[start]! & 0xc0) === 0x80) {
      start += 1;
    }

    if (start > 0 && rawBuf[start - 1] !== 0x0a) {
      const firstNewline = rawBuf.indexOf(0x0a, start);
      if (firstNewline === -1 || firstNewline + 1 >= rawBuf.byteLength) {
        return { lines: '[TRUNCATED_OVERSIZED_LOG_LINE]', truncated: true };
      }
      rawWindow = rawBuf.subarray(firstNewline + 1).toString('utf8');
    } else {
      rawWindow = rawBuf.subarray(start).toString('utf8');
    }
  }

  // Redact any dangling multi-line PEM private key tail unconditionally, including short (<16KB) windows truncated by Kubernetes tailLines.
  if (rawWindow.includes('PRIVATE KEY-----')) {
    const beginMatch = PEM_BEGIN_PRIVATE_KEY_RE.exec(rawWindow);
    const beginIdx = beginMatch ? beginMatch.index : -1;
    const endMatch = PEM_END_WITHOUT_BEGIN_RE.exec(rawWindow);
    if (endMatch && (beginIdx === -1 || endMatch[0].length <= beginIdx)) {
      rawWindow = `[REDACTED_PRIVATE_KEY]${rawWindow.slice(endMatch[0].length)}`;
    }
  }

  const sanitized = redactText(rawWindow);
  const buf = Buffer.from(sanitized, 'utf8');
  if (buf.byteLength <= MAX_LOG_BYTES) {
    return { lines: sanitized, truncated: preSliced };
  }
  // Keep the tail bytes without splitting a UTF-8 sequence at the start.
  let start = buf.byteLength - MAX_LOG_BYTES;
  while (start < buf.byteLength && (buf[start]! & 0xc0) === 0x80) {
    start += 1;
  }
  return { lines: buf.subarray(start).toString('utf8'), truncated: true };
}

function matchesLabelSelector(labels: Record<string, string> | undefined, selector: K8sLabelSelector | undefined): boolean {
  if (!selector) return true;
  const map = labels ?? {};
  if (selector.matchLabels) {
    for (const [k, v] of Object.entries(selector.matchLabels)) {
      if (map[k] !== v) return false;
    }
  }
  if (selector.matchExpressions) {
    for (const expr of selector.matchExpressions) {
      const value = map[expr.key];
      const hasKey = Object.prototype.hasOwnProperty.call(map, expr.key);
      const values = expr.values ?? [];
      switch (expr.operator) {
        case 'In':
          if (!hasKey || !values.includes(value!)) return false;
          break;
        case 'NotIn':
          if (hasKey && values.includes(value!)) return false;
          break;
        case 'Exists':
          if (!hasKey) return false;
          break;
        case 'DoesNotExist':
          if (hasKey) return false;
          break;
        default:
          return false;
      }
    }
  }
  return true;
}

function matchesOwnedReplicaSet(rs: K8sReplicaSet, deployment: K8sWorkloadResource): boolean {
  const depUid = deployment.metadata.uid;
  if (!depUid) return false;
  return (rs.metadata.ownerReferences ?? []).some(
    (owner) => owner.controller === true && owner.uid === depUid,
  );
}

function matchesOwnedControllerRevision(cr: K8sControllerRevision, workload: K8sWorkloadResource): boolean {
  const uid = workload.metadata.uid;
  if (!uid) return false;
  return (cr.metadata.ownerReferences ?? []).some(
    (owner) => owner.controller === true && owner.uid === uid,
  );
}

function extractExpectedRevisionHash(
  workloadKind: WorkloadKind,
  workload: K8sWorkloadResource,
  ownedControllerRevisions: readonly K8sControllerRevision[],
): string | undefined {
  if (workloadKind === 'DaemonSet') {
    const latestCr = ownedControllerRevisions[0];
    const labelHash = latestCr?.metadata.labels?.['controller-revision-hash'];
    if (labelHash) return labelHash;
    const crName = latestCr?.metadata.name;
    if (crName) {
      const lastDash = crName.lastIndexOf('-');
      if (lastDash >= 0 && lastDash < crName.length - 1) {
        return crName.slice(lastDash + 1);
      }
    }
    if (workload.status?.updateRevision) return workload.status.updateRevision;
    return undefined;
  }
  if (workloadKind === 'StatefulSet') {
    return (
      workload.status?.updateRevision ??
      ownedControllerRevisions[0]?.metadata.labels?.['controller-revision-hash'] ??
      ownedControllerRevisions[0]?.metadata.name
    );
  }
  return undefined;
}

function isNodeReady(node: K8sNode): boolean {
  return node.status?.conditions?.some((c) => c.type === 'Ready' && c.status === 'True') === true;
}

function isControlPlaneNode(node: K8sNode): boolean {
  const labels = node.metadata.labels ?? {};
  if (
    'node-role.kubernetes.io/control-plane' in labels ||
    'node-role.kubernetes.io/master' in labels
  ) {
    return true;
  }
  const taints = node.spec?.taints ?? [];
  return taints.some(
    (t) => t.key === 'node-role.kubernetes.io/control-plane' || t.key === 'node-role.kubernetes.io/master',
  );
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) return Promise.reject(new Error('Operation cancelled'));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Operation cancelled'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    timer.unref();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function appendPatchQuery(path: string, dryRun?: boolean): string {
  const sep = path.includes('?') ? '&' : '?';
  const params = new URLSearchParams({ fieldManager: FIELD_MANAGER });
  if (dryRun) params.set('dryRun', 'All');
  return `${path}${sep}${params.toString()}`;
}

export function createKubernetesClient(connection: KubernetesConnection): KubernetesOperations {
  const baseHeaders = { ...connection.headers, 'user-agent': USER_AGENT };
  let cachedClusterIdentity: { clusterUid?: string; clusterKey: string } | undefined = connection.clusterUid
    ? { clusterUid: connection.clusterUid, clusterKey: `k8s-cluster:${connection.clusterUid}` }
    : undefined;

  const getJson = <T>(path: string, signal?: AbortSignal) =>
    requestJson<T>(`${connection.server}${path}`, {
      headers: baseHeaders,
      tls: connection.tls,
      maxBytes: MONITORING_MAX_RESPONSE_BYTES,
      signal,
    });

  const getList = async <T>(
    path: string,
    signal?: AbortSignal,
    options?: { failOnTruncation?: boolean },
  ): Promise<T[]> => {
    const failOnTruncation = options?.failOnTruncation ?? true;
    const items: T[] = [];
    let continueToken: string | undefined;
    for (let page = 0; page < MAX_LIST_PAGES; page++) {
      const sep = path.includes('?') ? '&' : '?';
      const query = new URLSearchParams({ limit: String(LIST_PAGE_LIMIT) });
      if (continueToken) query.set('continue', continueToken);
      const response = await getJson<K8sList<T>>(`${path}${sep}${query.toString()}`, signal);
      if (Array.isArray(response.items)) {
        items.push(...response.items);
      }
      continueToken = response.metadata?.continue;
      if (!continueToken) break;
    }
    if (continueToken && failOnTruncation) {
      throw new KubernetesTruncationError(
        `Kubernetes list response for "${path}" was truncated after ${MAX_LIST_PAGES} pages (more items remain); refusing to proceed with incomplete safety data.`,
      );
    }
    return items;
  };

  const patchJson = <T>(path: string, body: unknown, contentType: string, signal?: AbortSignal) =>
    requestJson<T>(`${connection.server}${path}`, {
      method: 'PATCH',
      headers: { ...baseHeaders, 'content-type': contentType },
      tls: connection.tls,
      maxBytes: MONITORING_MAX_RESPONSE_BYTES,
      body,
      signal,
    });

  const resolveClusterIdentity = async (
    signal?: AbortSignal,
    options?: { forceFresh?: boolean },
  ): Promise<{ clusterUid?: string; clusterKey: string }> => {
    if (!options?.forceFresh && cachedClusterIdentity) return cachedClusterIdentity;
    try {
      const kubeSystem = await getJson<K8sNamespace>('/api/v1/namespaces/kube-system', signal);
      const uid = kubeSystem.metadata?.uid;
      if (uid) {
        const identity = { clusterUid: uid, clusterKey: `k8s-cluster:${uid}` };
        cachedClusterIdentity = identity;
        return identity;
      }
    } catch {
      // Cluster identity lookup is best-effort for reads; write guards check clusterUid explicitly.
    }
    const fallback = { clusterKey: `k8s-server:${normalizeClusterServerUrl(connection.server)}` };
    if (!options?.forceFresh) {
      cachedClusterIdentity = fallback;
    }
    return fallback;
  };

  const assertWriteClusterIdentity = async (
    expectedClusterUid: string | undefined,
    signal?: AbortSignal,
  ): Promise<void> => {
    if (!expectedClusterUid) return;
    const live = await resolveClusterIdentity(signal, { forceFresh: true });
    if (!live.clusterUid) {
      throw new KubernetesConflictError(
        `Cannot verify target cluster identity via kube-system namespace UID (expected ${expectedClusterUid}); refusing to execute cluster mutation.`,
      );
    }
    if (live.clusterUid !== expectedClusterUid) {
      throw new KubernetesConflictError(
        `Cluster identity mismatch on write connection (expected kube-system UID ${expectedClusterUid}, found ${live.clusterUid}); refusing to execute cluster mutation.`,
      );
    }
  };

  const fetchWorkloadAndHistory = async (
    namespace: string,
    name: string,
    workloadKind: WorkloadKind,
    signal?: AbortSignal,
  ): Promise<{
    workload: K8sWorkloadResource;
    ownedReplicaSets: K8sReplicaSet[];
    ownedControllerRevisions: K8sControllerRevision[];
  }> => {
    const plural = workloadResourcePlural(workloadKind);
    let workload: K8sWorkloadResource;
    try {
      workload = await getJson<K8sWorkloadResource>(workloadPath(namespace, name, workloadKind), signal);
    } catch (error) {
      wrapK8sError(error, 'get', plural, 'apps');
    }

    let ownedReplicaSets: K8sReplicaSet[] = [];
    let ownedControllerRevisions: K8sControllerRevision[] = [];

    if (workloadKind === 'Deployment') {
      try {
        const rsItems = await getList<K8sReplicaSet>(
          `/apis/apps/v1/namespaces/${encodeURIComponent(namespace)}/replicasets`,
          signal,
        );
        ownedReplicaSets = rsItems
          .filter((rs) => matchesOwnedReplicaSet(rs, workload))
          .sort((a, b) => extractRevision(b.metadata) - extractRevision(a.metadata));
      } catch (error) {
        wrapK8sError(error, 'list', 'replicasets', 'apps');
      }
    } else {
      try {
        const crItems = await getList<K8sControllerRevision>(
          `/apis/apps/v1/namespaces/${encodeURIComponent(namespace)}/controllerrevisions`,
          signal,
        );
        ownedControllerRevisions = crItems
          .filter((cr) => matchesOwnedControllerRevision(cr, workload))
          .sort((a, b) => b.revision - a.revision);
      } catch (error) {
        if (error instanceof HttpError && (error.status === 403 || error.status === 404)) {
          ownedControllerRevisions = [];
        } else {
          wrapK8sError(error, 'list', 'controllerrevisions', 'apps');
        }
      }
    }

    return { workload, ownedReplicaSets, ownedControllerRevisions };
  };

  const client: KubernetesOperations = {
    supportsBeforeDispatchHook: true,
    async getClusterKey(signal) {
      const identity = await resolveClusterIdentity(signal);
      return identity.clusterKey;
    },

    async getClusterIdentity(signal, options) {
      return resolveClusterIdentity(signal, options);
    },

    async inspectWorkload(namespace, name, workloadKind, signal) {
      const [{ workload, ownedReplicaSets, ownedControllerRevisions }, clusterIdentity] = await Promise.all([
        fetchWorkloadAndHistory(namespace, name, workloadKind, signal),
        resolveClusterIdentity(signal),
      ]);

      const matchLabels = workload.spec?.selector?.matchLabels;
      const selectorQuery =
        matchLabels && Object.keys(matchLabels).length > 0
          ? `?labelSelector=${encodeURIComponent(
              Object.entries(matchLabels)
                .map(([k, v]) => `${k}=${v}`)
                .join(','),
            )}`
          : '';

      let podItems: K8sPod[];
      try {
        podItems = await getList<K8sPod>(
          `/api/v1/namespaces/${encodeURIComponent(namespace)}/pods${selectorQuery}`,
          signal,
        );
      } catch (error) {
        wrapK8sError(error, 'list', 'pods');
      }

      const ownedRsUids = new Set(ownedReplicaSets.map((rs) => rs.metadata.uid).filter((u): u is string => Boolean(u)));
      const currentRs = ownedReplicaSets[0];

      const matchingPods = podItems.filter((pod) => {
        if (!matchesLabelSelector(pod.metadata.labels, workload.spec?.selector)) {
          return false;
        }
        const owners = pod.metadata.ownerReferences ?? [];
        if (workloadKind === 'Deployment') {
          if (ownedRsUids.size === 0) return false;
          return owners.some((o) => o.controller === true && o.uid !== undefined && ownedRsUids.has(o.uid));
        }
        if (!workload.metadata.uid) return false;
        return owners.some((o) => o.controller === true && o.uid === workload.metadata.uid);
      });

      const currentPodOwnerUid = workloadKind === 'Deployment' ? currentRs?.metadata.uid : workload.metadata.uid;
      const expectedRevisionHash = extractExpectedRevisionHash(workloadKind, workload, ownedControllerRevisions);
      const requireRevisionHash = workloadKind === 'DaemonSet' || workloadKind === 'StatefulSet';
      const revisionVerified =
        workloadKind === 'Deployment' ? Boolean(currentPodOwnerUid) : Boolean(expectedRevisionHash);
      const pods = matchingPods.map((pod) =>
        inspectPod(pod, currentPodOwnerUid, expectedRevisionHash, requireRevisionHash),
      );
      const activePods = pods.filter((p) => p.isCurrentRevision !== false && !p.terminating);
      const failureSourcePods = activePods.length > 0 ? activePods : pods.filter((p) => !p.terminating);
      const failingReasons = [...new Set(failureSourcePods.flatMap((p) => p.failingReasons))];

      const isDaemonSet = workloadKind === 'DaemonSet';
      const replicas = isDaemonSet
        ? (workload.status?.currentNumberScheduled ?? 0)
        : (workload.status?.replicas ?? 0);
      const desiredReplicas = isDaemonSet
        ? (workload.status?.desiredNumberScheduled ?? 0)
        : (workload.spec?.replicas ?? workload.status?.replicas ?? 0);
      const updatedReplicas = isDaemonSet
        ? (workload.status?.updatedNumberScheduled ?? 0)
        : (workload.status?.updatedReplicas ?? 0);
      const readyReplicas = isDaemonSet
        ? (workload.status?.numberReady ?? 0)
        : (workload.status?.readyReplicas ?? 0);
      const availableReplicas = isDaemonSet
        ? (workload.status?.numberAvailable ?? 0)
        : (workload.status?.availableReplicas ?? 0);
      const unavailableReplicas = isDaemonSet
        ? (workload.status?.numberUnavailable ?? Math.max(0, desiredReplicas - availableReplicas))
        : (workload.status?.unavailableReplicas ?? Math.max(0, desiredReplicas - availableReplicas));

      const paused = workloadKind === 'Deployment' && workload.spec?.paused === true;

      const progressingCond = workload.status?.conditions?.find((c) => c.type === 'Progressing');
      const progressDeadlineExceeded =
        workload.status?.conditions?.some(
          (c) => c.type === 'Progressing' && c.status === 'False' && c.reason === 'ProgressDeadlineExceeded',
        ) === true;

      const progressingNormally =
        workloadKind === 'Deployment' &&
        !paused &&
        desiredReplicas > 0 &&
        progressingCond?.status === 'True' &&
        progressingCond.reason !== 'ProgressDeadlineExceeded' &&
        (updatedReplicas < desiredReplicas || availableReplicas < desiredReplicas) &&
        failingReasons.length === 0;

      const badTemplateHashes = extractBadTemplateHashes(workload.metadata);
      const badHashSet = new Set(badTemplateHashes);
      const currentTemplateHash = computeNormalizedTemplateHash(workload.spec?.template ?? currentRs?.spec?.template);
      const currentTemplateIsKnownBad = badHashSet.has(currentTemplateHash);

      const replicaSets: ReplicaSetSummary[] = ownedReplicaSets.map((rs) => {
        const mgr = extractFieldManager(rs.metadata);
        const changeCause = rs.metadata.annotations?.['kubernetes.io/change-cause'];
        return {
          name: rs.metadata.name,
          ...(rs.metadata.uid ? { uid: rs.metadata.uid } : {}),
          revision: extractRevision(rs.metadata),
          replicas: rs.spec?.replicas ?? rs.status?.replicas ?? 0,
          readyReplicas: rs.status?.readyReplicas ?? 0,
          ...(rs.metadata.creationTimestamp ? { createdAt: rs.metadata.creationTimestamp } : {}),
          images: (rs.spec?.template?.spec?.containers ?? []).map((c) => c.image).filter((img): img is string => Boolean(img)),
          templateHash: computeNormalizedTemplateHash(rs.spec?.template),
          submittedPayloadHash: computeSubmittedPayloadHash(rs.spec?.template),
          ...(changeCause ? { changeCause: redactBoundedField(changeCause, MAX_FIELD_REDACT_CHARS) } : {}),
          ...(mgr.fieldManager ? { fieldManager: mgr.fieldManager } : {}),
          ...(mgr.managedAt ? { managedAt: mgr.managedAt } : {}),
        };
      });

      const controllerRevisions: ControllerRevisionSummary[] = ownedControllerRevisions.map((cr) => ({
        name: cr.metadata.name,
        ...(cr.metadata.uid ? { uid: cr.metadata.uid } : {}),
        revision: cr.revision,
        ...(cr.metadata.creationTimestamp ? { createdAt: cr.metadata.creationTimestamp } : {}),
        images: (cr.data?.spec?.template?.spec?.containers ?? [])
          .map((c) => c.image)
          .filter((img): img is string => Boolean(img)),
        ...(cr.data?.spec?.template ? { templateHash: computeNormalizedTemplateHash(cr.data.spec.template) } : {}),
      }));

      const deploymentMgr = extractFieldManager(workload.metadata);
      let currentRevision: number | undefined;
      let previousRevision: number | undefined;
      let previousReplicaSetName: string | undefined;
      let previousReplicaSetUid: string | undefined;
      let previousTemplateHash: string | undefined;
      let previousSubmittedPayloadHash: string | undefined;
      let previousRestoredImages: string[] | undefined;
      let revisionDiff: RevisionDiff | undefined;

      // Derive rolloutAt STRICTLY from active ReplicaSet / ControllerRevision creationTimestamp (never Progressing condition updates).
      const rolloutAt: string | undefined =
        workloadKind === 'Deployment'
          ? currentRs?.metadata.creationTimestamp
          : ownedControllerRevisions[0]?.metadata.creationTimestamp;

      if (workloadKind === 'Deployment') {
        currentRevision =
          extractRevision(workload.metadata) || (currentRs ? extractRevision(currentRs.metadata) : undefined);

        const currentTemplate = currentRs?.spec?.template ?? workload.spec?.template;
        const previousRs =
          currentRevision !== undefined
            ? ownedReplicaSets.find((rs) => {
                const rev = extractRevision(rs.metadata);
                if (rev <= 0 || rev >= currentRevision!) return false;
                const hash = computeNormalizedTemplateHash(rs.spec?.template);
                return hash !== currentTemplateHash && !badHashSet.has(hash);
              })
            : undefined;

        if (previousRs) {
          previousRevision = extractRevision(previousRs.metadata);
          previousReplicaSetName = previousRs.metadata.name;
          previousReplicaSetUid = previousRs.metadata.uid;
          previousTemplateHash = computeNormalizedTemplateHash(previousRs.spec?.template);
          previousSubmittedPayloadHash = computeSubmittedPayloadHash(previousRs.spec?.template);
          previousRestoredImages = (previousRs.spec?.template?.spec?.containers ?? [])
            .map((c) => c.image)
            .filter((img): img is string => Boolean(img));
        }

        if (currentRs && previousRs && currentRevision !== undefined && previousRevision !== undefined) {
          const changes = diffPodTemplates(previousRs.spec?.template, currentTemplate);
          const currentRsMgr = extractFieldManager(currentRs.metadata);
          const fieldManager = deploymentMgr.fieldManager ?? currentRsMgr.fieldManager;
          const changedAt = rolloutAt ?? deploymentMgr.managedAt ?? currentRsMgr.managedAt;
          const rawCause =
            workload.metadata.annotations?.['kubernetes.io/change-cause'] ??
            currentRs.metadata.annotations?.['kubernetes.io/change-cause'];
          const changeCause = rawCause ? redactBoundedField(rawCause, MAX_FIELD_REDACT_CHARS) : undefined;
          revisionDiff = {
            fromRevision: previousRevision,
            toRevision: currentRevision,
            fromReplicaSet: previousRs.metadata.name,
            toReplicaSet: currentRs.metadata.name,
            ...(previousRs.metadata.uid ? { targetReplicaSetUid: previousRs.metadata.uid } : {}),
            ...(changedAt ? { changedAt } : {}),
            ...(fieldManager ? { fieldManager, actor: fieldManager } : {}),
            ...(changeCause ? { changeCause } : {}),
            changes,
          };
        }
      } else if (ownedControllerRevisions.length >= 2) {
        const currCr = ownedControllerRevisions[0]!;
        const prevCr = ownedControllerRevisions.find(
          (cr) => cr.revision < currCr.revision && computeNormalizedTemplateHash(cr.data?.spec?.template) !== currentTemplateHash,
        );
        currentRevision = currCr.revision;
        if (prevCr) {
          previousRevision = prevCr.revision;
          previousReplicaSetName = prevCr.metadata.name;
          previousReplicaSetUid = prevCr.metadata.uid;
          previousTemplateHash = computeNormalizedTemplateHash(prevCr.data?.spec?.template);
          const changes = diffPodTemplates(prevCr.data?.spec?.template, currCr.data?.spec?.template ?? workload.spec?.template);
          revisionDiff = {
            fromRevision: prevCr.revision,
            toRevision: currCr.revision,
            fromReplicaSet: prevCr.metadata.name,
            toReplicaSet: currCr.metadata.name,
            ...(prevCr.metadata.uid ? { targetReplicaSetUid: prevCr.metadata.uid } : {}),
            ...(rolloutAt ? { changedAt: rolloutAt } : {}),
            ...(deploymentMgr.fieldManager ? { fieldManager: deploymentMgr.fieldManager, actor: deploymentMgr.fieldManager } : {}),
            changes,
          };
        }
      }

      const rolledBackGoodHash = workload.metadata.annotations?.['platform-visualizer/rolled-back-good-template-hash'];
      const rolledBackToRev = workload.metadata.annotations?.['platform-visualizer/rolled-back-to-revision'];
      const rolledBackByPlatformVisualizer =
        (Boolean(rolledBackGoodHash) && rolledBackGoodHash === currentTemplateHash) ||
        (Boolean(rolledBackToRev) && currentRevision !== undefined && rolledBackToRev === String(currentRevision));

      const lastOperationId = workload.metadata.annotations?.['platform-visualizer/operation-id'];

      const images = [
        ...new Set(
          (workload.spec?.template?.spec?.containers ?? [])
            .map((c) => c.image)
            .filter((img): img is string => Boolean(img)),
        ),
      ];
      const rawChangeCause = workload.metadata.annotations?.['kubernetes.io/change-cause'];
      const changeCause = rawChangeCause ? redactBoundedField(rawChangeCause, MAX_FIELD_REDACT_CHARS) : undefined;
      const updateStrategyType = workload.spec?.updateStrategy?.type;
      const partition = workload.spec?.updateStrategy?.rollingUpdate?.partition;
      const reasonSuffix = failingReasons.length > 0 ? ` (${failingReasons.join(', ')})` : '';
      const summary = `${workloadKind} ${namespace}/${name}: ${readyReplicas}/${desiredReplicas} pods ready${reasonSuffix}`;

      return {
        namespace,
        name,
        workloadKind,
        ...(clusterIdentity.clusterUid ? { clusterUid: clusterIdentity.clusterUid } : {}),
        clusterKey: clusterIdentity.clusterKey,
        ...(workload.metadata.uid ? { uid: workload.metadata.uid } : {}),
        ...(workload.metadata.resourceVersion ? { resourceVersion: workload.metadata.resourceVersion } : {}),
        ...(workload.metadata.generation !== undefined ? { generation: workload.metadata.generation } : {}),
        ...(workload.status?.observedGeneration !== undefined
          ? { observedGeneration: workload.status.observedGeneration }
          : {}),
        ...(updateStrategyType ? { updateStrategyType } : {}),
        ...(partition !== undefined ? { partition } : {}),
        ...(rolloutAt ? { rolloutAt } : {}),
        currentTemplateHash,
        ...(previousTemplateHash ? { previousTemplateHash } : {}),
        ...(previousSubmittedPayloadHash ? { previousSubmittedPayloadHash } : {}),
        badTemplateHashes,
        currentTemplateIsKnownBad,
        rolledBackByPlatformVisualizer,
        progressingNormally,
        paused,
        ...(lastOperationId ? { lastOperationId } : {}),
        replicas,
        desiredReplicas,
        updatedReplicas,
        readyReplicas,
        availableReplicas,
        unavailableReplicas,
        ...(currentRevision !== undefined ? { currentRevision } : {}),
        ...(previousRevision !== undefined ? { previousRevision } : {}),
        ...(previousReplicaSetName ? { previousReplicaSetName } : {}),
        ...(previousReplicaSetUid ? { previousReplicaSetUid, targetReplicaSetUid: previousReplicaSetUid } : {}),
        ...(previousRestoredImages ? { previousRestoredImages } : {}),
        ...(workload.status?.currentRevision ? { currentRevisionName: workload.status.currentRevision } : {}),
        ...(workload.status?.updateRevision ? { updateRevisionName: workload.status.updateRevision } : {}),
        revisionVerified,
        ...(progressDeadlineExceeded ? { progressDeadlineExceeded } : {}),
        replicaSets,
        ...(controllerRevisions.length > 0 ? { controllerRevisions } : {}),
        ...(revisionDiff ? { revisionDiff } : {}),
        pods,
        failingReasons,
        images,
        ...(deploymentMgr.fieldManager
          ? { fieldManager: deploymentMgr.fieldManager, manager: deploymentMgr.fieldManager }
          : {}),
        ...(deploymentMgr.managedAt ? { managedAt: deploymentMgr.managedAt } : {}),
        ...(changeCause ? { changeCause } : {}),
        summary,
      };
    },

    async collectEvents(namespace, filter, signal) {
      const parsedFilter: EventFilter =
        typeof filter === 'string' ? { involvedObjectName: filter, exactNames: [filter] } : (filter ?? {});

      const exactNames = new Set(parsedFilter.exactNames ?? []);
      if (parsedFilter.involvedObjectName) exactNames.add(parsedFilter.involvedObjectName);
      const involvedUids = new Set(parsedFilter.involvedUids ?? []);

      const useSingleFieldSelector = exactNames.size === 1 && involvedUids.size === 0;
      const singleName = useSingleFieldSelector ? [...exactNames][0]! : undefined;
      const basePath = namespace
        ? `/api/v1/namespaces/${encodeURIComponent(namespace)}/events`
        : '/api/v1/events';
      const path = singleName
        ? `${basePath}?fieldSelector=${encodeURIComponent(`involvedObject.name=${singleName}`)}`
        : basePath;

      let items: K8sEvent[];
      try {
        items = await getList<K8sEvent>(path, signal, { failOnTruncation: false });
      } catch (error) {
        wrapK8sError(error, 'list', 'events');
      }

      const hasFilter = exactNames.size > 0 || involvedUids.size > 0;
      const filtered = hasFilter
        ? items.filter((event) => {
            const targetUid = event.involvedObject?.uid;
            const targetName = event.involvedObject?.name ?? '';
            if (targetUid && involvedUids.size > 0) {
              return involvedUids.has(targetUid);
            }
            if (exactNames.has(targetName)) return true;
            return false;
          })
        : items;

      const withTimestamp: K8sEventSummary[] = filtered.map((event) => ({
        type: event.type ?? 'Normal',
        reason: event.reason ?? 'Unknown',
        message: redactText(event.message ?? ''),
        count: event.count ?? 1,
        involvedKind: event.involvedObject?.kind ?? 'Unknown',
        involvedName: event.involvedObject?.name ?? '',
        ...(event.involvedObject?.uid ? { involvedUid: event.involvedObject.uid } : {}),
        timestamp: event.eventTime ?? event.lastTimestamp ?? event.metadata.creationTimestamp ?? event.firstTimestamp,
      }));

      withTimestamp.sort((a, b) => (b.timestamp ?? '').localeCompare(a.timestamp ?? ''));
      return withTimestamp.slice(0, MAX_EVENTS);
    },

    async collectPodLogs(namespace, podName, containerName, preferPrevious = false, signal, tailLines = 40) {
      const clampedTail = Math.max(1, Math.min(200, Math.trunc(tailLines)));
      const fetchLog = async (previous: boolean): Promise<string> => {
        const query = new URLSearchParams({ tailLines: String(clampedTail) });
        if (containerName) query.set('container', containerName);
        if (previous) query.set('previous', 'true');
        try {
          const reply = await request(
            `${connection.server}/api/v1/namespaces/${encodeURIComponent(namespace)}/pods/${encodeURIComponent(podName)}/log?${query}`,
            {
              headers: { ...baseHeaders, accept: 'text/plain' },
              tls: connection.tls,
              maxBytes: MONITORING_MAX_RESPONSE_BYTES,
              signal,
            },
          );
          return reply.body.toString('utf8');
        } catch (error) {
          if (error instanceof HttpError && (error.status === 400 || error.status === 404)) {
            throw error;
          }
          wrapK8sError(error, 'get', 'pods/log');
        }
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
      const clusterIdentity = await resolveClusterIdentity(signal);
      let node: K8sNode;
      try {
        node = await getJson<K8sNode>(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, signal);
      } catch (error) {
        wrapK8sError(error, 'get', 'nodes');
      }

      let podItems: K8sPod[];
      try {
        podItems = await getList<K8sPod>(
          `/api/v1/pods?fieldSelector=${encodeURIComponent(`spec.nodeName=${nodeName}`)}`,
          signal,
        );
      } catch (error) {
        wrapK8sError(error, 'list', 'pods');
      }

      const conditions: NodeConditionSummary[] = (node.status?.conditions ?? []).map((c) => ({
        type: c.type,
        status: c.status,
        ...(c.reason ? { reason: c.reason } : {}),
        ...(c.message ? { message: redactBoundedField(c.message, MAX_FIELD_REDACT_CHARS) } : {}),
        ...(c.lastTransitionTime ? { lastTransitionTime: c.lastTransitionTime } : {}),
      }));

      const readyCondition = conditions.find((c) => c.type === 'Ready');
      const ready = readyCondition?.status === 'True';
      const failingConditions = conditions.filter((c) => (c.type === 'Ready' ? c.status !== 'True' : c.status === 'True'));
      const unschedulable = node.spec?.unschedulable === true;
      const isControlPlane = isControlPlaneNode(node);
      const cordonedByPlatformVisualizer = hasPlatformVisualizerCordonAnnotation(node.metadata.annotations);
      const lastOperationId =
        node.metadata.annotations?.['platform-visualizer/operation-id'] ??
        node.metadata.annotations?.['platform-visualizer/last-uncordon-operation-id'];
      const taints = (node.spec?.taints ?? []).map((t) => `${t.key}${t.value ? `=${t.value}` : ''}:${t.effect}`);
      const pods = podItems.map((p) => {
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

      const machineId = node.status?.nodeInfo?.machineID?.trim() || undefined;
      const systemUuid = node.status?.nodeInfo?.systemUUID?.trim() || undefined;

      return {
        name: nodeName,
        ...(clusterIdentity.clusterUid ? { clusterUid: clusterIdentity.clusterUid } : {}),
        clusterKey: clusterIdentity.clusterKey,
        ...(node.metadata.uid ? { uid: node.metadata.uid } : {}),
        ...(machineId ? { machineId } : {}),
        ...(systemUuid ? { systemUuid } : {}),
        ...(node.metadata.resourceVersion ? { resourceVersion: node.metadata.resourceVersion } : {}),
        ready,
        unschedulable,
        isControlPlane,
        cordonedByPlatformVisualizer,
        ...(lastOperationId ? { lastOperationId } : {}),
        conditions,
        failingConditions,
        taints,
        capacity: node.status?.capacity ?? {},
        allocatable: node.status?.allocatable ?? {},
        pods,
        summary,
      };
    },

    async rollbackDeployment(namespace, name, options) {
      await assertWriteClusterIdentity(options.expectedClusterUid, options.signal);

      const { workload, ownedReplicaSets } = await fetchWorkloadAndHistory(
        namespace,
        name,
        'Deployment',
        options.signal,
      );

      if (workload.spec?.paused === true) {
        throw new KubernetesClientError(
          `Refusing to roll back paused Deployment ${namespace}/${name}: spec.paused is true.`,
        );
      }

      const expectedUid = options.expectedUid ?? workload.metadata.uid;
      const expectedRv = options.expectedResourceVersion ?? workload.metadata.resourceVersion;

      if (options.expectedUid && workload.metadata.uid && options.expectedUid !== workload.metadata.uid) {
        throw new KubernetesConflictError(
          `Deployment ${namespace}/${name} UID drifted (expected ${options.expectedUid}, found ${workload.metadata.uid}).`,
        );
      }
      if (
        options.expectedResourceVersion &&
        workload.metadata.resourceVersion &&
        options.expectedResourceVersion !== workload.metadata.resourceVersion
      ) {
        throw new KubernetesConflictError(
          `Deployment ${namespace}/${name} resourceVersion drifted (expected ${options.expectedResourceVersion}, found ${workload.metadata.resourceVersion}).`,
        );
      }

      const currentRs = ownedReplicaSets[0];
      const currentRevision = extractRevision(workload.metadata) || (currentRs ? extractRevision(currentRs.metadata) : 0);
      const currentTemplateHash = computeNormalizedTemplateHash(workload.spec?.template ?? currentRs?.spec?.template);
      const existingBadHashes = new Set(extractBadTemplateHashes(workload.metadata));

      let targetRs: K8sReplicaSet | undefined;
      if (options.targetRevision !== undefined) {
        targetRs = ownedReplicaSets.find((rs) => extractRevision(rs.metadata) === options.targetRevision);
        if (!targetRs?.spec?.template) {
          if (
            options.expectedTargetReplicaSetUid ||
            options.expectedTargetTemplateHash ||
            options.expectedTargetSubmittedPayloadHash
          ) {
            throw new KubernetesConflictError(
              `Target ReplicaSet for revision ${options.targetRevision} on Deployment ${namespace}/${name} is no longer available.`,
            );
          }
          throw new KubernetesClientError(
            `No owned ReplicaSet revision ${options.targetRevision} is available to roll back Deployment ${namespace}/${name}.`,
          );
        }
      } else {
        targetRs = ownedReplicaSets.find((rs) => {
          const rev = extractRevision(rs.metadata);
          if (rev <= 0 || rev >= currentRevision) return false;
          const hash = computeNormalizedTemplateHash(rs.spec?.template);
          return hash !== currentTemplateHash && !existingBadHashes.has(hash);
        });
      }

      if (!targetRs?.spec?.template) {
        throw new KubernetesClientError(
          `No safe previous ReplicaSet revision is available to roll back Deployment ${namespace}/${name}.`,
        );
      }

      const targetRev = extractRevision(targetRs.metadata);
      const targetTemplateHash = computeNormalizedTemplateHash(targetRs.spec.template);
      const targetSubmittedPayloadHash = computeSubmittedPayloadHash(targetRs.spec.template);

      // Verify immutable target ReplicaSet identity, semantic template hash, and exact submitted payload hash BEFORE building JSON Patch!
      if (options.expectedTargetReplicaSetUid && targetRs.metadata.uid !== options.expectedTargetReplicaSetUid) {
        throw new KubernetesConflictError(
          `Target ReplicaSet UID drifted for Deployment ${namespace}/${name} (expected ${options.expectedTargetReplicaSetUid}, found ${targetRs.metadata.uid ?? 'none'}).`,
        );
      }
      if (options.targetRevision !== undefined && targetRev !== options.targetRevision) {
        throw new KubernetesConflictError(
          `Target ReplicaSet revision drifted for Deployment ${namespace}/${name} (expected ${options.targetRevision}, found ${targetRev}).`,
        );
      }
      if (options.expectedTargetTemplateHash && targetTemplateHash !== options.expectedTargetTemplateHash) {
        throw new KubernetesConflictError(
          `Target ReplicaSet "${targetRs.metadata.name}" template hash drifted on Deployment ${namespace}/${name} (expected ${options.expectedTargetTemplateHash}, found ${targetTemplateHash}); refusing to apply tampered template.`,
        );
      }
      if (
        options.expectedTargetSubmittedPayloadHash &&
        targetSubmittedPayloadHash !== options.expectedTargetSubmittedPayloadHash
      ) {
        throw new KubernetesConflictError(
          `Target ReplicaSet "${targetRs.metadata.name}" submitted payload hash drifted on Deployment ${namespace}/${name} (expected ${options.expectedTargetSubmittedPayloadHash}, found ${targetSubmittedPayloadHash}); refusing to apply tampered template.`,
        );
      }

      if (targetRev === currentRevision || targetTemplateHash === currentTemplateHash || existingBadHashes.has(targetTemplateHash)) {
        throw new KubernetesClientError(
          `Refusing to roll back Deployment ${namespace}/${name} to revision ${targetRev}: target template matches the current or previously rolled-back broken revision (anti-oscillation protection).`,
        );
      }

      const restoredTemplate = buildRestoredPodTemplate(targetRs.spec.template);
      const combinedBadHashes = [...new Set([...existingBadHashes, currentTemplateHash])].join(',');

      const patchOps: JsonPatchOp[] = [];
      if (expectedUid) {
        patchOps.push({ op: 'test', path: '/metadata/uid', value: expectedUid });
      }
      if (expectedRv) {
        patchOps.push({ op: 'test', path: '/metadata/resourceVersion', value: expectedRv });
      }
      patchOps.push({ op: 'replace', path: '/spec/template', value: restoredTemplate });
      patchOps.push(
        ...buildAnnotationOps(workload.metadata.annotations, {
          'platform-visualizer/rolled-back-from-revision': String(currentRevision),
          'platform-visualizer/rolled-back-to-revision': String(targetRev),
          'platform-visualizer/rolled-back-bad-template-hash': combinedBadHashes,
          'platform-visualizer/rolled-back-good-template-hash': targetTemplateHash,
          'platform-visualizer/operation-id': options.operationId,
          'platform-visualizer/incident-id': options.incidentId,
          'platform-visualizer/approved-by': options.actor,
        }),
      );

      options.beforeDispatch?.();

      let patched: K8sWorkloadResource;
      try {
        patched = await patchJson<K8sWorkloadResource>(
          appendPatchQuery(workloadPath(namespace, name, 'Deployment'), options.dryRun),
          patchOps,
          'application/json-patch+json',
          options.signal,
        );
      } catch (error) {
        wrapK8sError(error, 'patch', 'deployments', 'apps');
      }

      const restoredImages = (restoredTemplate.spec?.containers ?? [])
        .map((c) => c.image)
        .filter((img): img is string => Boolean(img));

      return {
        rolledBackFrom: currentRevision,
        rolledBackTo: targetRev,
        targetReplicaSet: targetRs.metadata.name,
        restoredImages,
        ...(patched.metadata?.generation !== undefined ? { patchedGeneration: patched.metadata.generation } : {}),
        badTemplateHash: currentTemplateHash,
        targetTemplateHash,
        summary: `Rolled back Deployment ${namespace}/${name} from revision ${currentRevision} to revision ${targetRev} (${restoredImages.join(', ') || targetRs.metadata.name})`,
      };
    },

    async restartWorkload(namespace, name, workloadKind, options) {
      await assertWriteClusterIdentity(options.expectedClusterUid, options.signal);

      const plural = workloadResourcePlural(workloadKind);
      let workload: K8sWorkloadResource;
      try {
        workload = await getJson<K8sWorkloadResource>(workloadPath(namespace, name, workloadKind), options.signal);
      } catch (error) {
        wrapK8sError(error, 'get', plural, 'apps');
      }

      if (workloadKind === 'Deployment' && workload.spec?.paused === true) {
        throw new KubernetesClientError(
          `Refusing to restart paused Deployment ${namespace}/${name}: spec.paused is true.`,
        );
      }

      if (
        (workloadKind === 'StatefulSet' || workloadKind === 'DaemonSet') &&
        workload.spec?.updateStrategy?.type === 'OnDelete'
      ) {
        throw new KubernetesClientError(
          `Cannot trigger rolling restart on ${workloadKind} ${namespace}/${name}: updateStrategy.type is OnDelete, so patching the pod template annotation will not restart existing pods.`,
        );
      }

      const expectedUid = options.expectedUid ?? workload.metadata.uid;
      const expectedRv = options.expectedResourceVersion ?? workload.metadata.resourceVersion;
      if (options.expectedUid && workload.metadata.uid && options.expectedUid !== workload.metadata.uid) {
        throw new KubernetesConflictError(
          `${workloadKind} ${namespace}/${name} UID drifted (expected ${options.expectedUid}, found ${workload.metadata.uid}).`,
        );
      }
      if (
        options.expectedResourceVersion &&
        workload.metadata.resourceVersion &&
        options.expectedResourceVersion !== workload.metadata.resourceVersion
      ) {
        throw new KubernetesConflictError(
          `${workloadKind} ${namespace}/${name} resourceVersion drifted (expected ${options.expectedResourceVersion}, found ${workload.metadata.resourceVersion}).`,
        );
      }

      const restartedAt = new Date().toISOString();
      const patchOps: JsonPatchOp[] = [];
      if (expectedUid) {
        patchOps.push({ op: 'test', path: '/metadata/uid', value: expectedUid });
      }
      if (expectedRv) {
        patchOps.push({ op: 'test', path: '/metadata/resourceVersion', value: expectedRv });
      }
      if (!workload.spec?.template?.metadata) {
        patchOps.push({ op: 'add', path: '/spec/template/metadata', value: {} });
      }
      patchOps.push(
        ...buildAnnotationOps(
          workload.spec?.template?.metadata?.annotations,
          {
            'platform-visualizer/restartedAt': restartedAt,
            'platform-visualizer/operation-id': options.operationId,
            'platform-visualizer/incident-id': options.incidentId,
            'platform-visualizer/approved-by': options.actor,
          },
          '/spec/template/metadata/annotations',
        ),
      );
      patchOps.push(
        ...buildAnnotationOps(workload.metadata.annotations, {
          'platform-visualizer/operation-id': options.operationId,
          'platform-visualizer/incident-id': options.incidentId,
          'platform-visualizer/approved-by': options.actor,
        }),
      );

      options.beforeDispatch?.();

      let patched: K8sWorkloadResource;
      try {
        patched = await patchJson<K8sWorkloadResource>(
          appendPatchQuery(workloadPath(namespace, name, workloadKind), options.dryRun),
          patchOps,
          'application/json-patch+json',
          options.signal,
        );
      } catch (error) {
        wrapK8sError(error, 'patch', plural, 'apps');
      }

      return {
        workloadKind,
        name,
        namespace,
        restartedAt,
        ...(patched.metadata?.generation !== undefined ? { patchedGeneration: patched.metadata.generation } : {}),
        summary: `Triggered rolling restart of ${workloadKind} ${namespace}/${name} at ${restartedAt}`,
      };
    },

    async scaleWorkload(namespace, name, workloadKind, replicas, options) {
      if (workloadKind === 'DaemonSet') {
        throw new KubernetesClientError(`DaemonSet ${namespace}/${name} cannot be scaled by replica count.`);
      }
      if (!Number.isInteger(replicas) || replicas < 1 || replicas > 1000) {
        throw new KubernetesClientError(`Invalid replica count ${String(replicas)}: must be an integer between 1 and 1000.`);
      }

      await assertWriteClusterIdentity(options?.expectedClusterUid, options?.signal);

      const plural = workloadResourcePlural(workloadKind);
      let current: K8sWorkloadResource;
      try {
        current = await getJson<K8sWorkloadResource>(workloadPath(namespace, name, workloadKind), options?.signal);
      } catch (error) {
        wrapK8sError(error, 'get', plural, 'apps');
      }

      if (options?.expectedUid && current.metadata.uid && options.expectedUid !== current.metadata.uid) {
        throw new KubernetesConflictError(
          `${workloadKind} ${namespace}/${name} UID drifted (expected ${options.expectedUid}, found ${current.metadata.uid}).`,
        );
      }
      if (
        options?.expectedResourceVersion &&
        current.metadata.resourceVersion &&
        options.expectedResourceVersion !== current.metadata.resourceVersion
      ) {
        throw new KubernetesConflictError(
          `${workloadKind} ${namespace}/${name} resourceVersion drifted (expected ${options.expectedResourceVersion}, found ${current.metadata.resourceVersion}).`,
        );
      }

      const currentReplicas = current.spec?.replicas ?? 0;
      if (options?.expectedReplicas !== undefined && options.expectedReplicas !== currentReplicas) {
        throw new KubernetesConflictError(
          `${workloadKind} ${namespace}/${name} replica count drifted (expected ${options.expectedReplicas}, found ${currentReplicas}).`,
        );
      }
      if (replicas <= currentReplicas) {
        throw new KubernetesClientError(
          `Refusing to scale ${workloadKind} ${namespace}/${name} from ${currentReplicas} to ${replicas}: scaling down is not allowed by automated remediation.`,
        );
      }

      // Fail-closed HPA check: try autoscaling/v2 first, fall back to autoscaling/v1 on 404.
      // Only treat as no HPA if BOTH autoscaling/v2 and autoscaling/v1 return HTTP 404.
      const checkHpaApi = async (apiVersion: 'v2' | 'v1'): Promise<'checked' | 'not_found'> => {
        try {
          const hpaItems = await getList<K8sHorizontalPodAutoscaler>(
            `/apis/autoscaling/${apiVersion}/namespaces/${encodeURIComponent(namespace)}/horizontalpodautoscalers`,
            options?.signal,
            { failOnTruncation: true },
          );
          const matchingHpa = hpaItems.find(
            (hpa) => hpa.spec?.scaleTargetRef?.kind === workloadKind && hpa.spec?.scaleTargetRef?.name === name,
          );
          if (matchingHpa) {
            throw new KubernetesClientError(
              `Refusing to scale ${workloadKind} ${namespace}/${name}: workload is managed by HorizontalPodAutoscaler "${matchingHpa.metadata.name}".`,
            );
          }
          return 'checked';
        } catch (error) {
          if (error instanceof HttpError && error.status === 404) {
            return 'not_found';
          }
          if (error instanceof KubernetesClientError) {
            throw error;
          }
          throw new KubernetesClientError(
            `Cannot verify HPA ownership for ${workloadKind} ${namespace}/${name}; refusing to scale (${redactText(messageOf(error))}).`,
            error instanceof HttpError ? error.status : undefined,
          );
        }
      };

      const v2Status = await checkHpaApi('v2');
      if (v2Status === 'not_found') {
        await checkHpaApi('v1');
      }

      const expectedUid = options?.expectedUid ?? current.metadata.uid;
      const expectedRv = options?.expectedResourceVersion ?? current.metadata.resourceVersion;
      const patchOps: JsonPatchOp[] = [];
      if (expectedUid) {
        patchOps.push({ op: 'test', path: '/metadata/uid', value: expectedUid });
      }
      if (expectedRv) {
        patchOps.push({ op: 'test', path: '/metadata/resourceVersion', value: expectedRv });
      }
      if (current.spec?.replicas !== undefined) {
        patchOps.push({ op: 'test', path: '/spec/replicas', value: currentReplicas });
        patchOps.push({ op: 'replace', path: '/spec/replicas', value: replicas });
      } else {
        if (!current.spec) {
          patchOps.push({ op: 'add', path: '/spec', value: {} });
        }
        patchOps.push({ op: 'add', path: '/spec/replicas', value: replicas });
      }
      const auditAnnotations: Record<string, string> = {};
      if (options?.operationId) auditAnnotations['platform-visualizer/operation-id'] = options.operationId;
      if (options?.incidentId) auditAnnotations['platform-visualizer/incident-id'] = options.incidentId;
      if (options?.actor) auditAnnotations['platform-visualizer/approved-by'] = options.actor;
      if (Object.keys(auditAnnotations).length > 0) {
        patchOps.push(...buildAnnotationOps(current.metadata.annotations, auditAnnotations));
      }

      options?.beforeDispatch?.();

      let patched: K8sWorkloadResource;
      try {
        patched = await patchJson<K8sWorkloadResource>(
          appendPatchQuery(workloadPath(namespace, name, workloadKind), options?.dryRun),
          patchOps,
          'application/json-patch+json',
          options?.signal,
        );
      } catch (error) {
        wrapK8sError(error, 'patch', plural, 'apps');
      }

      return {
        workloadKind,
        name,
        namespace,
        previousReplicas: currentReplicas,
        replicas,
        ...(patched.metadata?.generation !== undefined ? { patchedGeneration: patched.metadata.generation } : {}),
        summary: `Scaled ${workloadKind} ${namespace}/${name} from ${currentReplicas} to ${replicas} replica(s)`,
      };
    },

    async cordonNode(nodeName, options) {
      await assertWriteClusterIdentity(options.expectedClusterUid, options.signal);

      const maxAttempts = options.expectedResourceVersion ? 1 : 3;
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        let node: K8sNode;
        try {
          node = await getJson<K8sNode>(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, options.signal);
        } catch (error) {
          wrapK8sError(error, 'get', 'nodes');
        }

        if (options.expectedUid && node.metadata.uid && options.expectedUid !== node.metadata.uid) {
          throw new KubernetesConflictError(
            `Node ${nodeName} UID drifted (expected ${options.expectedUid}, found ${node.metadata.uid}).`,
          );
        }
        if (
          options.expectedResourceVersion &&
          node.metadata.resourceVersion &&
          options.expectedResourceVersion !== node.metadata.resourceVersion
        ) {
          throw new KubernetesConflictError(
            `Node ${nodeName} resourceVersion drifted (expected ${options.expectedResourceVersion}, found ${node.metadata.resourceVersion}).`,
          );
        }

        if (isControlPlaneNode(node) && !options.allowControlPlane) {
          throw new KubernetesClientError(
            `Refusing to cordon control-plane node "${nodeName}": cordoning control-plane nodes is disabled by default.`,
          );
        }

        if (node.spec?.unschedulable === true) {
          return {
            nodeName,
            alreadyCordoned: true,
            summary: `Node ${nodeName} is already cordoned (unschedulable)`,
          };
        }

        let allNodes: K8sNode[];
        try {
          allNodes = await getList<K8sNode>('/api/v1/nodes', options.signal);
        } catch (error) {
          wrapK8sError(error, 'list', 'nodes');
        }

        const otherReadySchedulable = allNodes.filter(
          (n) => n.metadata.name !== nodeName && isNodeReady(n) && n.spec?.unschedulable !== true,
        );
        if (otherReadySchedulable.length < 1) {
          throw new KubernetesClientError(
            `Refusing to cordon node "${nodeName}": at least one other Ready, schedulable node must remain in the cluster.`,
          );
        }

        const totalNodes = Math.max(allNodes.length, 1);
        const alreadyCordonedCount = allNodes.filter((n) => n.spec?.unschedulable === true).length;
        const cordonedAfter = alreadyCordonedCount + 1;
        const projectedCordonedPercent = (cordonedAfter / totalNodes) * 100;
        const maxPercent = options.maxCordonedNodePercent ?? 25;
        if (projectedCordonedPercent > maxPercent) {
          throw new KubernetesClientError(
            `Refusing to cordon node "${nodeName}": cordoning would make ${cordonedAfter}/${totalNodes} (${Math.round(projectedCordonedPercent)}%) nodes unschedulable, exceeding maxCordonedNodePercent (${maxPercent}%).`,
          );
        }

        const expectedUid = options.expectedUid ?? node.metadata.uid;
        const expectedRv = options.expectedResourceVersion ?? node.metadata.resourceVersion;
        const patchOps: JsonPatchOp[] = [];
        if (expectedUid) {
          patchOps.push({ op: 'test', path: '/metadata/uid', value: expectedUid });
        }
        if (expectedRv) {
          patchOps.push({ op: 'test', path: '/metadata/resourceVersion', value: expectedRv });
        }
        if (!node.spec) {
          patchOps.push({ op: 'add', path: '/spec', value: {} });
        }
        patchOps.push({ op: 'add', path: '/spec/unschedulable', value: true });
        patchOps.push(
          ...buildAnnotationOps(node.metadata.annotations, {
            'platform-visualizer/cordoned-at': new Date().toISOString(),
            'platform-visualizer/operation-id': options.operationId,
            'platform-visualizer/incident-id': options.incidentId,
            'platform-visualizer/approved-by': options.actor,
          }),
        );

        options.beforeDispatch?.({
          projectedCordonedPercent,
          cordonedAfter,
          totalNodes,
        });

        try {
          await patchJson(
            appendPatchQuery(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, options.dryRun),
            patchOps,
            'application/json-patch+json',
            options.signal,
          );
          return {
            nodeName,
            alreadyCordoned: false,
            summary: `Cordoned node ${nodeName} (spec.unschedulable=true)`,
          };
        } catch (error) {
          const isVersionConflict = error instanceof HttpError && (error.status === 409 || error.status === 422);
          if (!options.expectedResourceVersion && isVersionConflict && attempt + 1 < maxAttempts) {
            continue;
          }
          wrapK8sError(error, 'patch', 'nodes');
        }
      }

      throw new KubernetesConflictError(`Failed to cordon node ${nodeName} after ${maxAttempts} attempts due to concurrent updates.`);
    },

    async uncordonNode(nodeName, options) {
      await assertWriteClusterIdentity(options.expectedClusterUid, options.signal);

      const maxAttempts = options.expectedResourceVersion ? 1 : 3;
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        let node: K8sNode;
        try {
          node = await getJson<K8sNode>(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, options.signal);
        } catch (error) {
          wrapK8sError(error, 'get', 'nodes');
        }

        if (options.expectedUid && node.metadata.uid && options.expectedUid !== node.metadata.uid) {
          throw new KubernetesConflictError(
            `Node ${nodeName} UID drifted (expected ${options.expectedUid}, found ${node.metadata.uid}).`,
          );
        }
        if (
          options.expectedResourceVersion &&
          node.metadata.resourceVersion &&
          options.expectedResourceVersion !== node.metadata.resourceVersion
        ) {
          throw new KubernetesConflictError(
            `Node ${nodeName} resourceVersion drifted (expected ${options.expectedResourceVersion}, found ${node.metadata.resourceVersion}).`,
          );
        }

        if (!isNodeReady(node)) {
          throw new KubernetesConflictError(
            `Refusing to uncordon node "${nodeName}": node is not Ready (Ready condition is not True).`,
          );
        }

        if (node.spec?.unschedulable !== true) {
          return {
            nodeName,
            alreadySchedulable: true,
            summary: `Node ${nodeName} is already schedulable`,
          };
        }

        if (!hasPlatformVisualizerCordonAnnotation(node.metadata.annotations)) {
          throw new KubernetesClientError(
            `Refusing to uncordon node "${nodeName}": node was not cordoned by Platform Visualizer (missing platform-visualizer ownership annotation; preserving manual maintenance cordon).`,
          );
        }

        const expectedUid = options.expectedUid ?? node.metadata.uid;
        const expectedRv = options.expectedResourceVersion ?? node.metadata.resourceVersion;
        const patchOps: JsonPatchOp[] = [];
        if (expectedUid) {
          patchOps.push({ op: 'test', path: '/metadata/uid', value: expectedUid });
        }
        if (expectedRv) {
          patchOps.push({ op: 'test', path: '/metadata/resourceVersion', value: expectedRv });
        }
        patchOps.push({ op: 'add', path: '/spec/unschedulable', value: false });

        const existingAnnotations = node.metadata.annotations;
        for (const ownershipKey of [
          'platform-visualizer/cordoned-at',
          'platform-visualizer/incident-id',
          'platform-visualizer/operation-id',
        ]) {
          if (existingAnnotations && Object.prototype.hasOwnProperty.call(existingAnnotations, ownershipKey)) {
            patchOps.push({
              op: 'remove',
              path: `/metadata/annotations/${escapeJsonPointer(ownershipKey)}`,
            });
          }
        }
        patchOps.push(
          ...buildAnnotationOps(existingAnnotations, {
            'platform-visualizer/last-uncordoned-at': new Date().toISOString(),
            'platform-visualizer/last-uncordon-operation-id': options.operationId,
            'platform-visualizer/approved-by': options.actor,
          }),
        );

        options.beforeDispatch?.();

        try {
          await patchJson(
            appendPatchQuery(`/api/v1/nodes/${encodeURIComponent(nodeName)}`, options.dryRun),
            patchOps,
            'application/json-patch+json',
            options.signal,
          );
          return {
            nodeName,
            alreadySchedulable: false,
            summary: `Uncordoned node ${nodeName} (spec.unschedulable=false)`,
          };
        } catch (error) {
          const isVersionConflict = error instanceof HttpError && (error.status === 409 || error.status === 422);
          if (!options.expectedResourceVersion && isVersionConflict && attempt + 1 < maxAttempts) {
            continue;
          }
          wrapK8sError(error, 'patch', 'nodes');
        }
      }

      throw new KubernetesConflictError(`Failed to uncordon node ${nodeName} after ${maxAttempts} attempts due to concurrent updates.`);
    },

    async verifyWorkloadHealth(namespace, name, workloadKind, options = {}) {
      const timeoutMs = options.timeoutMs ?? 15_000;
      const pollIntervalMs = options.pollIntervalMs ?? 1_500;
      const deadlineSignal = AbortSignal.timeout(Math.max(1, timeoutMs));
      const combinedSignal = options.signal ? AbortSignal.any([options.signal, deadlineSignal]) : deadlineSignal;
      const deadline = Date.now() + Math.max(0, timeoutMs);

      let lastInspected: WorkloadInspection | undefined;
      let uidMismatchReason: string | undefined;
      while (true) {
        if (options.signal?.aborted) {
          throw new Error('Health verification cancelled');
        }
        if (deadlineSignal.aborted) {
          break;
        }
        options.onBeforePoll?.();
        let inspected: WorkloadInspection;
        try {
          inspected = await client.inspectWorkload(namespace, name, workloadKind, combinedSignal);
        } catch (error) {
          if (options.signal?.aborted) {
            throw new Error('Health verification cancelled');
          }
          if (deadlineSignal.aborted) {
            break;
          }
          throw error;
        }
        lastInspected = inspected;

        if (options.expectedUid && (!inspected.uid || inspected.uid !== options.expectedUid)) {
          uidMismatchReason = inspected.uid
            ? `workload UID changed (expected ${options.expectedUid}, found ${inspected.uid})`
            : `workload UID unreadable (expected ${options.expectedUid})`;
          break;
        }

        const requiredGeneration = Math.max(options.expectedGeneration ?? 0, inspected.generation ?? 0);
        const generationOk =
          typeof inspected.observedGeneration === 'number' &&
          inspected.observedGeneration >= requiredGeneration;

        const currentRevisionPods = inspected.pods.filter(
          (p) => p.isCurrentRevision === true && !p.terminating,
        );
        const readyCurrentPodCount = currentRevisionPods.filter((p) => p.ready && p.phase === 'Running').length;
        const totalReplicas = inspected.replicas ?? inspected.updatedReplicas;

        let healthy = false;
        switch (workloadKind) {
          case 'Deployment':
            healthy =
              generationOk &&
              inspected.revisionVerified !== false &&
              inspected.desiredReplicas > 0 &&
              totalReplicas === inspected.desiredReplicas &&
              inspected.updatedReplicas === inspected.desiredReplicas &&
              inspected.availableReplicas === inspected.desiredReplicas &&
              inspected.readyReplicas === inspected.desiredReplicas &&
              inspected.unavailableReplicas === 0 &&
              readyCurrentPodCount >= inspected.desiredReplicas &&
              !inspected.progressDeadlineExceeded &&
              inspected.failingReasons.length === 0;
            break;
          case 'StatefulSet':
            healthy =
              generationOk &&
              inspected.revisionVerified !== false &&
              inspected.desiredReplicas > 0 &&
              totalReplicas === inspected.desiredReplicas &&
              inspected.updatedReplicas === inspected.desiredReplicas &&
              inspected.availableReplicas === inspected.desiredReplicas &&
              inspected.readyReplicas === inspected.desiredReplicas &&
              inspected.unavailableReplicas === 0 &&
              readyCurrentPodCount >= inspected.desiredReplicas &&
              (!inspected.updateRevisionName ||
                !inspected.currentRevisionName ||
                inspected.currentRevisionName === inspected.updateRevisionName) &&
              inspected.failingReasons.length === 0;
            break;
          case 'DaemonSet':
            healthy =
              generationOk &&
              inspected.revisionVerified !== false &&
              inspected.desiredReplicas > 0 &&
              inspected.updatedReplicas === inspected.desiredReplicas &&
              inspected.readyReplicas === inspected.desiredReplicas &&
              inspected.availableReplicas === inspected.desiredReplicas &&
              inspected.unavailableReplicas === 0 &&
              readyCurrentPodCount >= inspected.desiredReplicas &&
              inspected.failingReasons.length === 0;
            break;
          default: {
            const _exhaustive: never = workloadKind;
            throw new Error(`Unsupported workload kind: ${String(_exhaustive)}`);
          }
        }

        if (healthy) {
          return {
            healthy: true,
            timedOut: false,
            ...(inspected.observedGeneration !== undefined ? { observedGeneration: inspected.observedGeneration } : {}),
            ...(inspected.generation !== undefined ? { generation: inspected.generation } : {}),
            readyReplicas: inspected.readyReplicas,
            updatedReplicas: inspected.updatedReplicas,
            desiredReplicas: inspected.desiredReplicas,
            summary: `${workloadKind} ${namespace}/${name} verified healthy (${inspected.readyReplicas}/${inspected.desiredReplicas} ready, ${inspected.updatedReplicas}/${inspected.desiredReplicas} updated)`,
            failingReasons: [],
            ...(inspected.uid ? { resourceUid: inspected.uid } : {}),
            ...(inspected.clusterUid ? { clusterUid: inspected.clusterUid } : {}),
          };
        }

        const remaining = deadline - Date.now();
        if (remaining <= 0 || deadlineSignal.aborted) break;
        try {
          await sleep(Math.min(pollIntervalMs, remaining), combinedSignal);
        } catch (error) {
          if (options.signal?.aborted) {
            throw new Error('Health verification cancelled');
          }
          if (deadlineSignal.aborted) {
            break;
          }
          throw error;
        }
      }

      if (!lastInspected) {
        return {
          healthy: false,
          timedOut: true,
          readyReplicas: 0,
          updatedReplicas: 0,
          desiredReplicas: 0,
          summary: `${workloadKind} ${namespace}/${name} did not reach healthy rollout state within ${Math.round(timeoutMs / 1000)}s (inspection timed out)`,
          failingReasons: ['health verification deadline exceeded during workload inspection'],
        };
      }

      const inspected = lastInspected;
      const reasons = [...inspected.failingReasons];
      if (uidMismatchReason) {
        reasons.push(uidMismatchReason);
      }
      if (inspected.progressDeadlineExceeded && !reasons.includes('ProgressDeadlineExceeded')) {
        reasons.push('ProgressDeadlineExceeded');
      }
      const requiredGeneration = Math.max(options.expectedGeneration ?? 0, inspected.generation ?? 0);
      if (
        typeof inspected.observedGeneration !== 'number' ||
        inspected.observedGeneration < requiredGeneration
      ) {
        reasons.push(`observedGeneration ${inspected.observedGeneration ?? 0} < ${requiredGeneration}`);
      }
      const totalReplicas = inspected.replicas ?? inspected.updatedReplicas;
      if (
        (workloadKind === 'Deployment' || workloadKind === 'StatefulSet') &&
        totalReplicas !== inspected.desiredReplicas
      ) {
        reasons.push(`total replicas ${totalReplicas} !== desired ${inspected.desiredReplicas}`);
      }
      if (workloadKind === 'StatefulSet') {
        if (inspected.availableReplicas < inspected.desiredReplicas) {
          reasons.push(`available replicas ${inspected.availableReplicas}/${inspected.desiredReplicas}`);
        } else if (inspected.availableReplicas !== inspected.desiredReplicas) {
          reasons.push(`available replicas ${inspected.availableReplicas} !== desired ${inspected.desiredReplicas}`);
        }
        if (inspected.unavailableReplicas > 0) {
          reasons.push(`unavailable replicas ${inspected.unavailableReplicas} > 0`);
        }
      }
      const currentRevisionPods = inspected.pods.filter(
        (p) => p.isCurrentRevision === true && !p.terminating,
      );
      const readyCurrentPodCount = currentRevisionPods.filter((p) => p.ready && p.phase === 'Running').length;
      if (
        (workloadKind === 'DaemonSet' || workloadKind === 'StatefulSet') &&
        inspected.revisionVerified === false
      ) {
        reasons.push('cannot verify updated revision pods (ControllerRevision discovery unavailable)');
      } else if (inspected.desiredReplicas > 0 && readyCurrentPodCount < inspected.desiredReplicas) {
        reasons.push(
          readyCurrentPodCount === 0
            ? 'no ready current-revision pods observed'
            : `only ${readyCurrentPodCount}/${inspected.desiredReplicas} ready current-revision pods observed`,
        );
      }
      const reasonSuffix = reasons.length > 0 ? `: ${reasons.join(', ')}` : '';
      return {
        healthy: false,
        timedOut: !uidMismatchReason,
        ...(inspected.observedGeneration !== undefined ? { observedGeneration: inspected.observedGeneration } : {}),
        ...(inspected.generation !== undefined ? { generation: inspected.generation } : {}),
        readyReplicas: inspected.readyReplicas,
        updatedReplicas: inspected.updatedReplicas,
        desiredReplicas: inspected.desiredReplicas,
        summary: `${workloadKind} ${namespace}/${name} did not reach healthy rollout state within ${Math.round(timeoutMs / 1000)}s (${inspected.readyReplicas}/${inspected.desiredReplicas} ready, ${inspected.updatedReplicas}/${inspected.desiredReplicas} updated${reasonSuffix})`,
        failingReasons: reasons,
        ...(inspected.uid ? { resourceUid: inspected.uid } : {}),
        ...(inspected.clusterUid ? { clusterUid: inspected.clusterUid } : {}),
      };
    },
  };

  return client;
}
