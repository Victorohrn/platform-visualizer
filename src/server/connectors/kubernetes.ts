import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import type { Status } from '../../shared/model.ts';
import {
  isExecKubeconfigDisallowed,
  isKubeconfigFileRefsDisallowed,
  safeReadLocalFile,
} from '../egress.ts';
import { requestJson, run, type RequestOptions } from '../io.ts';
import { parseJson, parseYaml } from '../parse.ts';
import { classify, hostsInEnvironment, uuidKey } from '../net.ts';
import { facts, list, optional, text, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';
import { kubernetesAccess, type Binding, type Role } from './kubernetes-access.ts';

const CLUSTER = 'cluster';
const DEFAULT_KUBECONFIG = join(homedir(), '.kube', 'config');

interface Meta { name: string; namespace?: string; uid: string; labels?: Record<string, string>; ownerReferences?: { kind: string; name: string; uid: string; controller?: boolean }[] }
interface Container { name: string; image: string; env?: { name: string; value?: string }[]; ports?: { containerPort: number; protocol?: string }[] }
interface Resource<Spec = unknown, State = unknown> { metadata: Meta; spec: Spec; status: State }
type Pod = Resource<{ nodeName?: string; containers: Container[] }, { phase: string; podIP?: string; containerStatuses?: { containerID?: string; ready: boolean }[] }>;
type Node = Resource<unknown, {
  addresses?: { type: string; address: string }[];
  conditions?: { type: string; status: string }[];
  nodeInfo: { machineID: string; systemUUID: string; osImage: string; kubeletVersion: string; architecture: string };
}>;
type Service = Resource<{ type: string; clusterIP?: string; externalName?: string; selector?: Record<string, string>; ports?: { port: number }[] }, { loadBalancer?: { ingress?: { ip?: string; hostname?: string }[] } }>;
type Backend = { service?: { name: string } };
type Ingress = Resource<{ ingressClassName?: string; defaultBackend?: Backend; rules?: { host?: string; http?: { paths: { path?: string; backend: Backend }[] } }[] }, Service['status']>;

interface Connection { server: string; tls: RequestOptions['tls']; headers: Record<string, string>; name: string }

export interface ReadKubeconfigOptions {
  inlineSource?: boolean;
  allowFileRefs?: boolean;
}

export async function readKubeconfig(
  source: string,
  contextName: string,
  baseDirectory: string,
  signal?: AbortSignal,
  options?: ReadKubeconfigOptions,
): Promise<Connection> {
  const config = parseYaml<{
    'current-context'?: string;
    contexts?: { name: string; context: { cluster: string; user: string } }[];
    clusters?: { name: string; cluster: Record<string, string | boolean> }[];
    users?: { name: string; user: Record<string, any> }[];
  } | null>('The kubeconfig', source) ?? {};
  const wanted = contextName || config['current-context'];
  const context = config.contexts?.find((c) => c.name === wanted)?.context;
  if (!context) throw new Error(wanted ? `The kubeconfig has no context named "${wanted}"` : 'The kubeconfig has no current context. Name one in the connector.');
  const cluster = config.clusters?.find((c) => c.name === context.cluster)?.cluster;
  if (!cluster?.server) throw new Error(`The kubeconfig has no cluster named "${context.cluster}"`);
  const user = config.users?.find((u) => u.name === context.user)?.user ?? {};

  const disallowFileRefs =
    isKubeconfigFileRefsDisallowed() ||
    options?.allowFileRefs === false ||
    (options?.inlineSource === true && options?.allowFileRefs !== true);

  const pem = async (holder: Record<string, any>, key: string): Promise<string | undefined> => {
    if (holder[`${key}-data`]) return Buffer.from(String(holder[`${key}-data`]), 'base64').toString('utf8');
    if (holder[key]) {
      if (disallowFileRefs) {
        throw new Error(
          `Kubeconfig file reference "${key}" is not allowed (KUBECONFIG_DISALLOW_FILE_REFS is enabled by default). Embed "${key}-data" inline instead.`,
        );
      }
      return safeReadLocalFile(resolve(baseDirectory, String(holder[key])), `Kubeconfig file reference "${key}"`);
    }
    return undefined;
  };
  let cert = await pem(user, 'client-certificate');
  let key = await pem(user, 'client-key');
  let token: string | undefined = user.token;
  if (!token && user.tokenFile) {
    if (disallowFileRefs) {
      throw new Error(
        'Kubeconfig file reference "tokenFile" is not allowed (KUBECONFIG_DISALLOW_FILE_REFS is enabled by default). Embed "token" inline instead.',
      );
    }
    token = (await safeReadLocalFile(resolve(baseDirectory, String(user.tokenFile)), 'Kubeconfig tokenFile reading')).trim();
  }
  if (user.exec) {
    if (isExecKubeconfigDisallowed()) {
      throw new Error(
        'Kubeconfig exec credential plugins are disabled by default (set MONITORING_DISALLOW_EXEC_KUBECONFIG=false only in non-enterprise environments).',
      );
    }
    if (options?.inlineSource === true && process.env.KUBECONFIG_ALLOW_EXEC !== 'true') {
      throw new Error(
        'Kubeconfig exec credential plugins are disabled for inline kubeconfigs by default. Set KUBECONFIG_ALLOW_EXEC=true to allow them, or use a file-based kubeconfig.',
      );
    }
    const env = Object.fromEntries((user.exec.env ?? []).map((e: { name: string; value: string }) => [e.name, e.value]));
    const execInfo = JSON.stringify({ apiVersion: user.exec.apiVersion, kind: 'ExecCredential', spec: { interactive: false } });
    const { status } = parseJson<{ status?: Record<string, string> }>(`The answer of "${user.exec.command}"`, await run(user.exec.command, user.exec.args ?? [], { signal, env: { ...env, KUBERNETES_EXEC_INFO: execInfo } }));
    token = status?.token ?? token;
    cert = status?.clientCertificateData ?? cert;
    key = status?.clientKeyData ?? key;
  }
  return {
    name: wanted!,
    server: String(cluster.server).replace(/\/$/, ''),
    tls: { ca: await pem(cluster, 'certificate-authority'), cert, key, insecure: cluster['insecure-skip-tls-verify'] === true },
    headers: token ? { authorization: `Bearer ${token}` } : {},
  };
}

export const kubernetes: ConnectorDefinition = {
  type: 'kubernetes',
  name: 'Kubernetes',
  category: 'Servers and containers',
  summary: 'Nodes, workloads, services and ingresses, which routes to which, and who has access.',
  access: 'A kubeconfig with read access. The built-in "view" cluster role plus permission to list nodes is enough for the map. To show who has access, also allow "list" on roles, rolebindings, clusterroles and clusterrolebindings in rbac.authorization.k8s.io. Secrets are never read.',
  fields: [
    { key: 'path', label: 'Kubeconfig file', type: 'text', placeholder: DEFAULT_KUBECONFIG, help: 'On the machine Platform Visualizer runs on. Leave empty to use ~/.kube/config, or paste one below.' },
    { key: 'kubeconfig', label: 'Kubeconfig contents', type: 'secret', help: 'Used instead of the file when filled in.' },
    { key: 'context', label: 'Context', type: 'text', help: 'Leave empty for the current context.' },
    { key: 'namespaces', label: 'Namespaces to include (optional)', type: 'text', help: 'Leave empty for cluster-wide discovery, or list specific namespaces to use namespace-scoped RBAC without cluster-wide list permissions.' },
    { key: 'exclude', label: 'Namespaces to leave out', type: 'text', default: 'kube-system kube-public kube-node-lease' },
    { key: 'remediationKubeconfig', label: 'Remediation kubeconfig (optional)', type: 'secret', help: 'Separate least-privilege kubeconfig used only for monitoring remediation writes. Keeps the discovery kubeconfig read-only.' },
    { key: 'remediationContext', label: 'Remediation context (optional)', type: 'text', help: 'Context inside the remediation kubeconfig.' },
  ],
  async collect(context) {
    const { config, signal } = context;
    const inlineKubeconfig = text(config, 'kubeconfig');
    const path = (text(config, 'path') || DEFAULT_KUBECONFIG).replace(/^~(?=\/)/, homedir());
    if (!inlineKubeconfig && isKubeconfigFileRefsDisallowed()) {
      throw new Error(
        'Local kubeconfig file path loading is disabled by KUBECONFIG_DISALLOW_FILE_REFS (default). Provide an inline kubeconfig (or env:PV_* reference) instead.',
      );
    }
    const source = inlineKubeconfig || (await safeReadLocalFile(path, 'Local kubeconfig file reading'));
    const connection = await readKubeconfig(
      source,
      text(config, 'context'),
      dirname(path),
      signal,
      { inlineSource: Boolean(inlineKubeconfig) },
    );

    const MAX_K8S_LIST_PAGES = 200;
    const all = async <T>(resource: string): Promise<T[]> => {
      const items: T[] = [];
      let next: string | undefined;
      let pages = 0;
      do {
        pages += 1;
        if (pages > MAX_K8S_LIST_PAGES) {
          throw new Error(`Kubernetes API pagination for ${resource} exceeded ${MAX_K8S_LIST_PAGES} pages.`);
        }
        const query = new URLSearchParams({ limit: '500', ...(next ? { continue: next } : {}) });
        const page = await requestJson<{ items: T[]; metadata: { continue?: string } }>(`${connection.server}${resource}?${query}`, { ...connection, signal });
        items.push(...page.items);
        next = page.metadata.continue;
      } while (next);
      return items;
    };

    const includedNamespaces = list(config, 'namespaces');
    const allNamespaced = async <T>(apiBase: string, resource: string): Promise<T[]> => {
      if (includedNamespaces.length === 0) {
        return all<T>(`${apiBase}/${resource}`);
      }
      const perNs = await Promise.all(
        includedNamespaces.map((ns) => all<T>(`${apiBase}/namespaces/${encodeURIComponent(ns)}/${resource}`)),
      );
      return perNs.flat();
    };

    const pods = await allNamespaced<Pod>('/api/v1', 'pods');
    const [nodes, services, ingresses, replicaSets, jobs, kubeSystem] = await Promise.all([
      optional(context, 'nodes', [], () => all<Node>('/api/v1/nodes')),
      optional(context, 'services', [], () => allNamespaced<Service>('/api/v1', 'services')),
      optional(context, 'ingresses', [], () => allNamespaced<Ingress>('/apis/networking.k8s.io/v1', 'ingresses')),
      optional(context, 'replica sets', [], () => allNamespaced<Resource>('/apis/apps/v1', 'replicasets')),
      optional(context, 'jobs', [], () => allNamespaced<Resource>('/apis/batch/v1', 'jobs')),
      optional(context, 'the cluster identity', undefined, () => requestJson<Resource>(`${connection.server}/api/v1/namespaces/kube-system`, { ...connection, signal })),
    ]);

    const excluded = new Set(list(config, 'exclude'));
    const included = (r: { metadata: Meta }) => !excluded.has(r.metadata.namespace ?? '');
    const entities: FoundEntity[] = [{ id: CLUSTER, kind: 'cluster', name: connection.name, status: 'up', keys: kubeSystem ? [`k8s-cluster:${kubeSystem.metadata.uid}`] : [], attributes: { 'API server': connection.server } }];
    const links: FoundLink[] = [];

    for (const { metadata, status } of nodes) {
      const ready = status.conditions?.find((c) => c.type === 'Ready')?.status;
      entities.push({
        id: `node:${metadata.name}`, kind: 'server', name: metadata.name, status: ready === 'True' ? 'up' : 'down',
        keys: [
          ...(metadata.uid ? [`k8s-node-uid:${metadata.uid}`] : []),
          ...(status.nodeInfo.machineID ? [`machine-id:${status.nodeInfo.machineID}`] : []),
          ...uuidKey(status.nodeInfo.systemUUID),
        ],
        addresses: status.addresses?.filter((a) => a.type !== 'Hostname').map((a) => a.address),
        attributes: facts({ 'Operating system': status.nodeInfo.osImage, Kubelet: status.nodeInfo.kubeletVersion, Architecture: status.nodeInfo.architecture }),
      });
      links.push({ from: CLUSTER, to: `node:${metadata.name}`, relation: 'runs_on', redundant: true });
    }

    const owners = new Map([...replicaSets, ...jobs].map((r) => [r.metadata.uid, r.metadata]));
    const workloads = new Map<string, { kind: string; name: string; namespace: string; pods: Pod[] }>();
    for (const pod of pods.filter(included)) {
      if (pod.status.phase === 'Succeeded') continue;
      let owner = { kind: 'Pod', name: pod.metadata.name, uid: pod.metadata.uid };
      for (let meta: Meta | undefined = pod.metadata; meta; ) {
        const controller: NonNullable<Meta['ownerReferences']>[number] | undefined = meta.ownerReferences?.find((o) => o.controller) ?? meta.ownerReferences?.[0];
        if (!controller) break;
        owner = controller;
        meta = owners.get(controller.uid);
      }
      const known = workloads.get(owner.uid);
      if (known) known.pods.push(pod);
      else workloads.set(owner.uid, { kind: owner.kind, name: owner.name, namespace: pod.metadata.namespace!, pods: [pod] });
    }

    const servicesByName = new Map(services.map((s) => [`${s.metadata.name}.${s.metadata.namespace}`, s]));
    const serviceId = (name: string, namespace: string) => {
      const service = servicesByName.get(`${name}.${namespace}`);
      return service && included(service) ? `service:${service.metadata.uid}` : undefined;
    };

    // Evicted pods are kept as a record after others have taken their place.
    for (const workload of workloads.values()) {
      const current = workload.pods.filter((p) => p.status.phase !== 'Failed');
      if (current.length > 0) workload.pods = current;
    }
    const isReady = (pod: Pod) => pod.status.phase === 'Running' && pod.status.containerStatuses?.every((c) => c.ready) === true;

    for (const [uid, workload] of workloads) {
      const id = `workload:${uid}`;
      const ready = workload.pods.filter(isReady);
      const running = ready.length;
      const containers = workload.pods[0]!.spec.containers;
      entities.push({
        id, kind: 'workload', name: workload.name, group: workload.namespace, status: running > 0 ? 'up' : 'down',
        keys: workload.pods.flatMap((p) => p.status.containerStatuses ?? []).flatMap((c) => (c.containerID ? [`container:${c.containerID.replace(/^.*:\/\//, '')}`] : [])),
        addresses: workload.pods.flatMap((p) => p.status.podIP ?? []),
        addressScope: CLUSTER,
        listens: containers.flatMap((c) => c.ports ?? []).filter((p) => (p.protocol ?? 'TCP') === 'TCP').map((p) => ({ port: p.containerPort })),
        attributes: facts({ Type: workload.kind, 'Pods ready': `${running} of ${workload.pods.length}`, Image: [...new Set(containers.map((c) => c.image))].join(', ') }),
      });
      links.push({ from: id, to: CLUSTER, relation: 'part_of', evidence: 'observed' });
      for (const node of new Set((running > 0 ? ready : workload.pods).flatMap((p) => p.spec.nodeName ?? []))) {
        links.push({ from: id, to: `node:${node}`, relation: 'runs_on', redundant: true });
      }
      for (const { variable, address, port, redundant } of hostsInEnvironment(containers.flatMap((c) => c.env ?? []).flatMap((e): [string, string][] => (e.value ? [[e.name, e.value]] : [])))) {
        const [name, namespace = workload.namespace, ...rest] = address.split('.');
        const isServiceName = rest.length === 0 || rest[0] === 'svc';
        const service = isServiceName ? serviceId(name!, namespace) : undefined;
        if (!service && classify(address) === 'hostname' && (isServiceName && !address.includes('.'))) continue;
        links.push({ from: id, to: service ?? { address, port }, relation: 'connects_to', evidence: 'configured', redundant, detail: variable });
      }
    }

    const serviceStatus = new Map<string, Status>();
    for (const service of services.filter(included)) {
      const { metadata, spec } = service;
      const id = `service:${metadata.uid}`;
      if (metadata.namespace === 'default' && metadata.name === 'kubernetes') continue;
      const selector = Object.entries(spec.selector ?? {});
      const targets = selector.length === 0 ? [] : [...workloads].filter(([, w]) => w.namespace === metadata.namespace && w.pods.some((p) => selector.every(([k, v]) => p.metadata.labels?.[k] === v)));
      const answers = targets.some(([, w]) => w.pods.some((p) => isReady(p) && selector.every(([k, v]) => p.metadata.labels?.[k] === v)));
      const status: Status = selector.length === 0 ? 'unknown' : answers ? 'up' : 'down';
      serviceStatus.set(id, status);
      entities.push({
        id, kind: 'service', name: metadata.name, group: metadata.namespace, status,
        addresses: [spec.clusterIP, `${metadata.name}.${metadata.namespace}.svc.cluster.local`].filter((a) => a !== undefined && a !== '' && a !== 'None') as string[],
        addressScope: CLUSTER,
        listens: spec.ports?.map(({ port }) => ({ port })),
        attributes: facts({ Type: spec.type }),
      });
      links.push({ from: id, to: CLUSTER, relation: 'part_of', evidence: 'observed' });
      for (const [uid] of targets) links.push({ from: id, to: `workload:${uid}`, relation: 'routes_to', redundant: true });
      if (spec.externalName) links.push({ from: id, to: { address: spec.externalName }, relation: 'routes_to' });
      const published = service.status.loadBalancer?.ingress?.flatMap((i) => i.ip ?? i.hostname ?? []) ?? [];
      if (published.length > 0) {
        entities.push({ id: `${id}:lb`, kind: 'load_balancer', name: `${metadata.name} load balancer`, group: metadata.namespace, status, addresses: published });
        links.push({ from: `${id}:lb`, to: id, relation: 'routes_to' });
      }
    }

    for (const { metadata, spec, status } of ingresses.filter(included)) {
      const id = `ingress:${metadata.uid}`;
      const hosts = [...new Set(spec.rules?.flatMap((r) => r.host ?? []) ?? [])];
      const backends = [{ backend: spec.defaultBackend, detail: 'default' }, ...(spec.rules ?? []).flatMap((r) => (r.http?.paths ?? []).map((p) => ({ backend: p.backend, detail: `${r.host ?? ''}${p.path ?? '/'}` })))]
        .flatMap(({ backend, detail }) => (backend?.service ? [{ service: serviceId(backend.service.name, metadata.namespace!), detail }] : []));
      const reached = backends.map(({ service }) => (service && serviceStatus.get(service)) ?? 'unknown');
      entities.push({
        id, kind: 'ingress', name: hosts[0] ?? metadata.name, group: metadata.namespace,
        status: reached.includes('up') ? 'up' : reached.length > 0 && reached.every((s) => s === 'down') ? 'down' : 'unknown',
        // Several ingresses usually share the controller's IP, so only the host names identify this one.
        addresses: hosts.filter((h) => !h.includes('*')),
        listens: [{ port: 80 }, { port: 443 }],
        attributes: facts({ Name: metadata.name, Class: spec.ingressClassName, Hosts: hosts.join(', '), Address: status.loadBalancer?.ingress?.map((i) => i.ip ?? i.hostname).join(', ') }),
      });
      links.push({ from: id, to: CLUSTER, relation: 'part_of', evidence: 'observed' });
      for (const { service, detail } of backends) {
        if (service) links.push({ from: id, to: service, relation: 'routes_to', detail });
      }
    }

    const access = await optional(context, 'who has access', undefined, async () => {
      const rbacBase = '/apis/rbac.authorization.k8s.io/v1';
      const [roles, roleBindings, clusterRoles, clusterRoleBindings] = await Promise.all([
        allNamespaced<Role>(rbacBase, 'roles'),
        allNamespaced<Binding>(rbacBase, 'rolebindings'),
        includedNamespaces.length > 0
          ? optional(context, 'cluster roles', [], () => all<Role>(`${rbacBase}/clusterroles`))
          : all<Role>(`${rbacBase}/clusterroles`),
        includedNamespaces.length > 0
          ? optional(context, 'cluster role bindings', [], () => all<Binding>(`${rbacBase}/clusterrolebindings`))
          : all<Binding>(`${rbacBase}/clusterrolebindings`),
      ]);
      return kubernetesAccess([...roles, ...clusterRoles], [...roleBindings, ...clusterRoleBindings], entities, CLUSTER);
    });
    return { entities, links, access };
  },
  async detect() {
    if (!existsSync(DEFAULT_KUBECONFIG)) return undefined;
    try {
      const content = await safeReadLocalFile(DEFAULT_KUBECONFIG, 'Local kubeconfig auto-detection');
      const current = parseYaml<{ 'current-context'?: string } | null>('The kubeconfig', content)?.['current-context'];
      return current ? { name: current, reason: `Current context in ${DEFAULT_KUBECONFIG}`, config: { path: DEFAULT_KUBECONFIG, exclude: 'kube-system kube-public kube-node-lease' } } : undefined;
    } catch {
      return undefined;
    }
  },
};
