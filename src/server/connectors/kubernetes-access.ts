import { LEVELS, type Level } from '../../shared/access.ts';
import type { FoundAccess, FoundEntity } from './contract.ts';

interface Metadata { name: string; namespace?: string; labels?: Record<string, string> }
interface Rule { verbs: string[]; apiGroups?: string[]; resources?: string[]; resourceNames?: string[] }
interface Subject { kind: string; name: string; namespace?: string }
export interface Role { metadata: Metadata; rules?: Rule[] | null }
export interface Binding { metadata: Metadata; roleRef: { kind: string; name: string }; subjects?: Subject[] }
type FoundIdentity = FoundAccess['identities'][number];
type FoundGrant = FoundAccess['grants'][number];

const RBAC = 'rbac.authorization.k8s.io';
const READ_VERBS = ['get', 'list', 'watch', 'head', 'options'];
/** Creating one of these only asks a question. */
const REVIEW_GROUPS = ['authentication.k8s.io', 'authorization.k8s.io'];
/**
 * What gives more than it seems to, strongest first. Whoever starts a container can run it as any service account of
 * the namespace and mount any secret, and a plain "get" is enough to run commands through pods/exec or nodes/proxy.
 * `clusterWide` is for what a role given in one namespace does not reach.
 * https://kubernetes.io/docs/concepts/security/rbac-good-practices/#privilege-escalation-risks
 */
const POWERS: { level: Level; group: string; resources: string[]; verbs: string[]; clusterWide?: true }[] = [
  { level: 'admin', group: RBAC, resources: ['rolebindings'], verbs: ['create', 'update', 'patch'] },
  { level: 'admin', group: RBAC, resources: ['clusterrolebindings'], verbs: ['create', 'update', 'patch'], clusterWide: true },
  { level: 'admin', group: RBAC, resources: ['roles', 'clusterroles'], verbs: ['escalate', 'bind'] },
  { level: 'admin', group: '', resources: ['users', 'groups', 'serviceaccounts'], verbs: ['impersonate'], clusterWide: true },
  { level: 'full', group: '', resources: ['nodes/proxy'], verbs: ['get', 'create'], clusterWide: true },
  { level: 'full', group: '', resources: ['serviceaccounts'], verbs: ['impersonate'] },
  { level: 'full', group: '', resources: ['pods', 'serviceaccounts/token'], verbs: ['create'] },
  { level: 'full', group: '', resources: ['pods/exec', 'pods/attach'], verbs: ['get', 'create'] },
  { level: 'full', group: '', resources: ['pods/ephemeralcontainers', 'replicationcontrollers'], verbs: ['create', 'update', 'patch'] },
  { level: 'full', group: 'apps', resources: ['deployments', 'statefulsets', 'daemonsets', 'replicasets'], verbs: ['create', 'update', 'patch'] },
  { level: 'full', group: 'batch', resources: ['jobs', 'cronjobs'], verbs: ['create', 'update', 'patch'] },
];
const EMAIL = /^[^\s@:]+@[^\s@]+\.[^\s@]+$/;

const has = (listed: string[] | undefined, wanted: string) => listed?.some((l) => l === '*' || l === wanted || (l.startsWith('*/') && wanted.endsWith(l.slice(1)))) === true;
const isNamed = (rule: Rule) => (rule.resourceNames ?? []).length > 0;

function allows(rule: Rule, verb: string, group: string, resource: string): boolean {
  // The name of something new is not known yet, so a rule about certain names never lets one create it.
  if (verb === 'create' && isNamed(rule) && !resource.includes('/')) return false;
  return has(rule.verbs, verb) && has(rule.apiGroups, group) && has(rule.resources, resource);
}

export function kubernetesAccess(roles: Role[], bindings: Binding[], entities: FoundEntity[], clusterId: string): FoundAccess {
  const rulesOf = new Map(roles.map(({ metadata, rules }) => [`${metadata.namespace ?? ''}/${metadata.name}`, rules ?? []]));
  const identities = new Map<string, FoundIdentity>();
  const grants = new Map<string, FoundGrant>();
  const inNamespace = Map.groupBy(entities.filter((e) => e.id !== clusterId), (e) => e.group);

  for (const { metadata, roleRef, subjects = [] } of bindings) {
    const { namespace } = metadata;
    const role = `${roleRef.kind === 'Role' ? namespace : ''}/${roleRef.name}`;
    const rules = rulesOf.get(role) ?? [];
    if (rules.length === 0) continue;
    const power = powerOf(rules, namespace !== undefined);
    const on = namespace === undefined ? clusterId : `namespace:${namespace}`;
    for (const subject of subjects) {
      if (isBuiltIn(metadata, subject, power)) continue;
      const identity = identify(subject, namespace);
      identities.set(identity.id, identity);
      if (!inNamespace.has(namespace)) inNamespace.set(namespace, []);
      const key = JSON.stringify([identity.id, role, namespace === undefined]);
      const known = grants.get(key);
      if (known) known.on.push(on);
      else grants.set(key, { identity: identity.id, on: [on], role: roleRef.name, ...power });
    }
  }

  for (const identity of identities.values()) {
    const [, namespace] = identity.id.match(/^serviceaccount:([^/]+)/) ?? [];
    if (namespace) identity.memberOf = ['Group:system:serviceaccounts', `Group:system:serviceaccounts:${namespace}`].filter((id) => identities.has(id));
  }
  const namespaces = [...inNamespace.keys()].filter((name) => name !== undefined);
  return {
    identities: [...identities.values()],
    scopes: [
      { id: clusterId, kind: 'Cluster', name: entities.find((e) => e.id === clusterId)!.name, wide: true, contains: [...namespaces.map((name) => `namespace:${name}`), ...(inNamespace.get(undefined) ?? []).map((e) => e.id)] },
      ...namespaces.map((name) => ({ id: `namespace:${name}`, kind: 'Namespace', name, contains: inNamespace.get(name)!.map((e) => e.id) })),
    ],
    grants: [...grants.values()],
  };
}

function powerOf(rules: Rule[], inNamespace: boolean): Pick<FoundGrant, 'level' | 'secrets' | 'limits'> {
  const rated = rules.map((rule) => {
    const power = POWERS.find(({ group, resources, verbs, clusterWide }) => !(clusterWide && inNamespace) && resources.some((r) => verbs.some((v) => allows(rule, v, group, r))));
    const onlyLooks = rule.verbs.every((v) => READ_VERBS.includes(v)) || (rule.apiGroups?.length && rule.apiGroups.every((g) => REVIEW_GROUPS.includes(g)));
    return { rule, level: power?.level ?? (onlyLooks ? 'read' : 'write') };
  });
  const level = LEVELS.findLast((l) => rated.some((r) => r.level === l))!;
  const strongest = rated.filter((r) => r.level === level).map((r) => r.rule);
  const secret = rules.filter((rule) => ['get', 'list', 'watch'].some((verb) => allows(rule, verb, '', 'secrets')));
  const names = (some: Rule[]) => [...new Set(some.flatMap((r) => r.resourceNames ?? []))].join(', ');
  const limits = [
    ...(strongest.every(isNamed) ? [`${rules.every(isNamed) ? 'Only' : 'Part of it only'} on ${names(strongest)}`] : []),
    ...(secret.length > 0 && secret.every(isNamed) && !rules.every(isNamed) ? [`Of the secrets only ${names(secret)}`] : []),
  ].join('. ');
  return { level, ...(secret.length > 0 && { secrets: true }), ...(limits && { limits }) };
}

/** Kubernetes creates these bindings itself. Only what somebody added to them is worth showing. */
function isBuiltIn({ name, labels }: Metadata, subject: Subject, { level, secrets }: Pick<FoundGrant, 'level' | 'secrets'>): boolean {
  if (labels?.['kubernetes.io/bootstrapping'] !== 'rbac-defaults' || name === 'cluster-admin') return false;
  const component = subject.kind === 'ServiceAccount' ? subject.namespace === 'kube-system' : subject.kind === 'User' && /^system:(?!anonymous$|serviceaccount:)/.test(subject.name);
  return component || (level === 'read' && !secrets && subject.name.startsWith('system:'));
}

function identify({ kind, name, namespace }: Subject, bindingNamespace: string | undefined): FoundIdentity {
  const account = kind === 'ServiceAccount' ? `${namespace ?? bindingNamespace}/${name}` : kind === 'User' ? name.match(/^system:serviceaccount:(.+)$/)?.[1]?.replace(':', '/') : undefined;
  if (account) return { id: `serviceaccount:${account}`, kind: 'service', name: account };
  if (['system:unauthenticated', 'system:anonymous'].includes(name)) return { id: 'unauthenticated', kind: 'anyone', name: 'Anyone who reaches the API (system:unauthenticated)' };
  if (name === 'system:authenticated') return { id: 'authenticated', kind: 'anyone', name: 'Anyone who can sign in (system:authenticated)' };
  return { id: `${kind}:${name}`, kind: kind === 'Group' ? 'group' : name.endsWith('.gserviceaccount.com') ? 'service' : 'user', name, email: EMAIL.test(name) ? name : undefined };
}
