import { createSign } from 'node:crypto';
import { isIPv4 } from 'node:net';
import { nameSome, type IdentityKind, type Level } from '../../shared/access.ts';
import type { Kind } from '../../shared/model.ts';
import { requestJson, run } from '../io.ts';
import { hostsInEnvironment, macKey } from '../net.ts';
import { parseJson } from '../parse.ts';
import { facts, mapLimit, messageOf, optional, text, type ConnectorDefinition, type FoundAccess, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

export interface GcpAsset { name: string; assetType: string; resource?: { data: any; location?: string } }
interface Binding { role: string; members?: string[]; condition?: { title?: string; description?: string; expression?: string } }
export interface GcpPolicy { name: string; assetType: string; iamPolicy?: { bindings?: Binding[] } }

const TYPES: Record<string, { kind: Kind; label: string }> = {
  'compute.googleapis.com/Network': { kind: 'vpc', label: 'VPC network' },
  'compute.googleapis.com/Subnetwork': { kind: 'subnet', label: 'Subnet' },
  'compute.googleapis.com/Instance': { kind: 'vm', label: 'Compute Engine' },
  'container.googleapis.com/Cluster': { kind: 'cluster', label: 'GKE cluster' },
  'run.googleapis.com/Service': { kind: 'app', label: 'Cloud Run' },
  'sqladmin.googleapis.com/Instance': { kind: 'database', label: 'Cloud SQL' },
  'redis.googleapis.com/Instance': { kind: 'database', label: 'Memorystore' },
  'storage.googleapis.com/Bucket': { kind: 'storage', label: 'Cloud Storage' },
};

/** "https://www.googleapis.com/compute/v1/projects/p/…" and "//compute.googleapis.com/projects/p/…" to "projects/p/…" */
const path = (reference: string) => reference.replace(/^.*?(?=projects\/)/, '');

/** Google Cloud derives the MAC of a network card from its internal address, which is all the API tells. */
const macOf = (ip: string | undefined) => (ip && isIPv4(ip) ? macKey(`4201${ip.split('.').map((n) => Number(n).toString(16).padStart(2, '0')).join('')}`) : []);

export function gcpSnapshot(project: string, assets: GcpAsset[]): Snapshot {
  const entities: FoundEntity[] = [];
  const links: FoundLink[] = [];
  const known = new Set(assets.map((a) => path(a.name)));
  const attach = (from: string, reference: string | undefined, relation: FoundLink['relation'] = 'attached_to') => {
    if (reference && known.has(path(reference))) links.push({ from, to: path(reference), relation });
  };
  for (const { name, assetType, resource } of assets) {
    const type = TYPES[assetType];
    const data = resource?.data;
    if (!type || !data) continue;
    const id = path(name);
    const entity: FoundEntity = { id, kind: type.kind, name: data.metadata?.name ?? data.name?.split('/').at(-1) ?? id.split('/').at(-1)!, group: project, status: 'up', keys: [`gcp:${name}`], addresses: [], attributes: facts({ Type: type.label, Location: resource.location }) };
    entities.push(entity);
    switch (assetType) {
      case 'compute.googleapis.com/Subnetwork':
        entity.cidr = data.ipCidrRange;
        entity.attributes!.Range = data.ipCidrRange;
        attach(id, data.network, 'part_of');
        break;
      case 'compute.googleapis.com/Instance':
        entity.status = data.status === 'RUNNING' ? 'up' : 'down';
        Object.assign(entity.attributes!, facts({ 'Machine type': data.machineType?.split('/').at(-1) }));
        for (const nic of data.networkInterfaces ?? []) {
          entity.addresses!.push(...[nic.networkIP, ...(nic.accessConfigs ?? []).map((a: any) => a.natIP)].filter(Boolean));
          entity.keys!.push(...macOf(nic.networkIP));
          attach(id, nic.subnetwork ?? nic.network);
        }
        break;
      case 'container.googleapis.com/Cluster':
        entity.status = data.status === 'RUNNING' ? 'up' : 'unknown';
        attach(id, data.networkConfig?.subnetwork ?? data.networkConfig?.network);
        break;
      case 'sqladmin.googleapis.com/Instance':
        entity.status = data.state === 'RUNNABLE' ? 'up' : 'unknown';
        entity.addresses!.push(...(data.ipAddresses ?? []).map((a: any) => a.ipAddress));
        entity.listens = [{ port: /mysql/i.test(data.databaseVersion) ? 3306 : /sqlserver/i.test(data.databaseVersion) ? 1433 : 5432 }];
        Object.assign(entity.attributes!, facts({ Engine: data.databaseVersion }));
        attach(id, data.settings?.ipConfiguration?.privateNetwork);
        break;
      case 'redis.googleapis.com/Instance':
        if (data.host) entity.addresses!.push(data.host);
        attach(id, data.authorizedNetwork);
        break;
      case 'run.googleapis.com/Service': {
        const url = data.status?.url ?? data.uri;
        if (url && URL.canParse(url)) entity.addresses!.push(new URL(url).hostname);
        const template = data.spec?.template ?? data.template;
        const containers: any[] = template?.spec?.containers ?? template?.containers ?? [];
        const env = containers.flatMap((c) => c.env ?? []).filter((e) => e.value).map((e): [string, string] => [e.name, e.value]);
        for (const { variable, address, port, redundant } of hostsInEnvironment(env)) if (address.includes('.')) links.push({ from: id, to: { address, port }, relation: 'connects_to', evidence: 'configured', redundant, detail: variable });
        const sql: string = template?.metadata?.annotations?.['run.googleapis.com/cloudsql-instances'] ?? '';
        for (const instance of sql.split(',').filter(Boolean)) attach(id, `projects/${instance.split(':')[0]}/instances/${instance.split(':')[2]}`, 'depends_on');
        break;
      }
    }
  }
  return { entities, links };
}

const PROJECT = 'cloudresourcemanager.googleapis.com/Project';
const SERVICE_ACCOUNT = 'iam.googleapis.com/ServiceAccount';
const BASIC_ROLES: Record<string, Level> = { 'roles/owner': 'admin', 'roles/admin': 'admin', 'roles/editor': 'full', 'roles/writer': 'full' };
/** Members of buckets that stand for others: whoever has the role on the project. */
const CONVENIENCE: Record<string, string> = { 'roles/owner': 'projectOwner', 'roles/editor': 'projectEditor', 'roles/viewer': 'projectViewer' };
/** Permissions to become a service account, and so get what it has access to. */
const ACTS_AS = /^iam\.(serviceAccounts\.(getAccessToken|getOpenIdToken|implicitDelegation|signBlob|signJwt)|serviceAccountKeys\.create)$/;
const SECRETS = /^(secretmanager\.versions\.access|container\.secrets\.(get|list))$/;
const LOOKS = /\.((get|list|search|query|read|view|fetch|check|lookup|count|export|describe|download|validate|verify|analyze)\w*|\w+(Read|Get)|invoke|accessViaIAP)$|^(serviceusage\.services\.use|logging\.views\.access|monitoring\.timeSeries\.create|trafficdirector\.networks\.reportMetrics|run\.jobs\.run)$/;

/** `viewer` is what the Viewer role allows. It has some permissions that sound like changes, such as starting a session to read from. */
export function gcpRole(role: string, permissions: string[] | undefined, onProject: boolean, viewer: Set<string>): { level: Level; secrets: boolean } {
  if (!permissions) {
    const byName: Level = role.startsWith('roles/') && /(viewer|reader|browser|secretAccessor)$/i.test(role) ? 'read' : /^roles\/(iam\.securityAdmin|resourcemanager\.(projectIam|folder|organization)Admin)$/.test(role) || (!onProject && /(admin|owner)$/i.test(role)) ? 'admin' : 'write';
    return { level: BASIC_ROLES[role] ?? byName, secrets: role in BASIC_ROLES || /secretmanager\.(admin|secretAccessor)|container\.(admin|developer|editor)|serviceAccount\w*(TokenCreator|KeyAdmin)|workloadIdentityUser/.test(role) };
  }
  const givesAccess = permissions.some((p) => (onProject ? p === 'resourcemanager.projects.setIamPolicy' : p.endsWith('.setIamPolicy')));
  const changes = permissions.some((p) => ACTS_AS.test(p) || !(LOOKS.test(p) || SECRETS.test(p) || viewer.has(p)));
  return { level: givesAccess ? 'admin' : (BASIC_ROLES[role] ?? (changes ? 'write' : 'read')), secrets: permissions.some((p) => SECRETS.test(p) || ACTS_AS.test(p)) };
}

const MEMBERS: Record<string, { kind: IdentityKind; name?: (value: string) => string }> = {
  user: { kind: 'user' }, serviceAccount: { kind: 'service' }, group: { kind: 'group' },
  domain: { kind: 'group', name: (v) => `Everyone at ${v}` },
  projectOwner: { kind: 'group', name: (v) => `Owners of ${v}` },
  projectEditor: { kind: 'group', name: (v) => `Editors of ${v}` },
  projectViewer: { kind: 'group', name: (v) => `Viewers of ${v}` },
  principalSet: { kind: 'group' },
};

function memberIdentity(member: string): FoundAccess['identities'][number] {
  if (member === 'allUsers') return { id: member, kind: 'anyone', name: 'Anyone on the internet' };
  if (member === 'allAuthenticatedUsers') return { id: member, kind: 'anyone', name: 'Anyone with a Google account' };
  const [, deleted, type = '', value = member] = /^(deleted:)?(\w+):(.+)$/.exec(member) ?? [];
  const { kind, name } = MEMBERS[type] ?? { kind: value.includes('/workforcePools/') ? 'user' : 'service' };
  // "//iam.googleapis.com/locations/global/workforcePools/staff/subject/anna@example.com"
  const short = value.replace(/^\/\/(.*Pools\/)?/, '').replace(/\?uid=\d+$/, '');
  const address = type.startsWith('principal') ? short.split('/subject/')[1] : short;
  return { id: member, kind, name: `${name?.(value) ?? (kind === 'user' && address ? address : short)}${deleted ? ' (deleted)' : ''}`, email: !deleted && address?.includes('@') ? address : undefined };
}

/** "ServiceAccount" to "Service account" */
const words = (type: string) => type.replace(/(?<=[a-z])[A-Z]/g, (c) => ` ${c.toLowerCase()}`);

/** `permissions` has what each role allows. A role that could not be read is left out, and judged by its name. */
export function gcpAccess(project: string, entities: FoundEntity[], assets: GcpAsset[], policies: GcpPolicy[], permissions: Map<string, string[]>, warn: (message: string) => void): FoundAccess {
  const root = `//cloudresourcemanager.googleapis.com/projects/${project}`;
  const accounts = new Map(assets.filter((a) => a.assetType === SERVICE_ACCOUNT).map((a) => [a.name, a.resource?.data?.email as string | undefined]));
  const onMap = new Map(entities.flatMap((e) => (e.keys ?? []).map((k) => [k.replace(/^gcp:/, ''), e] as const)));
  const given = policies.flatMap(({ name, assetType, iamPolicy }) => (iamPolicy?.bindings?.length ? [{ name, assetType, bindings: iamPolicy.bindings }] : []));
  const viewer = new Set(permissions.get('roles/viewer'));

  const scopes = new Map([[root, { id: root, kind: 'Project', name: project, wide: true, contains: entities.map((e) => e.id) }]]);
  const places = new Map([...given.map(({ name, assetType }) => [name, assetType === PROJECT ? root : name] as const), ...[...onMap].map(([name, e]) => [name, e.id] as const)]);
  const offMap = given.filter(({ name, assetType }) => assetType !== PROJECT && !onMap.has(name));
  for (const { name, assetType } of offMap) scopes.set(name, { id: name, kind: words(assetType.split('/').at(-1)!), name: accounts.get(name) ?? name.split('/').at(-1)!, wide: false, contains: [] });
  for (const { name } of offMap) {
    let outer = name;
    do outer = outer.slice(0, outer.lastIndexOf('/')); while (outer && !places.has(outer));
    const entity = onMap.get(outer);
    if (entity && !scopes.has(entity.id)) scopes.set(entity.id, { id: entity.id, kind: String(entity.attributes?.Type), name: entity.name, wide: false, contains: [] });
    scopes.get(places.get(outer) ?? root)!.contains.push(name);
  }

  const identities = new Map<string, FoundAccess['identities'][number] & { memberOf: string[] }>();
  const grants: FoundAccess['grants'] = [];
  const memberships: [string, string][] = [];
  for (const policy of given) {
    const on = places.get(policy.name)!;
    for (const { role, members = [], condition } of policy.bindings) {
      const allows = gcpRole(role, permissions.get(role), on === root, viewer);
      const limits = condition && `Only if ${[condition.title, condition.expression].filter(Boolean).join(': ')}`;
      for (const member of members) {
        if (!identities.has(member)) identities.set(member, { ...memberIdentity(member), memberOf: [] });
        grants.push({ identity: member, on: [on], role, ...allows, limits });
        if (on === root && CONVENIENCE[role]) memberships.push([member, `${CONVENIENCE[role]}:${project}`]);
        if ((on === root && allows.level === 'admin') || !(permissions.get(role)?.some((p) => ACTS_AS.test(p)) ?? /serviceAccount\w*(TokenCreator|KeyAdmin)|workloadIdentityUser/.test(role))) continue;
        const becomes = on === root ? [...accounts.values()] : policy.assetType === SERVICE_ACCOUNT ? [accounts.get(on) ?? scopes.get(on)!.name] : [];
        for (const account of becomes) memberships.push([member, `serviceAccount:${account}`]);
      }
    }
  }
  for (const [member, of] of memberships) if (member !== of && identities.has(of)) identities.get(member)!.memberOf.push(of);

  const closed = [...identities.values()].filter((i) => i.kind === 'group' && !i.id.startsWith('deleted:') && !Object.values(CONVENIENCE).some((c) => i.id === `${c}:${project}`));
  if (closed.length > 0) warn(`Google Cloud does not tell who is in ${nameSome(closed.map((i) => i.name))}. Everyone in there has the access shown for it.`);
  return { identities: [...identities.values()], scopes: [...scopes.values()], grants };
}

async function serviceAccountToken(json: string, signal: AbortSignal): Promise<string> {
  const account = parseJson<{ client_email: string; private_key: string }>('The service account key', json);
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const audience = 'https://oauth2.googleapis.com/token';
  const unsigned = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ iss: account.client_email, scope: 'https://www.googleapis.com/auth/cloud-platform', aud: audience, iat: now, exp: now + 3600 })}`;
  const assertion = `${unsigned}.${createSign('RSA-SHA256').update(unsigned).sign(account.private_key, 'base64url')}`;
  const body = new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion });
  return (await requestJson<{ access_token: string }>(audience, { method: 'POST', body, signal })).access_token;
}

export const gcp: ConnectorDefinition = {
  type: 'gcp',
  name: 'Google Cloud',
  category: 'Clouds',
  summary: 'VPCs, Compute Engine, GKE, Cloud Run, Cloud SQL, Memorystore and storage buckets, and who has access to the project.',
  access: 'The Cloud Asset Viewer and Service Usage Consumer roles on the project, with the Cloud Asset API enabled. To also see what custom roles allow, add the Role Viewer role and enable the IAM API. Access given on a folder or the organisation above the project is not shown, and neither are the members of Google groups. Changes in access can take up to 36 hours to show.',
  fields: [
    { key: 'project', label: 'Project ID', type: 'text', required: true },
    { key: 'serviceAccount', label: 'Service account key (JSON)', type: 'secret', help: 'Leave empty to use "gcloud auth login" on the machine Platform Visualizer runs on.' },
  ],
  async collect(context) {
    const { config, signal, warn } = context;
    const project = text(config, 'project');
    const key = text(config, 'serviceAccount');
    const token = key ? await serviceAccountToken(key, signal) : (await run('gcloud', ['auth', 'print-access-token'], { signal })).trim();
    const headers = { authorization: `Bearer ${token}`, 'x-goog-user-project': project };
    const list = async <T>(contentType: string, assetTypes: string[]): Promise<T[]> => {
      const found: T[] = [];
      let pageToken: string | undefined;
      do {
        const query = new URLSearchParams({ contentType, pageSize: '1000', ...(pageToken ? { pageToken } : {}) });
        for (const type of assetTypes) query.append('assetTypes', type);
        const page = await requestJson<{ assets?: T[]; nextPageToken?: string }>(`https://cloudasset.googleapis.com/v1/projects/${encodeURIComponent(project)}/assets?${query}`, { headers, signal });
        found.push(...(page.assets ?? []));
        pageToken = page.nextPageToken;
      } while (pageToken);
      return found;
    };
    const assets = await list<GcpAsset>('RESOURCE', [...Object.keys(TYPES), SERVICE_ACCOUNT]);
    const snapshot = gcpSnapshot(project, assets);
    const access = await optional(context, 'who has access', undefined, async () => {
      const policies = await list<GcpPolicy>('IAM_POLICY', []);
      const roles = [...new Set(policies.flatMap((p) => p.iamPolicy?.bindings ?? []).map((b) => b.role))];
      if (roles.length === 0) throw new Error('Google Cloud shows no access at all, not even its own');
      const permissions = new Map<string, string[]>();
      const failed: string[] = [];
      let reason: unknown;
      await mapLimit([...new Set(['roles/viewer', ...roles])], 8, async (role) => {
        try {
          permissions.set(role, (await requestJson<{ includedPermissions?: string[] }>(`https://iam.googleapis.com/v1/${role}`, { headers, signal })).includedPermissions ?? []);
        } catch (error) {
          if (signal.aborted) throw error;
          failed.push(role);
          reason = error;
        }
      });
      if (failed.length > 0) warn(`Could not read what ${nameSome(failed)} allow, so they are judged by their names: ${messageOf(reason)}`);
      return gcpAccess(project, snapshot.entities, assets, policies, permissions, warn);
    });
    return { ...snapshot, access };
  },
};
