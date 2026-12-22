import { createSign } from 'node:crypto';
import { isIPv4 } from 'node:net';
import type { Kind } from '../../shared/model.ts';
import { requestJson, run } from '../io.ts';
import { hostsInEnvironment, macKey } from '../net.ts';
import { parseJson } from '../parse.ts';
import { facts, text, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

export interface GcpAsset { name: string; assetType: string; resource?: { data: any; location?: string } }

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

async function serviceAccountToken(json: string, signal: AbortSignal): Promise<string> {
  const account = parseJson<{ client_email: string; private_key: string }>('The service account key', json);
  const now = Math.floor(Date.now() / 1000);
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const audience = 'https://oauth2.googleapis.com/token';
  const unsigned = `${encode({ alg: 'RS256', typ: 'JWT' })}.${encode({ iss: account.client_email, scope: 'https://www.googleapis.com/auth/cloud-platform.read-only', aud: audience, iat: now, exp: now + 3600 })}`;
  const assertion = `${unsigned}.${createSign('RSA-SHA256').update(unsigned).sign(account.private_key, 'base64url')}`;
  const body = new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion });
  return (await requestJson<{ access_token: string }>(audience, { method: 'POST', body, signal })).access_token;
}

export const gcp: ConnectorDefinition = {
  type: 'gcp',
  name: 'Google Cloud',
  category: 'Clouds',
  summary: 'VPCs, Compute Engine, GKE, Cloud Run, Cloud SQL, Memorystore and storage buckets.',
  access: 'The Cloud Asset Viewer role on the project, with the Cloud Asset API enabled.',
  fields: [
    { key: 'project', label: 'Project ID', type: 'text', required: true },
    { key: 'serviceAccount', label: 'Service account key (JSON)', type: 'secret', help: 'Leave empty to use "gcloud auth login" on the machine Platform Visualizer runs on.' },
  ],
  async collect({ config, signal }) {
    const project = text(config, 'project');
    const key = text(config, 'serviceAccount');
    const token = key ? await serviceAccountToken(key, signal) : (await run('gcloud', ['auth', 'print-access-token'], { signal })).trim();
    const assets: GcpAsset[] = [];
    let pageToken: string | undefined;
    do {
      const query = new URLSearchParams({ contentType: 'RESOURCE', pageSize: '1000', ...(pageToken ? { pageToken } : {}) });
      for (const type of Object.keys(TYPES)) query.append('assetTypes', type);
      const page = await requestJson<{ assets?: GcpAsset[]; nextPageToken?: string }>(`https://cloudasset.googleapis.com/v1/projects/${encodeURIComponent(project)}/assets?${query}`, { headers: { authorization: `Bearer ${token}`, 'x-goog-user-project': project }, signal });
      assets.push(...(page.assets ?? []));
      pageToken = page.nextPageToken;
    } while (pageToken);
    return gcpSnapshot(project, assets);
  },
};
