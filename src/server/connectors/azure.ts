import type { Kind } from '../../shared/model.ts';
import { requestJson, run } from '../io.ts';
import { macKey } from '../net.ts';
import { parseJson } from '../parse.ts';
import { facts, list, text, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

export interface AzureResource { id: string; name: string; type: string; kind?: string; location: string; resourceGroup: string; sku?: { name?: string } | null; properties: any }

const TYPES: Record<string, { kind: Kind; label: string }> = {
  'microsoft.network/virtualnetworks': { kind: 'vpc', label: 'Virtual network' },
  'microsoft.compute/virtualmachines': { kind: 'vm', label: 'Virtual machine' },
  'microsoft.compute/virtualmachinescalesets': { kind: 'cluster', label: 'Scale set' },
  'microsoft.containerservice/managedclusters': { kind: 'cluster', label: 'AKS cluster' },
  'microsoft.web/serverfarms': { kind: 'server', label: 'App Service plan' },
  'microsoft.web/sites': { kind: 'app', label: 'App Service' },
  'microsoft.app/managedenvironments': { kind: 'cluster', label: 'Container Apps environment' },
  'microsoft.app/containerapps': { kind: 'app', label: 'Container App' },
  'microsoft.network/loadbalancers': { kind: 'load_balancer', label: 'Load balancer' },
  'microsoft.network/applicationgateways': { kind: 'load_balancer', label: 'Application gateway' },
  'microsoft.network/azurefirewalls': { kind: 'firewall', label: 'Azure Firewall' },
  'microsoft.network/virtualnetworkgateways': { kind: 'vpn', label: 'VPN gateway' },
  'microsoft.sql/servers': { kind: 'database', label: 'SQL server' },
  'microsoft.sql/servers/databases': { kind: 'database', label: 'SQL database' },
  'microsoft.dbforpostgresql/flexibleservers': { kind: 'database', label: 'PostgreSQL' },
  'microsoft.dbformysql/flexibleservers': { kind: 'database', label: 'MySQL' },
  'microsoft.documentdb/databaseaccounts': { kind: 'database', label: 'Cosmos DB' },
  'microsoft.cache/redis': { kind: 'database', label: 'Redis' },
  'microsoft.storage/storageaccounts': { kind: 'storage', label: 'Storage account' },
  'microsoft.keyvault/vaults': { kind: 'resource', label: 'Key vault' },
};
const SUPPORTING = ['microsoft.network/networkinterfaces', 'microsoft.network/publicipaddresses'];

const QUERY = `resources
| where type in~ (${[...Object.keys(TYPES), ...SUPPORTING].map((t) => `'${t}'`).join(', ')})
| project id, name, type, kind, location, resourceGroup, sku, properties
| order by id asc`;

const key = (id: string) => id.toLowerCase();
const hostOf = (url: unknown): string[] => (typeof url === 'string' && URL.canParse(url) ? [new URL(url).hostname] : []);
/** ".../loadBalancers/lb1/backendAddressPools/pool" to ".../loadbalancers/lb1" */
const resourceOf = (id: string) => key(id).split('/').slice(0, 9).join('/');

export function azureSnapshot(resources: AzureResource[]): Snapshot {
  const entities: FoundEntity[] = [];
  const links: FoundLink[] = [];
  const byId = new Map(resources.map((r) => [key(r.id), r]));
  const publicIp = (id: string | undefined): string[] => {
    const properties = id ? byId.get(key(id))?.properties : undefined;
    return [properties?.ipAddress, properties?.dnsSettings?.fqdn].filter(Boolean);
  };
  const attach = (from: string, subnet: string | undefined) => {
    if (subnet) links.push({ from, to: key(subnet), relation: 'attached_to' });
  };

  for (const resource of resources) {
    const type = TYPES[key(resource.type)];
    if (!type) continue;
    const id = key(resource.id);
    const p = resource.properties ?? {};
    // Every SQL server has a "master" database that is part of the server itself.
    if (key(resource.type) === 'microsoft.sql/servers/databases' && resource.name === 'master') continue;
    const entity: FoundEntity = {
      id, kind: type.kind, name: resource.name, group: resource.resourceGroup, status: 'unknown', keys: [`azure:${id}`], addresses: [],
      attributes: facts({ Type: type.label, Location: resource.location, Tier: resource.sku?.name }),
    };
    entities.push(entity);
    const addresses = entity.addresses!;

    switch (key(resource.type)) {
      case 'microsoft.network/virtualnetworks':
        entity.status = 'up';
        entity.attributes!.Range = (p.addressSpace?.addressPrefixes ?? []).join(', ');
        for (const subnet of p.subnets ?? []) {
          const range = subnet.properties?.addressPrefix ?? subnet.properties?.addressPrefixes?.[0];
          entities.push({ id: key(subnet.id), kind: 'subnet', name: subnet.name, group: resource.resourceGroup, status: 'up', cidr: range, keys: [`azure:${key(subnet.id)}`], attributes: facts({ Range: range, 'Virtual network': resource.name }) });
          links.push({ from: key(subnet.id), to: id, relation: 'part_of' });
        }
        break;
      case 'microsoft.compute/virtualmachines': {
        const power = p.extended?.instanceView?.powerState?.code;
        entity.status = power ? (power === 'PowerState/running' ? 'up' : 'down') : 'unknown';
        Object.assign(entity.attributes!, facts({ Size: p.hardwareProfile?.vmSize, 'Operating system': p.storageProfile?.osDisk?.osType }));
        for (const reference of p.networkProfile?.networkInterfaces ?? []) {
          const nic = byId.get(key(reference.id))?.properties;
          entity.keys!.push(...macKey(nic?.macAddress));
          for (const { properties: ip = {} } of nic?.ipConfigurations ?? []) {
            addresses.push(...[ip.privateIPAddress].filter(Boolean), ...publicIp(ip.publicIPAddress?.id));
            attach(id, ip.subnet?.id);
            for (const pool of [...(ip.loadBalancerBackendAddressPools ?? []), ...(ip.applicationGatewayBackendAddressPools ?? [])]) {
              links.push({ from: resourceOf(pool.id), to: id, relation: 'routes_to', redundant: true });
            }
          }
        }
        break;
      }
      case 'microsoft.web/sites':
        entity.status = p.state === 'Running' ? 'up' : p.state ? 'down' : 'unknown';
        if (resource.kind?.includes('functionapp')) Object.assign(entity, { kind: 'function' });
        addresses.push(...(p.hostNames ?? (p.defaultHostName ? [p.defaultHostName] : [])));
        entity.listens = [{ port: 80 }, { port: 443 }];
        if (p.serverFarmId) links.push({ from: id, to: key(p.serverFarmId), relation: 'runs_on' });
        attach(id, p.virtualNetworkSubnetId);
        break;
      case 'microsoft.app/containerapps': {
        const environment = p.managedEnvironmentId ?? p.environmentId;
        entity.status = p.provisioningState === 'Succeeded' ? 'up' : 'unknown';
        if (p.configuration?.ingress?.fqdn) addresses.push(p.configuration.ingress.fqdn);
        if (environment) links.push({ from: id, to: key(environment), relation: 'runs_on' });
        break;
      }
      case 'microsoft.app/managedenvironments':
        attach(id, p.vnetConfiguration?.infrastructureSubnetId);
        break;
      case 'microsoft.containerservice/managedclusters':
        entity.status = p.powerState?.code === 'Running' ? 'up' : p.powerState ? 'down' : 'unknown';
        for (const subnet of new Set<string>((p.agentPoolProfiles ?? []).flatMap((a: any) => a.vnetSubnetID ?? []))) attach(id, subnet);
        break;
      case 'microsoft.compute/virtualmachinescalesets':
        for (const nic of p.virtualMachineProfile?.networkProfile?.networkInterfaceConfigurations ?? []) for (const ip of nic.properties?.ipConfigurations ?? []) attach(id, ip.properties?.subnet?.id);
        break;
      case 'microsoft.network/loadbalancers':
      case 'microsoft.network/applicationgateways':
        for (const { properties: f = {} } of p.frontendIPConfigurations ?? []) {
          addresses.push(...[f.privateIPAddress].filter(Boolean), ...publicIp(f.publicIPAddress?.id));
          attach(id, f.subnet?.id);
        }
        for (const pool of p.backendAddressPools ?? []) for (const backend of pool.properties?.backendAddresses ?? []) {
          const address = backend.fqdn ?? backend.ipAddress;
          if (address) links.push({ from: id, to: { address }, relation: 'routes_to', redundant: true, detail: pool.name });
        }
        break;
      case 'microsoft.network/azurefirewalls':
      case 'microsoft.network/virtualnetworkgateways':
        for (const { properties: ip = {} } of p.ipConfigurations ?? []) {
          addresses.push(...publicIp(ip.publicIPAddress?.id));
          if (ip.subnet?.id) links.push({ from: id, to: key(ip.subnet.id), relation: 'part_of' });
        }
        break;
      case 'microsoft.sql/servers':
        if (p.fullyQualifiedDomainName) addresses.push(p.fullyQualifiedDomainName);
        entity.listens = [{ port: 1433 }];
        break;
      case 'microsoft.sql/servers/databases':
        entity.status = p.status === 'Online' ? 'up' : 'unknown';
        links.push({ from: id, to: id.split('/databases/')[0]!, relation: 'runs_on' });
        break;
      case 'microsoft.dbforpostgresql/flexibleservers':
      case 'microsoft.dbformysql/flexibleservers':
        entity.status = p.state === 'Ready' ? 'up' : p.state ? 'down' : 'unknown';
        if (p.fullyQualifiedDomainName) addresses.push(p.fullyQualifiedDomainName);
        entity.listens = [{ port: resource.type.toLowerCase().includes('mysql') ? 3306 : 5432 }];
        attach(id, p.network?.delegatedSubnetResourceId);
        break;
      case 'microsoft.cache/redis':
        if (p.hostName) addresses.push(p.hostName);
        break;
      case 'microsoft.documentdb/databaseaccounts':
        addresses.push(...hostOf(p.documentEndpoint));
        break;
      case 'microsoft.storage/storageaccounts':
        addresses.push(...Object.values(p.primaryEndpoints ?? {}).flatMap(hostOf));
        break;
      case 'microsoft.keyvault/vaults':
        addresses.push(...hostOf(p.vaultUri));
        break;
    }
  }
  return { entities, links };
}

export const azure: ConnectorDefinition = {
  type: 'azure',
  name: 'Microsoft Azure',
  category: 'Clouds',
  summary: 'Virtual networks, VMs, App Service, Container Apps, AKS, databases, storage and load balancers.',
  access: 'The Reader role on the subscriptions to include, for an app registration or for your own "az login".',
  fields: [
    { key: 'tenantId', label: 'Tenant ID', type: 'text', help: 'Leave the first three fields empty to use "az login" on the machine Platform Visualizer runs on.' },
    { key: 'clientId', label: 'Application (client) ID', type: 'text' },
    { key: 'clientSecret', label: 'Client secret', type: 'secret' },
    { key: 'subscriptions', label: 'Subscription IDs', type: 'text', help: 'Leave empty for every subscription the account can read.' },
  ],
  async collect({ config, signal }) {
    const clientId = text(config, 'clientId');
    const token = clientId
      ? (await requestJson<{ access_token: string }>(`https://login.microsoftonline.com/${encodeURIComponent(text(config, 'tenantId'))}/oauth2/v2.0/token`, {
          method: 'POST', signal,
          body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: text(config, 'clientSecret'), scope: 'https://management.azure.com/.default' }),
        })).access_token
      : parseJson<{ accessToken: string }>('The answer of "az"', await run('az', ['account', 'get-access-token', '--resource', 'https://management.azure.com', '--output', 'json'], { signal })).accessToken;

    const subscriptions = list(config, 'subscriptions');
    const resources: AzureResource[] = [];
    let skipToken: string | undefined;
    do {
      const page = await requestJson<{ data: AzureResource[]; $skipToken?: string }>('https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01', {
        method: 'POST', signal, headers: { authorization: `Bearer ${token}` },
        body: { query: QUERY, ...(subscriptions.length > 0 ? { subscriptions } : {}), options: { resultFormat: 'objectArray', $top: 1000, ...(skipToken ? { $skipToken: skipToken } : {}) } },
      });
      resources.push(...page.data);
      skipToken = page.$skipToken;
    } while (skipToken);
    return azureSnapshot(resources);
  },
};
