import { nameSome, type IdentityKind, type Level } from '../../shared/access.ts';
import type { Kind } from '../../shared/model.ts';
import { globMatches } from '../glob.ts';
import { requestJson, run } from '../io.ts';
import { macKey } from '../net.ts';
import { parseJson } from '../parse.ts';
import { facts, list, mapLimit, messageOf, optional, text, type CollectContext, type Config, type ConnectorDefinition, type FoundAccess, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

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

interface Permissions { actions?: string[]; notActions?: string[]; dataActions?: string[]; notDataActions?: string[]; condition?: string | null }
interface Assignment { id: string; properties: { scope: string; roleDefinitionId: string; principalId: string; principalType?: string; condition?: string | null } }
interface Role { id: string; properties: { roleName: string; permissions: Permissions[] } }
interface Container { id: string; name: string; properties: any }
interface DirectoryAssignment { principalId: string; roleDefinitionId: string; directoryScopeId?: string | null }
interface DirectoryRole { id: string; displayName: string; rolePermissions?: { allowedResourceActions?: string[] }[] }
interface DirectoryObject { id: string; '@odata.type'?: string; displayName?: string | null; mail?: string | null; userPrincipalName?: string | null; userType?: string | null; visibility?: string | null }
interface Allows { level: Level; secrets: boolean; limits?: string }

export interface AzureAccess {
  assignments: Assignment[];
  roles: Role[];
  containers: Container[];
  directoryAssignments: DirectoryAssignment[];
  directoryRoles: DirectoryRole[];
  people: DirectoryObject[];
  /** Everyone in a group, also through groups inside it, by the id of the group. */
  members: Map<string, DirectoryObject[]>;
}

const GIVES_ACCESS = ['roleAssignments', 'roleAssignmentScheduleRequests', 'roleDefinitions'].map((type) => `Microsoft.Authorization/${type}/write`);
/** Roles that only read come with these. A deployment changes nothing without a permission for what it deploys. */
const HARMLESS = ['*/read', 'Microsoft.Support/*', 'Microsoft.Insights/alertRules/*', 'Microsoft.Resources/deployments/*', 'Microsoft.Resources/subscriptions/resourceGroups/deployments/*', 'Microsoft.ResourceHealth/*', 'Microsoft.RecoveryServices/vaults/monitoring*', 'Microsoft.Cdn/operationResults/*'];
const LOOKS = /\/((get|list|read|query|search|find|fetch|check|validate|evaluate|export|download|usages|logstream)[^/]*|sharedKeys|generateUserDelegationKey|backup(Status|CrrJobs?|JobsExport|ValidateFeatures)|carbonEmissionReports|beginGetAccess|[^/]*(Requirements|Read|Downloads|Viewer))\/action$/i;
const HANDS_OUT_SECRETS = /^(?!Microsoft\.HybridConnectivity\/).*\/((list|get|read|fetch|retrieve|shared)[^/]*(keys?|secrets?|credentials?|kubeconfig|connectionStrings?|callbackUrl|sas|tokens?)|config\/list|publishxml)\/action$/i;
/** What a role with a wildcard is tried against. */
const SECRETS = ['Storage/storageAccounts/listKeys', 'Web/sites/config/list', 'App/containerApps/listSecrets', 'DocumentDB/databaseAccounts/listKeys', 'Cache/redis/listKeys', 'ServiceBus/namespaces/authorizationRules/listKeys', 'EventHub/namespaces/authorizationRules/listKeys', 'ContainerRegistry/registries/listCredentials', 'ContainerService/managedClusters/listClusterAdminCredential', 'CognitiveServices/accounts/listKeys', 'Search/searchServices/listAdminKeys', 'AppConfiguration/configurationStores/listKeys', 'Automation/automationAccounts/listKeys', 'OperationalInsights/workspaces/sharedKeys', 'MachineLearningServices/workspaces/listKeys', 'ApiManagement/service/subscriptions/listSecrets'].map((operation) => `Microsoft.${operation}/action`);
const DATA_SECRETS = ['Microsoft.KeyVault/vaults/secrets/getSecret/action', 'Microsoft.ContainerService/managedClusters/secrets/read', 'Microsoft.Kubernetes/connectedClusters/secrets/read'];

/** The examples of Resource Graph spell these both "Actions" and "actions". */
const operations = (permissions: Permissions, name: string): string[] => Object.entries(permissions).find(([k]) => key(k) === name)?.[1] ?? [];

export function azureRole(permissions: Permissions[]): Allows | undefined {
  const control = permissions.map((p) => ({ allowed: operations(p, 'actions'), denied: operations(p, 'notactions'), secrets: SECRETS }));
  const data = permissions.map((p) => ({ allowed: operations(p, 'dataactions'), denied: operations(p, 'notdataactions'), secrets: DATA_SECRETS }));
  if ([...control, ...data].every((c) => c.allowed.length === 0)) return undefined;
  const matches = (patterns: string[], operation: string) => patterns.some((p) => globMatches(p, operation));
  const grants = ({ allowed, denied }: (typeof control)[number], operation: string) => matches(allowed, operation) && !matches(denied, operation);
  const changes = ({ allowed, denied }: (typeof control)[number]) =>
    allowed.flatMap((a) => (a.endsWith('*') ? [`${a}/write`, `${a}/delete`, `${a}/action`] : [a])).some((o) => !matches(HARMLESS, o) && !LOOKS.test(o) && !matches(denied, o));
  const everything = control.some(({ allowed, denied }) => allowed.includes('*') && !matches(denied, '*/write') && !matches(denied, '*/delete'));
  return {
    level: control.some((c) => GIVES_ACCESS.some((o) => grants(c, o))) ? 'admin' : everything ? 'full' : [...control, ...data].some(changes) ? 'write' : 'read',
    secrets: [...control, ...data].some((c) => c.secrets.some((o) => grants(c, o)) || c.allowed.some((a) => HANDS_OUT_SECRETS.test(a) && !matches(c.denied, a))),
    limits: permissions.some((p) => p.condition) ? 'Can only give out certain roles' : undefined,
  };
}

/** Roles that allow more than the list of their actions shows. */
const DIRECTORY_LEVELS: Record<string, Level> = {
  '62e90394-69f5-4237-9190-012177145e10': 'admin', // Global Administrator
  'e8611ab8-c189-46e8-94e1-60213ab1f814': 'admin', // Privileged Role Administrator
  '7be44c8a-adaf-4e2a-84d6-ab2649e08a13': 'admin', // Privileged Authentication Administrator, who can sign in as any administrator
  'e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8': 'admin', // Partner Tier2 Support, who can too
  '9f06204d-73c1-4d4c-880a-6edb90606fd8': 'write', // Microsoft Entra Joined Device Local Administrator
  '3d762c5a-1b6c-493f-843e-55a3b42923d4': 'write', // Teams Devices Administrator
  'd29b2b05-8046-44ba-8758-1e26182fcf32': 'write', // Directory Synchronization Accounts
};
/** With a new password for an application, one can sign in as it and use everything it has access to. */
const RULES_DIRECTORY = /\/roleAssignments\/allProperties\/allTasks$|\/(applications|servicePrincipals)\/credentials\/update$/i;
const DIRECTORY_LOOKS = /\/([^/]*read[^/]*|get[^/]*|evaluate[^/]*)$|\.(serviceHealth|supportTickets)\//i;
const DIRECTORY_SECRETS = /\/(bitlockerKeys\/key|deviceLocalCredentials\/password)\/read$/i;

export function directoryRole({ id, rolePermissions = [] }: DirectoryRole): Allows | undefined {
  const actions = rolePermissions.flatMap((p) => p.allowedResourceActions ?? []);
  if (actions.length === 0 && !DIRECTORY_LEVELS[id]) return undefined;
  return {
    level: DIRECTORY_LEVELS[id] ?? (actions.some((a) => RULES_DIRECTORY.test(a)) ? 'admin' : actions.every((a) => DIRECTORY_LOOKS.test(a)) ? 'read' : 'write'),
    secrets: actions.some((a) => DIRECTORY_SECRETS.test(a)),
  };
}

const ROOT = '/';
const DIRECTORY = 'entra';
const managementGroup = (name: string) => `/providers/microsoft.management/managementgroups/${key(name)}`;
const IDENTITIES: Record<string, IdentityKind> = { user: 'user', group: 'group', foreigngroup: 'outside' };
const kindOf = (type: string): IdentityKind => IDENTITIES[key(type).replace('#microsoft.graph.', '')] ?? 'service';
const lastOf = (id: string) => id.split('/').at(-1)!;
/** "networkSecurityGroups" to "Network security group" */
const words = (type: string) => {
  const one = type.replace(/([a-z])(?=[A-Z])/g, '$1 ').toLowerCase().replace(/ies$/, 'y').replace(/(?<=ss)es$|(?<!s)s$/, '');
  return one[0]!.toUpperCase() + one.slice(1);
};

export function azureAccess(entities: FoundEntity[], found: AzureAccess, warn: (message: string) => void): FoundAccess {
  const { assignments, roles, containers, directoryAssignments, directoryRoles, people, members } = found;
  const grants: FoundAccess['grants'] = [];
  const scopes = new Map<string, { id: string; kind: string; name: string; wide: boolean; contains: string[] }>();
  const onMap = new Map(entities.map((e) => [e.id, e]));
  const names = new Map<string, string>();
  const above = new Map<string, string>();
  for (const { id, name, properties: p = {} } of containers) {
    names.set(key(id), p.displayName ?? name);
    let inside = key(id);
    for (const group of p.managementGroupAncestorsChain ?? p.details?.managementGroupAncestorsChain ?? []) {
      const next = managementGroup(group.name);
      names.set(next, group.displayName ?? group.name);
      above.set(inside, next);
      inside = next;
    }
  }

  const known = new Set([...onMap.keys(), ...assignments.map((a) => key(a.properties.scope))]);
  const isGroup = (id: string) => id.startsWith(managementGroup(''));
  const isPart = (id: string) => /^\/subscriptions\/[^/]+(\/resourcegroups\/[^/]+)?$/.test(id);
  const parentOf = (original: string): string => {
    const id = key(original);
    if (above.has(id)) return above.get(id)!;
    if (isGroup(id)) return ROOT;
    for (let end = original.lastIndexOf('/'); end > 0; end = original.lastIndexOf('/', end - 1)) {
      const outer = id.slice(0, end);
      if (known.has(outer) || isPart(outer)) return original.slice(0, end);
    }
    return ROOT;
  };
  const describe = (original: string) => {
    const id = key(original);
    const entity = onMap.get(id);
    if (entity) return { kind: String(entity.attributes?.Type ?? words(entity.kind)), name: entity.name, wide: false };
    if (id === ROOT) return { kind: 'Tenant', name: 'Tenant root', wide: true };
    const name = names.get(id) ?? lastOf(original);
    if (isGroup(id)) return { kind: 'Management group', name, wide: true };
    if (isPart(id)) return id.includes('/resourcegroups/') ? { kind: 'Resource group', name, wide: false } : { kind: 'Subscription', name, wide: true };
    return { kind: words(original.split('/').at(-2) || 'Resource'), name, wide: false };
  };
  const scope = (original: string) => {
    const id = key(original);
    if (!scopes.has(id)) scopes.set(id, { id, ...describe(original), contains: [] });
    return scopes.get(id)!;
  };
  const placed = new Set<string>();
  const place = (original: string): string => {
    const id = key(original);
    if (placed.has(id)) return id;
    placed.add(id);
    if (!onMap.has(id)) scope(original);
    if (id !== ROOT) {
      const parent = parentOf(original);
      place(parent);
      scope(parent).contains.push(id);
    }
    return id;
  };
  const unknownRoles = new Set<string>();
  const named = (role: string, allows: Allows | undefined): Allows & { role: string } => {
    if (!allows) unknownRoles.add(role);
    return { role, ...(allows ?? { level: 'write', secrets: false }) };
  };
  // The same role has a different prefix at every subscription.
  const definitions = new Map(roles.map(({ id, properties: p }) => [key(lastOf(id)), p]));
  const rated = new Map<string, Allows & { role: string }>();
  const roleOf = (id: string) => {
    const role = key(lastOf(id));
    const { roleName = role, permissions = [] } = definitions.get(role) ?? {};
    if (!rated.has(role)) rated.set(role, named(roleName, azureRole(permissions)));
    return rated.get(role)!;
  };
  for (const { properties: { scope: on, roleDefinitionId, principalId, condition } } of assignments) {
    const { limits, ...role } = roleOf(roleDefinitionId);
    grants.push({ identity: principalId, on: [place(on)], ...role, limits: [limits, condition && `Only if ${condition.replace(/\s+/g, ' ').trim()}`].filter(Boolean).join('. ') || undefined });
  }

  for (const { id } of [...containers.filter((c) => !isGroup(key(c.id))), ...entities]) place(id);

  const objects = new Map([...people, ...[...members.values()].flat()].map((o) => [o.id, o]));
  const directory = new Map(directoryRoles.map((r) => [r.id, r]));
  if (directoryAssignments.length > 0) scopes.set(DIRECTORY, { id: DIRECTORY, kind: 'Directory', name: 'Microsoft Entra ID', wide: true, contains: [] });
  for (const { principalId, roleDefinitionId, directoryScopeId } of directoryAssignments) {
    const definition = directory.get(roleDefinitionId);
    const part = directoryScopeId && directoryScopeId !== ROOT ? lastOf(directoryScopeId) : undefined;
    const on = part ? `${DIRECTORY}/${part}` : DIRECTORY;
    if (part && !scopes.has(on)) {
      const object = objects.get(part);
      scopes.set(on, { id: on, kind: words(object?.['@odata.type']?.split('.').at(-1) ?? 'Directory object'), name: object?.displayName ?? part, wide: false, contains: [] });
      scopes.get(DIRECTORY)!.contains.push(on);
    }
    grants.push({ identity: principalId, on: [on], ...named(definition?.displayName ?? roleDefinitionId, definition && directoryRole(definition)) });
  }

  const types = new Map(assignments.map((a) => [a.properties.principalId, a.properties.principalType]));
  const memberOf = new Map<string, string[]>();
  for (const [group, inside] of members) for (const { id } of inside) memberOf.set(id, [...(memberOf.get(id) ?? []), group]);
  const identities = [...new Set([...grants.map((g) => g.identity), ...members.keys(), ...memberOf.keys()])].map((id) => {
    const { '@odata.type': type = types.get(id) ?? 'User', displayName, mail, userPrincipalName: login, userType } = objects.get(id) ?? {};
    const kind = kindOf(type);
    return {
      id, kind, name: displayName || login || id, memberOf: memberOf.get(id),
      // "anna_example.org#EXT#@contoso.onmicrosoft.com" is how anna@example.org is known here.
      email: (mail || login?.replace(/_([^_]*)#EXT#@.*$/i, '@$1')) ?? undefined,
      guest: kind === 'user' && (userType ? userType === 'Guest' : /#EXT#/i.test(login ?? '')),
    };
  });

  if (unknownRoles.size > 0) warn(`Could not read what the Azure roles ${nameSome([...unknownRoles])} allow. They are shown as able to make changes.`);
  const nameless = [...objects.values()].filter((o) => !o.displayName).length;
  if (nameless > 0) warn(`Microsoft Entra ID left out the names of ${nameless} users, groups or applications, and whether they are guests. Directory.Read.All shows them.`);
  const hidden = people.filter((p) => p.visibility === 'HiddenMembership' && members.get(p.id)?.length === 0);
  if (hidden.length > 0) warn(`${nameSome(hidden.map((p) => p.displayName ?? p.id))} hide their members. Member.Read.Hidden shows them.`);
  const loose = containers.filter((c) => !isGroup(key(c.id)) && !above.has(key(c.id)));
  if (loose.length > 0 && [...scopes.keys()].some(isGroup)) warn(`Could not read which management groups ${nameSome(loose.map((c) => c.name))} belong to, so access given on those groups is missing there.`);
  return { identities, scopes: [...scopes.values()], grants };
}

const MANAGEMENT = 'https://management.azure.com';
const GRAPH = 'https://graph.microsoft.com';
const PERSON = '$select=id,displayName,mail,userPrincipalName,userType,visibility';

async function tokenFor(resource: string, config: Config, signal: AbortSignal): Promise<string> {
  const clientId = text(config, 'clientId');
  if (!clientId) return parseJson<{ accessToken: string }>('The answer of "az"', await run('az', ['account', 'get-access-token', '--resource', resource, '--output', 'json'], { signal })).accessToken;
  const body = new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: text(config, 'clientSecret'), scope: `${resource}/.default` });
  return (await requestJson<{ access_token: string }>(`https://login.microsoftonline.com/${encodeURIComponent(text(config, 'tenantId'))}/oauth2/v2.0/token`, { method: 'POST', signal, body })).access_token;
}

async function everyPage<T>(url: string, token: string, signal: AbortSignal): Promise<T[]> {
  const found: T[] = [];
  for (let next: string | undefined = url; next; ) {
    const page: { value: T[]; nextLink?: string; '@odata.nextLink'?: string } = await requestJson(next, { signal, headers: { authorization: `Bearer ${token}` } });
    found.push(...page.value);
    next = page.nextLink ?? page['@odata.nextLink'];
  }
  return found;
}

/** Leaves out what cannot be read, and says so once for all of it. */
async function readEach<T, R>({ signal, warn }: CollectContext, items: T[], what: (failed: T[]) => string, read: (item: T) => Promise<R>): Promise<Map<T, R>> {
  const found = new Map<T, R>();
  const failed: T[] = [];
  let reason: unknown;
  await mapLimit(items, 8, async (item) => {
    try {
      found.set(item, await read(item));
    } catch (error) {
      if (signal.aborted) throw error;
      failed.push(item);
      reason = error;
    }
  });
  if (failed.length > 0) warn(`Could not read ${what(failed)}: ${messageOf(reason)}`);
  return found;
}

type Query = <T>(query: string, options?: object) => Promise<T[]>;

async function readAccess(context: CollectContext, query: Query, token: string): Promise<AzureAccess> {
  const { config, signal } = context;
  const fromAuthorization = <T>(type: string) => query<T>(`authorizationresources | where type =~ 'microsoft.authorization/${type}' | project id, properties | order by id asc`, { authorizationScopeFilter: 'AtScopeAboveAndBelow' });
  const [listed, roles, containers] = await Promise.all([
    fromAuthorization<Assignment>('roleassignments'),
    fromAuthorization<Role>('roledefinitions'),
    query<Container>(`resourcecontainers | where type in~ ('microsoft.resources/subscriptions', 'microsoft.management/managementgroups') | project id, name, properties | order by id asc`),
  ]);
  // Resource Graph leaves out what is given above a subscription to whoever can only read the subscription. This does not.
  const subscriptions = containers.filter((c) => /^\/subscriptions\/[^/]+$/i.test(c.id));
  const inherited = await readEach(context, subscriptions, (s) => `access that ${nameSome(s.map((c) => c.name))} inherits`, ({ id }) =>
    everyPage<Assignment>(`${MANAGEMENT}${id}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()`, token, signal));
  const assignments = [...new Map([...listed, ...[...inherited.values()].flat()].map((a) => [key(a.id), a])).values()];
  if (assignments.length === 0) throw new Error('Azure shows no role assignments, not even the one this connection uses');

  const nothing = { assignments, roles, containers, directoryAssignments: [], directoryRoles: [], people: [], members: new Map() };
  const graph = await optional(context, 'names, group members and roles from Microsoft Entra ID', undefined, () => tokenFor(GRAPH, config, signal));
  if (!graph) return nothing;
  const [directoryAssignments, directoryRoles] = await optional(context, 'who has roles in Microsoft Entra ID', [[], []], () => Promise.all([
    everyPage<DirectoryAssignment>(`${GRAPH}/v1.0/roleManagement/directory/roleAssignments`, graph, signal),
    everyPage<DirectoryRole>(`${GRAPH}/v1.0/roleManagement/directory/roleDefinitions`, graph, signal),
  ]));
  const types = new Map([...directoryAssignments.map((a) => [a.principalId, ''] as const), ...assignments.map(({ properties: p }) => [p.principalId, p.principalType ?? ''] as const)]);
  const ids = [...new Set([...types.keys(), ...directoryAssignments.map((a) => lastOf(a.directoryScopeId ?? ''))])].filter(Boolean);
  const batches = Array.from({ length: Math.ceil(ids.length / 1000) }, (_, i) => ids.slice(i * 1000, (i + 1) * 1000));
  const people = await optional(context, 'the names, e-mail addresses and guests in Microsoft Entra ID', [], async () => (await mapLimit(batches, 4, (batch) =>
    requestJson<{ value: DirectoryObject[] }>(`${GRAPH}/v1.0/directoryObjects/getByIds?${PERSON}`, { method: 'POST', signal, headers: { authorization: `Bearer ${graph}` }, body: { ids: batch } }))).flatMap((page) => page.value));
  const named = new Map(people.map((p) => [p.id, p]));
  const groups = [...types].filter(([id, type]) => kindOf(named.get(id)?.['@odata.type'] ?? type) === 'group').map(([id]) => id);
  const members = await readEach(context, groups, (failed) => `the members of ${nameSome(failed.map((id) => named.get(id)?.displayName ?? id))}`, async (id) =>
    (await everyPage<DirectoryObject>(`${GRAPH}/v1.0/groups/${id}/transitiveMembers?${PERSON}&$top=999`, graph, signal)).filter((o) => !o['@odata.type']?.endsWith('.orgContact')));
  return { ...nothing, directoryAssignments, directoryRoles, people, members };
}

export const azure: ConnectorDefinition = {
  type: 'azure',
  name: 'Microsoft Azure',
  category: 'Clouds',
  summary: 'Virtual networks, VMs, App Service, Container Apps, AKS, databases, storage and load balancers, and who has access to them.',
  access: 'The Reader role on the subscriptions to include, for an app registration or for your own "az login". To also show names, guests, group members and roles in Microsoft Entra ID, give the app registration the Microsoft Graph application permission Directory.Read.All, with admin consent. Roles that must be activated before use (Privileged Identity Management) are not shown until they are active.',
  fields: [
    { key: 'tenantId', label: 'Tenant ID', type: 'text', help: 'Leave the first three fields empty to use "az login" on the machine Platform Visualizer runs on.' },
    { key: 'clientId', label: 'Application (client) ID', type: 'text' },
    { key: 'clientSecret', label: 'Client secret', type: 'secret' },
    { key: 'subscriptions', label: 'Subscription IDs', type: 'text', help: 'Leave empty for every subscription the account can read.' },
  ],
  async collect(context) {
    const { config, signal, warn } = context;
    const token = await tokenFor(MANAGEMENT, config, signal);
    const subscriptions = list(config, 'subscriptions');
    const query: Query = async <T>(kql: string, options = {}) => {
      const rows: T[] = [];
      let skipToken: string | undefined;
      do {
        const page = await requestJson<{ data: T[]; $skipToken?: string; resultTruncated?: string }>(`${MANAGEMENT}/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01`, {
          method: 'POST', signal, headers: { authorization: `Bearer ${token}` },
          body: { query: kql, ...(subscriptions.length > 0 ? { subscriptions } : {}), options: { resultFormat: 'objectArray', $top: 1000, ...options, ...(skipToken ? { $skipToken: skipToken } : {}) } },
        });
        rows.push(...page.data);
        skipToken = page.$skipToken;
        if (page.resultTruncated === 'true' && !skipToken) warn(`Azure returned only the first ${rows.length} results for "${kql.slice(0, 80)}…"`);
      } while (skipToken);
      return rows;
    };
    const resources = await query<AzureResource>(QUERY);
    const snapshot = azureSnapshot(resources);
    const access = await optional(context, 'who has access', undefined, async () => azureAccess(snapshot.entities, await readAccess(context, query, token), warn));
    const vaults = resources.filter((r) => key(r.type) === 'microsoft.keyvault/vaults' && !r.properties?.enableRbacAuthorization && r.properties?.accessPolicies?.length > 0);
    if (access && vaults.length > 0) warn(`These key vaults use access policies, so who can read their secrets is not shown: ${nameSome(vaults.map((v) => v.name))}.`);
    return { ...snapshot, access };
  },
};
