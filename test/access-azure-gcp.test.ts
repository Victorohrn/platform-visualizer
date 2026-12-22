import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { before, describe, test } from 'node:test';
import { azure } from '../src/server/connectors/azure.ts';
import { snapshotSchema } from '../src/server/connectors/contract.ts';
import { gcp } from '../src/server/connectors/gcp.ts';
import { auditAccess } from '../src/shared/access.ts';
import { collect, entity, serveHttps } from './helpers.ts';

before(serveHttps);

type Collected = Awaited<ReturnType<typeof collect>>;

/** What an admin sees after searching for someone, or for something. */
function look({ snapshot, access, topology }: Collected) {
  snapshotSchema.parse(snapshot);
  const audit = auditAccess(access);
  const places = [...access.scopes, ...topology.entities];
  const nameOf = (id: string) => places.find((p) => p.id === id)!.name;
  const person = (name: string) => {
    const found = access.identities.filter((i) => i.name === name);
    assert.equal(found.length, 1, `one "${name}" among ${access.identities.map((i) => i.name).join(', ')}`);
    return found[0]!;
  };
  const held = (name: string) => audit.byIdentity.get(person(name).id)!;
  return {
    person,
    has: (name: string) => held(name).map(({ grant, via }) => `${grant.level}${grant.secrets ? ' + secrets' : ''}: ${grant.role} on ${grant.on.map(nameOf).join(', ')}${via.map((v) => ` through ${v.name}`).join('')}`).sort(),
    findings: (name: string) => held(name).flatMap((h) => h.findings.map((f) => `${f.severity}: ${f.title}`)),
    limits: (name: string) => held(name).map((h) => h.grant.limits),
    whoReaches: (place: string) => {
      const around = audit.around(places.find((p) => p.name === place)!.id);
      return [...new Set(around.flatMap((id) => audit.grantsOn.get(id) ?? []).flatMap((g) => audit.byGrant.get(g.id)!.map((h) => h.holder.name)))].sort();
    },
  };
}

describe('Azure', () => {
  const subscription = '/subscriptions/S1';
  const group = `${subscription}/resourceGroups/Shop`;
  const corp = '/providers/Microsoft.Management/managementGroups/corp';
  const resource = (path: string, type: string, properties: object = {}) => ({ id: `${group}/providers/${path}`, name: path.split('/').at(-1)!, type, location: 'westeurope', resourceGroup: 'shop', properties });
  const RESOURCES = [
    resource('Microsoft.Compute/virtualMachines/vm-1', 'microsoft.compute/virtualmachines'),
    resource('Microsoft.Storage/storageAccounts/files', 'microsoft.storage/storageaccounts'),
    resource('Microsoft.Sql/servers/sql', 'microsoft.sql/servers'),
    resource('Microsoft.Sql/servers/sql/databases/orders', 'microsoft.sql/servers/databases'),
  ];

  const permissions = (actions: string[], more: object = {}) => [{ actions, notActions: [], dataActions: [], notDataActions: [], ...more }];
  const ROLES: Record<string, object[]> = {
    Owner: permissions(['*']),
    Contributor: permissions(['*'], { notActions: ['Microsoft.Authorization/*/Delete', 'Microsoft.Authorization/*/Write', 'Microsoft.Authorization/elevateAccess/Action'] }),
    Reader: permissions(['*/read']),
    'Monitoring Reader': permissions(['*/read', 'Microsoft.OperationalInsights/workspaces/search/action', 'Microsoft.Support/*']),
    'User Access Administrator': permissions(['*/read', 'Microsoft.Authorization/*', 'Microsoft.Support/*']),
    'Storage Account Contributor': permissions(['Microsoft.Authorization/*/read', 'Microsoft.Insights/alertRules/*', 'Microsoft.Resources/deployments/*', 'Microsoft.Storage/storageAccounts/*', 'Microsoft.Support/*']),
    'Storage Blob Data Reader': permissions(['Microsoft.Storage/storageAccounts/blobServices/containers/read', 'Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action'], { dataActions: ['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'] }),
    'Reader and Data Access': permissions(['Microsoft.Storage/storageAccounts/listKeys/action', 'Microsoft.Storage/storageAccounts/ListAccountSas/action', 'Microsoft.Storage/storageAccounts/read']),
    'Key Vault Secrets User': permissions([], { dataActions: ['Microsoft.KeyVault/vaults/secrets/getSecret/action', 'Microsoft.KeyVault/vaults/secrets/readMetadata/action'] }),
    'Key Vault Administrator': permissions(['Microsoft.KeyVault/vaults/*/read'], { dataActions: ['Microsoft.KeyVault/vaults/*'] }),
    'Key Vault Contributor': permissions(['Microsoft.KeyVault/*', 'Microsoft.Insights/alertRules/*'], { notActions: ['Microsoft.KeyVault/locations/deletedVaults/purge/action'] }),
    'Looks only': permissions(['*'], { notActions: ['*/write', '*/delete', '*/action'] }),
    'Sounds like looking': permissions(['Microsoft.EventGrid/partnerNamespaces/channels/channelReadinessStateChange/action']),
    'Key Vault Data Access Administrator': permissions(['Microsoft.Authorization/roleAssignments/write', 'Microsoft.KeyVault/vaults/*/read'], { condition: '((!(ActionMatches{…' }),
    // Resource Graph is documented with both spellings.
    'Virtual Machine Operator': [{ Actions: ['Microsoft.Compute/virtualMachines/restart/action'], NotActions: [] }],
  };
  const definitions = Object.entries(ROLES).map(([roleName, p]) => ({ id: `/providers/Microsoft.Authorization/RoleDefinitions/ROLE-${roleName}`, properties: { roleName, permissions: p } }));
  const assignment = (principalId: string, roleName: string, scope: string, more: object = {}) => ({
    id: `${scope}/providers/Microsoft.Authorization/roleAssignments/${principalId}-${roleName}`,
    properties: { scope, roleDefinitionId: `${subscription}/providers/Microsoft.Authorization/roleDefinitions/role-${roleName}`, principalId, principalType: 'User', ...more },
  });
  const object = (type: string, id: string, displayName: string, more: object = {}) => ({ '@odata.type': `#microsoft.graph.${type}`, id, displayName, ...more });

  const PEOPLE = [
    object('group', 'platform', 'Platform team'),
    object('user', 'anna', 'Anna Berg', { mail: 'anna@corp.example', userPrincipalName: 'anna@corp.example', userType: 'Member' }),
    object('user', 'robin', 'Robin Vance', { mail: null, userPrincipalName: 'robin_v_partner.example#EXT#@corp.onmicrosoft.com', userType: 'Guest' }),
    object('servicePrincipal', 'grafana', 'grafana'),
  ];
  const TENANT = {
    resources: RESOURCES,
    assignments: [
      assignment('platform', 'Owner', subscription, { principalType: 'Group' }),
      assignment('robin', 'Contributor', group),
      assignment('grafana', 'Monitoring Reader', subscription, { principalType: 'ServicePrincipal' }),
    ] as object[] | undefined,
    inherited: [] as object[],
    ancestors: [{ name: 'corp', displayName: 'Corp' }, { name: 'root', displayName: 'Everything' }] as object[] | undefined,
    people: PEOPLE as object[] | undefined,
    members: { platform: [PEOPLE[1]!] } as Record<string, object[]>,
    directory: { assignments: [] as object[], definitions: [] as object[] } as { assignments: object[]; definitions: object[] } | undefined,
  };
  const connect = (changes: Partial<typeof TENANT> = {}) => {
    const tenant = { ...TENANT, ...changes };
    const pages = (rows: object[], skipToken?: string) => (skipToken ? { data: rows.slice(1) } : { data: rows.slice(0, 1), ...(rows.length > 1 ? { $skipToken: 'more' } : {}) });
    return collect(azure, { tenantId: 't', clientId: 'app', clientSecret: 's' }, ({ host, url, headers, body }) => {
      if (host === 'login.microsoftonline.com') return { access_token: new URLSearchParams(body).get('scope') };
      if (headers.authorization !== `Bearer https://${host}/.default`) return undefined;
      const { pathname } = new URL(url, 'https://x');
      if (host === 'graph.microsoft.com') {
        if (pathname.endsWith('/getByIds')) return tenant.people && { value: tenant.people.filter((p) => JSON.parse(body).ids.includes((p as { id: string }).id)) };
        if (pathname.endsWith('/directory/roleAssignments')) return tenant.directory && { value: tenant.directory.assignments };
        if (pathname.endsWith('/directory/roleDefinitions')) return tenant.directory && { value: tenant.directory.definitions };
        const [, id, next] = /\/groups\/(.+)\/transitiveMembers(\/2)?$/.exec(pathname) ?? [];
        const members = tenant.members[id!];
        return members && (next ? { value: members.slice(1) } : { value: members.slice(0, 1), '@odata.nextLink': members.length > 1 ? `https://${host}${pathname}/2` : undefined });
      }
      if (pathname.endsWith('/roleAssignments')) return { value: tenant.inherited };
      const { query, options } = JSON.parse(body);
      if (query.startsWith('resources')) return pages(tenant.resources, options.$skipToken);
      if (query.startsWith('resourcecontainers')) return pages([{ id: subscription, name: 'Production', properties: { managementGroupAncestorsChain: tenant.ancestors } }]);
      if (query.includes('roledefinitions')) return pages(definitions, options.$skipToken);
      return tenant.assignments && pages(tenant.assignments, options.$skipToken);
    });
  };

  test('an owner of a subscription is found on everything in it, also through a group', async () => {
    const result = await connect();
    const seen = look(result);
    assert.deepEqual(seen.has('Anna Berg'), ['admin + secrets: Owner on Production through Platform team']);
    assert.deepEqual(seen.findings('Anna Berg'), ['high: Full control of all of Production']);
    assert.deepEqual(seen.whoReaches('orders'), ['Anna Berg', 'Platform team', 'Robin Vance', 'grafana']);
    assert.equal(seen.person('Anna Berg').email, 'anna@corp.example');
    assert.deepEqual(result.warnings, []);
  });

  test('everyone in a large group is found', async () => {
    const seen = look(await connect({ members: { platform: [PEOPLE[1]!, object('user', 'omar', 'Omar Haddad'), object('group', 'nested', 'Night shift')] } }));
    assert.deepEqual(seen.findings('Omar Haddad'), ['high: Full control of all of Production']);
    assert.equal(seen.person('Night shift').kind, 'group');
  });

  test('a monitoring reader only reads', async () => {
    const seen = look(await connect());
    assert.deepEqual(seen.has('grafana'), ['read: Monitoring Reader on Production']);
    assert.deepEqual(seen.findings('grafana'), []);
    assert.equal(seen.person('grafana').kind, 'service');
  });

  test('a guest is a guest, known by the address used at home', async () => {
    const seen = look(await connect());
    assert.equal(seen.person('Robin Vance').guest, true);
    assert.equal(seen.person('Robin Vance').email, 'robin_v@partner.example');
    assert.equal(seen.person('Anna Berg').guest, false);
    assert.deepEqual(seen.findings('Robin Vance'), ['medium: Someone from outside can make changes']);
    assert.equal(look(await connect({ people: [{ ...PEOPLE[2]!, userType: undefined }] })).person('Robin Vance').guest, true);
  });

  test('the level of a role follows from what it allows', async () => {
    const result = await connect({ assignments: Object.keys(ROLES).map((role) => assignment(role, role, subscription)), people: Object.keys(ROLES).map((role) => object('user', role, role)) });
    const seen = look(result);
    assert.deepEqual(Object.fromEntries(Object.keys(ROLES).map((role) => [role, seen.has(role)[0]!.split(':')[0]])), {
      Owner: 'admin + secrets', Contributor: 'full + secrets', Reader: 'read', 'Monitoring Reader': 'read', 'User Access Administrator': 'admin',
      'Storage Account Contributor': 'write + secrets', 'Storage Blob Data Reader': 'read', 'Reader and Data Access': 'read + secrets',
      'Key Vault Secrets User': 'read + secrets', 'Key Vault Administrator': 'write + secrets', 'Key Vault Contributor': 'write', 'Looks only': 'read', 'Sounds like looking': 'write', 'Key Vault Data Access Administrator': 'admin', 'Virtual Machine Operator': 'write',
    });
    assert.deepEqual(seen.limits('Key Vault Data Access Administrator'), ['Can only give out certain roles']);
    assert.deepEqual(result.warnings, []);
  });

  test('a role that cannot be read is not taken for harmless', async () => {
    const result = await connect({ assignments: [assignment('anna', 'gone', subscription)] });
    assert.deepEqual(look(result).has('Anna Berg'), ['write: role-gone on Production']);
    assert.match(result.warnings.join(), /what the Azure roles role-gone allow/);
  });

  test('access given above the subscription reaches what is in it', async () => {
    const seen = look(await connect({ inherited: [assignment('anna', 'User Access Administrator', '/'), assignment('robin', 'Reader', corp), assignment('robin', 'Contributor', group)] }));
    assert.deepEqual(seen.has('Robin Vance'), ['full + secrets: Contributor on Shop', 'read: Reader on Corp'], 'an assignment listed twice counts once');
    assert.ok(seen.findings('Anna Berg').includes('high: Full control of all of Tenant root'));
    assert.deepEqual(look(await connect({ assignments: [assignment('anna', 'Owner', '/')] })).whoReaches('vm-1'), ['Anna Berg']);
    assert.deepEqual(look(await connect({ assignments: [assignment('anna', 'Owner', corp)] })).whoReaches('vm-1'), ['Anna Berg']);
    assert.match((await connect({ ancestors: undefined, inherited: [assignment('robin', 'Reader', corp)] })).warnings.join(), /which management groups Production belong to/);
  });

  test('something that is not on the map keeps its place inside what is', async () => {
    const container = `${group}/providers/Microsoft.Storage/storageAccounts/files/blobServices/default/containers/invoices`;
    const firewall = `${group}/providers/Microsoft.Network/networkSecurityGroups/web-rules`;
    const result = await connect({
      assignments: [assignment('anna', 'Reader', container, { condition: "@Resource[tag]\n  StringEquals 'x'" }), assignment('grafana', 'Contributor', `${group}/providers/Microsoft.Storage/storageAccounts/files`), assignment('robin', 'Contributor', firewall)],
    });
    const seen = look(result);
    assert.deepEqual(seen.whoReaches('invoices'), ['Anna Berg', 'grafana']);
    assert.deepEqual(seen.whoReaches('files'), ['grafana']);
    assert.deepEqual(seen.limits('Anna Berg'), ["Only if @Resource[tag] StringEquals 'x'"]);
    assert.equal(result.access.scopes.find((s) => s.name === 'web-rules')!.kind, 'Network security group');
    assert.deepEqual(look(await connect({ assignments: [assignment('robin', 'Contributor', `${group}/providers/Microsoft.Sql/servers/sql`)] })).whoReaches('orders'), ['Robin Vance']);
  });

  test('roles in Microsoft Entra ID count too', async () => {
    const definition = (id: string, displayName: string, ...allowedResourceActions: string[]) => ({ id, displayName, rolePermissions: [{ allowedResourceActions }] });
    const seen = look(await connect({
      people: [...PEOPLE, object('administrativeUnit', 'stockholm', 'Stockholm')],
      members: { ...TENANT.members, helpdesk: [] },
      directory: {
        definitions: [
          definition('62e90394-69f5-4237-9190-012177145e10', 'Global Administrator'),
          definition('app-admin', 'Application Administrator', 'microsoft.directory/applications/credentials/update'),
          definition('reader', 'Global Reader', 'microsoft.directory/users/allProperties/read', 'microsoft.azure.serviceHealth/allEntities/allTasks'),
          definition('user-admin', 'User Administrator', 'microsoft.directory/users/create'),
        ],
        assignments: [
          { principalId: 'platform', roleDefinitionId: '62e90394-69f5-4237-9190-012177145e10', directoryScopeId: '/' },
          { principalId: 'grafana', roleDefinitionId: 'reader', directoryScopeId: '/' },
          { principalId: 'grafana', roleDefinitionId: 'app-admin', directoryScopeId: '/' },
          { principalId: 'robin', roleDefinitionId: 'user-admin', directoryScopeId: '/administrativeUnits/stockholm' },
        ],
      },
    }));
    assert.ok(seen.findings('Anna Berg').includes('high: Full control of all of Microsoft Entra ID'));
    assert.deepEqual(seen.has('grafana').slice(0, 2), ['admin: Application Administrator on Microsoft Entra ID', 'read: Global Reader on Microsoft Entra ID']);
    assert.ok(seen.has('Robin Vance').includes('write: User Administrator on Stockholm'));
    assert.ok(seen.whoReaches('Stockholm').includes('Anna Berg'));
  });

  test('without Microsoft Graph the grants are still there, and every gap is named', async () => {
    const result = await connect({ people: undefined, members: {}, directory: undefined });
    const seen = look(result);
    assert.deepEqual(['platform', 'robin', 'grafana'].map((id) => seen.person(id).kind), ['group', 'user', 'service']);
    assert.deepEqual(seen.findings('platform'), ['high: Full control of all of Production']);
    assert.equal(result.topology.entities.length, RESOURCES.length);
    for (const gap of [/who has roles in Microsoft Entra ID/, /names, e-mail addresses and guests/, /members of platform/]) assert.match(result.warnings.join('\n'), gap);
    assert.match((await connect({ people: [{ ...PEOPLE[2]!, displayName: null }] })).warnings.join(), /left out the names of 1 /);
    assert.match((await connect({ people: [object('group', 'platform', 'Platform team', { visibility: 'HiddenMembership' })], members: { platform: [] } })).warnings.join(), /Platform team hide their members/);
  });

  test('when role assignments cannot be read, the map stays and access is unknown instead of empty', async () => {
    for (const [assignments, reason] of [[undefined, /answered 404/], [[], /no role assignments/]] as const) {
      const { snapshot, topology, access, warnings } = await connect({ assignments: assignments && [...assignments] });
      assert.equal(entity(topology, 'vm-1').kind, 'vm');
      assert.equal(snapshot.access, undefined);
      assert.deepEqual(access.sources, []);
      assert.match(warnings.join(), /Could not read who has access/);
      assert.match(warnings.join(), reason);
    }
  });

  test('a key vault with access policies of its own is pointed out', async () => {
    const vault = (name: string, properties: object) => resource(`Microsoft.KeyVault/vaults/${name}`, 'microsoft.keyvault/vaults', { accessPolicies: [{ objectId: 'anna' }], ...properties });
    const { warnings } = await connect({ resources: [vault('old', {}), vault('new', { enableRbacAuthorization: true })] });
    assert.deepEqual(warnings, ['These key vaults use access policies, so who can read their secrets is not shown: old.']);
  });
});

describe('Google Cloud', () => {
  const serviceAccount = JSON.stringify({ client_email: 'pv@shop.iam.gserviceaccount.com', private_key: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }) });
  const deployer = 'deployer@shop.iam.gserviceaccount.com';
  const BUCKET = '//storage.googleapis.com/shop-files';
  const asset = (name: string, assetType: string, data: object) => ({ name, assetType, resource: { data } });
  const ASSETS = [
    asset('//compute.googleapis.com/projects/shop/zones/z/instances/vm-1', 'compute.googleapis.com/Instance', { name: 'vm-1', status: 'RUNNING' }),
    asset(BUCKET, 'storage.googleapis.com/Bucket', { name: 'shop-files' }),
    asset('//iam.googleapis.com/projects/shop/serviceAccounts/1122', 'iam.googleapis.com/ServiceAccount', { email: deployer }),
  ];
  const policy = (name: string, assetType: string, ...bindings: object[]) => ({ name, assetType, iamPolicy: { bindings } });
  const onProject = (...bindings: object[]) => policy('//cloudresourcemanager.googleapis.com/projects/123', 'cloudresourcemanager.googleapis.com/Project', ...bindings);
  const binding = (role: string, member: string, condition?: object) => ({ role, members: [member], condition });
  const ROLES: Record<string, string[] | undefined> = {
    'roles/owner': ['resourcemanager.projects.setIamPolicy', 'secretmanager.versions.access', 'compute.instances.delete'],
    'roles/editor': ['compute.instances.delete', 'iam.serviceAccountKeys.create'],
    'roles/viewer': ['compute.instances.get', 'spanner.sessions.create'],
    'roles/monitoring.viewer': ['monitoring.timeSeries.list', 'monitoring.dashboards.get'],
    'roles/spanner.databaseReader': ['spanner.databases.read', 'spanner.sessions.create'],
    'roles/secretmanager.secretAccessor': ['secretmanager.versions.access'],
    'roles/storage.admin': ['storage.buckets.setIamPolicy', 'storage.buckets.delete'],
    'roles/storage.objectViewer': ['storage.objects.get', 'storage.objects.list'],
    'roles/storage.legacyBucketOwner': ['storage.buckets.get', 'storage.buckets.setIamPolicy'],
    'roles/iam.serviceAccountTokenCreator': ['iam.serviceAccounts.getAccessToken', 'iam.serviceAccounts.get'],
    'roles/iam.serviceAccountUser': ['iam.serviceAccounts.actAs', 'iam.serviceAccounts.get'],
    'projects/shop/roles/deploy': ['run.services.update'],
  };
  const connect = (policies: object[] | undefined, roles: typeof ROLES | undefined = ROLES) =>
    collect(gcp, { project: 'shop', serviceAccount }, ({ host, url }) => {
      const { pathname, searchParams } = new URL(url, 'https://x');
      if (host === 'oauth2.googleapis.com') return { access_token: 't' };
      if (host === 'iam.googleapis.com') return roles[pathname.slice(4)] && { includedPermissions: roles[pathname.slice(4)] };
      if (searchParams.get('contentType') === 'RESOURCE') return { assets: ASSETS };
      return policies && (searchParams.has('pageToken') ? { assets: policies.slice(1) } : { assets: policies.slice(0, 1), nextPageToken: policies.length > 1 ? 'more' : undefined });
    });

  test('access to the project reaches everything in it, on the map or not', async () => {
    const result = await connect([
      onProject(binding('roles/owner', 'user:anna@corp.example'), binding('roles/monitoring.viewer', 'serviceAccount:grafana@shop.iam.gserviceaccount.com')),
      policy('//secretmanager.googleapis.com/projects/123/secrets/db-password', 'secretmanager.googleapis.com/Secret', binding('roles/secretmanager.secretAccessor', `serviceAccount:${deployer}`)),
    ]);
    const seen = look(result);
    assert.deepEqual(seen.findings('anna@corp.example'), ['high: Full control of all of shop']);
    assert.deepEqual(seen.has('grafana@shop.iam.gserviceaccount.com'), ['read: roles/monitoring.viewer on shop']);
    assert.deepEqual(seen.findings('grafana@shop.iam.gserviceaccount.com'), []);
    assert.deepEqual(seen.whoReaches('vm-1'), ['anna@corp.example', 'grafana@shop.iam.gserviceaccount.com']);
    assert.deepEqual(seen.whoReaches('db-password'), ['anna@corp.example', deployer, 'grafana@shop.iam.gserviceaccount.com']);
    assert.equal(result.access.scopes.find((s) => s.name === 'db-password')!.kind, 'Secret');
    assert.deepEqual(result.warnings, []);
  });

  test('the level of a role follows from what it allows, and where', async () => {
    const bindings = Object.keys(ROLES).map((role) => binding(role, `user:${role}@corp.example`));
    const levels = (seen: ReturnType<typeof look>) => Object.fromEntries(Object.keys(ROLES).map((role) => [role.split('/').at(-1), seen.has(`${role}@corp.example`)[0]!.split(':')[0]]));
    const common = { 'monitoring.viewer': 'read', 'spanner.databaseReader': 'read', viewer: 'read', 'secretmanager.secretAccessor': 'read + secrets', 'storage.objectViewer': 'read', 'iam.serviceAccountTokenCreator': 'write + secrets', 'iam.serviceAccountUser': 'write', deploy: 'write', editor: 'full + secrets' };
    assert.deepEqual(levels(look(await connect([onProject(...bindings)]))), { ...common, owner: 'admin + secrets', 'storage.admin': 'write', 'storage.legacyBucketOwner': 'write' });
    const onBucket = levels(look(await connect([policy(BUCKET, 'storage.googleapis.com/Bucket', ...bindings)])));
    assert.deepEqual([onBucket['storage.admin'], onBucket['storage.legacyBucketOwner'], onBucket.viewer], ['admin', 'admin', 'read']);
  });

  test('a file store open to everyone stands out', async () => {
    const seen = look(await connect([policy(BUCKET, 'storage.googleapis.com/Bucket', binding('roles/storage.objectViewer', 'allUsers'), binding('roles/storage.admin', 'allAuthenticatedUsers'))]));
    assert.deepEqual(seen.findings('Anyone on the internet'), ['medium: Anyone can read this']);
    assert.ok(seen.findings('Anyone with a Google account').includes('high: Anyone can change this'));
    assert.deepEqual(seen.whoReaches('shop-files'), ['Anyone on the internet', 'Anyone with a Google account']);
  });

  test('members of a group cannot be read, which is said when it matters', async () => {
    const { warnings } = await connect([onProject(binding('roles/editor', 'group:devs@corp.example'), binding('roles/viewer', 'domain:corp.example'), binding('roles/viewer', 'deleted:group:old@corp.example?uid=1'))]);
    assert.deepEqual(warnings, ['Google Cloud does not tell who is in devs@corp.example and Everyone at corp.example. Everyone in there has the access shown for it.']);
  });

  test('whoever can become a service account has its access too', async () => {
    const account = (role: string, member: string) => policy('//iam.googleapis.com/projects/shop/serviceAccounts/1122', 'iam.googleapis.com/ServiceAccount', binding(role, member));
    const editor = onProject(binding('roles/editor', `serviceAccount:${deployer}`));
    const seen = look(await connect([editor, account('roles/iam.serviceAccountTokenCreator', 'user:omar@corp.example')]));
    assert.ok(seen.has('omar@corp.example').includes(`full + secrets: roles/editor on shop through ${deployer}`));
    assert.equal(look(await connect([editor, account('roles/iam.serviceAccountUser', 'user:omar@corp.example')])).has('omar@corp.example').length, 1);

    const owner = binding('roles/owner', `serviceAccount:${deployer}`);
    const everywhere = look(await connect([onProject(owner, binding('roles/iam.serviceAccountTokenCreator', 'user:omar@corp.example'))]));
    assert.ok(everywhere.findings('omar@corp.example').includes('high: Full control of all of shop'), 'on the project it counts for every service account in it');
  });

  test('a bucket that is open to the editors of the project is open to those with that role', async () => {
    const result = await connect([onProject(binding('roles/editor', 'user:omar@corp.example')), policy(BUCKET, 'storage.googleapis.com/Bucket', binding('roles/storage.legacyBucketOwner', 'projectEditor:shop'))]);
    assert.ok(look(result).has('omar@corp.example').includes('admin: roles/storage.legacyBucketOwner on shop-files through Editors of shop'));
    assert.deepEqual(result.warnings, []);
  });

  test('conditions, removed accounts and outside sign-in keep what matters about them', async () => {
    const result = await connect([onProject(
      binding('roles/owner', 'user:anna@corp.example', { title: 'Until January', expression: 'request.time < timestamp("2027-01-01T00:00:00Z")' }),
      binding('roles/owner', 'deleted:user:li@corp.example?uid=42'),
      binding('roles/viewer', 'principal://iam.googleapis.com/locations/global/workforcePools/staff/subject/sara@corp.example'),
      binding('roles/editor', 'principal://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/github/subject/repo:shop'),
    )]);
    const seen = look(result);
    assert.deepEqual(seen.limits('anna@corp.example'), ['Only if Until January: request.time < timestamp("2027-01-01T00:00:00Z")']);
    assert.equal(seen.person('li@corp.example (deleted)').email, undefined);
    assert.equal(seen.person('sara@corp.example').email, 'sara@corp.example');
    assert.equal(seen.person('github/subject/repo:shop').kind, 'service');
  });

  test('a role that cannot be read is judged by its name, and said so', async () => {
    const bindings = ['roles/owner', 'roles/iam.securityAdmin', 'roles/monitoring.viewer', 'projects/shop/roles/viewer'].map((role) => binding(role, `user:${role}@corp.example`));
    const result = await connect([onProject(...bindings)], {});
    const seen = look(result);
    assert.deepEqual(bindings.map((b) => seen.has(`${b.role}@corp.example`)[0]!.split(':')[0]), ['admin + secrets', 'admin', 'read', 'write']);
    assert.match(result.warnings.join(), /judged by their names/);
  });

  test('when the policies cannot be read, the map stays and access is unknown instead of empty', async () => {
    for (const policies of [undefined, [policy(BUCKET, 'storage.googleapis.com/Bucket')]]) {
      const { snapshot, topology, warnings } = await connect(policies);
      assert.equal(entity(topology, 'vm-1').status, 'up');
      assert.equal(snapshot.access, undefined);
      assert.match(warnings.join(), /Could not read who has access/);
    }
  });
});
