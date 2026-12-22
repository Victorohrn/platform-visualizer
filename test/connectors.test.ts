import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { before, describe, test } from 'node:test';
import { azureSnapshot } from '../src/server/connectors/azure.ts';
import { cloudflare } from '../src/server/connectors/cloudflare.ts';
import { parseProcNetTcp } from '../src/server/connectors/docker.ts';
import { gcp, gcpSnapshot } from '../src/server/connectors/gcp.ts';
import { EXAMPLE_INVENTORY, inventory, inventorySnapshot } from '../src/server/connectors/inventory.ts';
import { kubernetes, readKubeconfig } from '../src/server/connectors/kubernetes.ts';
import { parseLinux } from '../src/server/connectors/linux.ts';
import { proxmox } from '../src/server/connectors/proxmox.ts';
import { tailnetSnapshot } from '../src/server/connectors/tailscale.ts';
import { terraform, terraformSnapshot } from '../src/server/connectors/terraform.ts';
import { unifi } from '../src/server/connectors/unifi.ts';
import { vsphere } from '../src/server/connectors/vsphere.ts';
import type { Config, ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { collect, entity, resolveAll, sentences, serveHttps } from './helpers.ts';

before(serveHttps);

test('a mistake in a file with secrets is located without quoting it', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'pv-test-'));
  const state = join(directory, 'terraform.tfstate');
  writeFileSync(state, '{"password": hunter2}');
  const refuses = (connector: ConnectorDefinition, config: Config, expected: RegExp) =>
    assert.rejects(collect(connector, config, () => undefined), (error: Error) => {
      assert.match(error.message, expected);
      assert.doesNotMatch(error.message, /hunter2/);
      return true;
    });
  await refuses(kubernetes, { kubeconfig: 'users:\n- name: a\n  user: b\n    token: hunter2' }, /kubeconfig is not valid YAML \(line \d+/);
  await refuses(gcp, { project: 'p', serviceAccount: 'hunter2' }, /service account key is not valid JSON/);
  await refuses(terraform, { location: state }, /state is not valid JSON/);
  await refuses(inventory, { content: 'a: b: hunter2' }, /inventory is not valid YAML \(line 1/);
  rmSync(directory, { recursive: true });
});

describe('Linux', () => {
  const container = 'c'.repeat(64);
  const output = `
@@hostname
web-1
@@os
Debian GNU/Linux 13
@@machine-id
0123
@@virt
kvm
@@memory
8000000
@@addr
[{"ifname":"lo","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
{"ifname":"eth0","address":"52:54:00:aa:bb:cc","addr_info":[{"family":"inet","local":"192.168.1.20","prefixlen":24}]},
{"ifname":"docker0","address":"02:42:00:00:00:01","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16}]},
{"ifname":"tailscale0","addr_info":[{"family":"inet","local":"100.101.1.2","prefixlen":32}]}]
@@route
[{"dst":"default","gateway":"192.168.1.1","dev":"eth0"}]
@@neigh
[{"dst":"192.168.1.1","dev":"eth0","lladdr":"aa:aa:aa:aa:aa:01","state":["REACHABLE"]},{"dst":"192.168.1.30","dev":"eth0","lladdr":"aa:aa:aa:aa:aa:30","state":["STALE"]},{"dst":"192.168.1.31","dev":"eth0","state":["FAILED"]}]
@@listen
LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=10,fd=6))
LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=11,fd=6))
LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:*
@@established
0 0 192.168.1.20:443 192.168.1.30:50000 users:(("nginx",pid=10,fd=7))
0 0 127.0.0.1:40000 127.0.0.1:6379 users:(("node",pid=12,fd=7))
0 0 192.168.1.20:41000 192.168.1.40:5672 users:(("python3",pid=13,fd=7))
0 0 192.168.1.20:42000 1.2.3.4:443 users:(("curl",pid=14,fd=7))
0 0 192.168.1.20:43000 1.2.3.4:443
@@ps
 10 0::/system.slice/nginx.service nginx
 11 0::/system.slice/redis-server.service redis-server
 12 0::/system.slice/shop\\x2dapi.service node
 13 0::/system.slice/docker-${container}.scope python3
 14 0::/user.slice/user-1000.slice/user@1000.service/app.slice/run.scope curl
@@end
`;
  const warnings: string[] = [];
  const snapshot = parseLinux(output, { neighbours: true, internetClients: false }, (w) => warnings.push(w));
  const topology = resolveAll(snapshot);

  test('names programs after their systemd unit and links their live connections', () => {
    const lines = sentences(topology);
    assert.ok(lines.includes('shop-api connects_to redis-server'));
    assert.ok(lines.includes('python3 connects_to 192.168.1.40'));
    assert.ok(lines.includes('nginx runs_on web-1'));
    assert.ok(lines.includes('Unidentified client connects_to nginx'), 'the neighbour is a client of nginx');
    assert.ok(!lines.some((l) => l.startsWith('curl')), 'internet-only programs are left out unless asked for');
  });
  test('recognizes the machine, its network and its container', () => {
    const machine = snapshot.entities.find((e) => e.id === 'host')!;
    assert.equal(machine.kind, 'vm');
    assert.deepEqual(machine.keys, ['machine-id:0123', 'mac:52:54:00:aa:bb:cc', 'tailnet:100.101.1.2']);
    assert.deepEqual(snapshot.entities.filter((e) => e.kind === 'network').map((e) => [e.name, e.keys]), [['192.168.1.0/24', ['lan:192.168.1.0/24@aa:aa:aa:aa:aa:01']]]);
    assert.deepEqual(snapshot.entities.find((e) => e.name === 'python3')!.keys, [`container:${container}`]);
    assert.equal(entity(topology, 'PostgreSQL').ports[0], '5432');
  });
  test('says when connections could not be attributed, and refuses a cut-off answer', () => {
    assert.match(warnings.join(), /1 connections belong to programs of other users/);
    assert.throws(() => parseLinux('\n@@hostname\nweb-1\n', { neighbours: true, internetClients: false }, () => {}), /closed the connection/);
  });
});

test('Docker: /proc/net/tcp yields outgoing connections only', () => {
  const table = `  sl  local_address rem_address   st
   0: 00000000:1F90 00000000:0000 0A 0
   1: 020012AC:1F90 050012AC:C350 01 0
   2: 020012AC:C351 030012AC:1538 01 0
   3: 0000000000000000FFFF0000020012AC:C352 0000000000000000FFFF0000040012AC:18EB 01 0`;
  assert.deepEqual(parseProcNetTcp(table).peers, [{ address: '172.18.0.3', port: 5432 }, { address: '172.18.0.4', port: 6379 }]);
});

test('Kubernetes: a kubeconfig yields server, certificates and token of the chosen context', async () => {
  const config = `
current-context: a
contexts: [{ name: a, context: { cluster: c1, user: u1 } }, { name: b, context: { cluster: c1, user: u2 } }]
clusters: [{ name: c1, cluster: { server: "https://k8s:6443/", certificate-authority-data: ${Buffer.from('CA').toString('base64')} } }]
users:
  - { name: u1, user: { token: t1 } }
  - { name: u2, user: { exec: { apiVersion: client.authentication.k8s.io/v1, command: echo, args: ['{"status":{"token":"from-exec"}}'] } } }`;
  assert.deepEqual(await readKubeconfig(config, '', '/'), { name: 'a', server: 'https://k8s:6443', tls: { ca: 'CA', cert: undefined, key: undefined, insecure: false }, headers: { authorization: 'Bearer t1' } });
  assert.deepEqual((await readKubeconfig(config, 'b', '/')).headers, { authorization: 'Bearer from-exec' });
  await assert.rejects(readKubeconfig(config, 'nope', '/'), /no context named "nope"/);
});

test('Proxmox: guests, bridges and VLANs', async () => {
  const answers: Record<string, unknown> = {
    '/cluster/status': [{ type: 'cluster', name: 'lab' }, { type: 'node', name: 'pve1', ip: '10.0.0.2', online: 1 }],
    '/cluster/resources?type=vm': [{ vmid: 100, name: 'web', node: 'pve1', type: 'qemu', status: 'running', maxcpu: 2, maxmem: 2147483648 }, { vmid: 101, name: 'dns', node: 'pve1', type: 'lxc', status: 'stopped' }, { vmid: 900, name: 'tpl', node: 'pve1', type: 'qemu', status: 'stopped', template: 1 }],
    '/nodes/pve1/network?type=any_bridge': [{ iface: 'vmbr0', type: 'bridge', cidr: '10.0.0.2/24' }],
    '/nodes/pve1/qemu/100/config': { net0: 'virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20', smbios1: 'uuid=8d4a9c1e-0000-4000-8000-000000000001' },
    '/nodes/pve1/lxc/101/config': { net0: 'name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=10.0.0.53/24' },
    '/nodes/pve1/qemu/100/agent/network-get-interfaces': { result: [{ 'hardware-address': 'bc:24:11:00:00:01', 'ip-addresses': [{ 'ip-address': '10.0.20.5' }, { 'ip-address': 'fe80::1' }] }, { 'hardware-address': '02:42:00:00:00:00', 'ip-addresses': [{ 'ip-address': '172.17.0.1' }] }] },
  };
  const { topology, warnings } = await collect(proxmox, { url: 'https://pve:8006/', tokenId: 'a@pve!b', tokenSecret: 's' }, ({ url, headers }) => {
    assert.equal(headers.authorization, 'PVEAPIToken=a@pve!b=s');
    const data = answers[url.replace('/api2/json', '')];
    return data && { data };
  });
  assert.deepEqual(warnings, []);
  assert.deepEqual(sentences(topology), ['VLAN 20 on vmbr0 part_of 10.0.0.0/24', 'dns attached_to 10.0.0.0/24', 'dns runs_on pve1', 'lab runs_on pve1', 'pve1 attached_to 10.0.0.0/24', 'web attached_to VLAN 20 on vmbr0', 'web runs_on pve1']);
  assert.deepEqual(entity(topology, 'web').addresses, ['10.0.20.5']);
  assert.equal(entity(topology, 'dns').status, 'down');
});

test('vSphere: VMs are placed on hosts, and the session is closed', async () => {
  let closed = false;
  const answers: Record<string, unknown> = {
    '/cluster': [{ cluster: 'domain-c1', name: 'Prod' }],
    '/host': [{ host: 'host-1', name: 'esx1.local', connection_state: 'CONNECTED' }],
    '/host?clusters=domain-c1': [{ host: 'host-1' }],
    '/network': [{ network: 'network-1', name: 'VM Network', type: 'STANDARD_PORTGROUP' }],
    '/vm?hosts=host-1': [{ vm: 'vm-1', name: 'erp', power_state: 'POWERED_ON', cpu_count: 4, memory_size_MiB: 16384 }],
    '/vm/vm-1': { identity: { bios_uuid: '420c0000-0000-4000-8000-000000000001' }, nics: { '4000': { mac_address: '00:50:56:00:00:01', backing: { network: 'network-1', network_name: 'VM Network' } } } },
    '/vm/vm-1/guest/identity': { ip_address: '10.1.1.1', host_name: 'erp.corp' },
  };
  const { topology } = await collect(vsphere, { url: 'https://vc', username: 'u', password: 'p' }, ({ url, method, headers }) => {
    if (url === '/api/session') return method === 'DELETE' ? ((closed = true), {}) : headers.authorization === `Basic ${Buffer.from('u:p').toString('base64')}` ? 'session-token' : undefined;
    return headers['vmware-api-session-id'] === 'session-token' ? answers[url.replace('/api/vcenter', '')] : undefined;
  });
  assert.deepEqual(sentences(topology), ['Prod runs_on esx1.local', 'erp attached_to VM Network', 'erp runs_on esx1.local']);
  assert.ok(closed);
});

test('UniFi: clients hang off a switch port or access point, on UniFi OS and self-hosted controllers', async () => {
  const answers: Record<string, unknown[]> = {
    '/stat/device': [{ mac: 'aa:00:00:00:00:01', name: 'Gateway', model: 'UDM', type: 'udm', state: 1 }, { mac: 'aa:00:00:00:00:02', name: 'Switch', model: 'USW', type: 'usw', state: 1, uplink: { uplink_mac: 'aa:00:00:00:00:01', uplink_remote_port: 3 } }],
    '/rest/networkconf': [{ _id: 'n1', name: 'Office', purpose: 'corporate', ip_subnet: '10.5.0.1/24', vlan: 5 }, { _id: 'w', name: 'WAN', purpose: 'wan' }],
    '/stat/sta': [{ mac: 'bb:00:00:00:00:01', hostname: 'nas', ip: '10.5.0.9', is_wired: true, sw_mac: 'aa:00:00:00:00:02', sw_port: 7, network_id: 'n1' }],
  };
  for (const prefix of ['/proxy/network', '']) {
    const { topology } = await collect(unifi, { url: 'https://unifi', username: 'u', password: 'p', site: 'default', clients: true }, ({ url, headers }) => {
      if (url === (prefix ? '/api/auth/login' : '/api/login')) return { ok: true };
      const data = headers.cookie === 'TOKEN=abc' && url.startsWith(`${prefix}/api/s/default`) ? answers[url.slice(`${prefix}/api/s/default`.length)] : undefined;
      return data && { data };
    });
    assert.deepEqual(sentences(topology), ['Office routes_to Gateway', 'Switch depends_on Gateway', 'nas attached_to Office', 'nas depends_on Switch']);
  }
});

test('Cloudflare: names lead to servers directly or through a tunnel', async () => {
  const tunnel = '11111111-2222-3333-4444-555555555555';
  const answers: Record<string, unknown> = {
    '/zones': [{ id: 'z', name: 'example.com', status: 'active', account: { id: 'acc' } }],
    '/accounts/acc/cfd_tunnel': [{ id: tunnel, name: 'home', status: 'healthy' }],
    [`/accounts/acc/cfd_tunnel/${tunnel}/configurations`]: { config: { ingress: [{ hostname: 'app.example.com', service: 'http://10.0.0.8:3000' }, { hostname: 'x.example.com', service: 'http://localhost:1' }, { service: 'http_status:404' }] } },
    '/zones/z/dns_records': [{ id: '1', type: 'CNAME', name: 'app.example.com', content: `${tunnel}.cfargotunnel.com`, proxied: true }, { id: '2', type: 'A', name: 'www.example.com', content: '203.0.113.9', proxied: true }, { id: '3', type: 'TXT', name: 'example.com', content: 'v=spf1', proxied: false }],
  };
  const { snapshot } = await collect(cloudflare, { token: 't' }, ({ host, url }) => {
    assert.equal(host, 'api.cloudflare.com');
    const result = answers[url.replace('/client/v4', '').split('?')[0]!];
    return result && { result, result_info: { total_pages: 1 } };
  });
  const topology = resolveAll(snapshot, { entities: [{ id: 's', kind: 'server', name: 'web', addresses: ['203.0.113.9'] }, { id: 'h', kind: 'server', name: 'home-server', addresses: ['10.0.0.8'] }, { id: 'a', kind: 'app', name: 'dashboard', listens: [{ port: 3000, on: 'h' }] }], links: [] });
  assert.deepEqual(sentences(topology), ['app.example.com routes_to home', 'home routes_to dashboard', 'www.example.com routes_to web']);
});

test('Tailscale: a subnet router joins the network it routes to', () => {
  const device = { name: 'gw', dnsName: 'gw.tail1.ts.net', os: 'linux', addresses: ['100.64.0.7'], online: true, routes: ['10.7.0.0/24', '0.0.0.0/0'], tags: [] };
  assert.deepEqual(sentences(resolveAll(tailnetSnapshot('tail1', [device]))), ['gw attached_to 10.7.0.0/24', 'gw attached_to tail1']);
});

test('Azure: VMs reach their subnet and load balancer through their network interface', () => {
  const group = '/subscriptions/S/resourceGroups/rg/providers';
  const resource = (path: string, type: string, properties: unknown, extra = {}) => ({ id: `${group}/${path}`, name: path.split('/').at(-1)!, type, location: 'swedencentral', resourceGroup: 'rg', properties, ...extra });
  const topology = resolveAll(azureSnapshot([
    resource('Microsoft.Network/virtualNetworks/vnet', 'microsoft.network/virtualnetworks', { addressSpace: { addressPrefixes: ['10.0.0.0/16'] }, subnets: [{ id: `${group}/Microsoft.Network/virtualNetworks/vnet/subnets/app`, name: 'app', properties: { addressPrefix: '10.0.1.0/24' } }] }),
    resource('Microsoft.Compute/virtualMachines/vm1', 'microsoft.compute/virtualmachines', { networkProfile: { networkInterfaces: [{ id: `${group}/microsoft.network/networkinterfaces/NIC1` }] }, extended: { instanceView: { powerState: { code: 'PowerState/running' } } } }),
    resource('Microsoft.Network/networkInterfaces/nic1', 'microsoft.network/networkinterfaces', { macAddress: '00-0D-3A-00-00-01', ipConfigurations: [{ properties: { privateIPAddress: '10.0.1.4', subnet: { id: `${group}/Microsoft.Network/virtualNetworks/vnet/subnets/app` }, publicIPAddress: { id: `${group}/Microsoft.Network/publicIPAddresses/pip` }, loadBalancerBackendAddressPools: [{ id: `${group}/Microsoft.Network/loadBalancers/lb/backendAddressPools/pool` }] } }] }),
    resource('Microsoft.Network/publicIPAddresses/pip', 'microsoft.network/publicipaddresses', { ipAddress: '20.1.1.1' }),
    resource('Microsoft.Network/loadBalancers/lb', 'microsoft.network/loadbalancers', {}),
    resource('Microsoft.Web/serverfarms/plan', 'microsoft.web/serverfarms', {}),
    resource('Microsoft.Web/sites/portal', 'microsoft.web/sites', { state: 'Running', serverFarmId: `${group}/Microsoft.Web/serverfarms/plan`, hostNames: ['portal.azurewebsites.net'], virtualNetworkSubnetId: `${group}/Microsoft.Network/virtualNetworks/vnet/subnets/app` }, { kind: 'app,linux' }),
    resource('Microsoft.Sql/servers/sql', 'microsoft.sql/servers', { fullyQualifiedDomainName: 'sql.database.windows.net' }),
    resource('Microsoft.Sql/servers/sql/databases/crm', 'microsoft.sql/servers/databases', { status: 'Online' }),
  ]));
  assert.deepEqual(sentences(topology), ['app part_of vnet', 'crm runs_on sql', 'lb routes_to vm1', 'portal attached_to app', 'portal runs_on plan', 'vm1 attached_to app']);
  assert.deepEqual(entity(topology, 'vm1').addresses, ['10.0.1.4', '20.1.1.1']);
});

test('Google Cloud: references in either notation find their target', () => {
  const compute = 'https://www.googleapis.com/compute/v1/projects/p';
  const asset = (name: string, assetType: string, data: unknown) => ({ name, assetType, resource: { data, location: 'europe-north1' } });
  const topology = resolveAll(gcpSnapshot('p', [
    asset('//compute.googleapis.com/projects/p/global/networks/main', 'compute.googleapis.com/Network', { name: 'main' }),
    asset('//compute.googleapis.com/projects/p/regions/r/subnetworks/apps', 'compute.googleapis.com/Subnetwork', { name: 'apps', ipCidrRange: '10.8.0.0/24', network: `${compute}/global/networks/main` }),
    asset('//compute.googleapis.com/projects/p/zones/z/instances/vm', 'compute.googleapis.com/Instance', { name: 'vm', status: 'RUNNING', networkInterfaces: [{ networkIP: '10.8.0.2', subnetwork: `${compute}/regions/r/subnetworks/apps` }] }),
    asset('//cloudsql.googleapis.com/projects/p/instances/pg', 'sqladmin.googleapis.com/Instance', { name: 'pg', state: 'RUNNABLE', databaseVersion: 'POSTGRES_17', ipAddresses: [{ ipAddress: '10.8.9.9' }] }),
    asset('//run.googleapis.com/projects/p/locations/r/services/api', 'run.googleapis.com/Service', { metadata: { name: 'api' }, spec: { template: { metadata: { annotations: { 'run.googleapis.com/cloudsql-instances': 'p:r:pg' } }, spec: { containers: [{ env: [{ name: 'DB_HOST', value: '10.8.9.9' }] }] } } } }),
  ]));
  assert.deepEqual(sentences(topology), ['api depends_on pg', 'apps part_of main', 'vm attached_to apps']);
});

test('Terraform: indirect dependencies are left out, and supporting resources are looked through', () => {
  const resource = (type: string, name: string, attributes: Record<string, unknown>, dependencies: string[] = []) => ({ mode: 'managed', type, name, instances: [{ attributes, dependencies }] });
  const state = {
    version: 4,
    resources: [
      resource('aws_vpc', 'main', { id: 'vpc-1', tags: { Name: 'main' } }),
      resource('aws_subnet', 'a', { id: 'subnet-1', tags: { Name: 'a' } }, ['aws_vpc.main']),
      resource('aws_db_subnet_group', 'g', { name: 'g' }, ['aws_subnet.a', 'aws_vpc.main']),
      resource('aws_db_instance', 'db', { identifier: 'orders', password: 'hunter2' }, ['aws_db_subnet_group.g', 'aws_subnet.a', 'aws_vpc.main']),
      resource('aws_ecs_service', 'api', { name: 'api' }, ['aws_db_instance.db', 'aws_vpc.main']),
    ],
  };
  const snapshot = terraformSnapshot(state, 'infra', false);
  assert.deepEqual(sentences(resolveAll(snapshot)), ['a part_of main', 'api depends_on orders', 'orders attached_to a']);
  assert.doesNotMatch(JSON.stringify(snapshot), /hunter2/);
  assert.throws(() => terraformSnapshot({ version: 3 }, 'x', false), /version 3 is not supported/);
});

test('Inventory: the example in the form is valid, names reach other connectors, mistakes are explained', async () => {
  const { topology } = await collect(inventory, { content: EXAMPLE_INVENTORY }, () => undefined);
  assert.deepEqual(sentences(topology), ['Payroll depends_on api.bank.example', 'Payroll runs_on Print server', 'Print server attached_to Office LAN']);

  const crm = inventorySnapshot({ entities: [{ id: 'crm', kind: 'app', depends_on: 'orders' }] });
  assert.deepEqual(sentences(resolveAll({ entities: [{ id: '1', kind: 'database', name: 'Orders' }], links: [] }, crm)), ['crm depends_on Orders']);

  assert.throws(() => inventorySnapshot({ entities: [{ id: 'crm', kind: 'app', dependson: 'x' }] }), /Entity "crm": Unrecognized key.*dependson/);
  assert.throws(() => inventorySnapshot({ entities: [{ id: 'a', kind: 'app' }, { id: 'a', kind: 'app' }] }), /"a" is listed twice/);
});
