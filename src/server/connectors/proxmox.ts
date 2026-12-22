import { requestJson } from '../io.ts';
import { inRange, ipv4Cidr, macKey, uuidKey } from '../net.ts';
import { facts, mapLimit, optional, text, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';

interface Guest { vmid: number; name?: string; node: string; type: 'qemu' | 'lxc'; status: string; maxcpu?: number; maxmem?: number; template?: number; tags?: string }
interface Bridge { iface: string; type: string; cidr?: string; bridge_ports?: string; ovs_ports?: string }

const gib = (bytes: number | undefined) => (bytes ? `${Math.round((bytes / 1024 ** 3) * 10) / 10} GiB` : undefined);

/** "virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=20" to its parts. */
export function parseNic(value: string): { mac?: string; bridge?: string; tag?: string; ip?: string } {
  const parts = Object.fromEntries(value.split(',').map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]));
  const mac = parts.hwaddr ?? Object.values(parts).find((v) => /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(v));
  return { mac, bridge: parts.bridge, tag: parts.tag, ip: parts.ip };
}

export const proxmox: ConnectorDefinition = {
  type: 'proxmox',
  name: 'Proxmox VE',
  category: 'Servers and containers',
  summary: 'Nodes, virtual machines, LXC containers and the bridges and VLANs they are attached to.',
  access: 'An API token with the PVEAuditor role on "/". Guest addresses also need VM.Monitor or VM.GuestAgent.Audit.',
  fields: [
    { key: 'url', label: 'Address', type: 'text', required: true, placeholder: 'https://proxmox.example.com:8006' },
    { key: 'tokenId', label: 'API token ID', type: 'text', required: true, placeholder: 'visualizer@pve!read' },
    { key: 'tokenSecret', label: 'API token secret', type: 'secret', required: true },
    { key: 'insecure', label: 'Accept a self-signed certificate', type: 'boolean', default: false },
  ],
  async collect(context) {
    const { config, signal } = context;
    const base = `${text(config, 'url').replace(/\/$/, '')}/api2/json`;
    const headers = { authorization: `PVEAPIToken=${text(config, 'tokenId')}=${text(config, 'tokenSecret')}` };
    const get = async <T>(path: string) => (await requestJson<{ data: T }>(base + path, { headers, signal, tls: { insecure: config.insecure === true } })).data;

    const status = await get<{ type: string; name: string; ip?: string; online?: number }[]>('/cluster/status');
    const guests = (await get<Guest[]>('/cluster/resources?type=vm')).filter((g) => !g.template);
    const nodes = status.filter((s) => s.type === 'node');
    const cluster = status.find((s) => s.type === 'cluster');
    const entities: FoundEntity[] = [];
    const links: FoundLink[] = [];
    if (cluster) entities.push({ id: 'cluster', kind: 'cluster', name: cluster.name, status: 'up' });

    const bridges = new Map<string, { id: string; cidr?: string }>();
    const network = (entity: FoundEntity) => {
      if (!entities.some((e) => e.id === entity.id)) entities.push(entity);
    };
    for (const node of nodes) {
      const id = `node:${node.name}`;
      entities.push({ id, kind: 'hypervisor', name: node.name, status: node.online ? 'up' : 'down', keys: node.ip ? [`pve-node:${node.name}@${node.ip}`] : [], addresses: node.ip ? [node.ip] : [], attributes: facts({ Platform: 'Proxmox VE' }) });
      if (cluster) links.push({ from: 'cluster', to: id, relation: 'runs_on', redundant: true });
      if (!node.online) continue;
      for (const bridge of await optional(context, `the networks of ${node.name}`, [], () => get<Bridge[]>(`/nodes/${node.name}/network?type=any_bridge`))) {
        const [address = '', prefix] = bridge.cidr?.split('/') ?? [];
        const cidr = ipv4Cidr(address, Number(prefix));
        // A bridge without a physical port ends at its node, even when others use the same range.
        const shared = cidr !== undefined && Boolean(bridge.bridge_ports || bridge.ovs_ports || (node.ip && inRange(node.ip, cidr)));
        const networkId = shared ? `network:${cidr}` : `bridge:${node.name}:${bridge.iface}`;
        bridges.set(`${node.name} ${bridge.iface}`, { id: networkId, cidr });
        network({ id: networkId, kind: 'network', name: shared ? cidr : `${cidr ?? bridge.iface} on ${node.name}`, cidr, status: 'up', attributes: facts({ Bridge: bridge.iface, Range: cidr }) });
        links.push({ from: id, to: networkId, relation: 'attached_to', detail: bridge.iface });
      }
    }

    await mapLimit(guests, 6, async (guest) => {
      const id = `guest:${guest.vmid}`;
      const path = `/nodes/${guest.node}/${guest.type}/${guest.vmid}`;
      const settings = await optional(context, `the settings of ${guest.name ?? guest.vmid}`, {}, () => get<Record<string, unknown>>(`${path}/config`));
      const nics = Object.entries(settings).filter(([key]) => /^net\d+$/.test(key)).map(([key, value]) => ({ key, ...parseNic(String(value)) }));
      const uuid = /uuid=([0-9a-f-]{36})/i.exec(String(settings.smbios1 ?? ''))?.[1];

      let addresses: string[] = [];
      if (guest.status === 'running') {
        // Fails whenever the guest agent is not installed, which is common and not worth a warning.
        addresses = guest.type === 'qemu'
          ? await get<{ result: { 'hardware-address'?: string; 'ip-addresses'?: { 'ip-address': string }[] }[] }>(`${path}/agent/network-get-interfaces`)
              .then(({ result }) => result.filter((i) => nics.some((n) => n.mac?.toLowerCase() === i['hardware-address']?.toLowerCase())).flatMap((i) => i['ip-addresses'] ?? []).map((a) => a['ip-address']))
              .catch(() => [])
          : nics.flatMap((n) => (n.ip && /^\d/.test(n.ip) ? [n.ip.split('/')[0]!] : []));
        signal.throwIfAborted();
      }
      entities.push({
        id, kind: 'vm', name: guest.name ?? `VM ${guest.vmid}`, status: guest.status === 'running' ? 'up' : 'down',
        keys: [...nics.flatMap((n) => macKey(n.mac)), ...uuidKey(uuid)],
        addresses: addresses.filter((a) => !a.startsWith('fe80')),
        attributes: facts({ Type: guest.type === 'lxc' ? 'LXC container' : 'QEMU virtual machine', ID: guest.vmid, vCPUs: guest.maxcpu, 'Assigned memory': gib(guest.maxmem), Tags: guest.tags?.replaceAll(';', ', ') }),
      });
      links.push({ from: id, to: `node:${guest.node}`, relation: 'runs_on' });
      for (const { key, bridge, tag } of nics) {
        if (!bridge) continue;
        const parent = bridges.get(`${guest.node} ${bridge}`) ?? { id: `bridge:${guest.node}:${bridge}` };
        network({ id: parent.id, kind: 'network', name: `${bridge} on ${guest.node}`, attributes: { Bridge: bridge } });
        if (tag) {
          const vlan = `${parent.id}:vlan${tag}`;
          network({ id: vlan, kind: 'network', name: `VLAN ${tag} on ${bridge}`, status: 'up', attributes: { VLAN: Number(tag), Bridge: bridge } });
          if (!links.some((l) => l.from === vlan)) links.push({ from: vlan, to: parent.id, relation: 'part_of' });
          links.push({ from: id, to: vlan, relation: 'attached_to', detail: key });
        } else links.push({ from: id, to: parent.id, relation: 'attached_to', detail: key });
      }
    });
    return { entities, links };
  },
};
