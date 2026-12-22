import { requestJson } from '../io.ts';
import { macKey, uuidKey } from '../net.ts';
import { facts, mapLimit, optional, text, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';

interface Vm { vm: string; name: string; power_state: string; cpu_count?: number; memory_size_MiB?: number }
interface VmDetail { identity?: { bios_uuid?: string }; nics?: Record<string, { mac_address?: string; backing?: { network?: string; network_name?: string } }> }
interface Host { host: string; name: string; connection_state: string; power_state?: string }

export const vsphere: ConnectorDefinition = {
  type: 'vsphere',
  name: 'VMware vSphere',
  category: 'Servers and containers',
  summary: 'Clusters, ESXi hosts, virtual machines and port groups from vCenter 7.0 U2 or later.',
  access: 'A vCenter account with the Read-only role on the root object, applied to children.',
  fields: [
    { key: 'url', label: 'vCenter address', type: 'text', required: true, placeholder: 'https://vcenter.example.com' },
    { key: 'username', label: 'User name', type: 'text', required: true, placeholder: 'visualizer@vsphere.local' },
    { key: 'password', label: 'Password', type: 'secret', required: true },
    { key: 'insecure', label: 'Accept a self-signed certificate', type: 'boolean', default: false },
  ],
  async collect(context) {
    const { config, signal } = context;
    const base = `${text(config, 'url').replace(/\/$/, '')}/api`;
    const tls = { insecure: config.insecure === true };
    const basic = Buffer.from(`${text(config, 'username')}:${text(config, 'password')}`).toString('base64');
    const session = await requestJson<string>(`${base}/session`, { method: 'POST', headers: { authorization: `Basic ${basic}` }, tls, signal });
    const headers = { 'vmware-api-session-id': session };
    const get = <T>(path: string) => requestJson<T>(base + path, { headers, tls, signal });

    const entities: FoundEntity[] = [];
    const links: FoundLink[] = [];
    try {
      const [clusters, hosts, networks] = await Promise.all([
        optional(context, 'clusters', [], () => get<{ cluster: string; name: string }[]>('/vcenter/cluster')),
        get<Host[]>('/vcenter/host'),
        optional(context, 'networks', [], () => get<{ network: string; name: string; type: string }[]>('/vcenter/network')),
      ]);
      const networkIds = new Set(networks.map((n) => n.network));
      for (const n of networks) entities.push({ id: n.network, kind: 'network', name: n.name, status: 'up', attributes: { Type: n.type.toLowerCase().replaceAll('_', ' ') } });
      for (const h of hosts) entities.push({ id: h.host, kind: 'hypervisor', name: h.name, status: h.connection_state === 'CONNECTED' ? 'up' : 'down', addresses: [h.name], attributes: { Platform: 'VMware ESXi' } });
      for (const c of clusters) {
        entities.push({ id: c.cluster, kind: 'cluster', name: c.name, status: 'up' });
        for (const h of await get<Host[]>(`/vcenter/host?clusters=${encodeURIComponent(c.cluster)}`)) links.push({ from: c.cluster, to: h.host, relation: 'runs_on', redundant: true });
      }

      // A VM does not say which host it is on, so ask each host for its VMs.
      const placed = (await mapLimit(hosts, 4, async (h) => (await get<Vm[]>(`/vcenter/vm?hosts=${encodeURIComponent(h.host)}`)).map((vm) => ({ vm, host: h.host })))).flat();
      await mapLimit(placed, 8, async ({ vm, host }) => {
        const detail = await optional(context, `the hardware of ${vm.name}`, {} as VmDetail, () => get<VmDetail>(`/vcenter/vm/${vm.vm}`));
        // Only answers while VMware Tools is running in the guest.
        const guest = vm.power_state === 'POWERED_ON' ? await get<{ ip_address?: string; host_name?: string; full_name?: { default_message?: string } }>(`/vcenter/vm/${vm.vm}/guest/identity`).catch(() => undefined) : undefined;
        signal.throwIfAborted();
        const nics = Object.values(detail.nics ?? {});
        entities.push({
          id: vm.vm, kind: 'vm', name: vm.name, status: vm.power_state === 'POWERED_ON' ? 'up' : 'down',
          keys: [...nics.flatMap((n) => macKey(n.mac_address)), ...uuidKey(detail.identity?.bios_uuid)],
          addresses: [guest?.ip_address, guest?.host_name].filter((a): a is string => Boolean(a)),
          attributes: facts({ 'Operating system': guest?.full_name?.default_message, vCPUs: vm.cpu_count, 'Assigned memory': vm.memory_size_MiB && `${Math.round(vm.memory_size_MiB / 1024)} GiB` }),
        });
        links.push({ from: vm.vm, to: host, relation: 'runs_on' });
        for (const { backing } of nics) if (backing?.network && networkIds.has(backing.network)) links.push({ from: vm.vm, to: backing.network, relation: 'attached_to' });
      });
    } finally {
      await requestJson(`${base}/session`, { method: 'DELETE', headers, tls }).catch(() => {});
    }
    return { entities, links };
  },
};
