import { assertLocalHostAccessAllowed } from '../egress.ts';
import { requestJson, run } from '../io.ts';
import { ipv4Cidr } from '../net.ts';
import { facts, text, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

interface Device { name: string; dnsName: string; os: string; addresses: string[]; online: boolean | undefined; routes: string[]; tags: string[]; lastSeen?: string }
interface LocalPeer { HostName: string; DNSName: string; OS: string; TailscaleIPs: string[] | null; Online: boolean; PrimaryRoutes?: string[]; Tags?: string[]; LastSeen?: string }

export function tailnetSnapshot(tailnet: string, devices: Device[]): Snapshot {
  const entities: FoundEntity[] = [{ id: 'tailnet', kind: 'vpn', name: tailnet, status: 'up', keys: [`tailnet:${tailnet}`], attributes: { Type: 'Tailscale tailnet', Devices: devices.length } }];
  const links: FoundLink[] = [];
  for (const device of devices) {
    if (device.addresses.length === 0) continue;
    const id = `device:${device.addresses[0]}`;
    entities.push({
      id, kind: 'device', name: device.name, 
      // A machine can be fine while its Tailscale client is not.
      status: device.online ? 'up' : 'unknown',
      keys: device.addresses.map((a) => `tailnet:${a}`),
      addresses: [...device.addresses, device.dnsName].filter(Boolean),
      attributes: facts({ 'Tailscale OS': device.os, 'Tailscale tags': device.tags.join(', '), 'Tailscale state': device.online === undefined ? undefined : device.online ? 'online' : 'offline', 'Last seen': device.online ? undefined : device.lastSeen }),
    });
    links.push({ from: id, to: 'tailnet', relation: 'attached_to', detail: 'tailscale' });
    for (const route of device.routes) {
      const [address = '', prefix] = route.split('/');
      const cidr = ipv4Cidr(address, Number(prefix));
      if (!cidr) continue;
      const network = `network:${cidr}`;
      if (!entities.some((e) => e.id === network)) entities.push({ id: network, kind: 'network', name: cidr, cidr, status: 'up', attributes: { Range: cidr } });
      links.push({ from: id, to: network, relation: 'attached_to', detail: 'subnet router' });
    }
  }
  return { entities, links };
}

async function localStatus(signal?: AbortSignal) {
  assertLocalHostAccessAllowed('Local Tailscale CLI inspection');
  const status = JSON.parse(await run('tailscale', ['status', '--json'], { signal, timeoutMs: 10_000 })) as {
    BackendState: string; Self: LocalPeer; Peer?: Record<string, LocalPeer>; CurrentTailnet?: { Name: string };
  };
  if (status.BackendState !== 'Running') throw new Error(`Tailscale on this machine is not connected (state: ${status.BackendState})`);
  return status;
}

export const tailscale: ConnectorDefinition = {
  type: 'tailscale',
  name: 'Tailscale',
  category: 'Networks',
  summary: 'Devices in your tailnet and the subnets they route to.',
  access: 'Works without credentials on a machine that is in the tailnet. Otherwise an OAuth client with the devices:core:read scope, or an API key.',
  fields: [
    { key: 'source', label: 'Read from', type: 'select', default: 'local', options: [{ value: 'local', label: 'Tailscale on this machine' }, { value: 'api', label: 'Tailscale API' }] },
    { key: 'clientId', label: 'OAuth client ID', type: 'text', help: 'For the API. Leave empty when using an API key.' },
    { key: 'secret', label: 'OAuth client secret or API key', type: 'secret' },
  ],
  async collect({ config, signal }) {
    if (text(config, 'source') !== 'api') {
      const status = await localStatus(signal);
      const devices = [status.Self, ...Object.values(status.Peer ?? {})].map((p): Device => ({
        name: p.HostName, dnsName: p.DNSName.replace(/\.$/, ''), os: p.OS, addresses: p.TailscaleIPs ?? [], online: p.Online, routes: p.PrimaryRoutes ?? [], tags: p.Tags ?? [], lastSeen: p.LastSeen,
      }));
      return tailnetSnapshot(status.CurrentTailnet?.Name ?? 'Tailnet', devices);
    }
    const base = 'https://api.tailscale.com/api/v2';
    let token = text(config, 'secret');
    if (!token) throw new Error('The Tailscale API needs an OAuth client secret or an API key');
    if (text(config, 'clientId')) {
      token = (await requestJson<{ access_token: string }>(`${base}/oauth/token`, { method: 'POST', signal, body: new URLSearchParams({ client_id: text(config, 'clientId'), client_secret: token }) })).access_token;
    }
    const { devices } = await requestJson<{ devices: { hostname: string; name: string; os: string; addresses: string[]; connectedToControl?: boolean; enabledRoutes?: string[]; tags?: string[]; lastSeen?: string }[] }>(
      `${base}/tailnet/-/devices?fields=all`, { headers: { authorization: `Bearer ${token}` }, signal },
    );
    const suffix = devices[0]?.name.split('.').slice(1).join('.') || 'Tailnet';
    return tailnetSnapshot(suffix, devices.map((d) => ({ name: d.hostname, dnsName: d.name, os: d.os, addresses: d.addresses, online: d.connectedToControl, routes: d.enabledRoutes ?? [], tags: d.tags ?? [], lastSeen: d.lastSeen })));
  },
  async detect() {
    const status = await localStatus().catch(() => undefined);
    return status && { name: status.CurrentTailnet?.Name ?? 'Tailscale', reason: 'This machine is connected to a tailnet', config: { source: 'local' } };
  },
};
