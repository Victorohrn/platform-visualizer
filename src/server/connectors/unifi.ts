import { HttpError, request, requestJson } from '../io.ts';
import { ipv4Cidr, macKey, normalizeMac } from '../net.ts';
import { facts, text, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';
import type { Kind } from '../../shared/model.ts';

interface Device { mac: string; name?: string; model: string; type: string; ip?: string; state: number; version?: string; uplink?: { uplink_mac?: string; uplink_remote_port?: number } }
interface Client { mac: string; name?: string; hostname?: string; ip?: string; is_wired: boolean; sw_mac?: string; sw_port?: number; ap_mac?: string; network_id?: string; essid?: string; oui?: string }
interface Network { _id: string; name: string; purpose: string; ip_subnet?: string; vlan?: number | string; enabled?: boolean }

const DEVICE_KIND: Record<string, Kind> = { ugw: 'router', udm: 'router', uxg: 'router', usw: 'switch', uap: 'access_point' };

export const unifi: ConnectorDefinition = {
  type: 'unifi',
  name: 'UniFi Network',
  category: 'Networks',
  summary: 'Gateways, switches, access points, VLANs and every connected client, down to the switch port.',
  access: 'A local UniFi account with the "View only" role. Cloud accounts with two-factor sign-in do not work here.',
  fields: [
    { key: 'url', label: 'Controller address', type: 'text', required: true, placeholder: 'https://192.168.1.1' },
    { key: 'username', label: 'User name', type: 'text', required: true },
    { key: 'password', label: 'Password', type: 'secret', required: true },
    { key: 'site', label: 'Site', type: 'text', default: 'default', help: 'The site ID from the address bar, not its display name.' },
    { key: 'clients', label: 'Include connected clients', type: 'boolean', default: true },
    { key: 'insecure', label: 'Accept a self-signed certificate', type: 'boolean', default: true, help: 'UniFi consoles use one unless you replaced it.' },
  ],
  async collect({ config, signal }) {
    const base = text(config, 'url').replace(/\/$/, '');
    const tls = { insecure: config.insecure !== false };
    const login = (path: string) => request(base + path, { method: 'POST', body: { username: text(config, 'username'), password: text(config, 'password') }, tls, signal });
    let prefix = '/proxy/network';
    const reply = await login('/api/auth/login').catch((error) => {
      if (!(error instanceof HttpError) || error.status !== 404) throw error;
      prefix = ''; // A self-hosted controller rather than a UniFi OS console.
      return login('/api/login');
    });
    const cookie = (reply.headers['set-cookie'] ?? []).map((c) => c.split(';')[0]).join('; ');
    const get = async <T>(path: string) => (await requestJson<{ data: T[] }>(`${base}${prefix}/api/s/${encodeURIComponent(text(config, 'site') || 'default')}${path}`, { headers: { cookie }, tls, signal })).data;

    const [devices, networks, clients] = [await get<Device>('/stat/device'), await get<Network>('/rest/networkconf'), config.clients === false ? [] : await get<Client>('/stat/sta')];
    const entities: FoundEntity[] = [];
    const links: FoundLink[] = [];
    const deviceId = (mac: string | undefined) => {
      const wanted = normalizeMac(mac);
      return wanted && devices.some((d) => normalizeMac(d.mac) === wanted) ? `device:${wanted}` : undefined;
    };

    for (const device of devices) {
      const id = deviceId(device.mac)!;
      entities.push({
        id, kind: DEVICE_KIND[device.type] ?? 'switch', name: device.name ?? device.model, status: device.state === 1 ? 'up' : 'down', keys: macKey(device.mac),
        // A gateway's own address is its public one, which it shares with everything behind it.
        addresses: device.ip ? [device.ip] : [], attributes: facts({ Model: device.model, Firmware: device.version, MAC: normalizeMac(device.mac) }),
      });
      const uplink = deviceId(device.uplink?.uplink_mac);
      if (uplink) links.push({ from: id, to: uplink, relation: 'depends_on', detail: device.uplink?.uplink_remote_port ? `uplink, port ${device.uplink.uplink_remote_port}` : 'uplink' });
    }
    const gateway = devices.find((d) => DEVICE_KIND[d.type] === 'router');
    for (const network of networks) {
      if (network.purpose === 'wan' || network.enabled === false) continue;
      const [address = '', prefixLength] = network.ip_subnet?.split('/') ?? [];
      const cidr = ipv4Cidr(address, Number(prefixLength));
      entities.push({ id: network._id, kind: network.purpose.includes('vpn') ? 'vpn' : 'subnet', name: network.name, cidr, status: 'up', attributes: facts({ Range: cidr, VLAN: network.vlan ? Number(network.vlan) : undefined, Purpose: network.purpose }) });
      if (gateway) links.push({ from: network._id, to: deviceId(gateway.mac)!, relation: 'routes_to', detail: 'gateway' });
    }
    for (const client of clients) {
      const id = `client:${client.mac}`;
      entities.push({ id, kind: 'device', name: client.name ?? client.hostname ?? client.ip ?? client.mac, status: 'up', keys: macKey(client.mac), addresses: client.ip ? [client.ip] : [], attributes: facts({ MAC: normalizeMac(client.mac), Vendor: client.oui, 'Wi-Fi': client.essid }) });
      if (client.network_id && networks.some((n) => n._id === client.network_id)) links.push({ from: id, to: client.network_id, relation: 'attached_to' });
      const access = deviceId(client.is_wired ? client.sw_mac : client.ap_mac);
      if (access) links.push({ from: id, to: access, relation: 'depends_on', detail: client.is_wired ? `port ${client.sw_port}` : 'Wi-Fi' });
    }
    return { entities, links };
  },
};
