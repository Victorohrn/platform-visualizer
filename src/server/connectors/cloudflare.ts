import { requestJson } from '../io.ts';
import { classify, splitHostPort } from '../net.ts';
import { facts, optional, text, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';

interface Zone { id: string; name: string; status: string; account: { id: string } }
interface DnsRecord { id: string; type: string; name: string; content: string; proxied: boolean }
interface Tunnel { id: string; name: string; status: string }
interface TunnelConfig { config?: { ingress?: { hostname?: string; service: string }[] } }

const API = 'https://api.cloudflare.com/client/v4';

export const cloudflare: ConnectorDefinition = {
  type: 'cloudflare',
  name: 'Cloudflare',
  category: 'Networks',
  summary: 'DNS records, tunnels and the servers they point at.',
  access: 'An API token with Zone: DNS: Read. Add Account: Cloudflare Tunnel: Read to include tunnels.',
  fields: [{ key: 'token', label: 'API token', type: 'secret', required: true }],
  async collect(context) {
    const { config, signal } = context;
    const headers = { authorization: `Bearer ${text(config, 'token')}` };
    const all = async <T>(path: string): Promise<T[]> => {
      const items: T[] = [];
      for (let page = 1, pages = 1; page <= pages; page++) {
        const reply = await requestJson<{ result: T[]; result_info?: { total_pages?: number } }>(`${API}${path}${path.includes('?') ? '&' : '?'}page=${page}&per_page=50`, { headers, signal });
        items.push(...reply.result);
        pages = reply.result_info?.total_pages ?? 1;
      }
      return items;
    };
    const entities: FoundEntity[] = [];
    const links: FoundLink[] = [];
    const zones = await all<Zone>('/zones');
    const tunnels = new Set<string>();
    /** One name can have several records and a tunnel, and they all describe the same entry point. */
    const entryPoint = (name: string, details: Partial<FoundEntity>) => {
      const id = `dns:${name}`;
      const known = entities.find((e) => e.id === id);
      if (known) Object.assign(known, details);
      else entities.push({ id, kind: 'dns_record', name, addresses: name.startsWith('*') ? [] : [name], ...details });
      return id;
    };

    for (const account of new Set(zones.map((z) => z.account.id))) {
      for (const tunnel of await optional(context, 'tunnels', [], () => all<Tunnel>(`/accounts/${account}/cfd_tunnel?is_deleted=false`))) {
        const id = `tunnel:${tunnel.id}`;
        tunnels.add(tunnel.id);
        const rules = await optional(context, `the routes of tunnel ${tunnel.name}`, undefined, () => requestJson<{ result: TunnelConfig | null }>(`${API}/accounts/${account}/cfd_tunnel/${tunnel.id}/configurations`, { headers, signal }));
        const ingress = rules?.result?.config?.ingress?.filter((r) => r.hostname) ?? [];
        entities.push({ id, kind: 'tunnel', name: tunnel.name, status: tunnel.status === 'healthy' ? 'up' : tunnel.status === 'down' ? 'down' : 'unknown', keys: [`cloudflare-tunnel:${tunnel.id}`], attributes: facts({ State: tunnel.status, Routes: ingress.map((r) => `${r.hostname} → ${r.service}`).join(', ') }) });
        for (const { hostname, service } of ingress) {
          // A tunnel carries many names, and one of them failing leaves the others alone.
          const from = entryPoint(hostname!, {});
          links.push({ from, to: id, relation: 'routes_to', redundant: true, detail: 'tunnel' });
          const url = URL.canParse(service) ? new URL(service) : undefined;
          if (!url?.hostname) continue;
          const target = splitHostPort(`${url.hostname}:${url.port || (url.protocol === 'https:' ? 443 : 80)}`)!;
          // "localhost" is wherever cloudflared runs, which the API does not tell.
          if (classify(target.address) !== 'loopback') links.push({ from, to: target, relation: 'routes_to', detail: service });
        }
      }
    }
    for (const zone of zones) {
      for (const record of await optional(context, `the DNS records of ${zone.name}`, [], () => all<DnsRecord>(`/zones/${zone.id}/dns_records`))) {
        if (!['A', 'AAAA', 'CNAME'].includes(record.type)) continue;
        const id = entryPoint(record.name, { group: zone.name, status: zone.status === 'active' ? 'up' : 'unknown', attributes: facts({ Type: record.type, Proxied: record.proxied }) });
        const tunnel = /^([0-9a-f-]{36})\.cfargotunnel\.com$/.exec(record.content)?.[1];
        links.push({ from: id, to: tunnel && tunnels.has(tunnel) ? `tunnel:${tunnel}` : { address: record.content }, relation: 'routes_to', redundant: true, detail: record.type });
      }
    }
    return { entities, links };
  },
};
