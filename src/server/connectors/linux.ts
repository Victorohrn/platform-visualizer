import { hostname } from 'node:os';
import { classify, ipv4Cidr, listenAddress, macKey, normalizeAddress, splitHostPort, uuidKey } from '../net.ts';
import { run, sshArgs } from '../io.ts';
import { facts, text, type ConnectorDefinition, type FoundEntity, type FoundLink, type Snapshot } from './contract.ts';

/** Read-only. Every section may come back empty when a tool is missing or access is denied. */
const script = (sudo: string) => `
export LC_ALL=C PATH="$PATH:/usr/sbin:/sbin:/usr/local/bin"
s() { printf '\\n@@%s\\n' "$1"; }
exec 2>/dev/null
s hostname; uname -n
s os; . /etc/os-release && echo "$PRETTY_NAME"
s kernel; uname -r
s arch; uname -m
s machine-id; cat /etc/machine-id
s model; cat /sys/class/dmi/id/product_name
s uuid; ${sudo} cat /sys/class/dmi/id/product_uuid
s virt; systemd-detect-virt
s container; if [ -e /.dockerenv ] || [ -e /run/.containerenv ] || systemd-detect-virt -qc; then echo yes; fi
s cpus; nproc
s memory; awk '/^MemTotal/ {print $2}' /proc/meminfo
s pve; test -d /etc/pve && echo yes
s docker; timeout 5 docker info -f '{{.ID}}'
s addr; ip -j addr
s route; ip -j route show default
s neigh; ip -j -4 neigh
s listen; ${sudo} ss -Htlnp
s established; ${sudo} ss -Htnp state established
s ps; ps -ww -eo pid=,cgroup=,comm=
s end
exit 0
`;

const WELL_KNOWN: Record<number, string> = {
  22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 111: 'rpcbind', 139: 'Samba', 443: 'HTTPS', 445: 'Samba',
  631: 'CUPS', 1433: 'SQL Server', 2049: 'NFS', 2375: 'Docker API', 2379: 'etcd', 3000: 'HTTP on 3000',
  3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5672: 'RabbitMQ', 5900: 'VNC', 6379: 'Redis', 6443: 'Kubernetes API',
  8006: 'Proxmox VE', 8080: 'HTTP on 8080', 8443: 'HTTPS on 8443', 9090: 'Prometheus', 9100: 'node_exporter',
  9200: 'Elasticsearch', 10250: 'kubelet', 5355: 'LLMNR', 11211: 'Memcached', 27017: 'MongoDB',
};

/** Interfaces that container engines and hypervisors create, which say nothing about the outside network. */
const VIRTUAL_INTERFACE = /^(lo|docker\d|br-[0-9a-f]{12}|veth|cni|flannel|cali|virbr|vnet|tap|fwbr|fwpr|fwln|kube-|podman)/;

const HOST = 'host';

interface IpInterface {
  ifname: string;
  address?: string;
  addr_info?: { family: string; local: string; prefixlen: number; scope: string }[];
}

export function parseLinux(output: string, options: { neighbours: boolean; internetClients: boolean }, warn: (message: string) => void): Snapshot {
  const sections = new Map<string, string>();
  for (const part of output.split('\n@@').slice(1)) {
    const newline = part.indexOf('\n');
    sections.set(part.slice(0, newline), part.slice(newline + 1).trim());
  }
  if (!sections.has('end')) throw new Error('The host closed the connection before it had answered everything');
  const read = (name: string) => sections.get(name) ?? '';
  const json = <T>(name: string): T[] => (read(name) ? (JSON.parse(read(name)) as T[]) : []);
  if (!read('addr')) warn('Networks are missing because "ip" (iproute2) is not installed on the host');

  const entities: FoundEntity[] = [];
  const links: FoundLink[] = [];
  const interfaces = json<IpInterface>('addr').filter((i) => !VIRTUAL_INTERFACE.test(i.ifname));
  const defaultRoute = json<{ gateway?: string; dev: string; metric?: number }>('route')
    .filter((r) => r.gateway)
    .sort((a, b) => (a.metric ?? 0) - (b.metric ?? 0))[0];
  const neighbours = json<{ dst: string; dev: string; lladdr?: string; state?: string[] }>('neigh').filter((n) => n.lladdr && !n.state?.includes('FAILED'));
  const gatewayMac = neighbours.find((n) => n.dst === defaultRoute?.gateway && n.dev === defaultRoute?.dev)?.lladdr;
  const virtual = read('virt');
  const isVirtual = virtual !== '' && virtual !== 'none';
  const isTailnet = (address: string) => classify(normalizeAddress(address)) === 'tailnet';
  const usable = interfaces.flatMap((i) => i.addr_info ?? []).filter((a) => !['loopback', 'meaningless'].includes(classify(normalizeAddress(a.local))));

  entities.push({
    id: HOST,
    kind: read('pve') ? 'hypervisor' : isVirtual ? 'vm' : 'server',
    name: read('hostname'),
    status: 'up',
    keys: [
      ...(read('machine-id') ? [`machine-id:${read('machine-id')}`] : []),
      // A container sees the UUID of the machine it runs on, which is not its own.
      ...(read('container') ? [] : uuidKey(read('uuid'))),
      ...(read('docker') ? [`docker-engine:${read('docker')}`] : []),
      ...(read('pve') ? usable.map((a) => `pve-node:${read('hostname')}@${a.local}`) : []),
      ...interfaces.filter((i) => i.addr_info?.length).flatMap((i) => macKey(i.address)),
      ...usable.filter((a) => isTailnet(a.local)).map((a) => `tailnet:${normalizeAddress(a.local)}`),
    ],
    addresses: usable.map((a) => a.local),
    attributes: facts({
      'Operating system': read('os'),
      Kernel: read('kernel'),
      Architecture: read('arch'),
      Model: isVirtual ? undefined : read('model'),
      Virtualization: isVirtual ? virtual : undefined,
      CPUs: Number(read('cpus')) || undefined,
      Memory: read('memory') ? `${Math.round(Number(read('memory')) / 1024 / 1024)} GiB` : undefined,
    }),
  });

  for (const { ifname, address: ownMac, addr_info } of interfaces) {
    for (const { local, prefixlen } of addr_info ?? []) {
      const cidr = ipv4Cidr(local, prefixlen);
      if (!cidr) continue;
      const id = `network:${cidr}`;
      const routed = defaultRoute?.dev === ifname && ipv4Cidr(defaultRoute.gateway!, prefixlen) === cidr;
      if (!entities.some((e) => e.id === id)) {
        entities.push({
          id, kind: 'network', name: cidr, cidr, status: 'up',
          // Its gateway tells one site's 192.168.1.0/24 from another's. Any machine seen on it can match
          // up two reports of it.
          keys: [
            ...(routed ? macKey(gatewayMac).map((mac) => `lan:${cidr}@${mac}`) : []),
            ...[ownMac, ...neighbours.filter((n) => n.dev === ifname && ipv4Cidr(n.dst, prefixlen) === cidr).map((n) => n.lladdr)].flatMap(macKey).map((mac) => `lan-member:${cidr}@${mac}`),
          ],
          attributes: { Range: cidr },
        });
      }
      links.push({ from: HOST, to: id, relation: 'attached_to', detail: ifname });
      if (routed) {
        entities.push({
          id: 'gateway', kind: 'router', placeholder: true, name: `Gateway ${defaultRoute.gateway}`, status: gatewayMac ? 'up' : 'unknown',
          keys: macKey(gatewayMac), addresses: [defaultRoute.gateway!], attributes: facts({ MAC: gatewayMac }),
        });
        links.push({ from: id, to: 'gateway', relation: 'routes_to', evidence: 'observed', detail: 'default gateway' });
        if (options.neighbours) {
          for (const { dst, dev, lladdr } of neighbours) {
            if (dev !== ifname || dst === defaultRoute.gateway || ipv4Cidr(dst, prefixlen) !== cidr) continue;
            entities.push({ id: `neighbour:${dst}`, kind: 'device', placeholder: true, name: dst,
              // A router that answers for other machines gives them its own MAC.
              keys: lladdr === gatewayMac ? [] : macKey(lladdr),
              addresses: [dst], attributes: { MAC: lladdr! } });
            links.push({ from: `neighbour:${dst}`, to: id, relation: 'attached_to', evidence: 'observed' });
          }
        }
      }
    }
  }

  // ---- programs and their connections ---------------------------------------------------------

  const programs = new Map<number, { id: string; name: string; container?: string; unit?: string }>();
  for (const line of read('ps').split('\n')) {
    const [, pid, cgroup = '', comm = ''] = /^\s*(\d+)\s+(\S+)\s+(.*)$/.exec(line) ?? [];
    if (!pid) continue;
    const container = /(?:docker|libpod|cri-containerd|crio)[-/]([0-9a-f]{64})/.exec(cgroup)?.[1] ?? /kubepods.*\/([0-9a-f]{64})/.exec(cgroup)?.[1];
    const unit = [...cgroup.matchAll(/([^/:]+)\.service/g)].map((m) => m[1]!).filter((u) => !u.startsWith('user@')).at(-1);
    // "postgresql@14-main" is a program of its own. The part after "@" of a desktop app or of a unit
    // that is started for each connection is different every time.
    const lasting = unit && (unit.startsWith('app-') || unit.includes(':') ? unit.replace(/^app-|@.*$/g, '') : unit);
    const name = lasting?.replaceAll('\\x2d', '-') || comm;
    programs.set(Number(pid), { id: container ? `container:${container}` : `program:${name}`, name: container ? comm : name, container, unit });
  }

  const known = new Map<string, FoundEntity>();
  const program = (pid: number, comm: string): FoundEntity => {
    const info = programs.get(pid) ?? { id: `program:${comm}`, name: comm };
    let entity = known.get(info.id);
    if (!entity) {
      entity = {
        id: info.id, kind: 'process', name: info.name, status: 'up', listens: [],
        keys: info.container ? [`container:${info.container}`] : [],
        attributes: facts({ 'systemd unit': info.unit && `${info.unit}.service` }),
      };
      known.set(info.id, entity);
    }
    return entity;
  };
  const owner = (line: string) => {
    const [, comm, pid] = /users:\(\("((?:[^"\\]|\\.)*)",pid=(\d+)/.exec(line) ?? [];
    return comm !== undefined && comm !== 'docker-proxy' ? program(Number(pid), comm) : undefined;
  };

  const listening = new Map<number, { address?: string; id: string }[]>();
  const listenerAt = ({ address, port }: { address: string; port: number }) => {
    const listeners = listening.get(port);
    return (listeners?.find((l) => l.address === address) ?? listeners?.find((l) => !l.address) ?? listeners?.[0])?.id;
  };
  const used = new Set<string>();
  for (const line of read('listen').split('\n')) {
    const local = splitHostPort(line.split(/\s+/)[3] ?? '');
    if (!local) continue;
    let entity = owner(line);
    if (!entity) {
      const id = `port:${local.port}`;
      entity = known.get(id) ?? { id, kind: 'process', name: WELL_KNOWN[local.port] ?? `Port ${local.port}`, status: 'up', placeholder: true, listens: [] };
      known.set(id, entity);
    }
    const address = listenAddress(local.address);
    if (!entity.listens!.some((l) => l.port === local.port && l.address === address)) entity.listens!.push({ port: local.port, on: HOST, address });
    listening.set(local.port, [...(listening.get(local.port) ?? []), { address, id: entity.id }]);
    used.add(entity.id);
  }

  const connections = new Map<string, FoundLink>();
  let unattributed = 0;
  for (const line of read('established').split('\n')) {
    // With a state filter, ss leaves the state column out.
    const columns = line.trim().split(/\s+/);
    const local = splitHostPort(columns[2] ?? '');
    const peer = splitHostPort(columns[3] ?? '');
    if (!local || !peer) continue;
    const server = listenerAt(local);
    if (server) {
      // For traffic within the host the calling side has its own line.
      if (classify(peer.address) !== 'loopback') {
        connections.set(`${peer.address}>${server}`, { from: { address: peer.address }, to: server, relation: 'connects_to', evidence: 'observed' });
      }
      continue;
    }
    const client = owner(line);
    if (!client) {
      unattributed++;
      continue;
    }
    if (classify(peer.address) !== 'public') used.add(client.id);
    else if (options.internetClients) used.add(client.id);
    connections.set(`${client.id}>${peer.address}:${peer.port}`, { from: client.id, to: peer, relation: 'connects_to', evidence: 'observed', detail: classify(peer.address) === 'public' ? undefined : `port ${peer.port}` });
  }
  if (unattributed > 0) {
    warn(`${unattributed} connections belong to programs of other users. Allow passwordless sudo for "ss" and turn on "Use sudo" to see them.`);
  }
  if (!sections.get('listen')) warn('No listening ports found. "ss" (iproute2) may be missing on the host.');

  for (const entity of known.values()) {
    if (!used.has(entity.id)) continue;
    entities.push(entity);
    links.push({ from: entity.id, to: HOST, relation: 'runs_on' });
  }
  links.push(...[...connections.values()].filter((l) => typeof l.from !== 'string' || used.has(l.from)));
  return { entities, links };
}

export const linux: ConnectorDefinition = {
  type: 'linux',
  name: 'Linux server',
  category: 'Servers and containers',
  summary: 'Networks, listening programs and live connections of one machine, local or over SSH.',
  access: 'Uses your own SSH configuration and keys. Runs one read-only script. Nothing is installed on the server.',
  fields: [
    { key: 'destination', label: 'SSH destination', type: 'text', placeholder: 'user@server.example.com', help: 'Leave empty for the machine Platform Visualizer runs on. Names from ~/.ssh/config work.' },
    { key: 'identityFile', label: 'SSH key file', type: 'text', placeholder: '~/.ssh/id_ed25519', help: 'Only needed when your SSH configuration does not pick the right key.' },
    { key: 'sudo', label: 'Use sudo', type: 'boolean', default: false, help: 'Shows which program owns each port. Needs passwordless sudo for ss.' },
    { key: 'neighbours', label: 'Include other devices on the same network', type: 'boolean', default: true },
    { key: 'internetClients', label: 'Include programs that only talk to the internet', type: 'boolean', default: false },
  ],
  async collect({ config, signal, warn }) {
    const destination = text(config, 'destination');
    const input = script(config.sudo ? 'sudo -n' : '');
    const identityFile = text(config, 'identityFile').replace(/^~(?=\/)/, process.env.HOME ?? '~');
    const output = destination
      ? await run('ssh', [...sshArgs(destination, identityFile), 'sh -s'], { input, signal }).catch((error: Error) => {
          throw /host key verification failed/i.test(error.message)
            ? new Error(`${destination} is not in known_hosts. Connect once with "ssh ${destination}" to accept its key, then sync again.`)
            : error;
        })
      : await run('sh', ['-s'], { input, signal });
    return parseLinux(output, { neighbours: config.neighbours !== false, internetClients: config.internetClients === true }, warn);
  },
  async detect() {
    if (process.platform !== 'linux') return undefined;
    return { name: hostname(), reason: 'The machine Platform Visualizer runs on', config: { destination: '', neighbours: true } };
  },
};
