import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import {
  assertLocalHostAccessAllowed,
  isDockerExecDisallowed,
  isInsecureTlsAllowed,
} from '../egress.ts';
import { request, requestJson, run, sshArgs, type RequestOptions } from '../io.ts';
import { classify, hostsInEnvironment, listenAddress } from '../net.ts';
import { facts, mapLimit, optional, text, type CollectContext, type ConnectorDefinition, type FoundEntity, type FoundLink } from './contract.ts';

const HOST = 'host';
const LOCAL_SOCKET = 'unix:///var/run/docker.sock';

interface Info { ID: string; Name: string; OperatingSystem: string; ServerVersion: string; NCPU: number; MemTotal: number }
interface Inspect {
  Id: string;
  /** Digest of the image. */
  Image: string;
  Name: string;
  State: { Status: string; Health?: { Status: string } };
  Config: { Image: string; Env?: string[] | null; Labels?: Record<string, string> | null; Hostname: string };
  HostConfig: { NetworkMode: string };
  NetworkSettings: {
    Ports?: Record<string, { HostIp: string; HostPort: string }[] | null>;
    Networks?: Record<string, { NetworkID: string; IPAddress: string; Aliases?: string[] | null; DNSNames?: string[] | null }>;
  };
}
interface Network { Id: string; Name: string; Driver: string; Internal: boolean; IPAM?: { Config?: { Subnet?: string }[] | null } }

type Api = <T>(path: string, options?: RequestOptions) => Promise<T>;

function listens(container: Inspect): FoundEntity['listens'] {
  const found = new Map<string, { port: number; on?: string; address?: string }>();
  for (const [spec, bindings] of Object.entries(container.NetworkSettings.Ports ?? {})) {
    if (!spec.endsWith('/tcp')) continue;
    const port = parseInt(spec, 10);
    found.set(`own ${port}`, { port });
    for (const { HostIp, HostPort } of bindings ?? []) {
      const address = listenAddress(HostIp);
      found.set(`host ${address} ${HostPort}`, { port: Number(HostPort), on: HOST, address });
    }
  }
  return [...found.values()];
}

const labelsOf = (container: Inspect) => container.Config.Labels ?? {};
const nameOf = (container: Inspect) => container.Name.replace(/^\//, '');

/** Decodes /proc/net/tcp and tcp6. State 01 is ESTABLISHED, 0A is LISTEN. */
export function parseProcNetTcp(output: string): { peers: { address: string; port: number }[] } {
  const rows = output.split('\n').flatMap((line) => {
    const match = /^\s*\d+:\s+([0-9A-F]+):([0-9A-F]{4})\s+([0-9A-F]+):([0-9A-F]{4})\s+([0-9A-F]{2})/.exec(line);
    return match ? [{ localPort: parseInt(match[2]!, 16), remote: match[3]!, remotePort: parseInt(match[4]!, 16), state: match[5]! }] : [];
  });
  const listening = new Set(rows.filter((r) => r.state === '0A').map((r) => r.localPort));
  const ipv4 = (hex: string) => hex.match(/../g)!.reverse().map((h) => parseInt(h, 16)).join('.');
  return {
    peers: rows
      .filter((r) => r.state === '01' && !listening.has(r.localPort))
      .flatMap((r) => {
        const mapped = /^0{16}FFFF0000([0-9A-F]{8})$/.exec(r.remote)?.[1];
        const hex = r.remote.length === 8 ? r.remote : mapped;
        return hex ? [{ address: ipv4(hex), port: r.remotePort }] : [];
      }),
  };
}

async function connectionsOf(call: (path: string, options?: RequestOptions) => Promise<Buffer>, id: string) {
  const created = JSON.parse(
    (await call(`/containers/${id}/exec`, { method: 'POST', body: { AttachStdout: true, Tty: true, Cmd: ['cat', '/proc/net/tcp', '/proc/net/tcp6'] } })).toString(),
  ) as { Id: string };
  const output = await call(`/exec/${created.Id}/start`, { method: 'POST', body: { Detach: false, Tty: true } });
  return parseProcNetTcp(output.toString('utf8')).peers;
}

async function collectDocker(context: CollectContext, call: (path: string, options?: RequestOptions) => Promise<Buffer>, machineId: string | undefined) {
  const { config, warn } = context;
  const api: Api = async (path, options) => JSON.parse((await call(path, options)).toString('utf8'));
  const info = await api<Info>('/info');
  const summaries = await api<{ Id: string }[]>(`/containers/json?all=${config.stopped === false ? 0 : 1}`);
  const containers = (
    await mapLimit(summaries, 8, ({ Id }) => optional(context, `container ${Id.slice(0, 12)}`, undefined, () => api<Inspect>(`/containers/${Id}/json`)))
  ).filter((c) => c !== undefined);
  const networks = await api<Network[]>('/networks');

  const entities: FoundEntity[] = [
    {
      id: HOST, kind: 'server', name: info.Name, status: 'up',
      keys: [`docker-engine:${info.ID}`, ...(machineId ? [`machine-id:${machineId}`] : [])],
      attributes: facts({ 'Operating system': info.OperatingSystem, 'Docker version': info.ServerVersion, CPUs: info.NCPU, Memory: `${Math.round(info.MemTotal / 1024 ** 3)} GiB` }),
    },
  ];
  const links: FoundLink[] = [];

  const usedNetworks = new Set(containers.flatMap((c) => Object.values(c.NetworkSettings.Networks ?? {}).map((n) => n.NetworkID)));
  for (const network of networks) {
    if (!usedNetworks.has(network.Id) || network.Driver === 'host' || network.Driver === 'null') continue;
    entities.push({
      id: network.Id, kind: 'network', name: network.Name === 'bridge' ? 'Docker default bridge' : network.Name, status: 'up', keys: [`docker-network:${network.Id}`],
      attributes: facts({ Driver: network.Driver, Range: network.IPAM?.Config?.map((c) => c.Subnet).filter(Boolean).join(', '), Internal: network.Internal || undefined }),
    });
    links.push({ from: network.Id, to: HOST, relation: 'runs_on' });
  }
  const drawn = new Set(entities.map((e) => e.id));

  const names = (c: Inspect, network: string) => {
    const attachment = c.NetworkSettings.Networks?.[network];
    return [nameOf(c), ...(attachment?.Aliases ?? []), ...(attachment?.DNSNames ?? [])].map((n) => n.toLowerCase());
  };

  // "docker compose run" leaves containers that look like a replica but answer nobody.
  const serving = containers.filter((c) => labelsOf(c)['com.docker.compose.oneoff'] !== 'True');
  const imageEnv = new Map<string, Set<string>>();
  await mapLimit([...new Set(containers.map((c) => c.Image))], 8, async (image) => {
    // An image that has been deleted since cannot tell. Its settings then count as the container's.
    const { Config } = await api<{ Config?: { Env?: string[] | null } }>(`/images/${image}/json`).catch(() => ({ Config: undefined }));
    context.signal.throwIfAborted();
    imageEnv.set(image, new Set(Config?.Env));
  });

  for (const container of containers) {
    const labels = labelsOf(container);
    const project = labels['com.docker.compose.project'];
    const health = container.State.Health?.Status;
    const attachments = Object.entries(container.NetworkSettings.Networks ?? {});
    entities.push({
      id: container.Id, kind: 'container', name: nameOf(container), group: project,
      status: container.State.Status === 'running' && health !== 'unhealthy' ? 'up' : 'down',
      keys: [`container:${container.Id}`],
      addresses: attachments.map(([, n]) => n.IPAddress).filter(Boolean),
      addressScope: HOST,
      listens: listens(container),
      attributes: facts({ Image: container.Config.Image, State: health ? `${container.State.Status}, ${health}` : container.State.Status, 'Compose project': project, 'Compose service': labels['com.docker.compose.service'] }),
    });
    links.push({ from: container.Id, to: HOST, relation: 'runs_on' });
    for (const [name, { NetworkID }] of attachments) {
      if (drawn.has(NetworkID)) links.push({ from: container.Id, to: NetworkID, relation: 'attached_to', detail: name });
    }

    for (const entry of (labels['com.docker.compose.depends_on'] ?? '').split(',').filter(Boolean)) {
      const service = entry.split(':')[0];
      const replicas = serving.filter((c) => labelsOf(c)['com.docker.compose.project'] === project && labelsOf(c)['com.docker.compose.service'] === service);
      for (const { Id } of replicas) links.push({ from: container.Id, to: Id, relation: 'depends_on', redundant: replicas.length > 1 ? service : undefined, detail: 'compose depends_on' });
    }

    const env = (container.Config.Env ?? []).filter((e) => !imageEnv.get(container.Image)?.has(e)).map((e): [string, string] => [e.slice(0, e.indexOf('=')), e.slice(e.indexOf('=') + 1)]);
    for (const { variable, address, port, redundant } of hostsInEnvironment(env)) {
      const targets = serving.filter((other) => other !== container && attachments.some(([network]) => other.NetworkSettings.Networks?.[network] && names(other, network).includes(address)));
      if (targets.length === 0 && classify(address) === 'hostname' && !address.includes('.')) continue;
      for (const to of targets.length > 0 ? targets.map((t) => t.Id) : [{ address, port }]) {
        links.push({ from: container.Id, to, relation: 'connects_to', evidence: 'configured', redundant: redundant ?? (targets.length > 1 ? address : undefined), detail: variable });
      }
    }
  }

  if (config.connections === true) {
    if (isDockerExecDisallowed()) {
      warn('Live container connection inspection via docker exec is disabled by policy (PV_DISALLOW_DOCKER_EXEC / PV_ENTERPRISE_MODE).');
    } else {
      const running = containers.filter((c) => c.State.Status === 'running' && c.HostConfig.NetworkMode !== 'host');
      let unreadable = 0;
      await mapLimit(running, 4, async (container) => {
        try {
          for (const peer of await connectionsOf(call, container.Id)) {
            if (classify(peer.address) === 'loopback') continue;
            links.push({ from: container.Id, to: peer, relation: 'connects_to', evidence: 'observed', detail: classify(peer.address) === 'public' ? undefined : `port ${peer.port}` });
          }
        } catch {
          context.signal.throwIfAborted();
          unreadable++;
        }
      });
      if (unreadable > 0) warn(`Could not read live connections of ${unreadable} containers. Images without "cat" do not support it.`);
    }
  }
  return { entities, links };
}

async function throughSsh<T>(destination: string, signal: AbortSignal, use: (socketPath: string) => Promise<T>): Promise<T> {
  const directory = await mkdtemp(join(tmpdir(), 'platform-visualizer-'));
  const socketPath = join(directory, 'docker.sock');
  const args = sshArgs(destination);
  const tunnel = spawn('ssh', ['-nNT', '-o', 'ExitOnForwardFailure=yes', '-L', `${socketPath}:/var/run/docker.sock`, ...args], { stdio: ['ignore', 'ignore', 'pipe'], signal });
  let stderr = '';
  let ended = false;
  tunnel.stderr.setEncoding('utf8').on('data', (chunk) => (stderr += chunk));
  tunnel.on('error', (error) => {
    stderr ||= error.message;
    ended = true;
  });
  tunnel.on('exit', () => (ended = true));
  try {
    for (const deadline = Date.now() + 15_000; !existsSync(socketPath); ) {
      signal.throwIfAborted();
      if (ended || Date.now() > deadline) throw new Error(`SSH to ${destination} failed: ${stderr.trim() || 'no connection within 15 seconds'}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return await use(socketPath);
  } finally {
    tunnel.kill();
    await rm(directory, { recursive: true, force: true });
  }
}

export const docker: ConnectorDefinition = {
  type: 'docker',
  name: 'Docker',
  category: 'Servers and containers',
  summary: 'Containers, Docker networks, compose dependencies and the hosts that container settings point at.',
  access: 'Needs access to the Docker API. Only host names and ports are kept from environment variables, never values.',
  fields: [
    { key: 'endpoint', label: 'Docker endpoint', type: 'text', required: true, default: LOCAL_SOCKET, help: 'A socket (unix:///var/run/docker.sock), a server over SSH (ssh://user@host) or a TCP address (https://host:2376).' },
    { key: 'ca', label: 'CA certificate (PEM)', type: 'textarea', help: 'For https endpoints with a private CA.' },
    { key: 'cert', label: 'Client certificate (PEM)', type: 'textarea' },
    { key: 'key', label: 'Client key (PEM)', type: 'secret' },
    { key: 'stopped', label: 'Include stopped containers', type: 'boolean', default: true },
    { key: 'connections', label: 'Read live connections', type: 'boolean', default: false, help: 'Runs "cat /proc/net/tcp" inside each container to see what it is talking to.' },
  ],
  async collect(context) {
    const { config, signal } = context;
    const endpoint = text(config, 'endpoint') || LOCAL_SOCKET;
    const overSocket = (socketPath: string) => async (path: string, options?: RequestOptions) => (await request(`http://docker${path}`, { ...options, socketPath, signal })).body;

    if (endpoint.startsWith('ssh://')) {
      const machineId = await run('ssh', [...sshArgs(endpoint), 'cat /etc/machine-id'], { signal });
      return throughSsh(endpoint, signal, (socketPath) => collectDocker(context, overSocket(socketPath), machineId.trim()));
    }
    if (endpoint.startsWith('unix://') || endpoint.startsWith('/')) {
      assertLocalHostAccessAllowed('Local Docker Unix socket access');
      const machineId = await readFile('/etc/machine-id', 'utf8').catch(() => '');
      return collectDocker(context, overSocket(endpoint.replace(/^unix:\/\//, '')), machineId.trim() || undefined);
    }
    const useHttpsForTcp = Boolean(text(config, 'cert')) || !isInsecureTlsAllowed();
    const base = endpoint.replace(/^tcp:/, useHttpsForTcp ? 'https:' : 'http:').replace(/\/$/, '');
    const tls = { ca: text(config, 'ca') || undefined, cert: text(config, 'cert') || undefined, key: text(config, 'key') || undefined };
    return collectDocker(context, async (path, options) => (await request(`${base}${path}`, { ...options, tls, signal })).body, undefined);
  },
  async detect() {
    try {
      const version = await requestJson<{ Version: string }>('http://docker/version', { socketPath: '/var/run/docker.sock' });
      return { name: 'Local Docker', reason: `Docker ${version.Version} is running on this machine`, config: { endpoint: LOCAL_SOCKET, stopped: true } };
    } catch {
      return undefined;
    }
  },
};
