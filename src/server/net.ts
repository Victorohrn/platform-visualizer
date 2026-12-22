import { BlockList, isIP, isIPv4 } from 'node:net';

const loopback = new BlockList();
loopback.addSubnet('127.0.0.0', 8);
loopback.addAddress('::1', 'ipv6');

const meaningless = new BlockList();
meaningless.addSubnet('0.0.0.0', 8);
meaningless.addSubnet('169.254.0.0', 16);
meaningless.addSubnet('224.0.0.0', 3);
meaningless.addAddress('::', 'ipv6');
meaningless.addSubnet('fe80::', 10, 'ipv6');
meaningless.addSubnet('ff00::', 8, 'ipv6');

const privateRanges = new BlockList();
privateRanges.addSubnet('10.0.0.0', 8);
privateRanges.addSubnet('172.16.0.0', 12);
privateRanges.addSubnet('192.168.0.0', 16);
privateRanges.addSubnet('fc00::', 7, 'ipv6');

const tailnet = new BlockList();
tailnet.addSubnet('100.64.0.0', 10);
tailnet.addSubnet('fd7a:115c:a1e0::', 48, 'ipv6');

const within = (list: BlockList, ip: string) => list.check(ip, isIPv4(ip) ? 'ipv4' : 'ipv6');

export type AddressClass = 'loopback' | 'meaningless' | 'private' | 'tailnet' | 'public' | 'hostname';

/** `private` addresses can repeat between sites. All other usable classes identify one place. */
export function classify(address: string): AddressClass {
  if (!isIP(address)) return address === 'localhost' ? 'loopback' : 'hostname';
  if (within(loopback, address)) return 'loopback';
  if (within(meaningless, address)) return 'meaningless';
  if (within(tailnet, address)) return 'tailnet';
  if (within(privateRanges, address)) return 'private';
  return 'public';
}

/** Lowercase, without brackets, zone index, trailing dot or IPv4-mapped prefix. */
export function normalizeAddress(address: string): string {
  return address
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/%.*$/, '')
    .replace(/^::ffff:(?=\d+\.)/, '')
    .replace(/\.$/, '');
}

/** "00-0D-3A-01-02-03" and "000d3a010203" both become "00:0d:3a:01:02:03". */
export function normalizeMac(mac: string | undefined): string | undefined {
  const hex = mac?.toLowerCase().replace(/[^0-9a-f]/g, '');
  return hex?.length === 12 && !/^0+$/.test(hex) ? hex.match(/../g)!.join(':') : undefined;
}

/** Addresses of router groups (VRRP, CARP, HSRP, GLBP) and the one Azure answers every ARP request with. */
const SHARED_MAC = /^(00:00:5e:00:0[12]|00:00:0c:07:ac|00:00:0c:9f:f|00:07:b4|12:34:56:78:9a:bc)/;

/** Empty for a MAC that does not identify one machine. */
export const macKey = (mac: string | undefined): string[] => {
  const normalized = normalizeMac(mac);
  return normalized && !SHARED_MAC.test(normalized) ? [`mac:${normalized}`] : [];
};

/**
 * SMBIOS UUIDs are written with the first three groups in either byte order, depending on who
 * reads them. Both spellings give the same key.
 */
export function uuidKey(uuid: string | undefined): string[] {
  const value = uuid?.trim().toLowerCase() ?? '';
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value) || /^[0-]+$|^[f-]+$/.test(value)) return [];
  const swapped = value.split('-').map((group, i) => (i < 3 ? group.match(/../g)!.reverse().join('') : group)).join('-');
  return [`uuid:${value < swapped ? value : swapped}`];
}

/** Network address of an IPv4 host address, or undefined for host routes and IPv6. */
export function ipv4Cidr(address: string, prefix: number): string | undefined {
  if (!isIPv4(address) || prefix < 1 || prefix > 30) return undefined;
  const value = address.split('.').reduce((sum, part) => sum * 256 + Number(part), 0);
  const size = 2 ** (32 - prefix);
  const base = Math.floor(value / size) * size;
  const octets = [24, 16, 8, 0].map((shift) => Math.floor(base / 2 ** shift) % 256);
  return `${octets.join('.')}/${prefix}`;
}

export function inRange(address: string, cidr: string): boolean {
  const prefix = Number(cidr.split('/')[1]);
  return ipv4Cidr(address, prefix) === cidr;
}

/** Names that containers use for the machine they run on. */
const HOST_ALIASES = new Set(['host.docker.internal', 'gateway.docker.internal', 'host.containers.internal']);
export const isHostAlias = (address: string) => HOST_ALIASES.has(address);

/** The address a program listens on, or `undefined` for all of them. */
export function listenAddress(address: string): string | undefined {
  const normalized = normalizeAddress(address);
  return ['', '*', '0.0.0.0', '::'].includes(normalized) ? undefined : normalized;
}

/** Splits "10.0.0.1:443", "[::1]:443", "*:443" and "127.0.0.53%lo:53". */
export function splitHostPort(value: string): { address: string; port: number } | undefined {
  const at = value.lastIndexOf(':');
  const port = Number(value.slice(at + 1));
  if (at < 0 || !Number.isInteger(port)) return undefined;
  return { address: normalizeAddress(value.slice(0, at)), port };
}

const DEFAULT_PORTS: Record<string, number> = {
  http: 80, https: 443, postgres: 5432, postgresql: 5432, mysql: 3306, mariadb: 3306, redis: 6379,
  rediss: 6379, mongodb: 27017, amqp: 5672, amqps: 5671, nats: 4222, ldap: 389, ldaps: 636,
  smtp: 25, smtps: 465, sqlserver: 1433, mssql: 1433, clickhouse: 8123, memcached: 11211,
};

const SETTING_NAME = /(^|_)(host|hostname|addr|address|server|servers|endpoint|url|uri|dsn|broker|brokers)$/i;
/** Settings that tell a program where it is reached itself, or who may call it. */
const OWN_ADDRESS = /^((app|site|public|external|base|root|canonical|nextauth|virtual|letsencrypt)_(url|uri|host|hostname|domain|address)|host|hostname)$|_root_url$|(^|_)(origins?|allowed_hosts|server_name)$/i;
const HOST_VALUE = /^([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::(\d{1,5}))?$/i;
const URL_START = /\b([a-z][a-z0-9]*)(?:\+[a-z0-9]+)?:\/\//gi;

/**
 * The "host:port,host:port" part of what follows "scheme://". People paste passwords with "/", "#"
 * or "@" in them unescaped, so for anything but a web address the last "@" ends the credentials.
 */
function authorityOf(scheme: string, rest: string): string {
  const address = rest.replace(/\?[\w.-]+=.*$/s, '');
  const upTo = (value: string) => value.split(/[/?#;]/, 1)[0]!;
  const at = address.lastIndexOf('@');
  if (/^(https?|wss?)$/i.test(scheme) && at >= 0) {
    const start = upTo(address);
    // "@" further on is part of a path, unless the first part is not a host either.
    if (at >= start.length) return /^[^:@]+(:\d+)?$/.test(start) ? start : '';
  }
  return upTo(address.slice(at + 1));
}

function* hostsInUrls(value: string): Generator<{ address: string; port?: number }> {
  const starts = [...value.matchAll(URL_START)];
  for (const [i, start] of starts.entries()) {
    const rest = value.slice(start.index + start[0].length, starts[i + 1]?.index).split(/[\s"'<>`]/, 1)[0]!;
    for (const host of authorityOf(start[1]!, rest).split(',')) {
      const [, address, port] = /^(\[[0-9a-f:]+\]|[a-z0-9._-]+)(?::(\d{1,5}))?$/i.exec(host) ?? [];
      if (address) yield { address, port: port ? Number(port) : DEFAULT_PORTS[start[1]!.toLowerCase()] };
    }
  }
}

export interface ConfiguredHost {
  variable: string;
  address: string;
  port?: number;
  /** Names the set when one setting lists several hosts, which are then members of one cluster. */
  redundant?: string;
}

/**
 * Finds the hosts an environment points at. Only the host and port leave this function, so
 * credentials inside connection strings never reach a snapshot.
 */
export function hostsInEnvironment(env: Iterable<[name: string, value: string]>): ConfiguredHost[] {
  const settings = new Map(env);
  return [...settings].flatMap(([variable, value]) => {
    if (OWN_ADDRESS.test(variable)) return [];
    let hosts = [...hostsInUrls(value)];
    if (!value.includes('://') && SETTING_NAME.test(variable)) {
      hosts = value.split(',').flatMap((part) => {
        const match = HOST_VALUE.exec(part.trim());
        if (!match || /^\d+$/.test(match[1]!) || /^(true|false)$/i.test(match[1]!)) return [];
        const sibling = settings.get(variable.replace(/(host|hostname|addr|address|server)$/i, (word) => (word === word.toUpperCase() ? 'PORT' : 'port')));
        const port = Number(match[2] ?? (sibling && /^\d+$/.test(sibling) ? sibling : NaN));
        return [{ address: match[1]!, port: Number.isNaN(port) ? undefined : port }];
      });
    }
    const found = hosts
      .map(({ address, port }) => ({ variable, address: normalizeAddress(address), port }))
      .filter(({ address }) => !['loopback', 'meaningless'].includes(classify(address)));
    return found.length > 1 ? found.map((host) => ({ ...host, redundant: variable })) : found;
  });
}
