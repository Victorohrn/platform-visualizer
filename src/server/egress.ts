import { lookup as dnsLookup, type LookupAllOptions, type LookupOneOptions } from 'node:dns';
import { constants as fsConstants } from 'node:fs';
import { open } from 'node:fs/promises';
import { BlockList, isIP } from 'node:net';
import { isDemoMode, isEnterpriseMode } from './crypto.ts';

const METADATA_BLOCKLIST = new BlockList();
METADATA_BLOCKLIST.addSubnet('169.254.0.0', 16, 'ipv4');
METADATA_BLOCKLIST.addAddress('100.100.100.200', 'ipv4');
METADATA_BLOCKLIST.addAddress('168.63.129.16', 'ipv4');
METADATA_BLOCKLIST.addAddress('192.0.0.192', 'ipv4');
METADATA_BLOCKLIST.addSubnet('0.0.0.0', 8, 'ipv4');
METADATA_BLOCKLIST.addSubnet('fe80::', 10, 'ipv6');
METADATA_BLOCKLIST.addAddress('fd00:ec2::254', 'ipv6');
METADATA_BLOCKLIST.addAddress('fd20:ce::254', 'ipv6');
METADATA_BLOCKLIST.addAddress('::', 'ipv6');

const LOOPBACK_BLOCKLIST = new BlockList();
LOOPBACK_BLOCKLIST.addSubnet('127.0.0.0', 8, 'ipv4');
LOOPBACK_BLOCKLIST.addAddress('::1', 'ipv6');

const BLOCKED_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
]);

const LOOPBACK_HOSTNAMES = new Set(['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback']);
const DEFAULT_MAX_LOCAL_FILE_BYTES = 20 * 1024 * 1024;

export function isLoopbackEgressAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return false;
  return env.PV_ALLOW_LOOPBACK_EGRESS?.trim().toLowerCase() === 'true';
}

export function isInsecureTlsAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return false;
  if (env.PV_DISALLOW_INSECURE_TLS?.trim().toLowerCase() === 'true') return false;
  return env.PV_ALLOW_INSECURE_TLS?.trim().toLowerCase() === 'true';
}

export function isLocalHostAccessAllowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return false;
  if (env.PV_DISALLOW_LOCAL_HOST_ACCESS?.trim().toLowerCase() === 'true') return false;
  return env.PV_ALLOW_LOCAL_HOST_ACCESS?.trim().toLowerCase() === 'true';
}

export function isExecKubeconfigDisallowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return true;
  return env.MONITORING_DISALLOW_EXEC_KUBECONFIG?.trim().toLowerCase() !== 'false';
}

export function isKubeconfigFileRefsDisallowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return true;
  return env.KUBECONFIG_DISALLOW_FILE_REFS?.trim().toLowerCase() !== 'false';
}

export function isDockerExecDisallowed(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isDemoMode(env) || isEnterpriseMode(env)) return true;
  return env.PV_DISALLOW_DOCKER_EXEC?.trim().toLowerCase() === 'true';
}

export function assertLocalHostAccessAllowed(capability: string, env: NodeJS.ProcessEnv = process.env): void {
  if (!isLocalHostAccessAllowed(env)) {
    throw new Error(
      `${capability} is disabled by default to prevent host pivot. Set PV_ALLOW_LOCAL_HOST_ACCESS=true only in trusted local environments (never available in PV_ENTERPRISE_MODE=true).`,
    );
  }
}

export async function safeReadLocalFile(
  filePath: string,
  capability: string,
  maxBytes = DEFAULT_MAX_LOCAL_FILE_BYTES,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  assertLocalHostAccessAllowed(capability, env);
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0) | (fsConstants.O_NOCTTY ?? 0);
  const handle = await open(filePath, openFlags);
  try {
    const info = await handle.stat();
    if (!info.isFile()) {
      throw new Error(`"${filePath}" is not a regular file.`);
    }
    if (info.size > maxBytes) {
      throw new Error(`"${filePath}" exceeds the ${maxBytes} byte file size limit.`);
    }
    return await handle.readFile({ encoding: 'utf8' });
  } finally {
    await handle.close();
  }
}

function normalizeIpForCheck(raw: string): { ip: string; family: 'ipv4' | 'ipv6' } | undefined {
  const cleaned = raw.trim().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  const version = isIP(cleaned);
  if (version === 4) return { ip: cleaned, family: 'ipv4' };
  if (version !== 6) return undefined;
  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(cleaned)?.[1];
  if (v4Mapped && isIP(v4Mapped) === 4) {
    return { ip: v4Mapped, family: 'ipv4' };
  }
  const v4MappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(cleaned);
  if (v4MappedHex) {
    const hi = Number.parseInt(v4MappedHex[1]!, 16);
    const lo = Number.parseInt(v4MappedHex[2]!, 16);
    const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return { ip: dotted, family: 'ipv4' };
  }
  return { ip: cleaned, family: 'ipv6' };
}

export function checkDisallowedIp(
  rawIp: string,
  options: { allowLoopback?: boolean } = {},
): string | undefined {
  const normalized = normalizeIpForCheck(rawIp);
  if (!normalized) return undefined;
  if (METADATA_BLOCKLIST.check(normalized.ip, normalized.family)) {
    return `Destination IP ${normalized.ip} is blocked (link-local or cloud metadata range).`;
  }
  if (!options.allowLoopback && LOOPBACK_BLOCKLIST.check(normalized.ip, normalized.family)) {
    return `Destination IP ${normalized.ip} is blocked (loopback egress is disabled by default; set PV_ALLOW_LOOPBACK_EGRESS=true for local development).`;
  }
  return undefined;
}

function parseAllowedHosts(env: NodeJS.ProcessEnv = process.env): string[] | undefined {
  const raw = env.PV_ALLOWED_EGRESS_HOSTS?.trim();
  if (!raw) return undefined;
  const items = raw
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

export function hostMatchesAllowlist(hostname: string, allowlist: readonly string[]): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const ipCheck = normalizeIpForCheck(normalized);
  for (const rule of allowlist) {
    if (rule.includes('/') && ipCheck) {
      const [base, prefixStr] = rule.split('/');
      const prefix = Number(prefixStr);
      const baseCheck = normalizeIpForCheck(base ?? '');
      if (baseCheck && baseCheck.family === ipCheck.family && Number.isInteger(prefix)) {
        const list = new BlockList();
        try {
          list.addSubnet(baseCheck.ip, prefix, baseCheck.family);
          if (list.check(ipCheck.ip, ipCheck.family)) return true;
        } catch {
          // Ignore malformed CIDR entries.
        }
      }
      continue;
    }
    if (rule.startsWith('*.')) {
      const suffix = rule.slice(1); // ".example.com"
      if (normalized.endsWith(suffix) && normalized.length > suffix.length) return true;
      continue;
    }
    if (normalized === rule) return true;
  }
  return false;
}

export function assertSafeHostname(
  hostname: string,
  options: { allowLoopback?: boolean; env?: NodeJS.ProcessEnv } = {},
): void {
  const env = options.env ?? process.env;
  if (isDemoMode(env)) {
    throw new Error('Outbound network egress is disabled in PV_DEMO_MODE=true.');
  }
  const allowLoopback = options.allowLoopback ?? isLoopbackEgressAllowed(env);
  const cleaned = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleaned) {
    throw new Error('Destination hostname cannot be empty.');
  }
  if (BLOCKED_METADATA_HOSTS.has(cleaned) || cleaned.endsWith('.metadata.google.internal')) {
    throw new Error(`Destination host "${cleaned}" is blocked (cloud metadata endpoint).`);
  }
  if (!allowLoopback && (LOOPBACK_HOSTNAMES.has(cleaned) || cleaned.endsWith('.localhost'))) {
    throw new Error(
      `Destination host "${cleaned}" is blocked (loopback egress is disabled by default; set PV_ALLOW_LOOPBACK_EGRESS=true for local development).`,
    );
  }
  const ipError = checkDisallowedIp(cleaned, { allowLoopback });
  if (ipError) throw new Error(ipError);

  const allowlist = parseAllowedHosts(env);
  if (allowlist && !hostMatchesAllowlist(cleaned, allowlist)) {
    throw new Error(`Destination host "${cleaned}" is not permitted by PV_ALLOWED_EGRESS_HOSTS.`);
  }
}

export function assertSafeEgressUrl(
  rawUrl: string | URL,
  options: {
    allowLoopback?: boolean;
    allowPlainHttp?: boolean;
    env?: NodeJS.ProcessEnv;
    socketPath?: string;
  } = {},
): void {
  const env = options.env ?? process.env;
  if (options.socketPath) {
    assertLocalHostAccessAllowed('Unix domain socket access', env);
    return;
  }
  const target = rawUrl instanceof URL ? rawUrl : new URL(rawUrl);
  if (target.protocol !== 'https:' && target.protocol !== 'http:') {
    throw new Error(`Unsupported outbound URL protocol "${target.protocol}". Only https:// is allowed.`);
  }
  const allowPlainHttp = options.allowPlainHttp ?? isInsecureTlsAllowed(env);
  if (target.protocol === 'http:' && !allowPlainHttp) {
    throw new Error(
      `Plaintext HTTP egress to "${target.host}" is blocked by default. Use https:// (or set PV_ALLOW_INSECURE_TLS=true in non-enterprise environments).`,
    );
  }
  assertSafeHostname(target.hostname, { allowLoopback: options.allowLoopback, env });
}

export function createSafeLookup(options: { allowLoopback?: boolean; env?: NodeJS.ProcessEnv } = {}) {
  const env = options.env ?? process.env;
  const allowLoopback = options.allowLoopback ?? isLoopbackEgressAllowed(env);
  return function safeLookup(
    hostname: string,
    lookupOptions: LookupOneOptions | LookupAllOptions | number | undefined,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | { address: string; family: number }[],
      family?: number,
    ) => void,
  ): void {
    const opts = typeof lookupOptions === 'number' ? { family: lookupOptions } : { ...(lookupOptions ?? {}) };
    if ((opts as LookupAllOptions).all) {
      dnsLookup(hostname, opts as LookupAllOptions, (err, addresses) => {
        if (err) {
          callback(err, []);
          return;
        }
        for (const entry of addresses) {
          const ipError = checkDisallowedIp(entry.address, { allowLoopback });
          if (ipError) {
            callback(new Error(ipError), []);
            return;
          }
        }
        callback(null, addresses);
      });
      return;
    }
    dnsLookup(hostname, opts as LookupOneOptions, (err, address, family) => {
      if (err) {
        callback(err, '', 0);
        return;
      }
      const ipError = checkDisallowedIp(address, { allowLoopback });
      if (ipError) {
        callback(new Error(ipError), '', 0);
        return;
      }
      callback(null, address, family);
    });
  };
}
