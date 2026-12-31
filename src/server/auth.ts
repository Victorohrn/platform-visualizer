import { MONITORING_ROLES, hasMonitoringRole, type MonitoringRole } from '../shared/monitoring.ts';

export type AuthConfig =
  | { mode: 'loopback' }
  | { mode: 'password'; password: string }
  | {
      mode: 'proxy';
      userHeader?: string;
      sharedSecret?: string;
      sharedSecretHeader?: string;
      roleMap?: Readonly<Record<string, MonitoringRole>>;
    };

export interface ActorContext {
  actor: string;
  role: MonitoringRole;
  authMode: AuthConfig['mode'];
  verifiedIdentity: boolean;
  roleUnconfigured?: boolean;
}

export interface HeaderLookup {
  get(name: string): string | undefined;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const ROLE_SET = new Set<string>(MONITORING_ROLES);
const ROLE_PRIORITY: readonly MonitoringRole[] = ['admin', 'approver', 'operator', 'viewer'];

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host);
}

function parseHeaderName(value: string, envName = 'AUTH_PROXY_HEADER'): string {
  if (!HEADER_NAME.test(value)) {
    throw new Error(`${envName} "${value}" is not a valid HTTP header name.`);
  }
  return value.toLowerCase();
}

function parseRoleMap(raw: string | undefined): Readonly<Record<string, MonitoringRole>> | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  const map: Record<string, MonitoringRole> = {};
  for (const entry of trimmed.split(',')) {
    const item = entry.trim();
    if (!item) {
      throw new Error('AUTH_PROXY_ROLE_MAP contains an empty entry. Use comma-separated "group=role" entries.');
    }
    const eq = item.lastIndexOf('=');
    if (eq === -1) {
      throw new Error(`AUTH_PROXY_ROLE_MAP entry "${item}" is invalid. Expected "group=role".`);
    }
    const group = item.slice(0, eq).trim().toLowerCase();
    const role = item.slice(eq + 1).trim().toLowerCase();
    if (!group) {
      throw new Error(`AUTH_PROXY_ROLE_MAP entry "${item}" has an empty group name.`);
    }
    if (!ROLE_SET.has(role)) {
      throw new Error(
        `AUTH_PROXY_ROLE_MAP entry "${item}" has unknown role "${role}". Allowed roles: ${MONITORING_ROLES.join(', ')}.`,
      );
    }
    const candidate = role as MonitoringRole;
    const existing = Object.hasOwn(map, group) ? map[group] : undefined;
    if (!existing || hasMonitoringRole(candidate, existing)) {
      Object.defineProperty(map, group, {
        value: candidate,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return map;
}

function parseUserList(raw: string | undefined): Set<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(',')
      .map((entry) => entry.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function hasExplicitRbacConfig(env: NodeJS.ProcessEnv = process.env): boolean {
  const roleHeader = env.AUTH_PROXY_ROLE_HEADER?.trim();
  if (roleHeader && HEADER_NAME.test(roleHeader)) return true;
  return (
    parseUserList(env.MONITORING_ADMIN_USERS).size > 0 ||
    parseUserList(env.MONITORING_APPROVER_USERS).size > 0 ||
    parseUserList(env.MONITORING_OPERATOR_USERS).size > 0 ||
    parseUserList(env.MONITORING_VIEWER_USERS).size > 0
  );
}

export function remediationAuthPolicyError(
  auth: AuthConfig,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  if (auth.mode !== 'proxy') return undefined;
  if (!auth.userHeader || !hasExplicitRbacConfig(env)) {
    return 'Automated remediation cannot run in AUTH_MODE=proxy without AUTH_PROXY_HEADER and explicit RBAC configuration (AUTH_PROXY_ROLE_HEADER or MONITORING_*_USERS).';
  }
  return undefined;
}

export function assertStartupRemediationAuthPolicy(
  auth: AuthConfig,
  remediationEnabled: boolean,
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (!remediationEnabled) return;
  const error = remediationAuthPolicyError(auth, env);
  if (error) {
    throw new Error(error);
  }
}

export function parseAuthConfig(env: NodeJS.ProcessEnv, host: string): AuthConfig {
  const rawMode = env.AUTH_MODE?.trim().toLowerCase() || undefined;
  const password = env.PLATFORM_PASSWORD || undefined;
  const rawHeader = env.AUTH_PROXY_HEADER?.trim() || undefined;
  const rawSharedSecret = env.AUTH_PROXY_SHARED_SECRET?.trim() || undefined;
  const rawSharedSecretHeader = env.AUTH_PROXY_SHARED_SECRET_HEADER?.trim() || undefined;
  const rawRoleMap = env.AUTH_PROXY_ROLE_MAP?.trim() || undefined;

  let config: AuthConfig;
  switch (rawMode) {
    case undefined:
      if (password && rawHeader) {
        throw new Error('PLATFORM_PASSWORD and AUTH_PROXY_HEADER cannot be set together. Choose one or set AUTH_MODE.');
      }
      if (password) {
        config = { mode: 'password', password };
      } else if (rawHeader) {
        config = { mode: 'proxy', userHeader: parseHeaderName(rawHeader) };
      } else {
        config = { mode: 'loopback' };
      }
      break;
    case 'password':
      if (!password) {
        throw new Error('AUTH_MODE=password requires PLATFORM_PASSWORD to be set.');
      }
      if (rawHeader) {
        throw new Error('AUTH_PROXY_HEADER cannot be set when AUTH_MODE=password.');
      }
      config = { mode: 'password', password };
      break;
    case 'proxy':
      if (password) {
        throw new Error('PLATFORM_PASSWORD cannot be set when AUTH_MODE=proxy.');
      }
      config = rawHeader ? { mode: 'proxy', userHeader: parseHeaderName(rawHeader) } : { mode: 'proxy' };
      break;
    case 'loopback':
      if (password || rawHeader) {
        throw new Error('AUTH_MODE=loopback cannot be combined with PLATFORM_PASSWORD or AUTH_PROXY_HEADER.');
      }
      config = { mode: 'loopback' };
      break;
    default:
      throw new Error(`AUTH_MODE "${env.AUTH_MODE}" is invalid. Use loopback, password, or proxy.`);
  }

  if (config.mode !== 'proxy') {
    if (rawSharedSecret) {
      throw new Error('AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode.');
    }
    if (rawSharedSecretHeader) {
      throw new Error('AUTH_PROXY_SHARED_SECRET_HEADER can only be used in proxy auth mode.');
    }
    if (rawRoleMap) {
      throw new Error('AUTH_PROXY_ROLE_MAP can only be used in proxy auth mode.');
    }
  } else {
    if (rawSharedSecret) {
      config = {
        ...config,
        sharedSecret: rawSharedSecret,
        sharedSecretHeader: rawSharedSecretHeader
          ? parseHeaderName(rawSharedSecretHeader, 'AUTH_PROXY_SHARED_SECRET_HEADER')
          : 'x-auth-proxy-secret',
      };
    } else if (rawSharedSecretHeader) {
      parseHeaderName(rawSharedSecretHeader, 'AUTH_PROXY_SHARED_SECRET_HEADER');
      throw new Error('AUTH_PROXY_SHARED_SECRET_HEADER requires AUTH_PROXY_SHARED_SECRET to be set.');
    }
    if (rawRoleMap) {
      config = {
        ...config,
        roleMap: parseRoleMap(rawRoleMap),
      };
    }
  }

  if (config.mode === 'loopback' && !isLoopbackHost(host)) {
    throw new Error(
      `HOST=${host} makes Platform Visualizer reachable from other machines. Set PLATFORM_PASSWORD, or set AUTH_MODE=proxy (and optionally AUTH_PROXY_HEADER) when running behind an auth proxy.`,
    );
  }

  if (
    config.mode === 'password' &&
    (hasExplicitRbacConfig(env) || env.MONITORING_REQUIRE_SEPARATE_APPROVER?.trim().toLowerCase() === 'true')
  ) {
    throw new Error(
      'Per-user monitoring RBAC and separate-approver policies require AUTH_MODE=proxy with AUTH_PROXY_HEADER. Shared PLATFORM_PASSWORD mode has a single principal.',
    );
  }

  return config;
}

function sanitizeActor(raw: string | undefined, fallback: string): string {
  const cleaned = (raw ?? '').replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 100);
  return cleaned.length > 0 ? cleaned : fallback;
}

function resolveEnvRole(actor: string, env: NodeJS.ProcessEnv): { configured: boolean; role?: MonitoringRole } {
  const lists: Record<MonitoringRole, Set<string>> = {
    admin: parseUserList(env.MONITORING_ADMIN_USERS),
    approver: parseUserList(env.MONITORING_APPROVER_USERS),
    operator: parseUserList(env.MONITORING_OPERATOR_USERS),
    viewer: parseUserList(env.MONITORING_VIEWER_USERS),
  };
  const configured = ROLE_PRIORITY.some((role) => lists[role].size > 0);
  if (!configured) return { configured: false };
  const normalized = actor.toLowerCase();
  for (const role of ROLE_PRIORITY) {
    if (lists[role].has(normalized)) return { configured: true, role };
  }
  return { configured: true };
}

function resolveProxyHeaderRole(
  headers: HeaderLookup,
  env: NodeJS.ProcessEnv,
  configuredRoleMap?: Readonly<Record<string, MonitoringRole>>,
): { configured: boolean; role?: MonitoringRole } {
  const rawHeaderName = env.AUTH_PROXY_ROLE_HEADER?.trim();
  if (!rawHeaderName || !HEADER_NAME.test(rawHeaderName)) {
    return { configured: false };
  }
  const value = headers.get(rawHeaderName.toLowerCase()) ?? headers.get(rawHeaderName);
  if (!value) return { configured: true };
  const roleMap = configuredRoleMap ?? parseRoleMap(env.AUTH_PROXY_ROLE_MAP);
  let best: MonitoringRole | undefined;
  for (const token of value.split(/[,;]+/)) {
    const normalized = token.trim().toLowerCase();
    if (!normalized) continue;
    let candidate: MonitoringRole | undefined;
    if (roleMap !== undefined) {
      candidate = Object.hasOwn(roleMap, normalized) ? roleMap[normalized] : undefined;
    } else if (ROLE_SET.has(normalized)) {
      candidate = normalized as MonitoringRole;
    }
    if (candidate && (!best || hasMonitoringRole(candidate, best))) {
      best = candidate;
    }
  }
  return { configured: true, ...(best ? { role: best } : {}) };
}

function higherRole(a: MonitoringRole | undefined, b: MonitoringRole | undefined): MonitoringRole | undefined {
  if (!a) return b;
  if (!b) return a;
  return hasMonitoringRole(a, b) ? a : b;
}

export function resolveActor(
  auth: AuthConfig,
  headers: HeaderLookup,
  env: NodeJS.ProcessEnv = process.env,
): ActorContext {
  switch (auth.mode) {
    case 'loopback':
      return { actor: 'local-operator', role: 'admin', authMode: 'loopback', verifiedIdentity: true };
    case 'password':
      return { actor: 'shared-password-operator', role: 'admin', authMode: 'password', verifiedIdentity: false };
    case 'proxy': {
      if (!auth.userHeader) {
        return { actor: 'anonymous-proxy', role: 'viewer', authMode: 'proxy', verifiedIdentity: false };
      }
      const actor = sanitizeActor(headers.get(auth.userHeader), '');
      if (!actor) {
        return { actor: 'anonymous-proxy', role: 'viewer', authMode: 'proxy', verifiedIdentity: false };
      }
      const headerRole = resolveProxyHeaderRole(headers, env, auth.roleMap);
      const envRole = resolveEnvRole(actor, env);
      const roleEnforcementEnabled = headerRole.configured || envRole.configured;
      if (roleEnforcementEnabled) {
        const role: MonitoringRole = higherRole(headerRole.role, envRole.role) ?? 'viewer';
        return { actor, role, authMode: 'proxy', verifiedIdentity: true };
      }
      const allowUnconfiguredProxyAdmin =
        env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN?.trim().toLowerCase() === 'true';
      return {
        actor,
        role: allowUnconfiguredProxyAdmin ? 'admin' : 'viewer',
        authMode: 'proxy',
        verifiedIdentity: true,
        roleUnconfigured: true,
      };
    }
    default: {
      const _exhaustive: never = auth;
      throw new Error(`Unsupported auth mode: ${String(_exhaustive)}`);
    }
  }
}
