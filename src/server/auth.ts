import {
  MONITORING_ROLES,
  MONITORING_ROLE_PRECEDENCE,
  hasMonitoringRole,
  type MonitoringRole,
} from '../shared/monitoring.ts';
import { assertStartupDemoPolicy, isDemoMode, isEnterpriseMode } from './crypto.ts';

export type AuthConfig =
  | { mode: 'loopback' }
  | { mode: 'demo' }
  | { mode: 'password'; password: string }
  | {
      mode: 'proxy';
      userHeader: string;
      sharedSecret?: string;
      sharedSecretHeader?: string;
      roleMap?: Readonly<Record<string, MonitoringRole>>;
    };

export interface ActorContext {
  actor: string;
  role: MonitoringRole;
  roles?: readonly MonitoringRole[];
  authMode: AuthConfig['mode'] | 'token' | 'system';
  verifiedIdentity: boolean;
  roleUnconfigured?: boolean;
  clientIp?: string;
  requestId?: string;
  userAgent?: string;
}

export interface HeaderLookup {
  get(name: string): string | undefined;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const PROXY_SECRET_SAFE = /^[A-Za-z0-9._~+-]{32,}$/;
const MIN_PASSWORD_LENGTH = 16;
const WEAK_PASSWORDS = new Set([
  'change-me',
  'changeme',
  'password',
  'password12345678',
  'admin12345678901',
  'platform-visualizer',
  'secret',
  'open sesame',
]);
const ASSIGNABLE_ROLES = new Set<string>(MONITORING_ROLES.filter((r) => r !== 'none'));
const ROLE_PRIORITY: readonly MonitoringRole[] = ['admin', 'approver', 'operator', 'auditor', 'viewer'];

export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host);
}

export function isSeparateApproverRequired(env: NodeJS.ProcessEnv = process.env): boolean {
  if (isEnterpriseMode(env)) return true;
  return env.MONITORING_REQUIRE_SEPARATE_APPROVER?.trim().toLowerCase() === 'true';
}

function parseHeaderName(value: string, envName = 'AUTH_PROXY_HEADER'): string {
  if (!HEADER_NAME.test(value)) {
    throw new Error(`${envName} "${value}" is not a valid HTTP header name.`);
  }
  return value.toLowerCase();
}

function validateProxySharedSecret(secret: string): string {
  if (!PROXY_SECRET_SAFE.test(secret)) {
    throw new Error(
      'AUTH_PROXY_SHARED_SECRET must be at least 32 characters and contain only [A-Za-z0-9._~+-] (for example: openssl rand -hex 32).',
    );
  }
  return secret;
}

function validatePasswordStrength(password: string): void {
  const normalized = password.trim().toLowerCase();
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new Error(
      `PLATFORM_PASSWORD must be at least ${MIN_PASSWORD_LENGTH} characters (for example: openssl rand -base64 24).`,
    );
  }
  if (WEAK_PASSWORDS.has(normalized) || /^(.)\1+$/.test(password)) {
    throw new Error('PLATFORM_PASSWORD is too weak or uses a placeholder value. Generate a high-entropy password.');
  }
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
    if (!ASSIGNABLE_ROLES.has(role)) {
      throw new Error(
        `AUTH_PROXY_ROLE_MAP entry "${item}" has unknown role "${role}". Allowed roles: ${[...ASSIGNABLE_ROLES].join(', ')}.`,
      );
    }
    const candidate = role as MonitoringRole;
    const existing = Object.hasOwn(map, group) ? map[group] : undefined;
    if (!existing || MONITORING_ROLE_PRECEDENCE[candidate] > MONITORING_ROLE_PRECEDENCE[existing]) {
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
    parseUserList(env.MONITORING_AUDITOR_USERS).size > 0 ||
    parseUserList(env.MONITORING_VIEWER_USERS).size > 0
  );
}

export function remediationAuthPolicyError(
  auth: AuthConfig,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  if (auth.mode === 'password' && isEnterpriseMode(env)) {
    return 'Automated remediation cannot run in shared PLATFORM_PASSWORD mode when PV_ENTERPRISE_MODE=true.';
  }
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
  assertStartupDemoPolicy(env);
  const demo = isDemoMode(env);
  const enterprise = isEnterpriseMode(env);
  const rawMode = env.AUTH_MODE?.trim().toLowerCase() || undefined;
  const password = env.PLATFORM_PASSWORD || undefined;
  const rawHeader = env.AUTH_PROXY_HEADER?.trim() || undefined;
  const rawSharedSecret = env.AUTH_PROXY_SHARED_SECRET?.trim() || undefined;
  const rawSharedSecretHeader = env.AUTH_PROXY_SHARED_SECRET_HEADER?.trim() || undefined;
  const rawRoleMap = env.AUTH_PROXY_ROLE_MAP?.trim() || undefined;

  if (demo) {
    if (password || rawHeader || rawSharedSecret || (rawMode && rawMode !== 'demo')) {
      throw new Error(
        'PV_DEMO_MODE=true runs as an unauthenticated read-only public sandbox and cannot be combined with PLATFORM_PASSWORD, AUTH_PROXY_HEADER, AUTH_PROXY_SHARED_SECRET, or another AUTH_MODE.',
      );
    }
    return { mode: 'demo' };
  }
  const allowNoProxySecret =
    !enterprise && env.AUTH_PROXY_ALLOW_INSECURE_NO_SECRET?.trim().toLowerCase() === 'true';
  const allowSharedPasswordOffLoopback =
    !enterprise && env.AUTH_ALLOW_SHARED_PASSWORD?.trim().toLowerCase() === 'true';

  if (enterprise && env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN?.trim().toLowerCase() === 'true') {
    throw new Error('MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN cannot be enabled when PV_ENTERPRISE_MODE=true.');
  }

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
      if (!rawHeader) {
        throw new Error(
          'AUTH_MODE=proxy requires AUTH_PROXY_HEADER to identify authenticated users (headerless proxy mode is disallowed).',
        );
      }
      config = { mode: 'proxy', userHeader: parseHeaderName(rawHeader) };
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

  if (enterprise && config.mode !== 'proxy') {
    throw new Error('PV_ENTERPRISE_MODE=true requires AUTH_MODE=proxy with an authenticating enterprise IdP proxy.');
  }

  if (config.mode === 'password') {
    validatePasswordStrength(config.password);
    if (!isLoopbackHost(host) && !allowSharedPasswordOffLoopback) {
      throw new Error(
        `Shared PLATFORM_PASSWORD mode on HOST=${host} has no individual user accountability. Use AUTH_MODE=proxy with an enterprise IdP, or set AUTH_ALLOW_SHARED_PASSWORD=true for non-enterprise single-user evaluation.`,
      );
    }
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
        sharedSecret: validateProxySharedSecret(rawSharedSecret),
        sharedSecretHeader: rawSharedSecretHeader
          ? parseHeaderName(rawSharedSecretHeader, 'AUTH_PROXY_SHARED_SECRET_HEADER')
          : 'x-auth-proxy-secret',
      };
    } else if (rawSharedSecretHeader) {
      parseHeaderName(rawSharedSecretHeader, 'AUTH_PROXY_SHARED_SECRET_HEADER');
      throw new Error('AUTH_PROXY_SHARED_SECRET_HEADER requires AUTH_PROXY_SHARED_SECRET to be set.');
    } else if (!allowNoProxySecret) {
      throw new Error(
        'AUTH_MODE=proxy requires AUTH_PROXY_SHARED_SECRET (>= 32 chars) to authenticate proxy-to-app requests. Set AUTH_PROXY_ALLOW_INSECURE_NO_SECRET=true only in isolated non-enterprise testing.',
      );
    }
    if (rawRoleMap) {
      config = {
        ...config,
        roleMap: parseRoleMap(rawRoleMap),
      };
    }
    if (enterprise && !hasExplicitRbacConfig(env)) {
      throw new Error(
        'PV_ENTERPRISE_MODE=true requires explicit RBAC configuration (AUTH_PROXY_ROLE_HEADER with AUTH_PROXY_ROLE_MAP, or MONITORING_*_USERS).',
      );
    }
    if (enterprise && env.AUTH_PROXY_ROLE_HEADER?.trim() && !rawRoleMap) {
      throw new Error('PV_ENTERPRISE_MODE=true requires AUTH_PROXY_ROLE_MAP when AUTH_PROXY_ROLE_HEADER is set.');
    }
  }

  if (config.mode === 'loopback' && !isLoopbackHost(host)) {
    throw new Error(
      `HOST=${host} makes Platform Visualizer reachable from other machines. Set AUTH_MODE=proxy with AUTH_PROXY_HEADER and AUTH_PROXY_SHARED_SECRET (or PLATFORM_PASSWORD with AUTH_ALLOW_SHARED_PASSWORD=true for single-user evaluation).`,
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

function resolveEnvRoles(actor: string, env: NodeJS.ProcessEnv): { configured: boolean; roles: MonitoringRole[] } {
  const lists: Record<Exclude<MonitoringRole, 'none'>, Set<string>> = {
    admin: parseUserList(env.MONITORING_ADMIN_USERS),
    approver: parseUserList(env.MONITORING_APPROVER_USERS),
    operator: parseUserList(env.MONITORING_OPERATOR_USERS),
    auditor: parseUserList(env.MONITORING_AUDITOR_USERS),
    viewer: parseUserList(env.MONITORING_VIEWER_USERS),
  };
  const configured = ROLE_PRIORITY.some((role) => role !== 'none' && lists[role].size > 0);
  if (!configured) return { configured: false, roles: [] };
  const normalized = actor.toLowerCase();
  const matched: MonitoringRole[] = [];
  for (const role of ROLE_PRIORITY) {
    if (role !== 'none' && lists[role].has(normalized)) {
      matched.push(role);
    }
  }
  return { configured: true, roles: matched };
}

function resolveProxyHeaderRoles(
  headers: HeaderLookup,
  env: NodeJS.ProcessEnv,
  configuredRoleMap?: Readonly<Record<string, MonitoringRole>>,
): { configured: boolean; roles: MonitoringRole[] } {
  const rawHeaderName = env.AUTH_PROXY_ROLE_HEADER?.trim();
  if (!rawHeaderName || !HEADER_NAME.test(rawHeaderName)) {
    return { configured: false, roles: [] };
  }
  const value = headers.get(rawHeaderName.toLowerCase()) ?? headers.get(rawHeaderName);
  if (!value) return { configured: true, roles: [] };
  const roleMap = configuredRoleMap ?? parseRoleMap(env.AUTH_PROXY_ROLE_MAP);
  const matched = new Set<MonitoringRole>();
  for (const token of value.split(/[,;]+/)) {
    const normalized = token.trim().toLowerCase();
    if (!normalized) continue;
    let candidate: MonitoringRole | undefined;
    if (roleMap !== undefined) {
      candidate = Object.hasOwn(roleMap, normalized) ? roleMap[normalized] : undefined;
    } else if (ASSIGNABLE_ROLES.has(normalized)) {
      candidate = normalized as MonitoringRole;
    }
    if (candidate) matched.add(candidate);
  }
  return { configured: true, roles: [...matched] };
}

function pickPrimaryRole(roles: readonly MonitoringRole[]): MonitoringRole {
  let best: MonitoringRole = 'none';
  for (const role of roles) {
    if (MONITORING_ROLE_PRECEDENCE[role] > MONITORING_ROLE_PRECEDENCE[best]) {
      best = role;
    }
  }
  return best;
}

export function actorHasRole(actor: ActorContext, required: MonitoringRole): boolean {
  if (required === 'none') return true;
  if (actor.roles && actor.roles.length > 0) {
    return actor.roles.some((role) => hasMonitoringRole(role, required));
  }
  return hasMonitoringRole(actor.role, required);
}

export function actorCanApproveRemediation(
  actor: ActorContext,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (actor.authMode === 'loopback') return true;
  if (isSeparateApproverRequired(env)) {
    const explicit = actor.roles ?? [actor.role];
    return explicit.includes('approver');
  }
  return actorHasRole(actor, 'approver');
}

export function resolveActor(
  auth: AuthConfig,
  headers: HeaderLookup,
  env: NodeJS.ProcessEnv = process.env,
): ActorContext {
  switch (auth.mode) {
    case 'loopback':
      return {
        actor: 'local-operator',
        role: 'admin',
        roles: ['admin', 'approver', 'operator', 'auditor', 'viewer'],
        authMode: 'loopback',
        verifiedIdentity: true,
      };
    case 'demo':
      return {
        actor: 'demo-visitor',
        role: 'auditor',
        roles: ['auditor', 'viewer'],
        authMode: 'demo',
        verifiedIdentity: false,
      };
    case 'password':
      return {
        actor: 'shared-password-operator',
        role: 'admin',
        roles: ['admin'],
        authMode: 'password',
        verifiedIdentity: false,
      };
    case 'proxy': {
      const actor = sanitizeActor(headers.get(auth.userHeader), '');
      if (!actor) {
        return { actor: 'anonymous-proxy', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: false };
      }
      const headerRole = resolveProxyHeaderRoles(headers, env, auth.roleMap);
      const envRole = resolveEnvRoles(actor, env);
      const roleEnforcementEnabled = headerRole.configured || envRole.configured;
      if (roleEnforcementEnabled) {
        const merged = [...new Set([...headerRole.roles, ...envRole.roles])];
        const primary = pickPrimaryRole(merged);
        return { actor, role: primary, roles: merged, authMode: 'proxy', verifiedIdentity: true };
      }
      const allowUnconfiguredProxyAdmin =
        !isEnterpriseMode(env) &&
        env.MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN?.trim().toLowerCase() === 'true';
      if (allowUnconfiguredProxyAdmin) {
        return {
          actor,
          role: 'admin',
          roles: ['admin'],
          authMode: 'proxy',
          verifiedIdentity: true,
          roleUnconfigured: true,
        };
      }
      return {
        actor,
        role: 'none',
        roles: [],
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
