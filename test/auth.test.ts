import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, test } from 'node:test';
import { parseAllDocuments } from 'yaml';
import {
  assertStartupRemediationAuthPolicy,
  hasExplicitRbacConfig,
  isLoopbackHost,
  parseAuthConfig,
  remediationAuthPolicyError,
  resolveActor,
} from '../src/server/auth.ts';

describe('isLoopbackHost', () => {
  test('recognizes loopback host values', () => {
    assert.equal(isLoopbackHost('127.0.0.1'), true);
    assert.equal(isLoopbackHost('::1'), true);
    assert.equal(isLoopbackHost('localhost'), true);
    assert.equal(isLoopbackHost('0.0.0.0'), false);
    assert.equal(isLoopbackHost('::'), false);
    assert.equal(isLoopbackHost('192.168.1.10'), false);
  });
});

const STRONG_PASSWORD = 'correct-horse-battery-staple-99';
const STRONG_PROXY_SECRET = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6';

describe('parseAuthConfig', () => {
  test('defaults to loopback on loopback hosts when no auth env vars are set', () => {
    assert.deepEqual(parseAuthConfig({}, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, '::1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, 'localhost'), { mode: 'loopback' });
  });

  test('rejects loopback mode on non-loopback hosts', () => {
    assert.throws(
      () => parseAuthConfig({}, '0.0.0.0'),
      /AUTH_MODE=proxy/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback' }, '0.0.0.0'),
      /AUTH_MODE=proxy/,
    );
  });

  test('infers password or proxy mode when AUTH_MODE is unset and enforces strength/secret policies', () => {
    assert.deepEqual(
      parseAuthConfig({ PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true' }, '0.0.0.0'),
      { mode: 'password', password: STRONG_PASSWORD },
    );
    assert.deepEqual(
      parseAuthConfig({ AUTH_PROXY_HEADER: ' X-Forwarded-User ', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '0.0.0.0'),
      {
        mode: 'proxy',
        userHeader: 'x-forwarded-user',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    );
    assert.throws(() => parseAuthConfig({ PLATFORM_PASSWORD: 'short' }, '127.0.0.1'), /at least 16 characters/);
    assert.throws(
      () => parseAuthConfig({ PLATFORM_PASSWORD: STRONG_PASSWORD }, '0.0.0.0'),
      /AUTH_ALLOW_SHARED_PASSWORD=true/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_PROXY_HEADER: 'X-Forwarded-User' }, '0.0.0.0'),
      /AUTH_PROXY_SHARED_SECRET/,
    );
  });

  test('rejects combining PLATFORM_PASSWORD and AUTH_PROXY_HEADER when AUTH_MODE is unset', () => {
    assert.throws(
      () => parseAuthConfig({ PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_PROXY_HEADER: 'X-Forwarded-User' }, '0.0.0.0'),
      /cannot be set together/,
    );
  });

  test('accepts explicit AUTH_MODE values regardless of case or surrounding whitespace', () => {
    assert.deepEqual(parseAuthConfig({ AUTH_MODE: '  Loopback ' }, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(
      parseAuthConfig(
        { AUTH_MODE: 'PASSWORD', PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true' },
        '0.0.0.0',
      ),
      { mode: 'password', password: STRONG_PASSWORD },
    );
    assert.throws(() => parseAuthConfig({ AUTH_MODE: ' Proxy ' }, '0.0.0.0'), /requires AUTH_PROXY_HEADER/);
    assert.deepEqual(
      parseAuthConfig(
        {
          AUTH_MODE: 'proxy',
          AUTH_PROXY_HEADER: 'X-Auth-Request-User',
          AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
        },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    );
  });

  test('rejects unknown AUTH_MODE values with allowed modes', () => {
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'basic' }, '127.0.0.1'),
      /loopback, password, or proxy/,
    );
  });

  test('validates required and conflicting variables for explicit modes', () => {
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'password' }, '0.0.0.0'), /PLATFORM_PASSWORD/);
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'password', PLATFORM_PASSWORD: '' }, '0.0.0.0'), /PLATFORM_PASSWORD/);
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'password', PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_PROXY_HEADER: 'X-User' }, '0.0.0.0'),
      /AUTH_PROXY_HEADER/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', PLATFORM_PASSWORD: STRONG_PASSWORD }, '0.0.0.0'),
      /PLATFORM_PASSWORD/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', PLATFORM_PASSWORD: STRONG_PASSWORD }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_HEADER: 'X-User' }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
  });

  test('validates AUTH_PROXY_HEADER against HTTP header name syntax', () => {
    assert.deepEqual(
      parseAuthConfig(
        {
          AUTH_MODE: 'proxy',
          AUTH_PROXY_HEADER: 'Cf-Access-Authenticated-User-Email',
          AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
        },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'cf-access-authenticated-user-email',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    );
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'bad header', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User:foo', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_PROXY_HEADER: 'X-User\r\nInjected', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '0.0.0.0'), /valid HTTP header name/);
  });

  test('refuses per-user RBAC and separate-approver policies in shared password mode', () => {
    const rbacEnvs: NodeJS.ProcessEnv[] = [
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_ADMIN_USERS: 'alice' },
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_APPROVER_USERS: 'bob' },
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_OPERATOR_USERS: 'carol' },
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_VIEWER_USERS: 'dave' },
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      { PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_REQUIRE_SEPARATE_APPROVER: 'true' },
      { AUTH_MODE: 'password', PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', MONITORING_REQUIRE_SEPARATE_APPROVER: 'true' },
    ];
    for (const env of rbacEnvs) {
      assert.throws(
        () => parseAuthConfig(env, '0.0.0.0'),
        /Per-user monitoring RBAC and separate-approver policies require AUTH_MODE=proxy with AUTH_PROXY_HEADER/,
      );
    }
    assert.equal(hasExplicitRbacConfig({}), false);
    assert.equal(hasExplicitRbacConfig({ AUTH_PROXY_ROLE_HEADER: 'X-Roles' }), true);
    assert.equal(hasExplicitRbacConfig({ MONITORING_APPROVER_USERS: 'alice' }), true);
  });

  test('parses AUTH_PROXY_SHARED_SECRET and optional AUTH_PROXY_SHARED_SECRET_HEADER only in proxy mode', () => {
    assert.deepEqual(
      parseAuthConfig(
        { AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-Auth-Request-User', AUTH_PROXY_SHARED_SECRET: `  ${STRONG_PROXY_SECRET}  ` },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    );
    assert.deepEqual(
      parseAuthConfig(
        {
          AUTH_MODE: 'proxy',
          AUTH_PROXY_HEADER: 'X-Auth-Request-User',
          AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
          AUTH_PROXY_SHARED_SECRET_HEADER: 'X-Custom-Proxy-Secret',
        },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-custom-proxy-secret',
      },
    );
    assert.throws(
      () =>
        parseAuthConfig(
          {
            AUTH_MODE: 'proxy',
            AUTH_PROXY_HEADER: 'X-Auth-Request-User',
            AUTH_PROXY_SHARED_SECRET: 'too-short',
          },
          '0.0.0.0',
        ),
      /at least 32 characters/,
    );
    assert.throws(
      () =>
        parseAuthConfig(
          {
            AUTH_MODE: 'proxy',
            AUTH_PROXY_HEADER: 'X-Auth-Request-User',
            AUTH_PROXY_SHARED_SECRET: `${STRONG_PROXY_SECRET}$injected`,
          },
          '0.0.0.0',
        ),
      /AUTH_PROXY_SHARED_SECRET/,
    );
    assert.throws(
      () =>
        parseAuthConfig(
          {
            AUTH_MODE: 'proxy',
            AUTH_PROXY_HEADER: 'X-Auth-Request-User',
            AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
            AUTH_PROXY_SHARED_SECRET_HEADER: 'bad header',
          },
          '0.0.0.0',
        ),
      /AUTH_PROXY_SHARED_SECRET_HEADER.*valid HTTP header name/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-Auth-Request-User', AUTH_PROXY_SHARED_SECRET_HEADER: 'X-Secret' }, '0.0.0.0'),
      /AUTH_PROXY_SHARED_SECRET_HEADER requires AUTH_PROXY_SHARED_SECRET/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '127.0.0.1'),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET }, '127.0.0.1'),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
    );
    assert.throws(
      () =>
        parseAuthConfig(
          { AUTH_MODE: 'password', PLATFORM_PASSWORD: STRONG_PASSWORD, AUTH_ALLOW_SHARED_PASSWORD: 'true', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET },
          '0.0.0.0',
        ),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
    );
  });

  test('parses and strictly validates AUTH_PROXY_ROLE_MAP in proxy mode', () => {
    assert.deepEqual(
      parseAuthConfig(
        {
          AUTH_MODE: 'proxy',
          AUTH_PROXY_HEADER: 'X-Auth-Request-User',
          AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
          AUTH_PROXY_ROLE_MAP: 'PV-Admins=admin, Platform Approvers = approver, pv-ops=operator, pv-auditors=auditor, pv-viewers=viewer',
        },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: STRONG_PROXY_SECRET,
        sharedSecretHeader: 'x-auth-proxy-secret',
        roleMap: {
          'pv-admins': 'admin',
          'platform approvers': 'approver',
          'pv-ops': 'operator',
          'pv-auditors': 'auditor',
          'pv-viewers': 'viewer',
        },
      },
    );

    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET, AUTH_PROXY_ROLE_MAP: 'badentry' }, '0.0.0.0'),
      /AUTH_PROXY_ROLE_MAP.*Expected "group=role"/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET, AUTH_PROXY_ROLE_MAP: '=admin' }, '0.0.0.0'),
      /AUTH_PROXY_ROLE_MAP.*empty group name/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET, AUTH_PROXY_ROLE_MAP: 'grp=superadmin' }, '0.0.0.0'),
      /AUTH_PROXY_ROLE_MAP.*unknown role "superadmin"/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET, AUTH_PROXY_ROLE_MAP: 'grp=' }, '0.0.0.0'),
      /AUTH_PROXY_ROLE_MAP.*unknown role ""/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User', AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET, AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,,pv-ops=operator' }, '0.0.0.0'),
      /AUTH_PROXY_ROLE_MAP.*empty entry/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_ROLE_MAP: 'pv-admins=admin' }, '127.0.0.1'),
      /AUTH_PROXY_ROLE_MAP can only be used in proxy auth mode/,
    );
  });
});

describe('resolveActor', () => {
  const headersOf = (entries: Record<string, string>) => {
    const map = new Map(Object.entries(entries).map(([k, v]) => [k.toLowerCase(), v]));
    return { get: (name: string) => map.get(name.toLowerCase()) };
  };

  test('resolves loopback as verified local-operator admin', () => {
    assert.deepEqual(resolveActor({ mode: 'loopback' }, headersOf({}), {}), {
      actor: 'local-operator',
      role: 'admin',
      roles: ['admin', 'approver', 'operator', 'auditor', 'viewer'],
      authMode: 'loopback',
      verifiedIdentity: true,
    });
  });

  test('resolves password auth always as shared-password-operator ignoring Basic username', () => {
    const basicAlice = `Basic ${Buffer.from(`alice:${STRONG_PASSWORD}`).toString('base64')}`;
    assert.deepEqual(
      resolveActor({ mode: 'password', password: STRONG_PASSWORD }, headersOf({ authorization: basicAlice }), {}),
      {
        actor: 'shared-password-operator',
        role: 'admin',
        roles: ['admin'],
        authMode: 'password',
        verifiedIdentity: false,
      },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'password', password: STRONG_PASSWORD },
        headersOf({ authorization: basicAlice }),
        { MONITORING_APPROVER_USERS: 'bob, alice', MONITORING_ADMIN_USERS: 'root' },
      ),
      {
        actor: 'shared-password-operator',
        role: 'admin',
        roles: ['admin'],
        authMode: 'password',
        verifiedIdentity: false,
      },
    );
  });

  test('fails closed to none when proxy user header is missing', () => {
    assert.deepEqual(
      resolveActor({ mode: 'proxy', userHeader: 'x-forwarded-user' }, headersOf({}), {}),
      {
        actor: 'anonymous-proxy',
        role: 'none',
        roles: [],
        authMode: 'proxy',
        verifiedIdentity: false,
      },
    );
  });

  test('resolves proxy auth user fail-closed to none unless mapped or MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN=true', () => {
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol@example.com' }),
        {},
      ),
      {
        actor: 'carol@example.com',
        role: 'none',
        roles: [],
        authMode: 'proxy',
        verifiedIdentity: true,
        roleUnconfigured: true,
      },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol@example.com' }),
        { MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN: 'true' },
      ),
      {
        actor: 'carol@example.com',
        role: 'admin',
        roles: ['admin'],
        authMode: 'proxy',
        verifiedIdentity: true,
        roleUnconfigured: true,
      },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol', 'x-roles': 'viewer, operator, approver' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      ),
      { actor: 'carol', role: 'approver', roles: ['viewer', 'operator', 'approver'], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol', 'x-roles': 'viewer; operator; approver' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      ),
      { actor: 'carol', role: 'approver', roles: ['viewer', 'operator', 'approver'], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'guest', 'x-roles': 'unknown-role' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      ),
      { actor: 'guest', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: true },
    );
  });

  test('preserves spaces inside proxy group names and never splits on whitespace', () => {
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'dave', 'x-auth-request-groups': 'Billing Admin' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups' },
      ),
      { actor: 'dave', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: true },
    );

    const authWithMap = parseAuthConfig(
      {
        AUTH_MODE: 'proxy',
        AUTH_PROXY_HEADER: 'X-Auth-Request-User',
        AUTH_PROXY_SHARED_SECRET: STRONG_PROXY_SECRET,
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin',
      },
      '0.0.0.0',
    );
    const headerEnv = { AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups' };
    const envWithMap = { AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups', AUTH_PROXY_ROLE_MAP: 'pv-admins=admin' };

    assert.deepEqual(
      resolveActor(
        authWithMap,
        headersOf({ 'x-auth-request-user': 'dave', 'x-auth-request-groups': 'Billing Admin' }),
        headerEnv,
      ),
      { actor: 'dave', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'dave', 'x-auth-request-groups': 'super pv-admins' }),
        envWithMap,
      ),
      { actor: 'dave', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        authWithMap,
        headersOf({ 'x-auth-request-user': 'erin', 'x-auth-request-groups': 'Billing Admin, pv-admins' }),
        headerEnv,
      ),
      { actor: 'erin', role: 'admin', roles: ['admin'], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'erin', 'x-auth-request-groups': 'Billing Admin; pv-admins' }),
        envWithMap,
      ),
      { actor: 'erin', role: 'admin', roles: ['admin'], authMode: 'proxy', verifiedIdentity: true },
    );
  });

  test('maps only groups in AUTH_PROXY_ROLE_MAP and treats unmapped admin group as none (deny by default)', () => {
    const env = {
      AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
      AUTH_PROXY_ROLE_MAP: 'pv-admins=admin, pv-approvers=approver, pv-ops=operator, pv-auditors=auditor, pv-viewers=viewer',
    };
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'alice', 'x-auth-request-groups': 'PV-Admins, general' }),
        env,
      ),
      { actor: 'alice', role: 'admin', roles: ['admin'], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'bob', 'x-auth-request-groups': 'pv-ops, pv-approvers' }),
        env,
      ),
      { actor: 'bob', role: 'approver', roles: ['operator', 'approver'], authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'mallory', 'x-auth-request-groups': 'admin, approver, operator' }),
        env,
      ),
      { actor: 'mallory', role: 'none', roles: [], authMode: 'proxy', verifiedIdentity: true },
    );
  });
});

describe('remediationAuthPolicyError & assertStartupRemediationAuthPolicy', () => {
  test('allows loopback and non-enterprise password modes regardless of RBAC env', () => {
    assert.equal(remediationAuthPolicyError({ mode: 'loopback' }, {}), undefined);
    assert.equal(remediationAuthPolicyError({ mode: 'password', password: STRONG_PASSWORD }, {}), undefined);
    assert.doesNotThrow(() => assertStartupRemediationAuthPolicy({ mode: 'loopback' }, true, {}));
    assert.doesNotThrow(() => assertStartupRemediationAuthPolicy({ mode: 'password', password: STRONG_PASSWORD }, true, {}));
  });

  test('blocks proxy mode without explicit RBAC when remediation is enabled', () => {
    assert.match(
      remediationAuthPolicyError({ mode: 'proxy', userHeader: 'x-user' }, {}) ?? '',
      /explicit RBAC/,
    );
    assert.match(
      remediationAuthPolicyError(
        { mode: 'proxy', userHeader: 'x-user' },
        { MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN: 'true' },
      ) ?? '',
      /explicit RBAC/,
    );

    assert.throws(
      () => assertStartupRemediationAuthPolicy({ mode: 'proxy', userHeader: 'x-user' }, true, {}),
      /explicit RBAC/,
    );
    assert.throws(
      () =>
        assertStartupRemediationAuthPolicy(
          { mode: 'proxy', userHeader: 'x-user' },
          true,
          { MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN: 'true' },
        ),
      /explicit RBAC/,
    );

    // Persisted remediationEnabled=false is allowed even without RBAC
    assert.doesNotThrow(() =>
      assertStartupRemediationAuthPolicy({ mode: 'proxy', userHeader: 'x-user' }, false, {}),
    );

    // Explicit RBAC with AUTH_PROXY_HEADER passes
    assert.equal(
      remediationAuthPolicyError({ mode: 'proxy', userHeader: 'x-user' }, { AUTH_PROXY_ROLE_HEADER: 'X-Roles' }),
      undefined,
    );
    assert.doesNotThrow(() =>
      assertStartupRemediationAuthPolicy(
        { mode: 'proxy', userHeader: 'x-user' },
        true,
        { MONITORING_ADMIN_USERS: 'alice' },
      ),
    );
  });
});

describe('deploy/k8s trust boundary manifests', () => {
  const k8sDir = resolve(import.meta.dirname, '../deploy/k8s');
  const k8sBaseDir = resolve(k8sDir, 'base');
  const dockerDir = resolve(import.meta.dirname, '../deploy/docker');
  const readBaseManifest = (name: string) => readFileSync(resolve(k8sBaseDir, name), 'utf8');
  const readManifest = (name: string) => readFileSync(resolve(k8sDir, name), 'utf8');

  test('auth-proxy.yaml and compose.auth-proxy.yaml pin oauth2-proxy:v7.15.6 by @sha256 digest instead of floating :v7', () => {
    const authProxy = readBaseManifest('auth-proxy.yaml');
    const composeAuthProxy = readFileSync(resolve(dockerDir, 'compose.auth-proxy.yaml'), 'utf8');

    for (const manifest of [authProxy, composeAuthProxy]) {
      assert.match(manifest, /image:\s+quay\.io\/oauth2-proxy\/oauth2-proxy:v7\.15\.6@sha256:[0-9a-f]{64}\s*$/m);
      assert.doesNotMatch(manifest, /quay\.io\/oauth2-proxy\/oauth2-proxy:v7(?![.\d])/);
    }
  });

  test('auth-proxy.yaml runs oauth2-proxy with --set-xauthrequest=true, 15m reauth, IdP-safe scope, cookie propagation, raw-URI push guard, and shared-secret headers', () => {
    const authProxy = readBaseManifest('auth-proxy.yaml');
    assert.match(authProxy, /--set-xauthrequest=true/);
    assert.match(authProxy, /--reverse-proxy=true/);
    assert.match(authProxy, /client_max_body_size\s+20m;/);
    assert.match(authProxy, /name:\s+OAUTH2_PROXY_COOKIE_EXPIRE\s*\n\s*value:\s+"15m"/);
    assert.match(authProxy, /name:\s+OAUTH2_PROXY_COOKIE_REFRESH\s*\n\s*value:\s+"0"/);
    assert.match(authProxy, /name:\s+OAUTH2_PROXY_SCOPE\s*\n\s*value:\s+"openid email profile"/);
    assert.doesNotMatch(authProxy, /name:\s+OAUTH2_PROXY_SCOPE\s*\n\s*value:\s+"[^"]*\bgroups\b[^"]*"/);
    assert.match(authProxy, /auth_request_set\s+\$auth_cookie\s+\$upstream_http_set_cookie;/);
    assert.match(authProxy, /add_header\s+Set-Cookie\s+\$auth_cookie;/);
    assert.match(authProxy, /proxy_set_header\s+X-Auth-Request-User\s+\$auth_user;/);
    assert.match(authProxy, /proxy_set_header\s+X-Auth-Request-Groups\s+\$auth_groups;/);
    assert.match(authProxy, /proxy_set_header\s+X-Auth-Proxy-Secret\s+"\$\{AUTH_PROXY_SHARED_SECRET\}";/);
    assert.match(authProxy, /name:\s+platform-visualizer-proxy-secret/);
    assert.match(authProxy, /proxy_pass\s+http:\/\/platform-visualizer:4680;/);

    const pushLocation = authProxy.match(/location ~ \^\/api\/push\/\[A-Za-z0-9_-\]\+\$ \{[\s\S]*?\n\s{6}\}/)?.[0];
    assert.ok(pushLocation, 'expected narrow /api/push/ regex location block');
    const rawUriCheck = /if \(\$request_uri !~ "\^\/api\/push\/\[A-Za-z0-9_-\]\+\(\\\?\.\*\)\?\$"\) \{\s*return 400;\s*\}/;
    const limitExceptCheck = /limit_except\s+PUT\s*\{\s*deny\s+all;\s*\}/;
    assert.match(pushLocation, rawUriCheck);
    assert.match(pushLocation, limitExceptCheck);
    assert.ok(
      pushLocation.search(rawUriCheck) < pushLocation.search(limitExceptCheck),
      'raw $request_uri check must run before limit_except PUT',
    );
    assert.doesNotMatch(pushLocation, /\bauth_request\b/);
    assert.match(pushLocation, /proxy_set_header\s+X-Auth-Request-User\s+"";/);
    assert.match(pushLocation, /proxy_set_header\s+X-Auth-Request-Groups\s+"";/);
    assert.match(pushLocation, /proxy_set_header\s+X-Auth-Proxy-Secret\s+"";/);
  });

  test('ingress-auth-proxy.yaml sets 20m body limit and routes to platform-visualizer-auth-proxy instead of directly to platform-visualizer', () => {
    const ingress = readManifest('ingress-auth-proxy.yaml');
    assert.match(ingress, /nginx\.ingress\.kubernetes\.io\/proxy-body-size:\s+"20m"/);
    assert.match(ingress, /service:\s*\n\s*name:\s+platform-visualizer-auth-proxy\b/);
    assert.doesNotMatch(ingress, /service:\s*\n\s*name:\s+platform-visualizer\s*$/m);
    assert.doesNotMatch(ingress, /nginx\.ingress\.kubernetes\.io\/auth-url/);
  });

  test('compose.auth-proxy.yaml enforces push skip-auth route, 15m reauth, and IdP-safe scope', () => {
    const composeAuthProxy = readFileSync(resolve(dockerDir, 'compose.auth-proxy.yaml'), 'utf8');
    assert.match(composeAuthProxy, /OAUTH2_PROXY_SKIP_AUTH_ROUTES:\s+"PUT=\^\/api\/push\/\[A-Za-z0-9_-\]\+\$"/);
    assert.match(composeAuthProxy, /OAUTH2_PROXY_COOKIE_EXPIRE:\s+"15m"/);
    assert.match(composeAuthProxy, /OAUTH2_PROXY_COOKIE_REFRESH:\s+"0"/);
    assert.match(composeAuthProxy, /OAUTH2_PROXY_SCOPE:\s+"openid email profile"/);
  });

  test('all deploy/k8s manifests and deploy/docker/compose.auth-proxy.yaml parse cleanly as YAML', () => {
    const collectYaml = (dir: string): string[] => {
      const results: string[] = [];
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = resolve(dir, entry.name);
        if (entry.isDirectory()) results.push(...collectYaml(full));
        else if (entry.name.endsWith('.yaml') || entry.name.endsWith('.yml')) results.push(full);
      }
      return results;
    };
    const files = [...collectYaml(k8sDir), resolve(dockerDir, 'compose.auth-proxy.yaml')];
    assert.ok(files.length > 1);
    for (const file of files) {
      const docs = parseAllDocuments(readFileSync(file, 'utf8'));
      assert.ok(docs.length > 0, `expected at least one YAML document in ${file}`);
      for (const doc of docs) {
        assert.deepEqual(doc.errors, [], `YAML parse errors in ${file}`);
      }
    }
  });

  test('networkpolicy.yaml enforces default-deny, admits only platform-visualizer-auth-proxy in-namespace (not ingress-nginx), and blocks metadata egress', () => {
    const netpol = readBaseManifest('networkpolicy.yaml');
    assert.match(netpol, /name:\s+default-deny-all/);
    assert.match(netpol, /name:\s+platform-visualizer-auth-proxy/);
    assert.match(netpol, /ingress:\s*(?:\n\s*#.*)*\n\s*-\s+from:/);
    assert.match(netpol, /podSelector:\s*\n\s*matchLabels:\s*\n\s*app\.kubernetes\.io\/name:\s+platform-visualizer-auth-proxy/);
    assert.match(netpol, /169\.254\.0\.0\/16/);
    assert.doesNotMatch(netpol, /ingress-nginx/);
  });

  test('kustomization.yaml sets namespace: platform-visualizer and includes restricted namespace, serviceaccount, networkpolicy, and auth-proxy', () => {
    const kustomization = readBaseManifest('kustomization.yaml');
    const namespaceManifest = readBaseManifest('namespace.yaml');
    assert.match(kustomization, /^namespace:\s+platform-visualizer\s*$/m);
    assert.match(kustomization, /-\s+namespace\.yaml/);
    assert.match(kustomization, /-\s+serviceaccount\.yaml/);
    assert.match(kustomization, /-\s+networkpolicy\.yaml/);
    assert.match(kustomization, /-\s+auth-proxy\.yaml/);
    assert.match(namespaceManifest, /pod-security\.kubernetes\.io\/enforce:\s+restricted/);
  });

  test('rbac-remediation.yaml grants get on kube-system namespace for cluster-identity verification', () => {
    const rbac = readManifest('rbac-remediation.yaml');
    assert.match(rbac, /kind:\s+ClusterRole\b[\s\S]*name:\s+platform-visualizer-cluster-identity/);
    assert.match(
      rbac,
      /resources:\s*\["namespaces"\][\s\S]*resourceNames:\s*\["kube-system"\][\s\S]*verbs:\s*\["get"\]/,
    );
    assert.match(rbac, /kind:\s+ClusterRoleBinding\b[\s\S]*name:\s+platform-visualizer-cluster-identity/);
  });

  test('deployment.yaml sets serviceAccountName, disables automountServiceAccountToken, and enables AUTH_PROXY_SHARED_SECRET and AUTH_PROXY_ROLE_MAP', () => {
    const deployment = readBaseManifest('deployment.yaml');
    assert.match(deployment, /serviceAccountName:\s+platform-visualizer/);
    assert.match(deployment, /automountServiceAccountToken:\s+false/);
    assert.match(deployment, /^\s*-\s+name:\s+AUTH_PROXY_SHARED_SECRET\s*$/m);
    assert.match(deployment, /^\s*name:\s+platform-visualizer-proxy-secret\s*$/m);
    assert.match(deployment, /^\s*-\s+name:\s+AUTH_PROXY_ROLE_MAP\s*$/m);
  });
});
