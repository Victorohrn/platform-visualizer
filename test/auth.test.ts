import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, test } from 'node:test';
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

describe('parseAuthConfig', () => {
  test('defaults to loopback on loopback hosts when no auth env vars are set', () => {
    assert.deepEqual(parseAuthConfig({}, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, '::1'), { mode: 'loopback' });
    assert.deepEqual(parseAuthConfig({}, 'localhost'), { mode: 'loopback' });
  });

  test('rejects loopback mode on non-loopback hosts', () => {
    assert.throws(
      () => parseAuthConfig({}, '0.0.0.0'),
      /PLATFORM_PASSWORD.*AUTH_MODE=proxy/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback' }, '0.0.0.0'),
      /PLATFORM_PASSWORD.*AUTH_MODE=proxy/,
    );
  });

  test('infers password or proxy mode when AUTH_MODE is unset', () => {
    assert.deepEqual(
      parseAuthConfig({ PLATFORM_PASSWORD: 'open sesame' }, '0.0.0.0'),
      { mode: 'password', password: 'open sesame' },
    );
    assert.deepEqual(
      parseAuthConfig({ AUTH_PROXY_HEADER: ' X-Forwarded-User ' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'x-forwarded-user' },
    );
  });

  test('rejects combining PLATFORM_PASSWORD and AUTH_PROXY_HEADER when AUTH_MODE is unset', () => {
    assert.throws(
      () => parseAuthConfig({ PLATFORM_PASSWORD: 'secret', AUTH_PROXY_HEADER: 'X-Forwarded-User' }, '0.0.0.0'),
      /cannot be set together/,
    );
  });

  test('accepts explicit AUTH_MODE values regardless of case or surrounding whitespace', () => {
    assert.deepEqual(parseAuthConfig({ AUTH_MODE: '  Loopback ' }, '127.0.0.1'), { mode: 'loopback' });
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'PASSWORD', PLATFORM_PASSWORD: 'secret' }, '0.0.0.0'),
      { mode: 'password', password: 'secret' },
    );
    assert.deepEqual(parseAuthConfig({ AUTH_MODE: ' Proxy ' }, '0.0.0.0'), { mode: 'proxy' });
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-Auth-Request-User' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'x-auth-request-user' },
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
      () => parseAuthConfig({ AUTH_MODE: 'password', PLATFORM_PASSWORD: 'secret', AUTH_PROXY_HEADER: 'X-User' }, '0.0.0.0'),
      /AUTH_PROXY_HEADER/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', PLATFORM_PASSWORD: 'secret' }, '0.0.0.0'),
      /PLATFORM_PASSWORD/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', PLATFORM_PASSWORD: 'secret' }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_HEADER: 'X-User' }, '127.0.0.1'),
      /AUTH_MODE=loopback/,
    );
  });

  test('validates AUTH_PROXY_HEADER against HTTP header name syntax', () => {
    assert.deepEqual(
      parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'Cf-Access-Authenticated-User-Email' }, '0.0.0.0'),
      { mode: 'proxy', userHeader: 'cf-access-authenticated-user-email' },
    );
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'bad header' }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User:foo' }, '0.0.0.0'), /valid HTTP header name/);
    assert.throws(() => parseAuthConfig({ AUTH_PROXY_HEADER: 'X-User\r\nInjected' }, '0.0.0.0'), /valid HTTP header name/);
  });

  test('refuses per-user RBAC and separate-approver policies in shared password mode', () => {
    const rbacEnvs: NodeJS.ProcessEnv[] = [
      { PLATFORM_PASSWORD: 'secret', MONITORING_ADMIN_USERS: 'alice' },
      { PLATFORM_PASSWORD: 'secret', MONITORING_APPROVER_USERS: 'bob' },
      { PLATFORM_PASSWORD: 'secret', MONITORING_OPERATOR_USERS: 'carol' },
      { PLATFORM_PASSWORD: 'secret', MONITORING_VIEWER_USERS: 'dave' },
      { PLATFORM_PASSWORD: 'secret', AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      { PLATFORM_PASSWORD: 'secret', MONITORING_REQUIRE_SEPARATE_APPROVER: 'true' },
      { AUTH_MODE: 'password', PLATFORM_PASSWORD: 'secret', MONITORING_REQUIRE_SEPARATE_APPROVER: 'true' },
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
        { AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-Auth-Request-User', AUTH_PROXY_SHARED_SECRET: '  top-secret  ' },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: 'top-secret',
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    );
    assert.deepEqual(
      parseAuthConfig(
        {
          AUTH_MODE: 'proxy',
          AUTH_PROXY_SHARED_SECRET: 'top-secret',
          AUTH_PROXY_SHARED_SECRET_HEADER: 'X-Custom-Proxy-Secret',
        },
        '0.0.0.0',
      ),
      {
        mode: 'proxy',
        sharedSecret: 'top-secret',
        sharedSecretHeader: 'x-custom-proxy-secret',
      },
    );
    assert.throws(
      () =>
        parseAuthConfig(
          {
            AUTH_MODE: 'proxy',
            AUTH_PROXY_SHARED_SECRET: 'top-secret',
            AUTH_PROXY_SHARED_SECRET_HEADER: 'bad header',
          },
          '0.0.0.0',
        ),
      /AUTH_PROXY_SHARED_SECRET_HEADER.*valid HTTP header name/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'proxy', AUTH_PROXY_SHARED_SECRET_HEADER: 'X-Secret' }, '0.0.0.0'),
      /AUTH_PROXY_SHARED_SECRET_HEADER requires AUTH_PROXY_SHARED_SECRET/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_MODE: 'loopback', AUTH_PROXY_SHARED_SECRET: 'top-secret' }, '127.0.0.1'),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
    );
    assert.throws(
      () => parseAuthConfig({ AUTH_PROXY_SHARED_SECRET: 'top-secret' }, '127.0.0.1'),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
    );
    assert.throws(
      () =>
        parseAuthConfig(
          { AUTH_MODE: 'password', PLATFORM_PASSWORD: 'secret', AUTH_PROXY_SHARED_SECRET: 'top-secret' },
          '0.0.0.0',
        ),
      /AUTH_PROXY_SHARED_SECRET can only be used in proxy auth mode/,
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
      authMode: 'loopback',
      verifiedIdentity: true,
    });
  });

  test('resolves password auth always as shared-password-operator ignoring Basic username', () => {
    const basicAlice = `Basic ${Buffer.from('alice:secret').toString('base64')}`;
    assert.deepEqual(
      resolveActor({ mode: 'password', password: 'secret' }, headersOf({ authorization: basicAlice }), {}),
      {
        actor: 'shared-password-operator',
        role: 'admin',
        authMode: 'password',
        verifiedIdentity: false,
      },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'password', password: 'secret' },
        headersOf({ authorization: basicAlice }),
        { MONITORING_APPROVER_USERS: 'bob, alice', MONITORING_ADMIN_USERS: 'root' },
      ),
      {
        actor: 'shared-password-operator',
        role: 'admin',
        authMode: 'password',
        verifiedIdentity: false,
      },
    );
  });

  test('fails closed to viewer in headerless proxy mode or missing user header', () => {
    assert.deepEqual(resolveActor({ mode: 'proxy' }, headersOf({}), {}), {
      actor: 'anonymous-proxy',
      role: 'viewer',
      authMode: 'proxy',
      verifiedIdentity: false,
    });
    assert.deepEqual(
      resolveActor({ mode: 'proxy', userHeader: 'x-forwarded-user' }, headersOf({}), {}),
      {
        actor: 'anonymous-proxy',
        role: 'viewer',
        authMode: 'proxy',
        verifiedIdentity: false,
      },
    );
  });

  test('resolves proxy auth user fail-closed to viewer unless MONITORING_ALLOW_UNCONFIGURED_PROXY_ADMIN=true, and resolves RBAC roles', () => {
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol@example.com' }),
        {},
      ),
      {
        actor: 'carol@example.com',
        role: 'viewer',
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
        authMode: 'proxy',
        verifiedIdentity: true,
        roleUnconfigured: true,
      },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'carol', 'x-roles': 'viewer, operator approver' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      ),
      { actor: 'carol', role: 'approver', authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-forwarded-user' },
        headersOf({ 'x-forwarded-user': 'guest', 'x-roles': 'unknown-role' }),
        { AUTH_PROXY_ROLE_HEADER: 'X-Roles' },
      ),
      { actor: 'guest', role: 'viewer', authMode: 'proxy', verifiedIdentity: true },
    );
  });

  test('maps only groups in AUTH_PROXY_ROLE_MAP and treats unmapped admin group as viewer', () => {
    const env = {
      AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
      AUTH_PROXY_ROLE_MAP: 'pv-admins=admin, pv-approvers=approver, pv-ops=operator, pv-viewers=viewer',
    };
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'alice', 'x-auth-request-groups': 'PV-Admins, general' }),
        env,
      ),
      { actor: 'alice', role: 'admin', authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'bob', 'x-auth-request-groups': 'pv-ops, pv-approvers' }),
        env,
      ),
      { actor: 'bob', role: 'approver', authMode: 'proxy', verifiedIdentity: true },
    );
    assert.deepEqual(
      resolveActor(
        { mode: 'proxy', userHeader: 'x-auth-request-user' },
        headersOf({ 'x-auth-request-user': 'mallory', 'x-auth-request-groups': 'admin, approver, operator' }),
        env,
      ),
      { actor: 'mallory', role: 'viewer', authMode: 'proxy', verifiedIdentity: true },
    );
  });
});

describe('remediationAuthPolicyError & assertStartupRemediationAuthPolicy', () => {
  test('allows loopback and password modes regardless of RBAC env', () => {
    assert.equal(remediationAuthPolicyError({ mode: 'loopback' }, {}), undefined);
    assert.equal(remediationAuthPolicyError({ mode: 'password', password: 'secret' }, {}), undefined);
    assert.doesNotThrow(() => assertStartupRemediationAuthPolicy({ mode: 'loopback' }, true, {}));
    assert.doesNotThrow(() => assertStartupRemediationAuthPolicy({ mode: 'password', password: 'secret' }, true, {}));
  });

  test('blocks proxy mode without AUTH_PROXY_HEADER or explicit RBAC when remediation is enabled', () => {
    assert.match(remediationAuthPolicyError({ mode: 'proxy' }, {}) ?? '', /AUTH_PROXY_HEADER/);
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
      () => assertStartupRemediationAuthPolicy({ mode: 'proxy' }, true, {}),
      /AUTH_MODE=proxy/,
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
    assert.doesNotThrow(() => assertStartupRemediationAuthPolicy({ mode: 'proxy' }, false, {}));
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
  const readManifest = (name: string) => readFileSync(resolve(k8sDir, name), 'utf8');

  test('ingress-auth-proxy.yaml forwards both user and group headers in auth-response-headers', () => {
    const ingress = readManifest('ingress-auth-proxy.yaml');
    assert.match(
      ingress,
      /nginx\.ingress\.kubernetes\.io\/auth-response-headers:\s*"[^"]*X-Auth-Request-User[^"]*X-Auth-Request-Groups[^"]*"/,
    );
  });

  test('networkpolicy.yaml restricts ingress with a from selector and is included in kustomization.yaml', () => {
    const netpol = readManifest('networkpolicy.yaml');
    assert.match(netpol, /ingress:\s*(?:\n\s*#.*)*\n\s*-\s+from:/);
    assert.match(netpol, /namespaceSelector:/);
    assert.match(netpol, /podSelector:/);

    const kustomization = readManifest('kustomization.yaml');
    assert.match(kustomization, /-\s+networkpolicy\.yaml/);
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

  test('deployment.yaml sets serviceAccountName and disables automountServiceAccountToken', () => {
    const deployment = readManifest('deployment.yaml');
    assert.match(deployment, /serviceAccountName:\s+platform-visualizer/);
    assert.match(deployment, /automountServiceAccountToken:\s+false/);
  });
});
