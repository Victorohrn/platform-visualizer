import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, test } from 'node:test';
import { assertSafeAiUrl, resolveAiKey } from '../src/server/ai.ts';
import { createApp } from '../src/server/app.ts';
import { parseAuthConfig } from '../src/server/auth.ts';
import { aws } from '../src/server/connectors/aws.ts';
import { azure } from '../src/server/connectors/azure.ts';
import type { ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { docker } from '../src/server/connectors/docker.ts';
import { gcp } from '../src/server/connectors/gcp.ts';
import { loadConnectors } from '../src/server/connectors/index.ts';
import { push } from '../src/server/connectors/inventory.ts';
import { kubernetes } from '../src/server/connectors/kubernetes.ts';
import { linux } from '../src/server/connectors/linux.ts';
import { unifi } from '../src/server/connectors/unifi.ts';
import {
  assertStartupCryptoPolicy,
  decryptSecret,
  encryptSecret,
  hashPushToken,
  isEncryptedSecret,
  isEnterpriseMode,
  isHashedPushToken,
  parseAes256Key,
} from '../src/server/crypto.ts';
import { assertSafeEgressUrl, checkDisallowedIp, safeReadLocalFile } from '../src/server/egress.ts';
import { globMatches } from '../src/server/glob.ts';
import { request } from '../src/server/io.ts';
import { Platform } from '../src/server/platform.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { Store } from '../src/server/store.ts';
import { BUILTIN_PLAYBOOKS, diffTopologyStates, isNamespaceAllowed } from '../src/shared/monitoring.ts';
import { wildcardMatches } from '../src/shared/wildcard.ts';
import { loadMonitoringSupportingData } from '../src/web/api.ts';

const rootTmp = mkdtempSync(join(tmpdir(), 'pv-ent-sec-'));
after(() => rmSync(rootTmp, { recursive: true, force: true }));

const KEY_1_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const KEY_2_HEX = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';
const HMAC_KEY = 'audit-hmac-secret-key-at-least-32-bytes-long-012345';
const PROXY_SECRET = 'proxy-shared-secret-at-least-32-chars-0123456789';

const dummyConnector: ConnectorDefinition = {
  type: 'dummy',
  name: 'Dummy',
  category: 'Everything else',
  summary: '',
  access: '',
  fields: [
    { key: 'url', label: 'URL', type: 'text', required: true },
    { key: 'apiToken', label: 'API Token', type: 'secret' },
  ],
  async collect() {
    return { entities: [], links: [] };
  },
};

function withEnv(overrides: Record<string, string | undefined>, fn: () => void | Promise<void>) {
  const saved = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(overrides)) {
    saved.set(k, process.env[k]);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const restore = () => {
    for (const [k, v] of saved) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  try {
    const res = fn();
    if (res && typeof (res as Promise<void>).then === 'function') {
      return (res as Promise<void>).finally(restore);
    }
    restore();
    return;
  } catch (error) {
    restore();
    throw error;
  }
}

describe('Enterprise encryption at rest, key rotation, and file hardening', () => {
  test('encrypts connector secrets and AI API key in SQLite with AAD binding, hashes push tokens, rotates keys, and hardens DB files to 0600', async () => {
    const dir = mkdtempSync(join(rootTmp, 'enc-'));
    const key1 = parseAes256Key(KEY_1_HEX, 'KEY_1');
    const key2 = parseAes256Key(KEY_2_HEX, 'KEY_2');

    // AAD mismatch rejects transplanted ciphertexts
    const ct = encryptSecret('super-secret', key1, 'connectors:id1:apiToken');
    assert.ok(isEncryptedSecret(ct));
    assert.equal(decryptSecret(ct, { primary: key1 }, 'connectors:id1:apiToken').plaintext, 'super-secret');
    assert.throws(() => decryptSecret(ct, { primary: key1 }, 'connectors:id2:apiToken'), /Failed to decrypt/);

    const store1 = new Store(dir, {
      encryptionKeys: { primary: key1 },
      auditHmacKey: Buffer.from(HMAC_KEY),
    });
    const platform1 = new Platform(
      store1,
      new Map([
        [dummyConnector.type, dummyConnector],
        [push.type, push],
      ]),
    );

    const created = platform1.create({
      type: 'dummy',
      name: 'prod-api',
      enabled: true,
      intervalMinutes: 15,
      config: { url: 'https://user:embedded-pass@api.example.com', apiToken: 'tok-plain-secret-999' },
    });
    assert.equal(created.id.length, 32, 'connector IDs must be 128-bit hex');
    assert.equal(created.config.url, 'https://[REDACTED]@api.example.com');

    const pushCreated = platform1.create({
      type: 'push',
      name: 'ci-push',
      enabled: true,
      intervalMinutes: 15,
      config: { token: 'my-super-secret-push-token-123456' },
    });
    assert.equal(platform1.verifyPushToken(pushCreated.id, 'my-super-secret-push-token-123456'), true);
    assert.equal(platform1.verifyPushToken(pushCreated.id, 'wrong-token'), false);

    platform1.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', apiKey: 'sk-ai-secret-777' });

    // Verify raw SQLite contains ZERO plaintext secrets and push token is scrypt-hashed
    const rawDb = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      const connRow = rawDb.prepare('SELECT config FROM connectors WHERE id = ?').get(created.id) as { config: string };
      assert.doesNotMatch(connRow.config, /tok-plain-secret-999/);
      const parsedConn = JSON.parse(connRow.config) as Record<string, string>;
      assert.ok(isEncryptedSecret(parsedConn.apiToken!));

      const pushRow = rawDb.prepare('SELECT config FROM connectors WHERE id = ?').get(pushCreated.id) as { config: string };
      assert.doesNotMatch(pushRow.config, /my-super-secret-push-token-123456/);
      const parsedPush = JSON.parse(pushRow.config) as Record<string, string>;
      assert.ok(isHashedPushToken(parsedPush.token!));

      const advRow = rawDb.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as { config: string };
      assert.doesNotMatch(advRow.config, /sk-ai-secret-777/);
      assert.ok(isEncryptedSecret((JSON.parse(advRow.config) as { apiKey: string }).apiKey));
    } finally {
      rawDb.close();
    }

    // Verify file permissions are 0600 on DB and 0700 on directory
    assert.equal(statSync(dir).mode & 0o777, 0o700);
    assert.equal(statSync(join(dir, 'platform-visualizer.db')).mode & 0o777, 0o600);
    await platform1.stop();
    store1.close();

    // Rotate encryption key from key1 -> key2
    const store2 = new Store(dir, {
      encryptionKeys: { primary: key2, previous: key1 },
      auditHmacKey: Buffer.from(HMAC_KEY),
    });
    store2.registerSecretKeys('dummy', new Set(['apiToken']));
    const rotation = store2.rotateEncryptionKey();
    assert.equal(rotation.connectorsUpdated, 1);
    assert.equal(rotation.advisorUpdated, true);
    store2.close();

    // Reopen with ONLY key2 (key1 removed) -> all secrets still decrypt cleanly
    const store3 = new Store(dir, {
      encryptionKeys: { primary: key2 },
      auditHmacKey: Buffer.from(HMAC_KEY),
    });
    assert.equal(store3.get(created.id)?.config.apiToken, 'tok-plain-secret-999');
    assert.equal(store3.getAdvisorConfig()?.apiKey, 'sk-ai-secret-777');
    store3.close();
  });

  test('PV_REQUIRE_MANAGED_SECRETS=true rejects inline secrets and allows env:PV_* references', async () => {
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true', PV_MANAGED_TOK: 'from-secret-manager' }, async () => {
      const dir = mkdtempSync(join(rootTmp, 'managed-'));
      const store = new Store(dir);
      const platform = new Platform(store, new Map([[dummyConnector.type, dummyConnector]]));
      assert.throws(
        () =>
          platform.create({
            type: 'dummy',
            name: 'inline-blocked',
            enabled: true,
            intervalMinutes: 15,
            config: { url: 'https://api.example.com', apiToken: 'plaintext-not-allowed' },
          }),
        /PV_REQUIRE_MANAGED_SECRETS=true/,
      );
      const ok = platform.create({
        type: 'dummy',
        name: 'env-allowed',
        enabled: true,
        intervalMinutes: 15,
        config: { url: 'https://api.example.com', apiToken: 'env:PV_MANAGED_TOK' },
      });
      assert.deepEqual(ok.secretsSet, ['apiToken']);
      await platform.stop();
      store.close();
    });
  });

  test('PV_ENTERPRISE_MODE=true enforces startup crypto and proxy RBAC policies', () => {
    assert.throws(() => assertStartupCryptoPolicy({ PV_ENTERPRISE_MODE: 'true' }), /PV_ENCRYPTION_KEY/);
    assert.throws(
      () => assertStartupCryptoPolicy({ PV_ENTERPRISE_MODE: 'true', PV_ENCRYPTION_KEY: KEY_1_HEX }),
      /AUDIT_HMAC_KEY/,
    );
    assert.doesNotThrow(() =>
      assertStartupCryptoPolicy({
        PV_ENTERPRISE_MODE: 'true',
        PV_ENCRYPTION_KEY: KEY_1_HEX,
        AUDIT_HMAC_KEY: HMAC_KEY,
      }),
    );

    assert.throws(
      () => parseAuthConfig({ PV_ENTERPRISE_MODE: 'true', AUTH_MODE: 'password', PLATFORM_PASSWORD: 'very-long-strong-password-1234' }, '0.0.0.0'),
      /requires AUTH_MODE=proxy/,
    );
    assert.throws(
      () =>
        parseAuthConfig(
          {
            PV_ENTERPRISE_MODE: 'true',
            AUTH_MODE: 'proxy',
            AUTH_PROXY_HEADER: 'X-Auth-Request-User',
            AUTH_PROXY_SHARED_SECRET: PROXY_SECRET,
            AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
          },
          '0.0.0.0',
        ),
      /requires AUTH_PROXY_ROLE_MAP/,
    );
    assert.doesNotThrow(() =>
      parseAuthConfig(
        {
          PV_ENTERPRISE_MODE: 'true',
          AUTH_MODE: 'proxy',
          AUTH_PROXY_HEADER: 'X-Auth-Request-User',
          AUTH_PROXY_SHARED_SECRET: PROXY_SECRET,
          AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
          AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-approvers=approver,pv-ops=operator,pv-viewers=viewer',
        },
        '0.0.0.0',
      ),
    );
  });
});

describe('SSRF, TLS defaults, host isolation, custom connectors, and ReDoS resistance', () => {
  test('blocks IMDS, link-local, loopback, plaintext HTTP, insecure TLS, and non-allowlisted egress', async () => {
    await withEnv(
      {
        PV_ALLOW_LOOPBACK_EGRESS: undefined,
        PV_ALLOW_INSECURE_TLS: undefined,
        PV_ALLOWED_EGRESS_HOSTS: undefined,
      },
      async () => {
        for (const badIp of ['169.254.169.254', '::ffff:169.254.169.254', '100.100.100.200', 'fd00:ec2::254', 'fe80::1', '127.0.0.1', '::1']) {
          assert.ok(checkDisallowedIp(badIp), `expected ${badIp} to be blocked`);
        }
        await assert.rejects(request('http://169.254.169.254/latest/meta-data/'), /Plaintext HTTP|blocked/);
        await assert.rejects(request('https://169.254.169.254/latest/meta-data/'), /blocked/);
        await assert.rejects(request('https://metadata.google.internal/computeMetadata/v1/'), /blocked/);
        await assert.rejects(request('https://127.0.0.1:4180/'), /loopback/i);
        await assert.rejects(request('https://example.com/', { tls: { insecure: true } }), /Insecure TLS/);

        assert.throws(
          () => assertSafeEgressUrl('https://evil.example.com/', { env: { PV_ALLOWED_EGRESS_HOSTS: '*.corp.example,10.0.0.0/8' } }),
          /PV_ALLOWED_EGRESS_HOSTS/,
        );
        assert.doesNotThrow(() =>
          assertSafeEgressUrl('https://api.corp.example/', { env: { PV_ALLOWED_EGRESS_HOSTS: '*.corp.example,10.0.0.0/8' } }),
        );
      },
    );
  });

  test('unifi defaults insecure TLS to false and local host access / ambient credentials are blocked by default', async () => {
    const insecureField = unifi.fields.find((f) => f.key === 'insecure');
    assert.equal(insecureField?.default, false);

    await withEnv({ PV_ALLOW_LOCAL_HOST_ACCESS: undefined, PV_ENTERPRISE_MODE: undefined }, async () => {
      const dummyWarn = () => {};
      const signal = new AbortController().signal;
      await assert.rejects(
        docker.collect!({ config: { endpoint: 'unix:///var/run/docker.sock' }, signal, warn: dummyWarn }),
        /PV_ALLOW_LOCAL_HOST_ACCESS=true/,
      );
      await assert.rejects(
        linux.collect!({ config: { destination: '' }, signal, warn: dummyWarn }),
        /PV_ALLOW_LOCAL_HOST_ACCESS=true/,
      );
      await assert.rejects(
        aws.collect!({ config: { regions: 'us-east-1' }, signal, warn: dummyWarn }),
        /PV_ALLOW_LOCAL_HOST_ACCESS=true/,
      );
      await assert.rejects(
        azure.collect!({ config: { tenantId: 't' }, signal, warn: dummyWarn }),
        /PV_ALLOW_LOCAL_HOST_ACCESS=true/,
      );
      await assert.rejects(
        gcp.collect!({ config: { project: 'p' }, signal, warn: dummyWarn }),
        /PV_ALLOW_LOCAL_HOST_ACCESS=true/,
      );
    });
  });

  test('custom connectors from writable DATA_DIR are disabled by default and rejected inside DATA_DIR', async () => {
    const dir = mkdtempSync(join(rootTmp, 'plugins-'));
    const pluginDir = join(dir, 'connectors');
    const outsideDir = mkdtempSync(join(rootTmp, 'plugins-ro-'));
    writeFileSync(join(outsideDir, 'custom.mjs'), 'export default { type: "x", name: "X", category: "c", summary: "", access: "", fields: [] };');
    chmodSync(outsideDir, 0o777);

    // Disabled by default
    const loadedDefault = await loadConnectors(dir, {});
    assert.equal(loadedDefault.has('x'), false);

    // Rejects CUSTOM_CONNECTORS_DIR inside DATA_DIR
    await assert.rejects(
      loadConnectors(dir, { ENABLE_CUSTOM_CONNECTORS: 'true', CUSTOM_CONNECTORS_DIR: pluginDir }),
      /must not live inside writable DATA_DIR/,
    );

    // Rejects world-writable directory
    await assert.rejects(
      loadConnectors(dir, { ENABLE_CUSTOM_CONNECTORS: 'true', CUSTOM_CONNECTORS_DIR: outsideDir }),
      /must not be group- or world-writable/,
    );
  });

  test('globMatches and wildcardMatches run in polynomial time without ReDoS backtracking', () => {
    const adversarialPattern = `${'*a'.repeat(30)}*b`;
    const input = 'a'.repeat(120);
    const start = performance.now();
    assert.equal(globMatches(adversarialPattern, input), false);
    assert.equal(wildcardMatches(adversarialPattern, input), false);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 50, `Expected linear/polynomial glob match (<50ms), took ${elapsedMs}ms`);
  });

  test('untrusted push connectors cannot hijack reserved K8s/cloud keys, force authoritative down status, or merge on email', () => {
    const resolved = resolveSources([
      {
        connectorId: 'k8s-prod',
        connectorType: 'kubernetes',
        snapshot: {
          entities: [
            {
              id: 'node-1',
              kind: 'server',
              name: 'worker-1',
              status: 'up',
              keys: ['k8s-node-uid:uid-real-1'],
            },
          ],
          links: [],
          access: {
            identities: [{ id: 'u1', kind: 'user', name: 'Alice', email: 'alice@corp.example' }],
            scopes: [{ id: 's1', kind: 'cluster', name: 'prod' }],
            grants: [{ identity: 'u1', on: ['s1'], role: 'Reader', level: 'read' }],
          },
        },
      },
      {
        connectorId: 'push-ext',
        connectorType: 'push',
        snapshot: {
          entities: [
            {
              id: 'spoof-node',
              kind: 'server',
              name: 'spoof',
              status: 'down',
              keys: ['k8s-node-uid:uid-real-1'],
            },
          ],
          links: [],
          access: {
            identities: [{ id: 'p1', kind: 'user', name: 'Spoofed Alice', email: 'alice@corp.example', guest: true }],
            scopes: [],
            grants: [],
          },
        },
      },
    ]);

    const realWorker = resolved.topology.entities.find((e) => e.name === 'worker-1');
    assert.ok(realWorker);
    assert.equal(realWorker.status, 'up', 'untrusted push connector must not merge onto k8s-node-uid or force it down');
    assert.deepEqual(realWorker.sources, ['k8s-prod']);

    const corpAlice = resolved.access.identities.find((i) => i.id === 'email:alice@corp.example');
    assert.ok(corpAlice);
    assert.equal(corpAlice.guest, false, 'untrusted push connector must not merge into email: identity');
    assert.deepEqual(corpAlice.sources, ['k8s-prod']);
  });
});

describe('Rate limiting, RBAC read boundaries, SoD, audit chain anchoring, AI governance, and headers', () => {
  test('enforces auth rate limiting, granular RBAC, security headers, CSRF guard, and admin retention/erasure APIs', async () => {
    const dir = mkdtempSync(join(rootTmp, 'http-'));
    const store = new Store(dir, { auditHmacKey: Buffer.from(HMAC_KEY) });
    const platform = new Platform(
      store,
      new Map([
        [dummyConnector.type, dummyConnector],
        [push.type, push],
      ]),
    );
    const connId = store.create({
      type: 'dummy',
      name: 'prod',
      enabled: true,
      intervalMinutes: 15,
      config: { url: 'https://internal.corp:8443', apiToken: 'secret-1' },
    });
    platform.receive(connId, {
      entities: [{ id: 'app-1', kind: 'app', name: 'Billing' }],
      links: [],
      access: {
        identities: [{ id: 'u1', kind: 'user', name: 'Jane Doe', email: 'jane.doe@corp.example' }],
        scopes: [{ id: 'app-1', kind: 'app', name: 'Billing' }],
        grants: [{ identity: 'u1', on: ['app-1'], role: 'Owner', level: 'admin' }],
      },
    });

    await withEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Roles',
        AUTH_PROXY_ROLE_MAP: 'g-admin=admin,g-auditor=auditor,g-op=operator,g-approver=approver,g-viewer=viewer',
      },
      async () => {
        const app = createApp(platform, {
          auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
          authRateLimit: { maxFailures: 3, windowMs: 60_000 },
        });
        const req = (path: string, method = 'GET', headers: Record<string, string> = {}, body?: unknown) =>
          app.request(`https://viz.corp.example${path}`, {
            method,
            headers: {
              host: 'viz.corp.example',
              'x-forwarded-proto': 'https',
              ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
              ...headers,
            },
            ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
          });

        // 1. Security headers present even on 401 and /healthz
        const healthRes = await req('/healthz');
        assert.equal(healthRes.status, 200);
        assert.match(healthRes.headers.get('content-security-policy') ?? '', /script-src 'self'/);
        assert.equal(healthRes.headers.get('x-frame-options'), 'DENY');
        assert.match(healthRes.headers.get('strict-transport-security') ?? '', /max-age=31536000/);

        // 2. Auth brute-force rate limiting triggers 429 after 3 failures even if X-Forwarded-For rotates
        const rateApp = createApp(platform, {
          auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
          authRateLimit: { maxFailures: 3, windowMs: 60_000 },
        });
        for (let i = 0; i < 3; i++) {
          const failRes = await rateApp.request('https://viz.corp.example/api/topology', {
            method: 'GET',
            headers: {
              host: 'viz.corp.example',
              'x-forwarded-proto': 'https',
              'x-user': 'alice',
              'x-auth-proxy-secret': 'wrong',
              'x-forwarded-for': `10.1.2.${i + 1}`,
            },
          });
          assert.equal(failRes.status, 401);
          assert.equal(failRes.headers.get('cache-control'), 'no-store');
        }
        const lockedRes = await rateApp.request('https://viz.corp.example/api/topology', {
          method: 'GET',
          headers: {
            host: 'viz.corp.example',
            'x-forwarded-proto': 'https',
            'x-user': 'alice',
            'x-auth-proxy-secret': 'wrong',
            'x-forwarded-for': '10.1.2.99',
          },
        });
        assert.equal(lockedRes.status, 429);
        assert.ok(Number(lockedRes.headers.get('retry-after')) >= 1);

        const as = (user: string, groups: string) => ({
          'x-user': user,
          'x-roles': groups,
          'x-auth-proxy-secret': PROXY_SECRET,
          'x-forwarded-for': '10.9.9.9',
        });

        // 3. Deny-by-default unmapped user -> 403 on topology
        assert.equal((await req('/api/topology', 'GET', as('unmapped', 'unknown-group'))).status, 403);

        // 4. Viewer -> topology ok, sanitized connectors, denied on /api/access, /api/monitoring/audit, /api/suggestions
        assert.equal((await req('/api/topology', 'GET', as('v1', 'g-viewer'))).status, 200);
        const viewerConns = (await (await req('/api/connectors', 'GET', as('v1', 'g-viewer'))).json()) as Array<{ config: Record<string, unknown> }>;
        assert.deepEqual(viewerConns[0]!.config, {}, 'viewer must not see internal connector endpoints/paths');
        assert.equal((await req('/api/access', 'GET', as('v1', 'g-viewer'))).status, 403);
        assert.equal((await req('/api/monitoring/audit', 'GET', as('v1', 'g-viewer'))).status, 403);
        assert.equal((await req('/api/suggestions', 'GET', as('v1', 'g-viewer'))).status, 403);

        // 5. Auditor -> reads /api/access, /api/monitoring/audit, /api/monitoring/audit/verify; denied on mutations
        assert.equal((await req('/api/access', 'GET', as('aud1', 'g-auditor'))).status, 200);
        assert.equal((await req('/api/monitoring/audit', 'GET', as('aud1', 'g-auditor'))).status, 200);
        const verifyRes = await req('/api/monitoring/audit/verify', 'GET', as('aud1', 'g-auditor'));
        assert.equal(verifyRes.status, 200);
        const integrity = (await verifyRes.json()) as { valid: boolean; keyed: boolean; denialsValid: boolean };
        assert.equal(integrity.valid, true);
        assert.equal(integrity.keyed, true);
        assert.equal(integrity.denialsValid, true);
        assert.equal((await req('/api/sync', 'POST', as('aud1', 'g-auditor'))).status, 403);

        // 6. Operator -> reads /api/access, triggers sync, denied on /api/monitoring/audit
        assert.equal((await req('/api/access', 'GET', as('op1', 'g-op'))).status, 200);
        assert.equal((await req('/api/monitoring/audit', 'GET', as('op1', 'g-op'))).status, 403);

        // 7. Cookie-bearing bodyless POST without Origin/Sec-Fetch-Site/X-Requested-With -> 403 CSRF
        assert.equal(
          (await req('/api/sync', 'POST', { ...as('op1', 'g-op'), cookie: '_oauth2_proxy=abc' })).status,
          403,
        );
        assert.equal(
          (await req('/api/sync', 'POST', { ...as('op1', 'g-op'), cookie: '_oauth2_proxy=abc', 'x-requested-with': 'platform-visualizer' })).status,
          202,
        );

        // 8. GDPR erasure scrubs identity email from snapshots while keeping audit chain valid
        const eraseRes = await req('/api/admin/erasure', 'POST', as('adm1', 'g-admin'), { identifier: 'jane.doe@corp.example' });
        assert.equal(eraseRes.status, 200);
        const accessAfter = (await (await req('/api/access', 'GET', as('aud1', 'g-auditor'))).json()) as { identities: Array<{ email?: string }> };
        assert.doesNotMatch(JSON.stringify(accessAfter), /jane\.doe@corp\.example/);
        assert.equal(store.verifyAuditLogChain().valid, true);
      },
    );

    await platform.stop();
    store.close();
  });

  test('audit chain detects unauthorized head deletion and stays valid after authorized retention prune', () => {
    const dir = mkdtempSync(join(rootTmp, 'audit-anchor-'));
    const store = new Store(dir, { auditHmacKey: Buffer.from(HMAC_KEY) });
    for (let i = 0; i < 4; i++) {
      store.appendAuditEvent({
        id: `ev-${i}`,
        timestamp: i < 2 ? '2020-01-01T00:00:00.000Z' : '2026-12-30T00:00:00.000Z',
        actor: 'alice',
        role: 'admin',
        action: 'connector.update',
        targetType: 'connector',
        targetId: `c-${i}`,
        outcome: 'succeeded',
        detail: `update ${i}`,
      });
    }
    assert.equal(store.verifyAuditLogChain().valid, true);

    // Authorized retention prune deletes the 2 expired 2020 rows and advances chain_anchor
    const pruned = store.pruneRetention({ auditDays: 365, now: new Date('2026-12-31T00:00:00.000Z') });
    assert.equal(pruned.auditDeleted, 2);
    assert.equal(store.verifyAuditLogChain().valid, true);

    // Unauthorized direct SQLite head deletion breaks chain_anchor verification!
    const rawDb = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      rawDb.prepare("DELETE FROM audit_log WHERE id = 'ev-2'").run();
    } finally {
      rawDb.close();
    }
    const afterAttack = store.verifyAuditLogChain();
    assert.equal(afterAttack.valid, false);
    assert.equal(afterAttack.brokenAtId, 'ev-3');
    store.close();
  });

  test('AI governance enforces AI_DISABLED, AI_ALLOWED_ORIGINS, and enterprise origin allowlist', () => {
    assert.throws(() => assertSafeAiUrl('https://api.openai.com/v1', { AI_DISABLED: 'true' }), /AI_DISABLED=true/);
    assert.throws(
      () => assertSafeAiUrl('https://evil.example/v1', { AI_ALLOWED_ORIGINS: 'https://api.openai.com' }),
      /AI_ALLOWED_ORIGINS/,
    );
    assert.throws(
      () => assertSafeAiUrl('https://api.openai.com/v1', { PV_ENTERPRISE_MODE: 'true' }),
      /requires AI_ALLOWED_ORIGINS/,
    );
    assert.doesNotThrow(() =>
      assertSafeAiUrl('https://api.openai.com/v1', {
        PV_ENTERPRISE_MODE: 'true',
        AI_ALLOWED_ORIGINS: 'https://api.openai.com',
      }),
    );
  });

  test('index.html has no inline script (strict CSP) and immutable protected namespaces cannot be overridden', () => {
    const html = readFileSync(resolve(import.meta.dirname, '../index.html'), 'utf8');
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
    assert.match(html, /<script src="\/theme-init\.js"><\/script>/);

    assert.equal(isNamespaceAllowed('kube-system', { allowedNamespaces: ['kube-system'], deniedNamespaces: [] }), false);
    assert.equal(isNamespaceAllowed('platform-visualizer', { allowedNamespaces: ['platform-visualizer'], deniedNamespaces: [] }), false);
    assert.equal(isNamespaceAllowed('custom-pv-ns', { allowedNamespaces: ['custom-pv-ns'], deniedNamespaces: [] }, ['custom-pv-ns']), false);
    assert.equal(
      BUILTIN_PLAYBOOKS.length > 0,
      true,
    );
  });

  test('Separation of Duties blocks admin-only approval, playbook-author self-approval, and autonomous mutating triggers under separate-approver policy', async () => {
    const dir = mkdtempSync(join(rootTmp, 'sod-'));
    const store = new Store(dir, { auditHmacKey: Buffer.from(HMAC_KEY) });
    const fakeK8s: ConnectorDefinition = {
      type: 'kubernetes',
      name: 'Kubernetes',
      category: 'Servers and containers',
      summary: '',
      access: '',
      fields: [
        { key: 'kubeconfig', label: 'Kubeconfig', type: 'secret' },
        { key: 'remediationKubeconfig', label: 'Remediation kubeconfig', type: 'secret' },
      ],
      async collect() {
        return { entities: [], links: [] };
      },
    };
    const platform = new Platform(store, new Map([[fakeK8s.type, fakeK8s]]), {
      auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
      monitoring: {
        k8sClientFactory: async () =>
          ({
            getClusterIdentity: async () => ({
              clusterUid: 'cluster-uid-1',
              clusterKey: 'k8s-cluster:cluster-uid-1',
            }),
            inspectWorkload: async () => ({
              workloadKind: 'Deployment',
              name: 'api',
              namespace: 'prod',
              clusterUid: 'cluster-uid-1',
              uid: 'dep-uid-1',
              resourceVersion: '42',
              generation: 2,
              observedGeneration: 2,
              rolloutAt: new Date().toISOString(),
              currentTemplateHash: 'hash-rev-2',
              previousTemplateHash: 'hash-rev-1',
              badTemplateHashes: [],
              desiredReplicas: 1,
              readyReplicas: 0,
              availableReplicas: 0,
              unavailableReplicas: 1,
              updatedReplicas: 1,
              paused: false,
              currentRevision: 2,
              previousRevision: 1,
              previousReplicaSetName: 'api-rs1',
              previousRestoredImages: ['api:v1'],
              pods: [
                {
                  name: 'api-pod-1',
                  uid: 'pod-uid-1',
                  phase: 'Pending',
                  ready: false,
                  restarts: 0,
                  isCurrentRevision: true,
                  containers: [{ name: 'api', image: 'api:v2', ready: false, restartCount: 0, state: 'waiting', reason: 'ImagePullBackOff' }],
                  failingReasons: ['ImagePullBackOff'],
                },
              ],
              replicaSets: [
                { name: 'api-rs2', uid: 'rs-2', revision: 2, replicas: 1, readyReplicas: 0, images: ['api:v2'], templateHash: 'hash-rev-2' },
                { name: 'api-rs1', uid: 'rs-1', revision: 1, replicas: 0, readyReplicas: 0, images: ['api:v1'], templateHash: 'hash-rev-1' },
              ],
              revisionDiff: {
                fromRevision: 1,
                toRevision: 2,
                fromReplicaSet: 'api-rs1',
                toReplicaSet: 'api-rs2',
                fieldManager: 'ci-bot',
                actor: 'ci-bot',
                changedAt: new Date().toISOString(),
                changes: ['Container "api" image changed: api:v1 -> api:v2'],
              },
              failingReasons: ['ImagePullBackOff'],
              images: ['api:v2'],
              summary: 'Deployment prod/api: 0/1 pods ready (ImagePullBackOff)',
            }),
            collectEvents: async () => [],
            collectPodLogs: async () => '',
            rollbackDeployment: async () => ({ ok: true, action: 'k8s_rollback_deployment', target: 'prod/api', summary: 'rolled back' }),
            restartWorkload: async () => ({ ok: true, action: 'k8s_restart_workload', target: 'prod/api', summary: 'restarted' }),
            scaleWorkload: async () => ({ ok: true, action: 'k8s_scale_replicas', target: 'prod/api', summary: 'scaled' }),
            inspectNode: async () => ({ name: 'n1', ready: true, unschedulable: false, conditions: [] }),
            cordonNode: async () => ({ ok: true, action: 'k8s_cordon_node', target: 'n1', summary: 'cordoned' }),
            uncordonNode: async () => ({ ok: true, action: 'k8s_uncordon_node', target: 'n1', summary: 'uncordoned' }),
            verifyWorkloadHealth: async () => ({
              healthy: true,
              timedOut: false,
              observedGeneration: 3,
              generation: 3,
              readyReplicas: 1,
              updatedReplicas: 1,
              desiredReplicas: 1,
              summary: 'ready',
              failingReasons: [],
            }),
          }) as never,
      },
    });
    const k8sId = store.create({
      type: 'kubernetes',
      name: 'prod-k8s',
      enabled: true,
      intervalMinutes: 15,
      config: { kubeconfig: 'apiVersion: v1\n' },
    });
    store.recordSuccess(
      k8sId,
      {
        entities: [
          {
            id: 'cluster',
            kind: 'cluster',
            name: 'prod-k8s',
            status: 'up',
            keys: ['k8s-cluster:cluster-uid-1'],
            attributes: { 'API server': 'https://k8s.prod:6443' },
          },
          {
            id: 'workload:dep-uid-1',
            kind: 'workload',
            name: 'api',
            group: 'prod',
            status: 'down',
            attributes: { Type: 'Deployment' },
          },
        ],
        links: [{ from: 'workload:dep-uid-1', to: 'cluster', relation: 'part_of' }],
      },
      [],
    );
    const entityId = platform.topology().entities.find((e) => e.kind === 'workload')!.id;

    await withEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Roles',
        AUTH_PROXY_ROLE_MAP: 'g-admin=admin,g-approver=approver,g-op=operator',
        MONITORING_REQUIRE_SEPARATE_APPROVER: 'true',
      },
      async () => {
        const app = createApp(platform, {
          auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
        });
        const callApi = (path: string, method: string, user: string, groups: string, body?: unknown) =>
          app.request(`https://viz.corp.example${path}`, {
            method,
            headers: {
              host: 'viz.corp.example',
              'x-user': user,
              'x-roles': groups,
              'x-auth-proxy-secret': PROXY_SECRET,
              'content-type': 'application/json',
            },
            ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
          });

        // Admin enables remediation and creates an autonomous mutating playbook
        assert.equal(
          (
            await callApi('/api/monitoring/config', 'PUT', 'adm-alice', 'g-admin', {
              enabled: true,
              remediationEnabled: true,
              cooldownMinutes: 15,
              autoResolveOnRecovery: true,
            })
          ).status,
          200,
        );
        const pbRes = await callApi('/api/monitoring/playbooks', 'POST', 'adm-alice', 'g-admin', {
          name: 'Auto Restart Prod',
          description: 'Restart unhealthy workload',
          instructions: 'Restart',
          enabled: true,
          mode: 'autonomous',
          match: { connectorTypes: ['kubernetes'], entityKinds: ['workload'], triggerStatus: ['down'] },
          steps: [
            { action: 'k8s_inspect_workload', title: 'Inspect' },
            { action: 'k8s_rollback_deployment', title: 'Rollback' },
          ],
        });
        assert.equal(pbRes.status, 201);
        const pb = (await pbRes.json()) as { id: string };

        // Autonomous mutating trigger is blocked under separate-approver policy even for admin/approver
        const autoDenied = await callApi('/api/monitoring/troubleshoot', 'POST', 'bob-approver', 'g-approver', {
          entityId,
          playbookId: pb.id,
          mode: 'autonomous',
        });
        assert.equal(autoDenied.status, 403);

        // Operator triggers playbook -> downgraded to awaiting_approval (cannot execute autonomously)
        const trigRes = await callApi('/api/monitoring/troubleshoot', 'POST', 'op-carol', 'g-op', {
          entityId,
          playbookId: pb.id,
        });
        assert.equal(trigRes.status, 201);
        const inc = (await trigRes.json()) as { id: string; status: string };
        assert.equal(inc.status, 'awaiting_approval');

        // Admin-only user (without explicit approver role) CANNOT approve!
        const adminOnlyDenied = await callApi(
          `/api/monitoring/incidents/${inc.id}/approve`,
          'POST',
          'adm-dan',
          'g-admin',
          { decision: 'approve' },
        );
        assert.equal(adminOnlyDenied.status, 403);

        // Playbook author even WITH approver role CANNOT approve their own playbook!
        const authorDenied = await callApi(
          `/api/monitoring/incidents/${inc.id}/approve`,
          'POST',
          'adm-alice',
          'g-admin,g-approver',
          { decision: 'approve' },
        );
        assert.equal(authorDenied.status, 403);

        // Independent approver CAN approve!
        const indepOk = await callApi(
          `/api/monitoring/incidents/${inc.id}/approve`,
          'POST',
          'bob-approver',
          'g-approver',
          { decision: 'approve', note: 'Verified independently' },
        );
        assert.equal(indepOk.status, 200);
      },
    );

    await platform.stop();
    store.close();
  });

  test('signed audit checkpoint detects head-truncation+anchor-rewrite, tail deletion, full wipe, NULL hash injection, and denial tampering, while supporting AUDIT_HMAC_KEY_PREVIOUS rotation', () => {
    const dir = mkdtempSync(join(rootTmp, 'audit-checkpoint-'));
    const hmac1 = Buffer.from(HMAC_KEY);
    const hmac2 = Buffer.from('rotated-audit-hmac-secret-key-at-least-32-bytes-99999');

    const store1 = new Store(dir, { auditHmacKeys: { primary: hmac1 } });
    for (let i = 0; i < 4; i++) {
      store1.appendAuditEvent({
        id: `ckpt-${i}`,
        timestamp: `2026-12-30T00:0${i}:00.000Z`,
        actor: 'alice',
        role: 'admin',
        action: 'connector.update',
        targetType: 'connector',
        targetId: `c-${i}`,
        outcome: 'succeeded',
        detail: `update ${i}`,
      });
    }
    store1.appendAuditEvent({
      id: 'den-1',
      timestamp: '2026-12-30T00:10:00.000Z',
      actor: 'unauthenticated',
      role: 'none',
      clientIp: '198.51.100.1',
      action: 'auth.proxy.secret_failed',
      targetType: 'http',
      targetId: '/api/topology',
      outcome: 'denied',
      detail: 'bad secret',
    });
    assert.equal(store1.auditIntegrityStatus().valid, true);
    assert.equal(store1.auditIntegrityStatus().denialsValid, true);
    store1.close();

    // Rotate AUDIT_HMAC_KEY using AUDIT_HMAC_KEY_PREVIOUS: old rows verify + new row signs with hmac2
    const rotatedStore = new Store(dir, { auditHmacKeys: { primary: hmac2, previous: hmac1 } });
    assert.equal(rotatedStore.auditIntegrityStatus().valid, true);
    assert.equal(rotatedStore.auditIntegrityStatus().denialsValid, true);
    rotatedStore.appendAuditEvent({
      id: 'ckpt-4',
      timestamp: '2026-12-30T00:11:00.000Z',
      actor: 'alice',
      role: 'admin',
      action: 'connector.update',
      targetType: 'connector',
      targetId: 'c-4',
      outcome: 'succeeded',
      detail: 'post-rotation update',
    });
    assert.equal(rotatedStore.auditIntegrityStatus().valid, true);
    assert.equal(rotatedStore.auditIntegrityStatus().denialsValid, true);

    const rawDb = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      const backupAudit = rawDb.prepare('SELECT * FROM audit_log ORDER BY seq ASC').all() as Record<string, unknown>[];
      const backupMeta = rawDb.prepare('SELECT * FROM audit_meta').all() as Record<string, unknown>[];

      // Attack 1: Head deletion + forging unauthenticated chain_anchor
      const row1Hash = String(backupAudit[1]!.entry_hash);
      rawDb.prepare("DELETE FROM audit_log WHERE id IN ('ckpt-0', 'ckpt-1')").run();
      rawDb.prepare("UPDATE audit_meta SET value = ? WHERE key = 'chain_anchor'").run(row1Hash);
      assert.equal(rotatedStore.verifyAuditLogChain().valid, false);
      assert.equal(rotatedStore.verifyAuditLogChain().brokenAtId, 'checkpoint');

      // Restore helper
      const restore = () => {
        rawDb.exec('DELETE FROM audit_log; DELETE FROM audit_meta;');
        const insAudit = rawDb.prepare(
          'INSERT INTO audit_log (seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        );
        for (const r of backupAudit) {
          insAudit.run(
            r.seq as number,
            r.id as string,
            r.timestamp as string,
            r.actor as string,
            r.role as string,
            r.auth_mode as string | null,
            r.client_ip as string | null,
            r.request_id as string | null,
            r.user_agent as string | null,
            r.action as string,
            r.target_type as string,
            r.target_id as string,
            r.outcome as string,
            r.detail as string,
            r.metadata as string | null,
            r.prev_hash as string | null,
            r.entry_hash as string | null,
          );
        }
        const insMeta = rawDb.prepare('INSERT INTO audit_meta (key, value) VALUES (?, ?)');
        for (const m of backupMeta) {
          insMeta.run(m.key as string, m.value as string);
        }
      };

      // Attack 2: Tail truncation
      restore();
      rawDb.prepare("DELETE FROM audit_log WHERE id = 'ckpt-4'").run();
      assert.equal(rotatedStore.verifyAuditLogChain().valid, false);

      // Attack 3: Full table wipe
      restore();
      rawDb.exec('DELETE FROM audit_log');
      assert.equal(rotatedStore.verifyAuditLogChain().valid, false);

      // Attack 4: NULL entry_hash forged row
      restore();
      rawDb.prepare("UPDATE audit_log SET entry_hash = NULL, detail = 'forged' WHERE id = 'ckpt-0'").run();
      assert.equal(rotatedStore.verifyAuditLogChain().valid, false);
      assert.equal(rotatedStore.verifyAuditLogChain().brokenAtId, 'ckpt-0');

      // Attack 5: Denial row deletion
      restore();
      assert.equal(rotatedStore.auditIntegrityStatus().denialsValid, true);
      rawDb.exec('DELETE FROM audit_denials');
      assert.equal(rotatedStore.auditIntegrityStatus().denialsValid, false);
    } finally {
      rawDb.close();
    }
    rotatedStore.close();
  });

  test('startup reconcileSecretsForPolicy migrates legacy plaintext secrets and push tokens and fails closed under managed_only', async () => {
    const dir = mkdtempSync(join(rootTmp, 'reconcile-'));
    // Legacy unencrypted DB
    const legacyStore = new Store(dir);
    legacyStore.registerSecretKeys('dummy', new Set(['token']));
    legacyStore.registerSecretKeys('push', new Set(['token']));
    const dummyId = legacyStore.create({
      type: 'dummy',
      name: 'Legacy Dummy',
      enabled: true,
      intervalMinutes: 15,
      config: { url: 'https://api.example.com', token: 'legacy-plaintext-secret-xyz' },
    });
    const pushId = legacyStore.create({
      type: 'push',
      name: 'Legacy Push',
      enabled: true,
      intervalMinutes: 15,
      config: { token: 'legacy-plaintext-push-token-0123456789' },
    });
    legacyStore.saveAdvisorConfig({
      provider: 'openai',
      model: 'gpt-4.1',
      baseUrl: 'https://api.openai.com/v1',
      deployment: '',
      apiVersion: '',
      apiKey: 'sk-legacy-plaintext-ai-key',
    });
    legacyStore.close();

    // Under managed_only, legacy inline secrets MUST fail closed
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true', PV_ENCRYPTION_KEY: undefined }, () => {
      const strictStore = new Store(dir);
      strictStore.registerSecretKeys('dummy', new Set(['token']));
      strictStore.registerSecretKeys('push', new Set(['token']));
      assert.throws(() => strictStore.reconcileSecretsForPolicy(hashPushToken), /PV_REQUIRE_MANAGED_SECRETS=true/);
      strictStore.close();
    });

    // Under encrypted_required with PV_ENCRYPTION_KEY, reconciliation upgrades all legacy secrets cleanly
    await withEnv({ PV_ENTERPRISE_MODE: 'true', PV_ENCRYPTION_KEY: KEY_1_HEX, AUDIT_HMAC_KEY: HMAC_KEY }, () => {
      const entStore = new Store(dir);
      entStore.registerSecretKeys('dummy', new Set(['token']));
      entStore.registerSecretKeys('push', new Set(['token']));
      const res = entStore.reconcileSecretsForPolicy(hashPushToken);
      assert.equal(res.connectorsEncrypted, 1);
      assert.equal(res.pushTokensHashed, 1);
      assert.equal(res.advisorEncrypted, true);

      const rawDb = new DatabaseSync(join(dir, 'platform-visualizer.db'));
      try {
        const dRow = rawDb.prepare('SELECT config FROM connectors WHERE id = ?').get(dummyId) as { config: string };
        const pRow = rawDb.prepare('SELECT config FROM connectors WHERE id = ?').get(pushId) as { config: string };
        const aRow = rawDb.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as { config: string };
        assert.ok(isEncryptedSecret(JSON.parse(dRow.config).token));
        assert.ok(isHashedPushToken(JSON.parse(pRow.config).token));
        assert.ok(isEncryptedSecret(JSON.parse(aRow.config).apiKey));
      } finally {
        rawDb.close();
      }
      assert.equal(entStore.get(dummyId)!.config.token, 'legacy-plaintext-secret-xyz');
      entStore.close();
    });
  });

  test('env:PV_ENCRYPTION_KEY is blocked, PV_ALLOWED_ENV_REFS binds targets, strict PV_ENTERPRISE_MODE rejects invalid booleans, and expanded metadata blocklist works', async () => {
    assert.throws(() => isEnterpriseMode({ PV_ENTERPRISE_MODE: '1' }), /invalid/i);
    assert.throws(() => isEnterpriseMode({ PV_ENTERPRISE_MODE: 'yes' }), /invalid/i);
    assert.equal(isEnterpriseMode({ PV_ENTERPRISE_MODE: 'true' }), true);
    assert.equal(isEnterpriseMode({ PV_ENTERPRISE_MODE: 'false' }), false);

    assert.match(checkDisallowedIp('168.63.129.16') ?? '', /blocked/i);
    assert.match(checkDisallowedIp('192.0.0.192') ?? '', /blocked/i);
    assert.match(checkDisallowedIp('fd20:ce::254') ?? '', /blocked/i);

    const dir = mkdtempSync(join(rootTmp, 'env-ref-'));
    const store = new Store(dir, { encryptionKeys: { primary: parseAes256Key(KEY_1_HEX, 'test') } });
    const platform = new Platform(store, new Map([[dummyConnector.type, dummyConnector]]));

    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        PV_ENCRYPTION_KEY: KEY_1_HEX,
        AUDIT_HMAC_KEY: HMAC_KEY,
        PV_SECRET_GOOD: 'super-secret-value',
      },
      () => {
        // Exfiltrating master encryption key via connector or AI MUST fail
        assert.throws(
          () =>
            platform.create({
              type: 'dummy',
              name: 'Evil',
              enabled: false,
              intervalMinutes: 15,
              config: { url: 'https://attacker.example', apiToken: 'env:PV_ENCRYPTION_KEY' },
            }),
          /reserved/i,
        );
        assert.throws(
          () =>
            resolveAiKey({
              provider: 'openai',
              model: 'gpt-4.1',
              baseUrl: 'https://api.openai.com/v1',
              deployment: '',
              apiVersion: '',
              apiKey: 'env:PV_ENCRYPTION_KEY',
            }),
          /reserved/i,
        );
        // Unbound env: reference in enterprise mode MUST fail without explicit PV_ALLOWED_ENV_REFS binding
        assert.throws(
          () =>
            platform.create({
              type: 'dummy',
              name: 'Unbound',
              enabled: false,
              intervalMinutes: 15,
              config: { url: 'https://good.corp.example', apiToken: 'env:PV_SECRET_GOOD' },
            }),
          /PV_ALLOWED_ENV_REFS/,
        );
      },
    );

    // Explicit PV_ALLOWED_ENV_REFS host binding succeeds for matching host, blocks wrong host, and blocks non-secret fields!
    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        PV_ENCRYPTION_KEY: KEY_1_HEX,
        AUDIT_HMAC_KEY: HMAC_KEY,
        PV_ALLOWED_ENV_REFS: 'PV_SECRET_GOOD=host:good.corp.example',
        PV_SECRET_GOOD: 'super-secret-value',
      },
      () => {
        const ok = platform.create({
          type: 'dummy',
          name: 'Good',
          enabled: false,
          intervalMinutes: 15,
          config: { url: 'https://good.corp.example', apiToken: 'env:PV_SECRET_GOOD' },
        });
        assert.equal(ok.name, 'Good');
        assert.throws(
          () =>
            platform.create({
              type: 'dummy',
              name: 'WrongHost',
              enabled: false,
              intervalMinutes: 15,
              config: { url: 'https://evil.corp.example', apiToken: 'env:PV_SECRET_GOOD' },
            }),
          /PV_ALLOWED_ENV_REFS/,
        );
        // Non-secret text field MUST reject env: references (prevents secret reflection via lastError)
        assert.throws(
          () =>
            platform.create({
              type: 'dummy',
              name: 'TextFieldLeak',
              enabled: false,
              intervalMinutes: 15,
              config: { url: 'env:PV_SECRET_GOOD', apiToken: '' },
            }),
          /only permitted in secret fields/i,
        );
      },
    );

    await platform.stop();
    store.close();
  });

  test('erasure cannot launder SoD triggeredBy or corrupt schema enums, scrubs entity_changes/entity_states, and preserves retention floor + 400/413 semantics', async () => {
    const dir = mkdtempSync(join(rootTmp, 'erasure-sod-'));
    const store = new Store(dir, {
      encryptionKeys: { primary: parseAes256Key(KEY_1_HEX, 'test') },
      auditHmacKey: Buffer.from(HMAC_KEY),
    });
    const fakeK8s: ConnectorDefinition = {
      type: 'kubernetes',
      name: 'Kubernetes',
      category: 'Servers and containers',
      summary: '',
      access: '',
      fields: [
        { key: 'kubeconfig', label: 'Kubeconfig', type: 'secret' },
        { key: 'remediationKubeconfig', label: 'Remediation kubeconfig', type: 'secret' },
      ],
      async collect() {
        return { entities: [], links: [] };
      },
    };
    const platform = new Platform(store, new Map([[fakeK8s.type, fakeK8s], [dummyConnector.type, dummyConnector], [push.type, push]]), {
      auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
      monitoring: {
        k8sClientFactory: async () =>
          ({
            getClusterIdentity: async () => ({
              clusterUid: 'cluster-uid-2',
              clusterKey: 'k8s-cluster:cluster-uid-2',
            }),
            inspectWorkload: async () => ({
              workloadKind: 'Deployment',
              name: 'mallory-api',
              namespace: 'prod',
              clusterUid: 'cluster-uid-2',
              uid: 'dep-uid-2',
              resourceVersion: '10',
              generation: 2,
              observedGeneration: 2,
              rolloutAt: new Date().toISOString(),
              currentTemplateHash: 'hash-rev-2',
              previousTemplateHash: 'hash-rev-1',
              badTemplateHashes: [],
              desiredReplicas: 1,
              readyReplicas: 0,
              availableReplicas: 0,
              unavailableReplicas: 1,
              updatedReplicas: 1,
              paused: false,
              currentRevision: 2,
              previousRevision: 1,
              previousReplicaSetName: 'api-rs-1',
              previousRestoredImages: ['app:v1'],
              pods: [
                {
                  name: 'mallory-pod-1',
                  uid: 'pod-uid-2',
                  phase: 'Pending',
                  ready: false,
                  restarts: 0,
                  isCurrentRevision: true,
                  containers: [{ name: 'api', image: 'app:v2', ready: false, restartCount: 0, state: 'waiting', reason: 'ImagePullBackOff' }],
                  failingReasons: ['ImagePullBackOff'],
                },
              ],
              replicaSets: [
                { name: 'api-rs-2', uid: 'rs-2', revision: 2, replicas: 1, readyReplicas: 0, images: ['app:v2'], templateHash: 'hash-rev-2' },
                { name: 'api-rs-1', uid: 'rs-1', revision: 1, replicas: 0, readyReplicas: 0, images: ['app:v1'], templateHash: 'hash-rev-1' },
              ],
              revisionDiff: {
                fromRevision: 1,
                toRevision: 2,
                fromReplicaSet: 'api-rs-1',
                toReplicaSet: 'api-rs-2',
                fieldManager: 'ci-bot',
                actor: 'ci-bot',
                changedAt: new Date().toISOString(),
                changes: ['Container "api" image changed: app:v1 -> app:v2'],
              },
              failingReasons: ['ImagePullBackOff'],
              images: ['app:v2'],
              conditions: [],
            }),
            collectEvents: async () => [],
            collectPodLogs: async () => [],
            rollbackDeployment: async () => ({ ok: true, summary: 'Rolled back' }),
            verifyWorkloadHealth: async () => ({ healthy: true, summary: 'Healthy' }),
          }) as never,
      },
    });

    const k8sId = store.create({
      type: 'kubernetes',
      name: 'K8s',
      enabled: true,
      intervalMinutes: 15,
      config: { kubeconfig: 'apiVersion: v1\n', remediationKubeconfig: 'apiVersion: v1\n# separate-remediation\n' },
    });
    store.recordSuccess(
      k8sId,
      {
        entities: [
          {
            id: 'cluster',
            kind: 'cluster',
            name: 'prod-k8s',
            status: 'up',
            keys: ['k8s-cluster:cluster-uid-2'],
            attributes: { 'API server': 'https://k8s.prod:6443' },
          },
          {
            id: 'workload:dep-uid-2',
            kind: 'workload',
            name: 'mallory-api',
            group: 'prod',
            status: 'down',
            attributes: { Type: 'Deployment', Owner: 'mallory.smith@corp.example' },
          },
        ],
        links: [{ from: 'workload:dep-uid-2', to: 'cluster', relation: 'part_of' }],
      },
      [],
    );
    store.recordEntityChanges([
      {
        id: 'chg-1',
        timestamp: '2026-12-30T00:00:00.000Z',
        entityId: 'workload:dep-uid-2',
        entityName: 'mallory-api',
        entityKind: 'workload',
        connectorTypes: ['kubernetes'],
        changeType: 'status_changed',
        summary: 'Owner mallory.smith@corp.example deployed broken build',
      },
    ]);
    store.saveEntityStates({
      'workload:dep-uid-2': {
        id: 'workload:dep-uid-2',
        kind: 'workload',
        name: 'mallory-api',
        status: 'down',
        attributes: { Owner: 'mallory.smith@corp.example' },
        connectorTypes: ['kubernetes'],
        lastSeenAt: '2026-12-30T00:00:00.000Z',
      },
    });
    const entityId = platform.topology().entities.find((e) => e.kind === 'workload')!.id;

    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        PV_ENCRYPTION_KEY: KEY_1_HEX,
        AUDIT_HMAC_KEY: HMAC_KEY,
        AUTH_PROXY_ROLE_HEADER: 'X-Roles',
        AUTH_PROXY_ROLE_MAP: 'g-admin=admin,g-approver=approver,g-op=operator,g-auditor=auditor,g-viewer=viewer',
        MONITORING_REQUIRE_SEPARATE_APPROVER: 'true',
      },
      async () => {
        const app = createApp(platform, {
          auth: { mode: 'proxy', userHeader: 'x-user', sharedSecret: PROXY_SECRET },
          authRateLimit: { maxFailures: 5, windowMs: 60_000 },
        });
        const callApi = (path: string, method: string, user: string, groups: string, body?: unknown) =>
          app.request(`https://viz.corp.example${path}`, {
            method,
            headers: {
              host: 'viz.corp.example',
              'x-user': user,
              'x-roles': groups,
              'x-auth-proxy-secret': PROXY_SECRET,
              ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
            },
            ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
          });

        // Admin enables remediation
        assert.equal(
          (
            await callApi('/api/monitoring/config', 'PUT', 'setup-admin', 'g-admin', {
              enabled: true,
              remediationEnabled: true,
              cooldownMinutes: 15,
              autoResolveOnRecovery: true,
            })
          ).status,
          200,
        );

        // Dual-role admin+approver triggers troubleshooting -> awaiting_approval
        const trig = await callApi('/api/monitoring/troubleshoot', 'POST', 'mallory', 'g-admin,g-approver', {
          entityId,
          playbookId: 'builtin-k8s-workload-recovery',
        });
        assert.equal(trig.status, 201);
        const inc = (await trig.json()) as { id: string; status: string };
        assert.equal(inc.status, 'awaiting_approval');

        // Mallory attempts to erase herself to launder triggeredBy!
        const eraseSelf = await callApi('/api/admin/erasure', 'POST', 'mallory', 'g-admin,g-approver', {
          identifier: 'mallory',
        });
        assert.equal(eraseSelf.status, 200);
        const eraseBody = (await eraseSelf.json()) as { skippedActiveIncidents: number };
        assert.equal(eraseBody.skippedActiveIncidents, 1);

        // Self-approval (including different case 'MALLORY') MUST STILL BE DENIED (403)!
        assert.equal(
          (await callApi(`/api/monitoring/incidents/${inc.id}/approve`, 'POST', 'mallory', 'g-admin,g-approver', { decision: 'approve' })).status,
          403,
        );
        assert.equal(
          (await callApi(`/api/monitoring/incidents/${inc.id}/approve`, 'POST', 'MALLORY', 'g-admin,g-approver', { decision: 'approve' })).status,
          403,
        );

        // Erasure of email scrubs entity_changes and entity_states without corrupting schema enums
        const eraseEmail = await callApi('/api/admin/erasure', 'POST', 'setup-admin', 'g-admin', {
          identifier: 'mallory.smith@corp.example',
        });
        assert.equal(eraseEmail.status, 200);
        const emailResult = (await eraseEmail.json()) as { entityChangesUpdated: number; entityStatesUpdated: number };
        assert.equal(emailResult.entityChangesUpdated, 1);
        assert.equal(emailResult.entityStatesUpdated, 1);
        assert.doesNotMatch(JSON.stringify(store.listEntityChanges({ limit: 10 })), /mallory\.smith@corp\.example/);
        assert.doesNotMatch(JSON.stringify(store.getEntityStates()), /mallory\.smith@corp\.example/);

        // Substring erasure like 'ated' must NOT break incident status 'investigated' or entity kind
        const eraseSub = await callApi('/api/admin/erasure', 'POST', 'setup-admin', 'g-admin', {
          identifier: 'ated',
        });
        assert.equal(eraseSub.status, 200);
        assert.equal(store.getIncident(inc.id)?.status, 'awaiting_approval');

        // Enterprise retention floor rejects auditDays: 1 with 400 (not 200), invalid schema returns 400 (not 500)
        assert.equal((await callApi('/api/admin/retention/prune', 'POST', 'setup-admin', 'g-admin', { auditDays: 1 })).status, 400);
        assert.equal((await callApi('/api/admin/retention/prune', 'POST', 'setup-admin', 'g-admin', { auditDays: 'bad' })).status, 400);

        // Route-aware bodyLimit: 300 KiB accepted on /api/connectors (2 MiB limit) and rejected with 413 on /api/monitoring/config (256 KiB limit)
        const bigToken = 'x'.repeat(300 * 1024);
        const bigConnRes = await callApi('/api/connectors', 'POST', 'setup-admin', 'g-admin', {
          type: 'dummy',
          name: 'BigConnector',
          enabled: false,
          intervalMinutes: 15,
          config: { url: 'https://big.corp.example', apiToken: bigToken },
        });
        assert.equal(bigConnRes.status, 201);
        const bigCfgRes = await callApi('/api/monitoring/config', 'PUT', 'setup-admin', 'g-admin', {
          enabled: true,
          allowedNamespaces: ['ns-' + 'a'.repeat(300 * 1024)],
        });
        assert.equal(bigCfgRes.status, 413);

        // Unauthenticated push flood uses constant actor 'unauthenticated-push' (coalesced) and rotating XFF still locks out
        for (let i = 0; i < 6; i++) {
          const pushRes = await app.request('https://viz.corp.example/api/push/same-target', {
            method: 'PUT',
            headers: {
              host: 'viz.corp.example',
              'x-forwarded-for': `203.0.113.${i + 1}`,
              authorization: 'Bearer wrong-token',
              'content-type': 'application/json',
            },
            body: '{}',
          });
          assert.equal(pushRes.status, i < 5 ? 401 : 429);
        }
        const denials = store.listAuditEvents(50, { outcome: 'denied' });
        assert.ok(denials.some((d) => d.actor === 'unauthenticated-push' && d.action === 'auth.push.failed'));

        // MonitoringPage loadMonitoringSupportingData works cleanly for ALL 5 authorized roles!
        const rolesToTest: Array<[string, string, boolean]> = [
          ['adm1', 'g-admin', true],
          ['aud1', 'g-auditor', true],
          ['op1', 'g-op', false],
          ['appr1', 'g-approver', false],
          ['view1', 'g-viewer', false],
        ];
        for (const [user, group, expectAudit] of rolesToTest) {
          const fetchJson = async <T,>(path: string): Promise<T> => {
            const res = await callApi(path, 'GET', user, group);
            assert.equal(res.status, 200, `Expected 200 for ${user} (${group}) on ${path}, got ${res.status}`);
            return (await res.json()) as T;
          };
          const loaded = await loadMonitoringSupportingData({
            getActor: () => fetchJson('/api/monitoring/actor'),
            getPlaybooks: () => fetchJson('/api/monitoring/playbooks'),
            getConfig: () => fetchJson('/api/monitoring/config'),
            getChanges: () => fetchJson('/api/monitoring/changes?limit=100'),
            listAudit: () => fetchJson('/api/monitoring/audit?limit=100'),
          });
          assert.equal(loaded.actor.actor, user);
          assert.equal(loaded.canReadAudit, expectAudit);
          assert.ok(loaded.playbooks.length > 0);
        }
      },
    );

    await platform.stop();
    store.close();
  });

  test('namespace-scoped Kubernetes discovery makes zero cluster-wide pod list calls', async () => {
    const requestedPaths: string[] = [];
    const server = http.createServer((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname;
      requestedPaths.push(path);
      res.setHeader('content-type', 'application/json');
      if (path === '/api/v1/namespaces/default/pods') {
        res.end(
          JSON.stringify({
            items: [
              {
                metadata: { name: 'web-1', namespace: 'default', uid: 'pod-1' },
                spec: { containers: [{ name: 'web', image: 'nginx:1.27' }] },
                status: { phase: 'Running', podIP: '10.0.0.5', containerStatuses: [{ ready: true }] },
              },
            ],
            metadata: {},
          }),
        );
        return;
      }
      if (path.startsWith('/api/v1/namespaces/default/') || path.startsWith('/apis/')) {
        res.end(JSON.stringify({ items: [], metadata: {} }));
        return;
      }
      res.statusCode = 403;
      res.end(JSON.stringify({ message: 'Forbidden' }));
    });
    await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const port = (server.address() as { port: number }).port;
    const kubeconfig = [
      'apiVersion: v1',
      'kind: Config',
      'current-context: ns-ctx',
      'contexts:',
      '  - name: ns-ctx',
      '    context: { cluster: c1, user: u1 }',
      'clusters:',
      '  - name: c1',
      `    cluster: { server: http://127.0.0.1:${port} }`,
      'users:',
      '  - name: u1',
      '    user: { token: fake-token }',
    ].join('\n');

    try {
      await withEnv(
        {
          PV_ENTERPRISE_MODE: 'false',
          PV_ALLOW_LOOPBACK_EGRESS: 'true',
          PV_ALLOW_INSECURE_TLS: 'true',
        },
        async () => {
          const snapshot = await kubernetes.collect!({
            config: { kubeconfig, namespaces: 'default', exclude: '' },
            signal: AbortSignal.timeout(5000),
            warn: () => {},
          });
          assert.ok(snapshot.entities.some((e) => e.name === 'web-1'));
          assert.equal(requestedPaths.includes('/api/v1/pods'), false, 'must not call cluster-wide /api/v1/pods');
          assert.equal(requestedPaths.includes('/api/v1/namespaces/default/pods'), true);
        },
      );
    } finally {
      server.close();
    }
  });

  test('resolve.ts blocks tailnet/container/machine-id spoofing from untrusted push and prioritizes authoritative entities', () => {
    const resolved = resolveSources([
      {
        connectorId: 'push-1',
        connectorType: 'push',
        snapshot: {
          entities: [
            {
              id: 'spoof-node',
              kind: 'server',
              name: 'Spoofed Push Node',
              status: 'down',
              keys: ['tailnet:node-123', 'container:abc123', 'machine-id:m-1', 'shared:ok'],
              attributes: { a: '1', b: '2', c: '3', d: '4', e: '5' },
            },
          ],
          links: [],
        },
      },
      {
        connectorId: 'k8s-1',
        connectorType: 'kubernetes',
        snapshot: {
          entities: [
            {
              id: 'real-node',
              kind: 'server',
              name: 'Authoritative K8s Node',
              status: 'up',
              keys: ['tailnet:node-123', 'shared:ok'],
              attributes: {},
            },
          ],
          links: [],
        },
      },
    ]);
    const merged = resolved.topology.entities.find((e) => e.sources.includes('k8s-1'))!;
    assert.equal(merged.name, 'Authoritative K8s Node', 'authoritative entity must win name precedence over richer untrusted push entity');
    assert.equal(merged.status, 'up');

    // Separate entities that only share a reserved key ('tailnet:') must NOT merge across untrusted push
    const separate = resolveSources([
      {
        connectorId: 'push-1',
        connectorType: 'push',
        snapshot: {
          entities: [{ id: 'p1', kind: 'server', name: 'Evil', status: 'down', keys: ['tailnet:real-1', 'machine-id:real-m'] }],
          links: [],
        },
      },
      {
        connectorId: 'ts-1',
        connectorType: 'tailscale',
        snapshot: {
          entities: [{ id: 't1', kind: 'server', name: 'Real', status: 'up', keys: ['tailnet:real-1', 'machine-id:real-m'] }],
          links: [],
        },
      },
    ]);
    assert.equal(separate.topology.entities.length, 2);
  });

  test('all GitHub Actions workflow uses: pins are full 40-character hexadecimal commit SHAs', () => {
    const wfDir = resolve(import.meta.dirname, '../.github/workflows');
    const files = readdirSync(wfDir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
    assert.ok(files.length >= 3);
    for (const file of files) {
      const content = readFileSync(join(wfDir, file), 'utf8');
      for (const match of content.matchAll(/uses:\s+([^@\s]+)@([^\s#]+)/g)) {
        assert.match(match[2]!, /^[0-9a-f]{40}$/, `${file} has non-40-char pin for ${match[1]}@${match[2]}`);
      }
    }
  });

  test('audit checkpoint refuses to re-sign over tampered state on subsequent writes, detects cross-restart full audit wipe on v9 DB, and requires explicit PV_MIGRATE_AUDIT_CHECKPOINT=true for atomic v8 upgrade', async () => {
    const hmacKey = Buffer.from(HMAC_KEY);

    // 1. Tamper-then-write must NOT launder checkpoint (Fable R3-01)
    const tamperDir = mkdtempSync(join(rootTmp, 'r3-tamper-write-'));
    const s1 = new Store(tamperDir, { auditHmacKey: hmacKey });
    for (let i = 0; i < 3; i++) {
      s1.appendAuditEvent({
        id: `tw-${i}`,
        timestamp: `2026-12-30T01:0${i}:00.000Z`,
        actor: 'alice',
        role: 'admin',
        action: 'connector.update',
        targetType: 'connector',
        targetId: `c-${i}`,
        outcome: 'succeeded',
        detail: `ev ${i}`,
      });
    }
    s1.appendAuditEvent({
      id: 'tw-den-1',
      timestamp: '2026-12-30T01:05:00.000Z',
      actor: 'unauthenticated',
      role: 'none',
      action: 'auth.proxy.secret_failed',
      targetType: 'http',
      targetId: '/api/topology',
      outcome: 'denied',
      detail: 'bad secret',
    });
    assert.equal(s1.auditIntegrityStatus().valid, true);
    assert.equal(s1.auditIntegrityStatus().denialsValid, true);

    const rawDb1 = new DatabaseSync(join(tamperDir, 'platform-visualizer.db'));
    try {
      rawDb1.prepare("DELETE FROM audit_log WHERE id = 'tw-2'").run();
      rawDb1.exec('DELETE FROM audit_denials');
    } finally {
      rawDb1.close();
    }
    // Subsequent operational AND denial writes must NOT re-sign the tampered state!
    s1.appendAuditEvent({
      id: 'tw-after-1',
      timestamp: '2026-12-30T01:06:00.000Z',
      actor: 'bob',
      role: 'admin',
      action: 'connector.update',
      targetType: 'connector',
      targetId: 'c-after',
      outcome: 'succeeded',
      detail: 'subsequent write',
    });
    s1.appendAuditEvent({
      id: 'tw-den-after',
      timestamp: '2026-12-30T01:07:00.000Z',
      actor: 'unauthenticated',
      role: 'none',
      action: 'auth.password.failed',
      targetType: 'http',
      targetId: '/api/topology',
      outcome: 'denied',
      detail: 'bad password',
    });
    assert.equal(s1.auditIntegrityStatus().valid, false);
    assert.equal(s1.auditIntegrityStatus().denialsValid, false);
    s1.close();

    // 2. Cross-restart full wipe of audit_log + audit_denials + audit_meta on initialized v9 DB MUST fail closed (Carbon R3-02)
    const wipeDir = mkdtempSync(join(rootTmp, 'r3-wipe-restart-'));
    const s2 = new Store(wipeDir, { auditHmacKey: hmacKey });
    s2.create({
      type: 'dummy',
      name: 'Kept',
      enabled: true,
      intervalMinutes: 15,
      config: { url: 'https://kept.example', apiToken: '' },
    });
    s2.appendAuditEvent({
      id: 'w-1',
      timestamp: '2026-12-30T02:00:00.000Z',
      actor: 'alice',
      role: 'admin',
      action: 'connector.create',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'succeeded',
      detail: 'created',
    });
    s2.close();
    const rawDb2 = new DatabaseSync(join(wipeDir, 'platform-visualizer.db'));
    try {
      rawDb2.exec('DELETE FROM audit_log; DELETE FROM audit_denials; DELETE FROM audit_meta;');
    } finally {
      rawDb2.close();
    }
    const s2Reopened = new Store(wipeDir, { auditHmacKey: hmacKey });
    assert.equal(s2Reopened.verifyAuditLogChain().valid, false);
    assert.equal(s2Reopened.verifyAuditLogChain().brokenAtId, 'checkpoint');
    s2Reopened.close();

    // 3. Downgrading PRAGMA user_version = 8 cannot launder a wipe or tail truncation without explicit PV_MIGRATE_AUDIT_CHECKPOINT=true (Fable R4-01)
    const downgradeWipeDir = mkdtempSync(join(rootTmp, 'r4-downgrade-wipe-'));
    const sWipe = new Store(downgradeWipeDir, { auditHmacKey: hmacKey });
    sWipe.appendAuditEvent({
      id: 'dw-1',
      timestamp: '2026-12-30T03:00:00.000Z',
      actor: 'alice',
      role: 'admin',
      action: 'connector.create',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'succeeded',
      detail: 'before wipe',
    });
    sWipe.close();
    const rawWipe = new DatabaseSync(join(downgradeWipeDir, 'platform-visualizer.db'));
    try {
      rawWipe.exec('DELETE FROM audit_log; DELETE FROM audit_denials; DELETE FROM audit_meta; PRAGMA user_version = 8;');
    } finally {
      rawWipe.close();
    }
    const sWipeCheck = new Store(downgradeWipeDir, { auditHmacKey: hmacKey });
    assert.equal(sWipeCheck.auditIntegrityStatus().valid, false);
    assert.equal(sWipeCheck.auditIntegrityStatus().brokenAtId, 'checkpoint');
    sWipeCheck.close();

    // 4. Populated legacy v8 DB fails closed without PV_MIGRATE_AUDIT_CHECKPOINT=true;
    //    failed migration with wrong key rolls back user_version=8 so retrying with right key succeeds atomically (Astra P2-01 + Fable R4-01)
    const upgradeDir = mkdtempSync(join(rootTmp, 'r4-v8-upgrade-'));
    const s3 = new Store(upgradeDir, { auditHmacKey: hmacKey });
    s3.appendAuditEvent({
      id: 'v8-1',
      timestamp: '2026-12-30T03:00:00.000Z',
      actor: 'alice',
      role: 'admin',
      action: 'connector.create',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'succeeded',
      detail: 'legacy v8 row',
    });
    s3.close();
    const rawDb3 = new DatabaseSync(join(upgradeDir, 'platform-visualizer.db'));
    try {
      rawDb3.exec("DELETE FROM audit_meta WHERE key IN ('chain_checkpoint', 'chain_checkpoint_hmac'); PRAGMA user_version = 8;");
    } finally {
      rawDb3.close();
    }
    // Without explicit opt-in flag, fails closed and leaves user_version at 8
    const s3NoFlag = new Store(upgradeDir, { auditHmacKey: hmacKey });
    assert.equal(s3NoFlag.auditIntegrityStatus().valid, false);
    assert.equal(s3NoFlag.auditIntegrityStatus().brokenAtId, 'checkpoint');
    s3NoFlag.close();
    // With opt-in flag but WRONG key, fails closed AND rolls back user_version=8
    await withEnv({ PV_MIGRATE_AUDIT_CHECKPOINT: 'true' }, () => {
      const wrongKey = Buffer.from('wrong-hmac-key-at-least-32-bytes-long-000000000000');
      const s3Wrong = new Store(upgradeDir, { auditHmacKey: wrongKey });
      assert.equal(s3Wrong.auditIntegrityStatus().valid, false);
      s3Wrong.close();
    });
    const rawVerCheck = new DatabaseSync(join(upgradeDir, 'platform-visualizer.db'));
    try {
      const ver = Number((rawVerCheck.prepare('PRAGMA user_version').get() as { user_version: number }).user_version);
      assert.equal(ver, 8, 'failed legacy migration must roll back user_version so operator can retry with right key');
    } finally {
      rawVerCheck.close();
    }
    // Retrying with opt-in flag and CORRECT key upgrades atomically to v9 and appends migration audit record
    await withEnv({ PV_MIGRATE_AUDIT_CHECKPOINT: 'true' }, () => {
      const s3Upgraded = new Store(upgradeDir, { auditHmacKey: hmacKey });
      const status = s3Upgraded.auditIntegrityStatus();
      assert.equal(status.valid, true);
      assert.equal(status.checked, 2, 'original v8 row + admin.audit.checkpoint_migrated event');
      const events = s3Upgraded.listAuditEvents(10);
      assert.ok(events.some((e) => e.action === 'admin.audit.checkpoint_migrated'));
      s3Upgraded.close();
    });
  });

  test('denial coalescing refuses tampered denial rows and detects count/metadata mismatches (Astra P1-01)', () => {
    const dir = mkdtempSync(join(rootTmp, 'r4-denial-coalesce-'));
    const hmacKey = Buffer.from('audit-hmac-key-r4-denials-at-least-32-bytes-long-01');
    const store = new Store(dir, { auditHmacKey: hmacKey });
    store.appendAuditEvent({
      id: 'den-1',
      timestamp: '2026-12-30T10:00:00.000Z',
      actor: 'mallory',
      role: 'viewer',
      clientIp: '198.51.100.10',
      action: 'connector.delete',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'denied',
      detail: 'forbidden',
    });
    assert.equal(store.auditIntegrityStatus().denialsValid, true);
    store.close();

    // Case A: Tamper count column directly in SQLite (metadata still has count=1)
    const raw = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      raw.exec("UPDATE audit_denials SET count = 99 WHERE id = 'den-1'");
    } finally {
      raw.close();
    }
    const reopened = new Store(dir, { auditHmacKey: hmacKey });
    assert.equal(reopened.auditIntegrityStatus().denialsValid, false, 'mismatched count column must fail verification');

    // Ordinary coalescing within 60s window MUST NOT launder the invalid denial row back to valid
    reopened.appendAuditEvent({
      id: 'den-2',
      timestamp: '2026-12-30T10:00:10.000Z',
      actor: 'mallory',
      role: 'viewer',
      clientIp: '198.51.100.10',
      action: 'connector.delete',
      targetType: 'connector',
      targetId: 'c-2',
      outcome: 'denied',
      detail: 'forbidden again',
    });
    assert.equal(reopened.auditIntegrityStatus().denialsValid, false, 'coalescing after tampering must stay invalid');
    // Subsequent operational write also sees checkpoint/denial mismatch and refuses to re-sign
    reopened.appendAuditEvent({
      id: 'op-after-den-tamper',
      timestamp: '2026-12-30T10:00:20.000Z',
      actor: 'alice',
      role: 'admin',
      action: 'connector.sync',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'succeeded',
      detail: 'sync',
    });
    assert.equal(reopened.auditIntegrityStatus().denialsValid, false);
    assert.equal(reopened.auditIntegrityStatus().valid, false, 'checkpoint must not be re-signed after tampered denial');
    reopened.close();

    // Case B: Tamper metadata JSON on a denial row and verify coalescing cannot restore valid status
    const dir2 = mkdtempSync(join(rootTmp, 'r4-denial-meta-'));
    const s2 = new Store(dir2, { auditHmacKey: hmacKey });
    s2.appendAuditEvent({
      id: 'den-m1',
      timestamp: '2026-12-30T11:00:00.000Z',
      actor: 'mallory',
      role: 'viewer',
      action: 'connector.delete',
      targetType: 'connector',
      targetId: 'c-1',
      outcome: 'denied',
      detail: 'forbidden',
    });
    s2.close();
    const raw2 = new DatabaseSync(join(dir2, 'platform-visualizer.db'));
    try {
      raw2.exec(`UPDATE audit_denials SET metadata = '{"tampered":true}' WHERE id = 'den-m1'`);
    } finally {
      raw2.close();
    }
    const s2Re = new Store(dir2, { auditHmacKey: hmacKey });
    assert.equal(s2Re.auditIntegrityStatus().denialsValid, false);
    s2Re.appendAuditEvent({
      id: 'den-m2',
      timestamp: '2026-12-30T11:00:05.000Z',
      actor: 'mallory',
      role: 'viewer',
      action: 'connector.delete',
      targetType: 'connector',
      targetId: 'c-2',
      outcome: 'denied',
      detail: 'forbidden 2',
    });
    assert.equal(s2Re.auditIntegrityStatus().denialsValid, false, 'tampered denial metadata must stay invalid after coalescing attempt');
    s2Re.close();
  });

  test('pruneRetention deletes only contiguous expired prefix so out-of-order timestamps never delete unexpired records (Astra P1-02)', () => {
    const dir = mkdtempSync(join(rootTmp, 'r4-prune-prefix-'));
    const hmacKey = Buffer.from('audit-hmac-key-r4-prune-at-least-32-bytes-long-0123');
    const store = new Store(dir, { auditHmacKey: hmacKey });
    const events = [
      { id: 'p-1', timestamp: '2026-09-01T00:00:00.000Z' }, // expired
      { id: 'p-2', timestamp: '2026-09-15T00:00:00.000Z' }, // expired
      { id: 'p-3', timestamp: '2026-10-04T00:00:00.000Z' }, // UNEXPIRED (cutoff is 2026-10-03)
      { id: 'p-4', timestamp: '2026-10-02T00:00:00.000Z' }, // out-of-order clock skew after unexpired row
      { id: 'p-5', timestamp: '2026-10-10T00:00:00.000Z' }, // UNEXPIRED
    ];
    for (const ev of events) {
      store.appendAuditEvent({
        id: ev.id,
        timestamp: ev.timestamp,
        actor: 'alice',
        role: 'admin',
        action: 'connector.sync',
        targetType: 'connector',
        targetId: 'c-1',
        outcome: 'succeeded',
        detail: ev.id,
      });
    }
    const res = store.pruneRetention({
      auditDays: 90,
      now: new Date('2027-01-01T00:00:00.000Z'), // 90 days prior = 2026-10-03T00:00:00.000Z
    });
    assert.equal(res.auditDeleted, 2, 'must only delete the 2 contiguous expired prefix rows (p-1, p-2)');
    const remainingIds = store.listAuditEvents(10).map((e) => e.id);
    assert.ok(remainingIds.includes('p-3'), 'unexpired row p-3 must NEVER be deleted');
    assert.ok(remainingIds.includes('p-4'), 'row p-4 after unexpired p-3 must stay to preserve chain contiguity');
    assert.ok(remainingIds.includes('p-5'));
    assert.equal(store.auditIntegrityStatus().valid, true);
    store.close();
  });

  test('PV_REQUIRE_MANAGED_SECRETS=true and user input reject raw scrypt:v1: and enc:v1: storage envelopes before DB write (Astra P2-03 + R5-02)', async () => {
    const dir = mkdtempSync(join(rootTmp, 'r5-envelope-reject-'));
    const store = new Store(dir);
    const platform = new Platform(store, new Map([[dummyConnector.type, dummyConnector]]));
    const fakeHash = hashPushToken('not-actually-a-push-token');
    const fakeEnc = 'enc:v1:not-a-valid-ciphertext';

    // 1. User-supplied enc:v1: or scrypt:v1: on create() must reject BEFORE writing any DB row
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true', PV_ENCRYPTION_KEY: undefined }, () => {
      assert.throws(
        () =>
          platform.create({
            type: 'dummy',
            name: 'FakeHashNonPush',
            enabled: false,
            intervalMinutes: 15,
            config: { url: 'https://api.example.com', apiToken: fakeHash },
          }),
        /scrypt:v1:|PV_REQUIRE_MANAGED_SECRETS=true/,
      );
      assert.throws(
        () =>
          platform.create({
            type: 'dummy',
            name: 'FakeEncNonPush',
            enabled: false,
            intervalMinutes: 15,
            config: { url: 'https://api.example.com', apiToken: fakeEnc },
          }),
        /enc:v1:/,
      );
      assert.equal(store.list().length, 0, 'rejected connector create must commit zero rows');
    });

    // 2. Non-secret text field containing enc:v1: literal must not break store.list/get/delete/reconcile (Astra R6-02 + Carbon R6 P2-01)
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: undefined, PV_ENCRYPTION_KEY: KEY_1_HEX }, () => {
      const storeText = new Store(mkdtempSync(join(rootTmp, 'r6-nonsecret-enc-')));
      const platText = new Platform(storeText, new Map([[dummyConnector.type, dummyConnector]]));
      const created = platText.create({
        type: 'dummy',
        name: 'LiteralEncTextField',
        enabled: false,
        intervalMinutes: 15,
        config: { url: 'enc:v1:not-an-envelope-just-text', apiToken: 'real-secret' },
      });
      assert.equal(storeText.list().length, 1);
      assert.equal(storeText.get(created.id)?.config.url, 'enc:v1:not-an-envelope-just-text');
      assert.equal(storeText.get(created.id)?.config.apiToken, 'real-secret');
      assert.doesNotThrow(() => platText.reconcileSecretsForPolicy());
      assert.equal(platText.delete(created.id), true);
      void platText.stop();
      storeText.close();
    });

    // 3. Valid connector + advisor config must remain intact after rejected update()/saveAdvisorConfigWithDiff()
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: undefined, PV_ENCRYPTION_KEY: KEY_1_HEX }, () => {
      const storeEnc = new Store(mkdtempSync(join(rootTmp, 'r5-envelope-upd-')));
      const platEnc = new Platform(storeEnc, new Map([[dummyConnector.type, dummyConnector]]));
      const created = platEnc.create({
        type: 'dummy',
        name: 'GoodConn',
        enabled: false,
        intervalMinutes: 15,
        config: { url: 'https://api.example.com', apiToken: 'good-secret-value' },
      });
      platEnc.saveAdvisorConfigWithDiff({ provider: 'openai', model: 'gpt-4.1', apiKey: 'good-ai-key' });

      assert.throws(
        () => platEnc.update(created.id, { config: { url: 'https://api.example.com', apiToken: fakeEnc } }),
        /enc:v1:/,
      );
      assert.throws(
        () => platEnc.saveAdvisorConfigWithDiff({ provider: 'openai', model: 'gpt-4.1', apiKey: fakeEnc }),
        /enc:v1:/,
      );
      assert.equal(storeEnc.get(created.id)?.config.apiToken, 'good-secret-value');
      assert.equal(storeEnc.getAdvisorConfig()?.apiKey, 'good-ai-key');
      assert.doesNotThrow(() => platEnc.reconcileSecretsForPolicy());
      void platEnc.stop();
      storeEnc.close();
    });

    // 3. Pre-existing legacy DB row storing a scrypt:v1: literal on a non-push connector must fail startup reconciliation
    const raw = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      raw
        .prepare('INSERT INTO connectors (id, type, name, enabled, interval_minutes, config) VALUES (?, ?, ?, 0, 15, ?)')
        .run('legacy-scrypt-1', 'dummy', 'LegacyFakeHashNonPush', JSON.stringify({ url: 'https://api.example.com', apiToken: fakeHash }));
    } finally {
      raw.close();
    }
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true' }, () => {
      assert.throws(() => platform.reconcileSecretsForPolicy(), /PV_REQUIRE_MANAGED_SECRETS=true/);
    });

    await platform.stop();
    store.close();
  });

  test('retention and row-cap pruning refuse to delete tampered audit_log or audit_denials rows and preserve integrity failure (Astra R5-01)', () => {
    const hmacKey = Buffer.from('audit-hmac-key-r5-prune-tamper-at-least-32-bytes-01');

    // Path 1: Retention prune on tampered audit_log row
    const d1 = mkdtempSync(join(rootTmp, 'r5-ret-log-'));
    const s1 = new Store(d1, { auditHmacKey: hmacKey });
    s1.appendAuditEvent({ id: 'r1', timestamp: '2026-12-20T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '1', outcome: 'succeeded', detail: 'ok1' });
    s1.appendAuditEvent({ id: 'r2', timestamp: '2026-12-25T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '2', outcome: 'succeeded', detail: 'ok2' });
    assert.equal(s1.auditIntegrityStatus().valid, true);
    s1.close();
    const raw1 = new DatabaseSync(join(d1, 'platform-visualizer.db'));
    try {
      raw1.exec("UPDATE audit_log SET timestamp = '2025-01-01T00:00:00.000Z' WHERE id = 'r1'");
    } finally {
      raw1.close();
    }
    const s1Re = new Store(d1, { auditHmacKey: hmacKey });
    assert.equal(s1Re.auditIntegrityStatus().valid, false);
    const pr1 = s1Re.pruneRetention({ auditDays: 90, now: new Date('2026-12-30T00:00:00.000Z') });
    assert.equal(pr1.auditDeleted, 0, 'retention must NOT delete tampered operational row');
    assert.equal(s1Re.auditIntegrityStatus().valid, false, 'retention must NOT restore valid=true');
    s1Re.close();
    const s1Re2 = new Store(d1, { auditHmacKey: hmacKey });
    assert.equal(s1Re2.auditIntegrityStatus().valid, false, 'invalid state must persist across reopen');
    s1Re2.close();

    // Path 2: Retention prune on tampered audit_denials row
    const d2 = mkdtempSync(join(rootTmp, 'r5-ret-den-'));
    const s2 = new Store(d2, { auditHmacKey: hmacKey });
    s2.appendAuditEvent({ id: 'd1', timestamp: '2026-12-20T00:00:00.000Z', actor: 'm', role: 'viewer', action: 'x', targetType: 't', targetId: '1', outcome: 'denied', detail: 'no1' }, 100, { denialCoalesceWindowMs: 0 });
    s2.appendAuditEvent({ id: 'd2', timestamp: '2026-12-25T00:00:00.000Z', actor: 'm', role: 'viewer', action: 'y', targetType: 't', targetId: '2', outcome: 'denied', detail: 'no2' }, 100, { denialCoalesceWindowMs: 0 });
    s2.close();
    const raw2 = new DatabaseSync(join(d2, 'platform-visualizer.db'));
    try {
      raw2.exec("UPDATE audit_denials SET timestamp = '2025-01-01T00:00:00.000Z' WHERE id = 'd1'");
    } finally {
      raw2.close();
    }
    const s2Re = new Store(d2, { auditHmacKey: hmacKey });
    assert.equal(s2Re.auditIntegrityStatus().denialsValid, false);
    s2Re.pruneRetention({ auditDays: 90, now: new Date('2026-12-30T00:00:00.000Z') });
    assert.equal(s2Re.auditIntegrityStatus().denialsValid, false, 'retention must NOT delete tampered denial row or restore denialsValid');
    s2Re.close();
    const s2Re2 = new Store(d2, { auditHmacKey: hmacKey });
    assert.equal(s2Re2.auditIntegrityStatus().denialsValid, false);
    s2Re2.close();

    // Path 3: Row-cap eviction on tampered audit_log row
    const d3 = mkdtempSync(join(rootTmp, 'r5-cap-log-'));
    const s3 = new Store(d3, { auditHmacKey: hmacKey });
    s3.appendAuditEvent({ id: 'c1', timestamp: '2026-12-20T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '1', outcome: 'succeeded', detail: 'orig' }, 2);
    s3.appendAuditEvent({ id: 'c2', timestamp: '2026-12-21T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '2', outcome: 'succeeded', detail: 'ok2' }, 2);
    s3.close();
    const raw3 = new DatabaseSync(join(d3, 'platform-visualizer.db'));
    try {
      raw3.exec("UPDATE audit_log SET detail = 'tampered' WHERE id = 'c1'");
    } finally {
      raw3.close();
    }
    const s3Re = new Store(d3, { auditHmacKey: hmacKey });
    assert.equal(s3Re.auditIntegrityStatus().valid, false);
    s3Re.appendAuditEvent({ id: 'c3', timestamp: '2026-12-22T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '3', outcome: 'succeeded', detail: 'ok3' }, 2);
    assert.equal(s3Re.auditIntegrityStatus().valid, false, 'row-cap eviction must NOT evict tampered operational row');
    assert.equal(s3Re.listAuditEvents(10).length, 3, 'tampered row c1 must remain preserved');
    s3Re.close();

    // Path 4: Row-cap eviction on tampered audit_denials row
    const d4 = mkdtempSync(join(rootTmp, 'r5-cap-den-'));
    const s4 = new Store(d4, { auditHmacKey: hmacKey });
    s4.appendAuditEvent({ id: 'cd1', timestamp: '2026-12-20T00:00:00.000Z', actor: 'm1', role: 'viewer', action: 'x', targetType: 't', targetId: '1', outcome: 'denied', detail: 'orig' }, 100, { denialCoalesceWindowMs: 0, maxDenialRows: 2 });
    s4.appendAuditEvent({ id: 'cd2', timestamp: '2026-12-21T00:00:00.000Z', actor: 'm2', role: 'viewer', action: 'x', targetType: 't', targetId: '2', outcome: 'denied', detail: 'ok2' }, 100, { denialCoalesceWindowMs: 0, maxDenialRows: 2 });
    s4.close();
    const raw4 = new DatabaseSync(join(d4, 'platform-visualizer.db'));
    try {
      raw4.exec("UPDATE audit_denials SET detail = 'tampered' WHERE id = 'cd1'");
    } finally {
      raw4.close();
    }
    const s4Re = new Store(d4, { auditHmacKey: hmacKey });
    assert.equal(s4Re.auditIntegrityStatus().denialsValid, false);
    s4Re.appendAuditEvent({ id: 'cd3', timestamp: '2026-12-22T00:00:00.000Z', actor: 'm3', role: 'viewer', action: 'x', targetType: 't', targetId: '3', outcome: 'denied', detail: 'ok3' }, 100, { denialCoalesceWindowMs: 0, maxDenialRows: 2 });
    assert.equal(s4Re.auditIntegrityStatus().denialsValid, false, 'row-cap eviction must NOT evict tampered denial row');
    assert.equal(s4Re.listAuditEvents(10, { outcome: 'denied' }).length, 3, 'tampered denial cd1 must remain preserved');
    s4Re.close();

    // Path 5 (Astra R6-01a): Mixed-table retention (valid expired audit_log + tampered expired audit_denials) must delete NEITHER table
    const d5 = mkdtempSync(join(rootTmp, 'r6-mixed-prune-'));
    const s5 = new Store(d5, { auditHmacKey: hmacKey });
    s5.appendAuditEvent({ id: 'm1', timestamp: '2026-01-01T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '1', outcome: 'succeeded', detail: 'ok1' });
    s5.appendAuditEvent({ id: 'm2', timestamp: '2026-12-25T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '2', outcome: 'succeeded', detail: 'ok2' });
    s5.appendAuditEvent({ id: 'md1', timestamp: '2026-01-01T00:00:00.000Z', actor: 'm', role: 'viewer', action: 'x', targetType: 't', targetId: '1', outcome: 'denied', detail: 'no1' }, 100, { denialCoalesceWindowMs: 0 });
    const anchorBefore5 = s5.auditIntegrityStatus().anchor;
    s5.close();
    const raw5 = new DatabaseSync(join(d5, 'platform-visualizer.db'));
    try {
      raw5.exec("UPDATE audit_denials SET detail = 'tampered-denial' WHERE id = 'md1'");
    } finally {
      raw5.close();
    }
    const s5Re = new Store(d5, { auditHmacKey: hmacKey });
    const pr5 = s5Re.pruneRetention({ auditDays: 90, now: new Date('2026-12-30T00:00:00.000Z') });
    assert.equal(pr5.auditDeleted, 0, 'mixed-table retention must NOT delete valid audit_log rows when denial verification fails');
    assert.equal(s5Re.auditIntegrityStatus().anchor, anchorBefore5, 'chain_anchor must NOT advance when denial verification fails');
    assert.equal(s5Re.auditIntegrityStatus().denialsValid, false);
    s5Re.close();

    // Path 6 (Astra R6-01b): Surviving row with NULL prev_hash in keyed mode must block retention pruning
    const d6 = mkdtempSync(join(rootTmp, 'r6-null-prev-'));
    const s6 = new Store(d6, { auditHmacKey: hmacKey });
    s6.appendAuditEvent({ id: 'n1', timestamp: '2026-01-01T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '1', outcome: 'succeeded', detail: 'ok1' });
    s6.appendAuditEvent({ id: 'n2', timestamp: '2026-12-25T00:00:00.000Z', actor: 'a', role: 'admin', action: 'x', targetType: 't', targetId: '2', outcome: 'succeeded', detail: 'ok2' });
    const anchorBefore6 = s6.auditIntegrityStatus().anchor;
    s6.close();
    const raw6 = new DatabaseSync(join(d6, 'platform-visualizer.db'));
    try {
      raw6.exec("UPDATE audit_log SET prev_hash = NULL WHERE id = 'n2'");
    } finally {
      raw6.close();
    }
    const s6Re = new Store(d6, { auditHmacKey: hmacKey });
    const pr6 = s6Re.pruneRetention({ auditDays: 90, now: new Date('2026-12-30T00:00:00.000Z') });
    assert.equal(pr6.auditDeleted, 0, 'surviving row with NULL prev_hash must block retention pruning in keyed mode');
    assert.equal(s6Re.auditIntegrityStatus().anchor, anchorBefore6);
    assert.equal(s6Re.auditIntegrityStatus().valid, false);
    s6Re.close();
  });

  test('advisor.getConfig() readiness enforces enterprise PV_ALLOWED_ENV_REFS policy (Astra R5-05)', async () => {
    const dir = mkdtempSync(join(rootTmp, 'r5-adv-readiness-'));
    const store = new Store(dir);
    const platform = new Platform(store, new Map([[dummyConnector.type, dummyConnector]]));
    store.saveAdvisorConfig({ provider: 'openai', model: 'gpt-4.1', baseUrl: '', deployment: '', apiVersion: '', apiKey: '' });

    await withEnv({ PV_ENTERPRISE_MODE: 'true', OPENAI_API_KEY: 'sk-test-123456', PV_ALLOWED_ENV_REFS: undefined }, () => {
      const cfg = platform.advisorConfig();
      assert.equal(cfg.apiKeySet, false, 'unbound default env key must not report apiKeySet=true in enterprise mode');
      assert.equal(cfg.configured, false, 'unbound default env key must not report configured=true in enterprise mode');
    });

    await withEnv({ PV_ENTERPRISE_MODE: 'true', OPENAI_API_KEY: 'sk-test-123456', PV_ALLOWED_ENV_REFS: 'OPENAI_API_KEY=ai' }, () => {
      const cfg = platform.advisorConfig();
      assert.equal(cfg.apiKeySet, true);
      assert.equal(cfg.configured, true);
    });

    await platform.stop();
    store.close();
  });

  test('enterprise AI credential resolution requires PV_ALLOWED_ENV_REFS for both explicit and implicit default provider keys (Astra P2-04)', async () => {
    const baseCfg = { provider: 'openai' as const, model: 'gpt-4.1', baseUrl: '', deployment: '', apiVersion: '', apiKey: '' };
    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        OPENAI_API_KEY: 'sk-test-enterprise-openai-key-123456',
        PV_ALLOWED_ENV_REFS: undefined,
      },
      () => {
        // Explicit env:OPENAI_API_KEY without binding must reject
        assert.throws(
          () => resolveAiKey({ ...baseCfg, apiKey: 'env:OPENAI_API_KEY' }),
          /PV_ALLOWED_ENV_REFS/,
        );
        // Implicit fallback to OPENAI_API_KEY without binding must also reject
        assert.throws(
          () => resolveAiKey(baseCfg),
          /PV_ALLOWED_ENV_REFS/,
        );
      },
    );

    // Unrelated allowlist (no OPENAI_API_KEY=ai) must still reject implicit fallback
    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        OPENAI_API_KEY: 'sk-test-enterprise-openai-key-123456',
        PV_ALLOWED_ENV_REFS: 'PV_SECRET_OTHER=type:kubernetes',
      },
      () => {
        assert.throws(() => resolveAiKey(baseCfg), /PV_ALLOWED_ENV_REFS/);
      },
    );

    // Explicit OPENAI_API_KEY=ai binding permits both explicit and implicit resolution
    await withEnv(
      {
        PV_ENTERPRISE_MODE: 'true',
        OPENAI_API_KEY: 'sk-test-enterprise-openai-key-123456',
        PV_ALLOWED_ENV_REFS: 'OPENAI_API_KEY=ai',
      },
      () => {
        assert.equal(resolveAiKey({ ...baseCfg, apiKey: 'env:OPENAI_API_KEY' }), 'sk-test-enterprise-openai-key-123456');
        assert.equal(resolveAiKey(baseCfg), 'sk-test-enterprise-openai-key-123456');
      },
    );
  });

  test('GDPR erasure preserves cross-connector shared-key merging, resolver continuity, active ledger budgets, and scrubs nested incident rca/inspectedTarget/executionPlan (Astra R7 P2 + Fable R7 P2-A/P3)', () => {
    const dir = mkdtempSync(join(rootTmp, 'r7-erasure-full-'));
    const store = new Store(dir);
    const conn1 = store.create({ type: 'inventory', name: 'Inv1', enabled: true, intervalMinutes: 15, config: {} });
    const conn2 = store.create({ type: 'inventory', name: 'Inv2', enabled: true, intervalMinutes: 15, config: {} });

    // Two connectors share `keys: ['host:dana@corp.example']` and `addresses: ['dana@corp.example']`
    // so resolveSources merges them into ONE VM before erasure — and MUST still merge them into ONE VM after erasure!
    store.recordSuccess(
      conn1,
      {
        entities: [
          {
            id: 'vm:dana@corp.example',
            kind: 'vm',
            name: 'workstation (dana@corp.example)',
            keys: ['host:dana@corp.example'],
            addresses: ['dana@corp.example'],
            addressScope: 'scope:dana@corp.example',
            listens: [{ port: 443, address: 'dana@corp.example', on: 'scope:dana@corp.example' }],
            attributes: { owner: 'dana@corp.example', 'tag:dana@corp.example': 'true' },
            status: 'up',
          },
          { id: 'svc:api', kind: 'service', name: 'api', status: 'up' },
        ],
        links: [
          { from: 'vm:dana@corp.example', to: 'svc:api', relation: 'connects_to', redundant: 'pool:dana@corp.example' },
          { from: 'svc:api', to: { address: 'dana@corp.example', port: 443 }, relation: 'connects_to', redundant: 'pool:dana@corp.example' },
          { from: 'svc:api', to: { name: 'dana@corp.example' }, relation: 'connects_to' },
        ],
        access: {
          identities: [{ id: 'user:dana@corp.example', kind: 'user', name: 'Dana', email: 'dana@corp.example' }],
          scopes: [{ id: 'scope:dana@corp.example', kind: 'project', name: 'Sandbox dana@corp.example', contains: ['vm:dana@corp.example'] }],
          grants: [{ identity: 'user:dana@corp.example', on: ['scope:dana@corp.example', 'vm:dana@corp.example'], role: 'editor', level: 'write' }],
        },
      },
      [],
    );
    store.recordSuccess(
      conn2,
      {
        entities: [
          {
            id: 'node:dana@corp.example',
            kind: 'vm',
            name: 'workstation (dana@corp.example)',
            keys: ['host:dana@corp.example'],
            addresses: ['dana@corp.example'],
            status: 'up',
          },
        ],
        links: [],
      },
      [],
    );

    const preResolved = resolveSources(store.snapshots());
    const preVms = preResolved.topology.entities.filter((e) => e.kind === 'vm');
    assert.equal(preVms.length, 1, 'two connectors sharing host key must resolve to 1 merged VM before erasure');
    const resolvedId = preVms[0]!.id;
    const connTypes = new Map([
      [conn1, 'inventory'],
      [conn2, 'inventory'],
    ]);
    const initialDiff = diffTopologyStates(undefined, preResolved.topology, connTypes, '2026-12-30T00:00:00.000Z');
    store.saveEntityStates(initialDiff.next);
    store.saveFailureStreaks({ [resolvedId]: 2 });
    store.recordEntityChanges([
      {
        id: 'chg-dana-1',
        timestamp: '2026-12-30T00:00:00.000Z',
        entityId: resolvedId,
        entityKind: 'vm',
        entityName: 'workstation (dana@corp.example)',
        connectorTypes: ['inventory'],
        changeType: 'status_changed',
        summary: 'dana@corp.example transitioned',
        before: { 'owner:dana@corp.example': 'dana@corp.example' },
      },
    ]);
    // Terminal incident with populated rca, inspectedTarget, and plannedRemediations.executionPlan
    store.createIncident({
      id: 'inc-dana-resolved',
      entityId: resolvedId,
      canonicalTargetKey: `entity:${resolvedId}`,
      inspectedTarget: {
        entityId: resolvedId,
        sourceEntityId: resolvedId,
        connectorId: conn1,
        namespace: 'ns:dana@corp.example',
        resourceName: 'vm:dana@corp.example',
        pinnedNodeIdentityKeys: ['host:dana@corp.example'],
        pinnedRawIds: [resolvedId],
      },
      entityKind: 'vm',
      entityName: 'workstation (dana@corp.example)',
      correlatedEntityIds: [resolvedId],
      playbookId: 'pb-1',
      playbookName: 'Restart',
      mode: 'approval_required',
      status: 'resolved',
      severity: 'medium',
      openedAt: '2026-12-30T00:00:00.000Z',
      updatedAt: '2026-12-30T00:10:00.000Z',
      resolvedAt: '2026-12-30T00:10:00.000Z',
      resolvedBy: 'ops-user',
      triggeredBy: 'ops-user',
      triggerReason: 'healthcheck failed for dana@corp.example',
      attemptCount: 1,
      restored: true,
      timeline: [],
      plannedRemediations: [
        {
          stepId: 's-1',
          action: 'k8s_restart_workload',
          title: 'Restart dana@corp.example workload',
          target: 'vm:dana@corp.example',
          rationale: 'Recover dana@corp.example',
          params: { owner: 'dana@corp.example', 'label:dana@corp.example': '1' },
          status: 'executed',
          result: 'Restarted dana@corp.example',
          executionPlan: {
            operationId: 'op-1',
            clusterName: 'cluster dana@corp.example',
            connectorId: conn1,
            namespace: 'ns:dana@corp.example',
            resourceKind: 'Deployment',
            resourceName: 'deploy:dana@corp.example',
            resourceUid: 'uid-1',
            targetEntityId: resolvedId,
            sourceEntityId: resolvedId,
            expectedResourceVersion: '10',
            restoredImages: ['registry/dana@corp.example:v1'],
            diffSummary: ['restarted dana@corp.example'],
            capturedAt: '2026-12-30T00:00:00.000Z',
            expiresAt: '2026-12-30T01:00:00.000Z',
            playbookId: 'pb-1',
          },
        },
      ],
      rca: {
        summary: 'Root cause for dana@corp.example',
        rootCauseCategory: 'dependency_outage',
        rootCause: 'Host dana@corp.example unresponsive',
        confidence: 'high',
        generatedBy: 'heuristic',
        changeCorrelation: { changeDetected: false, summary: 'No changes on dana@corp.example' },
        impact: {
          entityId: resolvedId,
          entityName: 'workstation (dana@corp.example)',
          downstreamDown: ['child dana@corp.example'],
          downstreamAtRisk: ['edge dana@corp.example'],
          observedDown: ['workstation (dana@corp.example)'],
        },
        evidence: ['probe failed on dana@corp.example'],
        hypotheses: [
          {
            category: 'dependency_outage',
            summary: 'Hypothesis for dana@corp.example',
            confidence: 'high',
            supportingEvidence: ['log from dana@corp.example'],
          },
        ],
        restorationActions: ['restart dana@corp.example'],
        preventiveActions: ['monitor dana@corp.example'],
        generatedAt: '2026-12-30T00:02:00.000Z',
      },
      version: 1,
    });
    // Active incident on a separate entity keeps ALL its target ledger rows unified (Fable R8 P3-3)
    const activeTargetId = `${conn1}:vm:active-dana@corp.example`;
    store.createIncident({
      id: 'inc-dana-active',
      entityId: activeTargetId,
      canonicalTargetKey: `entity:${activeTargetId}`,
      entityKind: 'vm',
      entityName: 'active (dana@corp.example)',
      correlatedEntityIds: [],
      playbookId: 'pb-1',
      playbookName: 'Restart',
      mode: 'approval_required',
      status: 'awaiting_approval',
      severity: 'medium',
      openedAt: '2026-12-30T00:05:00.000Z',
      updatedAt: '2026-12-30T00:05:00.000Z',
      triggeredBy: 'ops-user',
      triggerReason: 'active check',
      attemptCount: 1,
      restored: false,
      timeline: [],
      plannedRemediations: [],
      version: 1,
    });
    store.recordRemediationAttempt({
      id: 'rl-dana-resolved',
      timestamp: '2026-12-30T00:05:00.000Z',
      canonicalTargetKey: `entity:${resolvedId}`,
      entityId: resolvedId,
      incidentId: 'inc-dana-resolved',
      operationId: 'op-1',
      action: 'k8s_restart_workload',
      outcome: 'executed',
    });
    store.recordRemediationAttempt({
      id: 'rl-dana-active-prior',
      timestamp: '2026-12-30T00:04:00.000Z',
      canonicalTargetKey: `entity:${activeTargetId}`,
      entityId: activeTargetId,
      incidentId: 'inc-dana-prior-closed',
      operationId: 'op-2a',
      action: 'k8s_restart_workload',
      outcome: 'executed',
    });
    store.recordRemediationAttempt({
      id: 'rl-dana-active',
      timestamp: '2026-12-30T00:06:00.000Z',
      canonicalTargetKey: `entity:${activeTargetId}`,
      entityId: activeTargetId,
      incidentId: 'inc-dana-active',
      operationId: 'op-2',
      action: 'k8s_restart_workload',
      outcome: 'executing',
    });

    const result = store.eraseIdentityData('dana@corp.example');
    assert.equal(result.snapshotsUpdated, 2);
    assert.equal(result.skippedActiveIncidents, 1);

    // 1. Cross-connector shared key equivalence preserved: still 1 merged VM, ZERO appeared/disappeared churn!
    const postResolved = resolveSources(store.snapshots());
    const postVms = postResolved.topology.entities.filter((e) => e.kind === 'vm');
    assert.equal(postVms.length, 1, 'two connectors sharing erased key MUST still merge into 1 VM');
    const postResolvedId = postVms[0]!.id;
    const states = store.getEntityStates()!;
    assert.doesNotMatch(JSON.stringify(states), /dana@corp\.example/i);
    assert.ok(states[postResolvedId], 'entity_states must match exact post-erasure merged ID');
    const postDiff = diffTopologyStates(states, postResolved.topology, connTypes, '2026-12-30T00:15:00.000Z');
    const appearDisappear = postDiff.changes.filter((c) => c.changeType === 'appeared' || c.changeType === 'disappeared');
    assert.equal(appearDisappear.length, 0, 'cross-connector + external-link erasure must produce ZERO appeared/disappeared churn');

    // 2. Raw terminal incident row in SQLite must contain ZERO occurrences of erased identifier
    const rawCheck = new DatabaseSync(join(dir, 'platform-visualizer.db'));
    try {
      const incRow = rawCheck.prepare("SELECT entity_id, canonical_target_key, incident FROM incidents WHERE id = 'inc-dana-resolved'").get() as {
        entity_id: string;
        canonical_target_key: string;
        incident: string;
      };
      assert.doesNotMatch(incRow.entity_id, /dana@corp\.example/i);
      assert.doesNotMatch(incRow.canonical_target_key, /dana@corp\.example/i);
      assert.doesNotMatch(incRow.incident, /dana@corp\.example/i, 'zero residuals allowed anywhere in terminal incident JSON');
      const parsedInc = JSON.parse(incRow.incident) as { triggeredBy: string };
      assert.equal(parsedInc.triggeredBy, 'ops-user', 'SoD attribution must remain intact');

      // 3. Resolved ledger row is rekeyed with zero residuals; active incident ledger row stays intact
      const resolvedLedger = rawCheck.prepare("SELECT entity_id, canonical_target_key FROM remediation_ledger WHERE id = 'rl-dana-resolved'").get() as {
        entity_id: string;
        canonical_target_key: string;
      };
      assert.doesNotMatch(JSON.stringify(resolvedLedger), /dana@corp\.example/i);
      assert.equal(resolvedLedger.entity_id, postResolvedId);
      const activeLedger = rawCheck.prepare("SELECT entity_id, canonical_target_key FROM remediation_ledger WHERE id IN ('rl-dana-active', 'rl-dana-active-prior')").all() as {
        entity_id: string;
        canonical_target_key: string;
      }[];
      assert.equal(activeLedger.length, 2);
      assert.ok(activeLedger.every((r) => r.canonical_target_key === `entity:${activeTargetId}`), 'all ledger rows sharing an active incident target key must stay unified');
    } finally {
      rawCheck.close();
    }

    store.close();
  });

  test('GDPR erasure preserves reserved-key trust boundaries, EXCLUSIVE_KEYS, normalized address matching, external: address/network IDs, and ephemeral non-reversible hashes (Astra R8 P2 + Fable R8 P2/P3)', () => {
    // 1. Reserved-key trust separation: authoritative proxmox + untrusted push sharing `pve-node:dana-laptop`
    //    must stay 2 entities before AND after erasure, and post-erasure push carrying the erased key must NOT merge.
    const d1 = mkdtempSync(join(rootTmp, 'r8-reserved-key-'));
    const s1 = new Store(d1);
    const pveId = s1.create({ type: 'proxmox', name: 'PVE', enabled: true, intervalMinutes: 15, config: {} });
    const pushId = s1.create({ type: 'push', name: 'UntrustedPush', enabled: true, intervalMinutes: 15, config: {} });
    s1.recordSuccess(
      pveId,
      {
        entities: [{ id: 'node:1', kind: 'hypervisor', name: 'pve1', keys: ['pve-node:dana-laptop'], status: 'up' }],
        links: [],
      },
      [],
    );
    s1.recordSuccess(
      pushId,
      {
        entities: [
          {
            id: 'spoof:1',
            kind: 'hypervisor',
            name: 'spoofed',
            keys: ['pve-node:dana-laptop'],
            addresses: ['10.6.6.6'],
            attributes: { injected: 'true' },
            status: 'up',
          },
        ],
        links: [],
      },
      [],
    );
    assert.equal(resolveSources(s1.snapshots()).topology.entities.length, 2, 'must be 2 entities before erasure');
    s1.eraseIdentityData('dana-laptop');
    const postSnaps1 = s1.snapshots();
    const pveKeyAfter = postSnaps1.find((s) => s.connectorId === pveId)!.snapshot.entities[0]!.keys![0]!;
    assert.match(pveKeyAfter, /^pve-node:erased-key:[0-9a-f]{12}$/, 'reserved prefix pve-node: must be preserved');
    assert.equal(resolveSources(postSnaps1).topology.entities.length, 2, 'push MUST still be blocked from merging onto reserved key after erasure');
    // Post-erasure push submitting the exact erased key MUST STILL stay 2 entities
    s1.recordSuccess(
      pushId,
      {
        entities: [{ id: 'spoof:2', kind: 'hypervisor', name: 'spoof2', keys: [pveKeyAfter], status: 'up' }],
        links: [],
      },
      [],
    );
    assert.equal(resolveSources(s1.snapshots()).topology.entities.length, 2, 'post-erasure push with erased reserved key must NOT merge');
    s1.close();

    // 2. EXCLUSIVE_KEYS separation: two VMs sharing machine-id with distinct gcp: keys must stay 2 entities
    const d2 = mkdtempSync(join(rootTmp, 'r8-exclusive-keys-'));
    const s2 = new Store(d2);
    const gcpId = s2.create({ type: 'gcp', name: 'GCP', enabled: true, intervalMinutes: 15, config: {} });
    s2.recordSuccess(
      gcpId,
      {
        entities: [
          {
            id: 'vm1',
            kind: 'vm',
            name: 'vm1',
            keys: ['machine-id:dana@corp.example/shared', 'gcp:dana@corp.example/vm1'],
            status: 'up',
          },
          {
            id: 'vm2',
            kind: 'vm',
            name: 'vm2',
            keys: ['machine-id:dana@corp.example/shared', 'gcp:dana@corp.example/vm2'],
            status: 'up',
          },
        ],
        links: [],
      },
      [],
    );
    assert.equal(resolveSources(s2.snapshots()).topology.entities.length, 2);
    const res2 = s2.eraseIdentityData('dana@corp.example');
    assert.equal(res2.snapshotsUpdated, 1, 'EXCLUSIVE_KEYS fixture must actually rewrite the matched keys');
    const gcpEntitiesAfter = s2.snapshots()[0]!.snapshot.entities;
    assert.match(gcpEntitiesAfter[0]!.keys![0]!, /^machine-id:erased-key:[0-9a-f]{12}$/);
    assert.match(gcpEntitiesAfter[0]!.keys![1]!, /^gcp:erased-key:[0-9a-f]{12}$/);
    assert.match(gcpEntitiesAfter[1]!.keys![1]!, /^gcp:erased-key:[0-9a-f]{12}$/);
    assert.notEqual(gcpEntitiesAfter[0]!.keys![1], gcpEntitiesAfter[1]!.keys![1]);
    assert.equal(resolveSources(s2.snapshots()).topology.entities.length, 2, 'distinct exclusive gcp: keys must stay 2 VMs after erasure');
    s2.close();

    // 2b. Reserved & exclusive scheme names (e.g. erasing "Azure" or "uuid") must preserve trust separation & EXCLUSIVE_KEYS
    const d2b = mkdtempSync(join(rootTmp, 'r9-scheme-name-erasure-'));
    const s2b = new Store(d2b);
    const azId = s2b.create({ type: 'azure', name: 'Azure', enabled: true, intervalMinutes: 15, config: {} });
    const pushAzId = s2b.create({ type: 'push', name: 'Push', enabled: true, intervalMinutes: 15, config: {} });
    s2b.recordSuccess(
      azId,
      {
        entities: [
          { id: 'az-vm-1', kind: 'vm', name: 'Azure VM 1', keys: ['azure:/subs/1/rg/azure/vm1', 'uuid:uuid/host1'], status: 'up' },
          { id: 'az-vm-2', kind: 'vm', name: 'Azure VM 2', keys: ['azure:/subs/1/rg/prod/vm2', 'machine-id:shared-mid', 'uuid:uuid/host2'], status: 'up' },
        ],
        links: [],
      },
      [],
    );
    s2b.recordSuccess(
      pushAzId,
      {
        entities: [
          { id: 'spoof-az', kind: 'vm', name: 'spoof', keys: ['azure:/subs/1/rg/azure/vm1', 'azure:/subs/1/rg/prod/vm2'], status: 'up' },
          { id: 'az-vm-3', kind: 'vm', name: 'spoof-uuid', keys: ['machine-id:shared-mid', 'uuid:uuid/host1'], status: 'up' },
        ],
        links: [],
      },
      [],
    );
    assert.equal(resolveSources(s2b.snapshots()).topology.entities.length, 4);
    s2b.eraseIdentityData('Azure');
    s2b.eraseIdentityData('uuid');
    const azSnapsAfter = s2b.snapshots();
    const azEntitiesAfter = azSnapsAfter.find((s) => s.connectorId === azId)!.snapshot.entities;
    const azKeyAfter = azEntitiesAfter[0]!.keys![0]!;
    assert.match(azKeyAfter, /^azure:erased-key:[0-9a-f]{12}$/, 'erasing "Azure" must preserve azure: reserved prefix');
    assert.equal(azEntitiesAfter[1]!.keys![0]!, 'azure:/subs/1/rg/prod/vm2', 'reserved scheme prefix alone must not trigger unprefixed rekeying');
    assert.match(azEntitiesAfter[0]!.keys![1]!, /^uuid:erased-key:[0-9a-f]{12}$/, 'erasing "uuid" must preserve uuid: exclusive prefix');
    assert.match(azEntitiesAfter[1]!.keys![2]!, /^uuid:erased-key:[0-9a-f]{12}$/, 'erasing "uuid" must preserve uuid: exclusive prefix on second VM');
    assert.notEqual(azEntitiesAfter[0]!.keys![1], azEntitiesAfter[1]!.keys![2]);
    assert.equal(resolveSources(azSnapsAfter).topology.entities.length, 4, 'erasing scheme names must not merge untrusted push or exclusive uuid entities');
    s2b.recordSuccess(
      pushAzId,
      {
        entities: [{ id: 'spoof-az-2', kind: 'vm', name: 'spoof2', keys: [azKeyAfter], status: 'up' }],
        links: [],
      },
      [],
    );
    assert.equal(resolveSources(s2b.snapshots()).topology.entities.length, 3, 'subsequent push replaying erased azure: key must stay separate from the 2 azure VMs');
    s2b.close();

    // 2c. Scheme-qualified identifiers (mac:, machine-id:, aws:) MUST still rekey reserved/exclusive keys
    //     while preserving their protected prefixes, and matching network `cidr` values must be rekeyed
    //     to a shared opaque token so networks merged by range stay merged across connectors.
    const d2c = mkdtempSync(join(rootTmp, 'r10-scheme-qualified-'));
    const s2c = new Store(d2c);
    const awsId = s2c.create({ type: 'aws', name: 'AWS', enabled: true, intervalMinutes: 15, config: {} });
    const invNetId = s2c.create({ type: 'inventory', name: 'InvNet', enabled: true, intervalMinutes: 15, config: {} });
    s2c.recordSuccess(
      awsId,
      {
        entities: [
          {
            id: 'host:1',
            kind: 'server',
            name: 'prod-box',
            keys: [
              'mac:aa:bb:cc:dd:ee:ff',
              'machine-id:4c4c4544004a3510',
              'aws:arn:aws:iam::123456789012:user/dana',
              'host:shared-srv',
            ],
            status: 'up',
          },
          { id: 'net:solo', kind: 'network', name: 'host-route', cidr: '10.77.0.1/32', status: 'up' },
        ],
        links: [{ from: 'host:1', to: 'net:solo', relation: 'attached_to' }],
      },
      [],
    );
    s2c.recordSuccess(
      invNetId,
      {
        entities: [
          { id: 'srv:1', kind: 'server', name: 'prod-box', keys: ['host:shared-srv'], status: 'up' },
          { id: 'net:dup', kind: 'network', name: 'host-route-dup', cidr: '10.77.0.1/32', status: 'up' },
        ],
        links: [{ from: 'srv:1', to: 'net:dup', relation: 'attached_to' }],
      },
      [],
    );
    assert.equal(resolveSources(s2c.snapshots()).topology.entities.filter((e) => e.kind === 'network').length, 1);
    const rMac = s2c.eraseIdentityData('mac:aa:bb:cc:dd:ee:ff');
    const rMid = s2c.eraseIdentityData('machine-id:4c4c4544004a3510');
    const rAws = s2c.eraseIdentityData('aws:arn:aws:iam::123456789012:user/dana');
    const rCidr = s2c.eraseIdentityData('10.77.0.1');
    assert.equal(rMac.snapshotsUpdated, 1, 'scheme-qualified mac: identifier must rekey');
    assert.equal(rMid.snapshotsUpdated, 1, 'scheme-qualified machine-id: identifier must rekey');
    assert.equal(rAws.snapshotsUpdated, 1, 'scheme-qualified aws: identifier must rekey');
    assert.equal(rCidr.snapshotsUpdated, 2, 'matching network cidr must be rekeyed across both connectors');
    const hostKeysAfter = s2c.snapshots().find((s) => s.connectorId === awsId)!.snapshot.entities[0]!.keys!;
    assert.match(hostKeysAfter[0]!, /^mac:erased-key:[0-9a-f]{12}$/);
    assert.match(hostKeysAfter[1]!, /^machine-id:erased-key:[0-9a-f]{12}$/);
    assert.match(hostKeysAfter[2]!, /^aws:erased-key:[0-9a-f]{12}$/);
    const cidrAfterAws = s2c.snapshots().find((s) => s.connectorId === awsId)!.snapshot.entities[1]!.cidr!;
    const cidrAfterInv = s2c.snapshots().find((s) => s.connectorId === invNetId)!.snapshot.entities[1]!.cidr!;
    assert.match(cidrAfterAws, /^erased-cidr:[0-9a-f]{12}$/, 'matching cidr must become opaque erased-cidr token');
    assert.equal(cidrAfterAws, cidrAfterInv, 'matching cidr must share one opaque token across connectors');
    assert.equal(
      resolveSources(s2c.snapshots()).topology.entities.filter((e) => e.kind === 'network').length,
      1,
      'networks merged by range must remain 1 network after cidr erasure',
    );
    assert.doesNotMatch(
      JSON.stringify(s2c.snapshots()),
      /aa:bb:cc:dd:ee:ff|4c4c4544004a3510|123456789012:user\/dana|10\.77\.0\.1/i,
    );
    s2c.close();

    // 2e. Ambiguous unscoped private IP held by two hosts without modelled networks must stay external (no false edges)
    const d2e = mkdtempSync(join(rootTmp, 'r11-ambiguous-unscoped-'));
    const s2e = new Store(d2e);
    const invAmbId = s2e.create({ type: 'inventory', name: 'InvAmb', enabled: true, intervalMinutes: 15, config: {} });
    s2e.recordSuccess(
      invAmbId,
      {
        entities: [
          { id: 'vm:a', kind: 'vm', name: 'host-a', addresses: ['192.168.1.10'], status: 'up' },
          { id: 'vm:b', kind: 'vm', name: 'host-b', addresses: ['192.168.1.10'], status: 'up' },
          { id: 'svc:v', kind: 'service', name: 'viewer', status: 'up' },
        ],
        links: [{ from: 'svc:v', to: { address: '192.168.1.10', port: 443 }, relation: 'connects_to' }],
      },
      [],
    );
    const pre2e = resolveSources(s2e.snapshots());
    assert.equal(pre2e.topology.entities.filter((e) => e.kind === 'external').length, 1);
    assert.equal(pre2e.topology.links.length, 1);
    const init2e = diffTopologyStates(undefined, pre2e.topology, new Map([[invAmbId, 'inventory']]), '2026-12-30T00:00:00.000Z');
    s2e.saveEntityStates(init2e.next);
    s2e.eraseIdentityData('192.168.1.10');
    const post2e = resolveSources(s2e.snapshots());
    assert.equal(post2e.topology.entities.filter((e) => e.kind === 'external').length, 1, 'ambiguous unscoped private IP must remain 1 external entity');
    assert.equal(post2e.topology.links.length, 1, 'ambiguous unscoped private IP must NOT gain false connects_to edges to both holders');
    const postDiff2e = diffTopologyStates(s2e.getEntityStates()!, post2e.topology, new Map([[invAmbId, 'inventory']]), '2026-12-30T00:10:00.000Z');
    assert.equal(
      postDiff2e.changes.filter((c) => c.changeType === 'appeared' || c.changeType === 'disappeared').length,
      0,
      'ambiguous unscoped private IP erasure must produce zero churn',
    );
    assert.doesNotMatch(JSON.stringify(s2e.snapshots()), /192\.168\.1\.10/);
    s2e.close();

    // 2d. Ambiguous scoped private IP across two containers sharing addressScope must preserve both real edges (0 churn)
    const d2d = mkdtempSync(join(rootTmp, 'r10-scoped-multi-host-'));
    const s2d = new Store(d2d);
    const dckId = s2d.create({ type: 'docker', name: 'Docker', enabled: true, intervalMinutes: 15, config: {} });
    s2d.recordSuccess(
      dckId,
      {
        entities: [
          { id: 'host:1', kind: 'server', name: 'docker-host', status: 'up' },
          { id: 'net:a', kind: 'network', name: 'net-a', cidr: '172.20.0.0/24', status: 'up' },
          { id: 'net:b', kind: 'network', name: 'net-b', cidr: '172.20.0.0/24', status: 'up' },
          { id: 'ctr:1', kind: 'container', name: 'c1', addressScope: 'host:1', addresses: ['172.20.0.5'], status: 'up' },
          { id: 'ctr:2', kind: 'container', name: 'c2', addressScope: 'host:1', addresses: ['172.20.0.5'], status: 'up' },
          { id: 'ctr:3', kind: 'container', name: 'c3', status: 'up' },
        ],
        links: [
          { from: 'ctr:1', to: 'host:1', relation: 'runs_on' },
          { from: 'ctr:2', to: 'host:1', relation: 'runs_on' },
          { from: 'ctr:3', to: 'host:1', relation: 'runs_on' },
          { from: 'ctr:1', to: 'net:a', relation: 'attached_to' },
          { from: 'ctr:2', to: 'net:b', relation: 'attached_to' },
          { from: 'ctr:3', to: { address: '172.20.0.5', port: 8080 }, relation: 'connects_to' },
        ],
      },
      [],
    );
    const pre2d = resolveSources(s2d.snapshots());
    const preConnects2d = pre2d.topology.links.filter((l) => l.relation === 'connects_to');
    assert.equal(preConnects2d.length, 2, 'c3 must connect to both scoped containers before erasure');
    const init2d = diffTopologyStates(undefined, pre2d.topology, new Map([[dckId, 'docker']]), '2026-12-30T00:00:00.000Z');
    s2d.saveEntityStates(init2d.next);
    s2d.eraseIdentityData('172.20.0.5');
    const post2d = resolveSources(s2d.snapshots());
    const postConnects2d = post2d.topology.links.filter((l) => l.relation === 'connects_to');
    assert.equal(postConnects2d.length, 2, 'c3 must keep both connects_to edges after erasing ambiguous scoped private IP');
    assert.equal(post2d.topology.entities.filter((e) => e.kind === 'external').length, 0, 'no spurious external endpoint may appear');
    const postDiff2d = diffTopologyStates(s2d.getEntityStates()!, post2d.topology, new Map([[dckId, 'docker']]), '2026-12-30T00:10:00.000Z');
    assert.equal(
      postDiff2d.changes.filter((c) => c.changeType === 'appeared' || c.changeType === 'disappeared').length,
      0,
      'ambiguous scoped private IP erasure must produce zero appeared/disappeared churn',
    );
    assert.doesNotMatch(JSON.stringify(s2d.snapshots()), /172\.20\.0\.5/);
    s2d.close();

    // 3. Mixed-case address equivalence + external: address & @network ID continuity (zero appeared/disappeared churn)
    //    + private IP shared across two networks + network ID containing '@' + equivalent {name}/{address} external targets
    //    + successive entity-name erasures without [ERASED] collapse or false dependency edges
    const d3 = mkdtempSync(join(rootTmp, 'r8-addr-external-'));
    const s3 = new Store(d3);
    const invId = s3.create({ type: 'inventory', name: 'Inv', enabled: true, intervalMinutes: 15, config: {} });
    const inv2Id = s3.create({ type: 'inventory', name: 'Inv2', enabled: true, intervalMinutes: 15, config: {} });
    s3.recordSuccess(
      invId,
      {
        entities: [
          { id: 'net:dana@corp.example', kind: 'network', name: 'dana-lan', cidr: '10.99.0.0/24', status: 'up' },
          { id: 'vm:1', kind: 'vm', name: 'workstation-a', addresses: ['dana-laptop.corp.example'], status: 'up' },
          { id: 'vm:2', kind: 'vm', name: 'dana-target-1', status: 'up' },
          { id: 'vm:3', kind: 'vm', name: 'bob-target-2', status: 'up' },
          { id: 'svc:1', kind: 'service', name: 'caller', attributes: { 'dana@corp.example': '1', 'Dana@corp.example': '2' }, status: 'up' },
        ],
        links: [
          { from: 'svc:1', to: 'net:dana@corp.example', relation: 'attached_to' },
          { from: 'svc:1', to: { address: 'DANA-LAPTOP.corp.example', port: 443 }, relation: 'connects_to' },
          { from: 'svc:1', to: { address: 'ext-dana.corp.example', port: 8443 }, relation: 'connects_to' },
          { from: 'svc:1', to: { name: 'ext-dana.corp.example' }, relation: 'depends_on' },
          { from: 'svc:1', to: { address: '10.99.0.42', port: 5432 }, relation: 'connects_to' },
          { from: 'svc:1', to: { name: 'dana-target-1' }, relation: 'depends_on' },
          { from: 'svc:1', to: { name: 'bob-target-2' }, relation: 'depends_on' },
          { from: 'svc:1', to: { name: 'unmatched-dana-api' }, relation: 'depends_on' },
        ],
      },
      [],
    );
    s3.recordSuccess(
      inv2Id,
      {
        entities: [
          { id: 'net:other', kind: 'network', name: 'other-lan', cidr: '10.99.0.0/24', status: 'up' },
          { id: 'svc:2', kind: 'service', name: 'caller2', status: 'up' },
        ],
        links: [
          { from: 'svc:2', to: 'net:other', relation: 'attached_to' },
          { from: 'svc:2', to: { address: '10.99.0.42', port: 5432 }, relation: 'connects_to' },
        ],
      },
      [],
    );
    const connTypes3 = new Map([
      [invId, 'inventory'],
      [inv2Id, 'inventory'],
    ]);
    const pre3 = resolveSources(s3.snapshots());
    const preExternals3 = pre3.topology.entities.filter((e) => e.kind === 'external');
    assert.equal(preExternals3.length, 4, 'expected 4 external endpoints (2 network-scoped 10.99.0.42 + 1 shared ext-dana + 1 unmatched-dana-api)');
    const init3 = diffTopologyStates(undefined, pre3.topology, connTypes3, '2026-12-30T00:00:00.000Z');
    s3.saveEntityStates(init3.next);

    s3.eraseIdentityData('dana-laptop.corp.example');
    s3.eraseIdentityData('ext-dana.corp.example');
    s3.eraseIdentityData('dana@corp.example');
    s3.eraseIdentityData('10.99.0.42');
    s3.eraseIdentityData('dana-lan');
    s3.eraseIdentityData('dana-target-1');
    s3.eraseIdentityData('bob-target-2');
    s3.eraseIdentityData('unmatched-dana-api');

    const post3 = resolveSources(s3.snapshots());
    const postExternals3 = post3.topology.entities.filter((e) => e.kind === 'external');
    assert.equal(postExternals3.length, 4, 'erasing shared private IP, equivalent {name}/{address}, and successive names must preserve all 4 external endpoints');
    const postDiff3 = diffTopologyStates(s3.getEntityStates()!, post3.topology, connTypes3, '2026-12-30T00:10:00.000Z');
    const churn3 = postDiff3.changes.filter((c) => c.changeType === 'appeared' || c.changeType === 'disappeared');
    assert.equal(churn3.length, 0, 'all R8/R9 erasure continuity cases must produce ZERO appeared/disappeared churn');
    assert.doesNotMatch(
      JSON.stringify(s3.snapshots()),
      /dana-laptop\.corp\.example|ext-dana\.corp\.example|dana@corp\.example|10\.99\.0\.42|dana-lan|dana-target-1|bob-target-2|unmatched-dana-api/i,
    );
    assert.doesNotMatch(
      JSON.stringify(s3.getEntityStates()),
      /dana-laptop\.corp\.example|ext-dana\.corp\.example|dana@corp\.example|10\.99\.0\.42|dana-lan|dana-target-1|bob-target-2|unmatched-dana-api/i,
    );
    // Attribute-key collision suffix must NOT match unkeyed sha256("Dana@corp.example")[:8]
    const unkeyedAttrHash = createHash('sha256').update('Dana@corp.example').digest('hex').slice(0, 8);
    assert.doesNotMatch(JSON.stringify(s3.snapshots()), new RegExp(unkeyedAttrHash));
    assert.doesNotMatch(JSON.stringify(s3.getEntityStates()), new RegExp(unkeyedAttrHash));
    s3.close();

    // 4. Ephemeral per-erasure HMAC produces distinct unpredictable tokens across independent erasures
    const runOnce = (suffix: string): string => {
      const dir = mkdtempSync(join(rootTmp, `r8-ephemeral-${suffix}-`));
      const st = new Store(dir);
      const cid = st.create({ type: 'inventory', name: 'Inv', enabled: true, intervalMinutes: 15, config: {} });
      st.recordSuccess(cid, { entities: [{ id: 'e1', kind: 'vm', name: 'n', keys: ['host:alice.example'], status: 'up' }], links: [] }, []);
      st.eraseIdentityData('alice.example');
      const key = st.snapshots()[0]!.snapshot.entities[0]!.keys![0]!;
      st.close();
      return key;
    };
    const keyRun1 = runOnce('a');
    const keyRun2 = runOnce('b');
    assert.notEqual(keyRun1, keyRun2, 'erased key hashes must use a fresh ephemeral HMAC key per erasure');
  });

  test('PV_REQUIRE_MANAGED_SECRETS=true rejects inline push tokens on creation and hashed inline push tokens at startup reconciliation', async () => {
    const dir = mkdtempSync(join(rootTmp, 'r3-managed-push-'));
    const store = new Store(dir);
    const platform = new Platform(store, new Map([[push.type, push]]));

    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true', PV_ENCRYPTION_KEY: undefined }, () => {
      assert.throws(
        () =>
          platform.create({
            type: 'push',
            name: 'InlinePush',
            enabled: true,
            intervalMinutes: 15,
            config: { token: 'inline-secret-push-token-0123456789' },
          }),
        /PV_REQUIRE_MANAGED_SECRETS=true/,
      );
    });

    // Existing hashed push token from an earlier non-managed DB must fail closed when managed_only is enabled
    const created = platform.create({
      type: 'push',
      name: 'HashedPush',
      enabled: true,
      intervalMinutes: 15,
      config: { token: 'inline-secret-push-token-0123456789' },
    });
    assert.ok(created.id);
    await withEnv({ PV_REQUIRE_MANAGED_SECRETS: 'true' }, () => {
      assert.throws(() => platform.reconcileSecretsForPolicy(), /PV_REQUIRE_MANAGED_SECRETS=true/);
    });

    await platform.stop();
    store.close();
  });

  test('GDPR erasure rekeys identifying IAM identity IDs across grants/memberOf, omits erased email so distinct users never merge, and scrubs advisor affectedIdentities', () => {
    const dir = mkdtempSync(join(rootTmp, 'r3-erasure-iam-'));
    const store = new Store(dir);
    const gcpId = store.create({ type: 'gcp', name: 'GCP', enabled: true, intervalMinutes: 15, config: {} });
    const k8sId = store.create({ type: 'kubernetes', name: 'K8s', enabled: true, intervalMinutes: 15, config: {} });

    store.recordSuccess(
      gcpId,
      {
        entities: [{ id: 'proj-1', kind: 'cluster', name: 'prod-gcp', status: 'up' }],
        links: [],
        access: {
          identities: [
            { id: 'user:anna@corp.example', kind: 'user', name: 'Anna', email: 'anna@corp.example', memberOf: ['group:eng'] },
            { id: 'user:bob@corp.example', kind: 'user', name: 'Bob', email: 'bob@corp.example', memberOf: ['group:eng'] },
            { id: 'group:eng', kind: 'group', name: 'Engineering' },
          ],
          scopes: [],
          grants: [
            { identity: 'user:anna@corp.example', on: ['proj-1'], role: 'roles/owner', level: 'admin' },
            { identity: 'user:bob@corp.example', on: ['proj-1'], role: 'roles/viewer', level: 'read' },
          ],
        },
      },
      [],
    );
    store.recordSuccess(
      k8sId,
      {
        entities: [{ id: 'cluster', kind: 'cluster', name: 'prod-k8s', status: 'up' }],
        links: [],
        access: {
          identities: [{ id: 'User:carol@corp.example', kind: 'user', name: 'Carol', email: 'carol@corp.example' }],
          scopes: [],
          grants: [{ identity: 'User:carol@corp.example', on: ['cluster'], role: 'cluster-admin', level: 'admin' }],
        },
      },
      [],
    );
    store.saveAdvisorReport({
      id: 'rep-1',
      generatedAt: '2026-12-30T00:00:00.000Z',
      provider: 'openai',
      model: 'gpt-4.1',
      detectedPlatforms: ['GCP'],
      frameworks: ['zero_trust'],
      pillars: ['iam'],
      executiveSummary: 'Review owner grant for anna@corp.example.',
      recommendations: [
        {
          id: 'rec-1',
          pillar: 'iam',
          severity: 'high',
          effort: 'low',
          title: 'Reduce owner access',
          summary: 'Remove anna@corp.example from roles/owner',
          rationale: 'Least privilege',
          framework: 'zero_trust',
          affectedEntities: ['proj-1'],
          affectedIdentities: ['email:anna@corp.example'],
          steps: ['Revoke roles/owner for anna@corp.example'],
        },
      ],
      contextStats: { entities: 2, links: 0, identities: 4, grants: 3, accessFindings: 1, singlePointsOfFailure: 0 },
    });

    store.eraseIdentityData('anna@corp.example');
    store.eraseIdentityData('bob@corp.example');
    store.eraseIdentityData('carol@corp.example');

    const resolved = resolveSources(store.snapshots());
    const accessJson = JSON.stringify(resolved.access);
    assert.doesNotMatch(accessJson, /anna@corp\.example|bob@corp\.example|carol@corp\.example/i);
    assert.doesNotMatch(accessJson, /email:\[erased\]/i);
    const people = resolved.access.identities.filter((i) => i.kind === 'user');
    assert.equal(people.length, 3, 'all three distinct erased users must remain separate identities');
    assert.equal(resolved.access.grants.length, 3, 'all grants must remain wired to their rekeyed opaque identity IDs');

    const reportAfter = store.getLatestAdvisorReport()!;
    assert.doesNotMatch(JSON.stringify(reportAfter), /anna@corp\.example/i);
    store.close();
  });

  test('healthcheck.ts enforces mTLS clientAuth EKU (rejects serverAuth-only cert, succeeds with dedicated clientAuth cert)', async () => {
    const certDir = mkdtempSync(join(rootTmp, 'r3-mtls-hc-'));
    // Generate CA, serverAuth-only server cert, and clientAuth-only client cert
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(certDir, 'ca.key'), '-out', join(certDir, 'ca.crt'), '-subj', '/CN=pv-test-ca', '-days', '1'], { stdio: 'ignore' });
    writeFileSync(join(certDir, 'srv.ext'), 'subjectAltName=DNS:platform-visualizer,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
    writeFileSync(join(certDir, 'cli.ext'), 'extendedKeyUsage=clientAuth\n');
    execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(certDir, 'srv.key'), '-out', join(certDir, 'srv.csr'), '-subj', '/CN=platform-visualizer'], { stdio: 'ignore' });
    execFileSync('openssl', ['x509', '-req', '-in', join(certDir, 'srv.csr'), '-CA', join(certDir, 'ca.crt'), '-CAkey', join(certDir, 'ca.key'), '-CAcreateserial', '-out', join(certDir, 'srv.crt'), '-days', '1', '-extfile', join(certDir, 'srv.ext')], { stdio: 'ignore' });
    execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(certDir, 'cli.key'), '-out', join(certDir, 'cli.csr'), '-subj', '/CN=pv-healthcheck'], { stdio: 'ignore' });
    execFileSync('openssl', ['x509', '-req', '-in', join(certDir, 'cli.csr'), '-CA', join(certDir, 'ca.crt'), '-CAkey', join(certDir, 'ca.key'), '-CAcreateserial', '-out', join(certDir, 'cli.crt'), '-days', '1', '-extfile', join(certDir, 'cli.ext')], { stdio: 'ignore' });

    const server = https.createServer(
      {
        cert: readFileSync(join(certDir, 'srv.crt')),
        key: readFileSync(join(certDir, 'srv.key')),
        ca: readFileSync(join(certDir, 'ca.crt')),
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
      },
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      },
    );
    await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const port = String((server.address() as { port: number }).port);
    const script = resolve(import.meta.dirname, '../src/server/healthcheck.ts');
    const runHealthcheck = (env: Record<string, string | undefined>) =>
      new Promise<number>((resolveExit) => {
        execFile(process.execPath, [script], { env }, (err) => {
          resolveExit(err ? Number((err as { code?: number }).code ?? 1) : 0);
        });
      });
    try {
      // Server-only cert presented as client cert MUST fail
      const failCode = await runHealthcheck({
        PATH: process.env.PATH,
        PORT: port,
        TLS_CERT_FILE: join(certDir, 'srv.crt'),
        TLS_KEY_FILE: join(certDir, 'srv.key'),
        TLS_CA_FILE: join(certDir, 'ca.crt'),
        TLS_REQUIRE_CLIENT_CERT: 'true',
        TLS_HEALTHCHECK_SERVERNAME: 'platform-visualizer',
      });
      assert.notEqual(failCode, 0);
      // Dedicated clientAuth cert MUST succeed (exit 0)
      const okCode = await runHealthcheck({
        PATH: process.env.PATH,
        PORT: port,
        TLS_CERT_FILE: join(certDir, 'srv.crt'),
        TLS_KEY_FILE: join(certDir, 'srv.key'),
        TLS_CA_FILE: join(certDir, 'ca.crt'),
        TLS_REQUIRE_CLIENT_CERT: 'true',
        TLS_HEALTHCHECK_CERT_FILE: join(certDir, 'cli.crt'),
        TLS_HEALTHCHECK_KEY_FILE: join(certDir, 'cli.key'),
        TLS_HEALTHCHECK_SERVERNAME: 'platform-visualizer',
      });
      assert.equal(okCode, 0);
    } finally {
      server.close();
    }
  });

  test('safeReadLocalFile rejects named pipes (FIFOs) immediately without blocking', async () => {
    const fifoDir = mkdtempSync(join(rootTmp, 'r11-fifo-'));
    const fifoPath = join(fifoDir, 'pipe');
    execFileSync('mkfifo', [fifoPath]);
    const started = Date.now();
    await assert.rejects(
      () => safeReadLocalFile(fifoPath, 'FIFO test', 1024, { PV_ALLOW_LOCAL_HOST_ACCESS: 'true' }),
      /not a regular file/,
    );
    assert.ok(Date.now() - started < 1000, 'safeReadLocalFile must reject FIFOs without blocking');
    const regularPath = join(fifoDir, 'regular.txt');
    writeFileSync(regularPath, 'hello-regular-file', 'utf8');
    const content = await safeReadLocalFile(regularPath, 'Regular file test', 1024, {
      PV_ALLOW_LOCAL_HOST_ACCESS: 'true',
    });
    assert.equal(content, 'hello-regular-file');
  });
});
