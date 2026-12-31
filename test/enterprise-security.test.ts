import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, test } from 'node:test';
import { assertSafeAiUrl } from '../src/server/ai.ts';
import { createApp } from '../src/server/app.ts';
import { parseAuthConfig } from '../src/server/auth.ts';
import { aws } from '../src/server/connectors/aws.ts';
import { azure } from '../src/server/connectors/azure.ts';
import type { ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { docker } from '../src/server/connectors/docker.ts';
import { gcp } from '../src/server/connectors/gcp.ts';
import { loadConnectors } from '../src/server/connectors/index.ts';
import { push } from '../src/server/connectors/inventory.ts';
import { linux } from '../src/server/connectors/linux.ts';
import { unifi } from '../src/server/connectors/unifi.ts';
import {
  assertStartupCryptoPolicy,
  decryptSecret,
  encryptSecret,
  isEncryptedSecret,
  isHashedPushToken,
  parseAes256Key,
} from '../src/server/crypto.ts';
import { assertSafeEgressUrl, checkDisallowedIp } from '../src/server/egress.ts';
import { globMatches } from '../src/server/glob.ts';
import { request } from '../src/server/io.ts';
import { Platform } from '../src/server/platform.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { Store } from '../src/server/store.ts';
import { BUILTIN_PLAYBOOKS, isNamespaceAllowed } from '../src/shared/monitoring.ts';
import { wildcardMatches } from '../src/shared/wildcard.ts';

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

        // 2. Auth brute-force rate limiting triggers 429 after 3 failures and audits failures
        for (let i = 0; i < 3; i++) {
          const failRes = await req('/api/topology', 'GET', { 'x-user': 'alice', 'x-auth-proxy-secret': 'wrong', 'x-forwarded-for': '10.1.2.3' });
          assert.equal(failRes.status, 401);
          assert.equal(failRes.headers.get('cache-control'), 'no-store');
        }
        const lockedRes = await req('/api/topology', 'GET', { 'x-user': 'alice', 'x-auth-proxy-secret': 'wrong', 'x-forwarded-for': '10.1.2.3' });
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
      fields: [{ key: 'kubeconfig', label: 'Kubeconfig', type: 'secret' }],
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
});
