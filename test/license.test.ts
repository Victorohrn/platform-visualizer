import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { createApp } from '../src/server/app.ts';
import { parseAuthConfig } from '../src/server/auth.ts';
import type { ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { assertAllowedEnvSecretRef } from '../src/server/crypto.ts';
import {
  LicenseFeatureError,
  LicenseManager,
  loadEeModule,
  requireLicenseFeature,
  resolveLicenseStatus,
  signLicensePayload,
  verifyLicenseToken,
} from '../src/server/license.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import type { LicensePayload, LicenseStatus } from '../src/shared/license.ts';

const tempRoot = mkdtempSync(join(tmpdir(), 'pv-license-test-'));
after(() => rmSync(tempRoot, { recursive: true, force: true }));

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const { publicKey: otherPublicKey } = generateKeyPairSync('ed25519');

const basePayload = (overrides: Partial<LicensePayload> = {}): LicensePayload => ({
  licenseId: 'lic_test_001',
  org: 'Acme Security Corp',
  tier: 'enterprise',
  features: ['compliance_export', 'drift_alerts', 'topology_history'],
  maxWorkspaces: 5,
  issuedAt: '2026-01-01T00:00:00.000Z',
  expiresAt: '2027-01-01T00:00:00.000Z',
  graceDays: 14,
  ...overrides,
});

const fakeConnector: ConnectorDefinition = {
  type: 'fake',
  name: 'Fake',
  category: 'Everything else',
  summary: '',
  access: '',
  fields: [
    { key: 'url', label: 'Address', type: 'text', required: true },
    { key: 'token', label: 'Token', type: 'secret' },
  ],
  async collect() {
    return { entities: [{ id: 'svc-1', kind: 'app', name: 'Orders API', status: 'up' }], links: [] };
  },
};

describe('offline Ed25519 licensing', () => {
  test('verifies a valid active license with ee module loaded', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule, 'expected ee/index.ts to load');

    const token = signLicensePayload(basePayload(), privateKey);
    const status = verifyLicenseToken(token, {
      publicKey,
      eeModule,
      now: new Date('2026-06-15T12:00:00.000Z'),
    });

    assert.equal(status.state, 'active');
    assert.equal(status.edition, 'enterprise');
    assert.equal(status.tier, 'enterprise');
    assert.equal(status.org, 'Acme Security Corp');
    assert.equal(status.licenseId, 'lic_test_001');
    assert.equal(status.maxWorkspaces, 5);
    assert.equal(status.eeModuleLoaded, true);
    assert.ok((status.daysRemaining ?? 0) > 100);
    assert.deepEqual(status.features, ['compliance_export', 'drift_alerts', 'topology_history']);
    assert.equal(status.catalog.find((f) => f.key === 'compliance_export')?.enabled, true);
    assert.equal(status.catalog.find((f) => f.key === 'multi_workspace')?.enabled, false);
  });

  test('rejects tampered payloads, altered signatures, wrong keys, and malformed tokens cleanly', async () => {
    const eeModule = await loadEeModule();
    const token = signLicensePayload(basePayload(), privateKey);
    const [prefix, payloadPart, sigPart] = token.split('.') as [string, string, string];

    // Tamper with payload
    const tamperedPayload = Buffer.from(
      JSON.stringify({ ...basePayload(), org: 'Evil Corp', tier: 'msp' }),
      'utf8',
    ).toString('base64url');
    const tamperedToken = `${prefix}.${tamperedPayload}.${sigPart}`;
    const tampered = verifyLicenseToken(tamperedToken, { publicKey, eeModule, now: new Date('2026-06-01T00:00:00Z') });
    assert.equal(tampered.state, 'invalid');
    assert.equal(tampered.edition, 'community');
    assert.deepEqual(tampered.features, []);

    // Wrong verification key
    const wrongKey = verifyLicenseToken(token, {
      publicKey: otherPublicKey,
      eeModule,
      now: new Date('2026-06-01T00:00:00Z'),
    });
    assert.equal(wrongKey.state, 'invalid');
    assert.deepEqual(wrongKey.features, []);

    // Malformed strings never throw
    for (const bad of ['', 'not-a-license', 'pvlic1.onlyone', 'pvlic1.bad!.sig', `pvlic1.${payloadPart}.AAAA`]) {
      const result = verifyLicenseToken(bad, { publicKey, eeModule });
      assert.equal(result.state, 'invalid');
      assert.deepEqual(result.features, []);
    }

    // Future issuedAt rejected
    const future = verifyLicenseToken(token, {
      publicKey,
      eeModule,
      now: new Date('2025-01-01T00:00:00Z'),
    });
    assert.equal(future.state, 'invalid');
    assert.match(future.reason ?? '', /not valid yet/i);
  });

  test('transitions from active -> grace -> expired with default 14-day grace period', async () => {
    const eeModule = await loadEeModule();
    const payload = basePayload({ graceDays: undefined });
    const token = signLicensePayload(payload, privateKey);

    // 5 days after expiry -> grace period (default 14 days)
    const inGrace = verifyLicenseToken(token, {
      publicKey,
      eeModule,
      now: new Date('2027-01-06T00:00:00.000Z'),
    });
    assert.equal(inGrace.state, 'grace');
    assert.equal(inGrace.edition, 'enterprise');
    assert.equal(inGrace.graceDays, 14);
    assert.equal(inGrace.graceDaysRemaining, 9);
    assert.deepEqual(inGrace.features, ['compliance_export', 'drift_alerts', 'topology_history']);
    assert.match(inGrace.reason ?? '', /grace period/i);

    // 15 days after expiry -> expired, commercial features disabled
    const expired = verifyLicenseToken(token, {
      publicKey,
      eeModule,
      now: new Date('2027-01-16T00:00:00.000Z'),
    });
    assert.equal(expired.state, 'expired');
    assert.equal(expired.edition, 'community');
    assert.deepEqual(expired.features, []);
    assert.match(expired.reason ?? '', /expired/i);
  });

  test('supports PV_LICENSE_FILE and fails cleanly on missing or empty files', async () => {
    const eeModule = await loadEeModule();
    const token = signLicensePayload(basePayload({ tier: 'team', features: ['compliance_export'] }), privateKey);
    const validFile = join(tempRoot, 'valid.lic');
    const emptyFile = join(tempRoot, 'empty.lic');
    writeFileSync(validFile, `${token}\n`, 'utf8');
    writeFileSync(emptyFile, '   \n', 'utf8');

    const loaded = resolveLicenseStatus({
      env: { PV_LICENSE_FILE: validFile },
      publicKey,
      eeModule,
      now: new Date('2026-06-01T00:00:00Z'),
    });
    assert.equal(loaded.state, 'active');
    assert.equal(loaded.tier, 'team');
    assert.deepEqual(loaded.features, ['compliance_export']);

    const empty = resolveLicenseStatus({
      env: { PV_LICENSE_FILE: emptyFile },
      publicKey,
      eeModule,
    });
    assert.equal(empty.state, 'invalid');
    assert.match(empty.reason ?? '', /empty/i);

    const missing = resolveLicenseStatus({
      env: { PV_LICENSE_FILE: join(tempRoot, 'does-not-exist.lic') },
      publicKey,
      eeModule,
    });
    assert.equal(missing.state, 'invalid');
    assert.match(missing.reason ?? '', /could not be read/i);
  });

  test('degrades cleanly to Community edition when ee/ module is absent', async () => {
    const absent = await loadEeModule(join(tempRoot, 'missing-ee', 'index.ts'));
    assert.equal(absent, null);

    const token = signLicensePayload(basePayload(), privateKey);
    const manager = new LicenseManager({
      env: { PV_LICENSE_KEY: token },
      publicKey,
      eeModule: null,
      now: new Date('2026-06-01T00:00:00Z'),
    });
    const status = manager.status();
    assert.equal(status.eeModuleLoaded, false);
    assert.equal(status.edition, 'community');
    assert.deepEqual(status.features, []);
    assert.equal(manager.hasFeature('compliance_export'), false);
    assert.throws(() => requireLicenseFeature(manager, 'compliance_export'), LicenseFeatureError);
  });

  test('blocks PV_LICENSE_* env references in connector and AI configuration', async () => {
    for (const varName of ['PV_LICENSE_KEY', 'PV_LICENSE_FILE', 'PV_LICENSE_CUSTOM']) {
      assert.throws(
        () =>
          assertAllowedEnvSecretRef(
            varName,
            { scope: 'connector', connectorType: 'kubernetes' },
            { PV_ALLOWED_ENV_REFS: `${varName}=type:kubernetes` },
          ),
        /reserved for Platform Visualizer internals/i,
      );
      assert.throws(
        () =>
          assertAllowedEnvSecretRef(
            varName,
            { scope: 'ai' },
            { PV_ALLOWED_ENV_REFS: `${varName}=ai` },
          ),
        /reserved for Platform Visualizer internals/i,
      );
    }

    const store = new Store(join(tempRoot, 'env-ref-store'));
    const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]));
    const app = createApp(platform, {});
    const res = await app.request('http://localhost/api/connectors', {
      method: 'POST',
      headers: { host: 'localhost:4680', 'content-type': 'application/json' },
      body: JSON.stringify({
        type: 'fake',
        name: 'Attempt license read',
        config: { url: 'https://example.invalid', token: 'env:PV_LICENSE_KEY' },
      }),
    });
    assert.equal(res.status, 400);
    const body = (await res.json()) as { error: string };
    assert.match(body.error, /reserved/i);
    store.close();
  });

  test('enforces RBAC, sanitized GET /api/license, and feature gating without locking out core routes', async () => {
    const eeModule = await loadEeModule();
    const proxySecret = 'proxy-secret-0123456789abcdefghijklmnopqrstuvwxyz';
    const env: NodeJS.ProcessEnv = {
      AUTH_MODE: 'proxy',
      AUTH_PROXY_HEADER: 'X-Auth-Request-User',
      AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
      AUTH_PROXY_ROLE_MAP: 'pv-auditors=auditor,pv-viewers=viewer',
      AUTH_PROXY_SHARED_SECRET: proxySecret,
    };
    const auth = parseAuthConfig(env, '0.0.0.0');
    const savedRoleHeader = process.env.AUTH_PROXY_ROLE_HEADER;
    const savedRoleMap = process.env.AUTH_PROXY_ROLE_MAP;
    process.env.AUTH_PROXY_ROLE_HEADER = 'X-Auth-Request-Groups';
    process.env.AUTH_PROXY_ROLE_MAP = 'pv-auditors=auditor,pv-viewers=viewer';

    let currentNow = new Date('2026-06-01T00:00:00Z');
    const token = signLicensePayload(basePayload({ features: ['compliance_export'] }), privateKey);
    const licenseEnv: NodeJS.ProcessEnv = { PV_LICENSE_KEY: token };
    const license = new LicenseManager({
      env: licenseEnv,
      publicKey,
      eeModule,
      now: () => currentNow,
    });

    const store = new Store(join(tempRoot, 'api-store'));
    const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
    const app = createApp(platform, { auth, license });

    const req = (path: string, user?: string, group?: string) =>
      app.request(`http://pv.corp.example${path}`, {
        headers: {
          host: 'pv.corp.example',
          'x-auth-proxy-secret': proxySecret,
          ...(user ? { 'x-auth-request-user': user } : {}),
          ...(group ? { 'x-auth-request-groups': group } : {}),
        },
      });

    try {
      // Unauthenticated -> 401
      assert.equal((await req('/api/license')).status, 401);
      // Unmapped role -> 403
      assert.equal((await req('/api/license', 'nobody', 'unknown')).status, 403);

      // Viewer reads GET /api/license without any raw key material
      const viewerLicenseRes = await req('/api/license', 'alice', 'pv-viewers');
      assert.equal(viewerLicenseRes.status, 200);
      const viewerLicenseText = await viewerLicenseRes.text();
      assert.doesNotMatch(viewerLicenseText, /pvlic1\./);
      assert.doesNotMatch(viewerLicenseText, /BEGIN PUBLIC KEY/);
      const viewerLicense = JSON.parse(viewerLicenseText) as LicenseStatus;
      assert.equal(viewerLicense.state, 'active');
      assert.equal(viewerLicense.org, 'Acme Security Corp');

      // Viewer cannot access auditor-only commercial endpoint (RBAC still enforced)
      assert.equal((await req('/api/ee/compliance-export', 'alice', 'pv-viewers')).status, 403);

      // Auditor accesses commercial compliance_export while active
      const activeExport = await req('/api/ee/compliance-export', 'bob', 'pv-auditors');
      assert.equal(activeExport.status, 200);
      const exportBody = (await activeExport.json()) as { schemaVersion: string; organization: string };
      assert.equal(exportBody.schemaVersion, 'pv-compliance-export/v1');
      assert.equal(exportBody.organization, 'Acme Security Corp');

      // During grace period, commercial endpoint still works
      currentNow = new Date('2027-01-05T00:00:00Z');
      assert.equal((await req('/api/ee/compliance-export', 'bob', 'pv-auditors')).status, 200);

      // Past grace period, commercial endpoint is gated (403 license_required)
      currentNow = new Date('2027-02-01T00:00:00Z');
      const expiredExport = await req('/api/ee/compliance-export', 'bob', 'pv-auditors');
      assert.equal(expiredExport.status, 403);
      const expiredBody = (await expiredExport.json()) as { code: string; feature: string; licenseState: string };
      assert.equal(expiredBody.code, 'license_required');
      assert.equal(expiredBody.feature, 'compliance_export');
      assert.equal(expiredBody.licenseState, 'expired');

      // Core MIT endpoints are NEVER locked out after license expiry
      assert.equal((await req('/api/topology', 'alice', 'pv-viewers')).status, 200);
      assert.equal((await req('/api/access', 'bob', 'pv-auditors')).status, 200);
      assert.equal((await req('/api/monitoring/config', 'alice', 'pv-viewers')).status, 200);
      assert.equal((await req('/api/monitoring/incidents', 'alice', 'pv-viewers')).status, 200);
      assert.equal((await req('/api/monitoring/audit/verify', 'bob', 'pv-auditors')).status, 200);

      // Unlicensed Community state gates commercial endpoint
      delete licenseEnv.PV_LICENSE_KEY;
      const communityExport = await req('/api/ee/compliance-export', 'bob', 'pv-auditors');
      assert.equal(communityExport.status, 403);
      assert.equal(((await communityExport.json()) as { licenseState: string }).licenseState, 'community');
    } finally {
      if (savedRoleHeader === undefined) delete process.env.AUTH_PROXY_ROLE_HEADER;
      else process.env.AUTH_PROXY_ROLE_HEADER = savedRoleHeader;
      if (savedRoleMap === undefined) delete process.env.AUTH_PROXY_ROLE_MAP;
      else process.env.AUTH_PROXY_ROLE_MAP = savedRoleMap;
      store.close();
    }
  });

  test('offline sign-license CLI generates keys, signs a token, and verifies it locally', () => {
    const cliDir = mkdtempSync(join(tempRoot, 'cli-'));
    const privPath = join(cliDir, 'vendor.priv.pem');
    const pubPath = join(cliDir, 'vendor.pub.pem');
    const scriptPath = resolve(import.meta.dirname, '../scripts/sign-license.ts');

    execFileSync(process.execPath, [scriptPath, 'keygen', '--out-private', privPath, '--out-public', pubPath], {
      stdio: 'pipe',
    });

    const token = execFileSync(
      process.execPath,
      [
        scriptPath,
        'sign',
        '--private-key',
        privPath,
        '--org',
        'CLI Test Org',
        '--tier',
        'msp',
        '--features',
        'compliance_export,multi_workspace',
        '--days',
        '30',
        '--max-workspaces',
        '25',
      ],
      { encoding: 'utf8' },
    ).trim();

    assert.match(token, /^pvlic1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

    const verifiedJson = execFileSync(
      process.execPath,
      [scriptPath, 'verify', '--token', token, '--public-key', pubPath],
      { encoding: 'utf8' },
    );
    const parsed = JSON.parse(verifiedJson) as LicenseStatus;
    assert.equal(parsed.state, 'active');
    assert.equal(parsed.org, 'CLI Test Org');
    assert.equal(parsed.tier, 'msp');
    assert.equal(parsed.maxWorkspaces, 25);
    assert.deepEqual(parsed.features, ['compliance_export', 'multi_workspace']);
  });
});
