import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import * as http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test, type TestContext } from 'node:test';
import { createApp } from '../src/server/app.ts';
import { parseAuthConfig } from '../src/server/auth.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import { HttpError, request } from '../src/server/io.ts';
import {
  LicenseManager,
  loadEeModule,
  signLicensePayload,
  type LoadedEeModule,
} from '../src/server/license.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import type {
  ComplianceExportBundle,
  DriftChannelSummary,
  DriftDelivery,
  DriftServiceLike,
} from '../src/shared/ee.ts';
import type { LicensePayload } from '../src/shared/license.ts';
import type { AuditEvent } from '../src/shared/monitoring.ts';

const tempRoot = mkdtempSync(join(tmpdir(), 'pv-ee-api-test-'));
after(() => rmSync(tempRoot, { recursive: true, force: true }));

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const PROXY_SECRET = 'ee-api-proxy-secret-0123456789abcdefghijklmnop';

const fakeConnector: ConnectorDefinition = {
  type: 'fake',
  name: 'Fake',
  category: 'Everything else',
  summary: '',
  access: '',
  fields: [{ key: 'label', label: 'Label', type: 'text', required: true }],
  async collect() {
    return { entities: [], links: [] };
  },
};

function makeLicensePayload(overrides: Partial<LicensePayload> = {}): LicensePayload {
  return {
    licenseId: 'lic_ee_api_001',
    org: 'Acme Security Corp',
    tier: 'enterprise',
    features: ['compliance_export', 'drift_alerts'],
    maxWorkspaces: 10,
    issuedAt: '2026-01-01T00:00:00.000Z',
    expiresAt: '2027-01-01T00:00:00.000Z',
    graceDays: 14,
    ...overrides,
  };
}

function withScopedEnv<T>(overrides: Record<string, string | undefined>, fn: () => Promise<T> | T): Promise<T> {
  const saved = new Map<string, string | undefined>();
  for (const key of Object.keys(overrides)) {
    saved.set(key, process.env[key]);
    const next = overrides[key];
    if (next === undefined) delete process.env[key];
    else process.env[key] = next;
  }
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      for (const [key, prev] of saved) {
        if (prev === undefined) delete process.env[key];
        else process.env[key] = prev;
      }
    });
}

function makeProxyAuth() {
  const env: NodeJS.ProcessEnv = {
    AUTH_MODE: 'proxy',
    AUTH_PROXY_HEADER: 'X-Auth-Request-User',
    AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
    AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-operators=operator,pv-viewers=viewer',
    AUTH_PROXY_SHARED_SECRET: PROXY_SECRET,
  };
  return parseAuthConfig(env, '0.0.0.0');
}

function makeRichSnapshot(overrides?: { maliciousNames?: boolean }): Snapshot {
  const xss = overrides?.maliciousNames;
  return {
    entities: [
      { id: 'internet', kind: 'internet', name: 'Public Internet', status: 'up' },
      {
        id: 'ing-edge',
        kind: 'ingress',
        name: xss ? 'Edge <script>alert("ing")</script>' : 'Edge Ingress',
        group: 'prod',
        status: 'up',
      },
      {
        id: 'app-orders',
        kind: 'app',
        name: xss ? 'Orders <img src=x onerror=alert(1)>' : 'Orders API',
        group: 'prod',
        status: 'up',
        attributes: {
          DATABASE_PASSWORD: 'super_secret_db_password_never_export',
          apiToken: 'tok_live_never_export_987654',
          replicas: 2,
        },
      },
      { id: 'db-orders', kind: 'database', name: 'Orders Postgres', group: 'prod', status: 'up' },
    ],
    links: [
      { from: 'internet', to: 'ing-edge', relation: 'routes_to' },
      { from: 'ing-edge', to: 'app-orders', relation: 'routes_to' },
      { from: 'app-orders', to: 'db-orders', relation: 'depends_on' },
    ],
    access: {
      identities: [
        {
          id: 'id-guest',
          kind: 'user',
          name: xss ? 'Guest <svg onload=alert(2)>' : 'External Contractor',
          guest: true,
        },
        { id: 'id-sa', kind: 'service', name: 'deploy-bot', guest: false },
      ],
      scopes: [
        {
          id: 'scope-prod',
          kind: 'account',
          name: 'Production Account',
          wide: true,
          contains: ['app-orders', 'db-orders'],
        },
      ],
      grants: [
        {
          identity: 'id-guest',
          on: ['scope-prod'],
          role: xss ? 'Admin<b>Role</b>' : 'AdministratorAccess',
          level: 'admin',
          secrets: true,
        },
      ],
    },
  };
}

function makeProxyRequest(
  app: ReturnType<typeof createApp>,
  path: string,
  options: {
    method?: string;
    user?: string;
    group?: string;
    body?: unknown;
  } = {},
) {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = {
    host: 'pv.corp.example',
    'x-auth-proxy-secret': PROXY_SECRET,
  };
  if (options.user) headers['x-auth-request-user'] = options.user;
  if (options.group) headers['x-auth-request-groups'] = options.group;
  if (method !== 'GET' && method !== 'HEAD') {
    headers['x-requested-with'] = 'platform-visualizer';
  }
  if (options.body !== undefined) {
    headers['content-type'] = 'application/json';
  }
  return app.request(`http://pv.corp.example${path}`, {
    method,
    headers,
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function verifyHmacSignature(
  rawBody: string,
  timestamp: string,
  signatureHeader: string,
  secret: string,
): boolean {
  const expected = `sha256=${createHmac('sha256', secret).update(`${timestamp}.${rawBody}`, 'utf8').digest('hex')}`;
  return signatureHeader === expected;
}

describe('EE API integration: compliance export', () => {
  test('exports JSON for all|nis2|iso27001|soc2, HTML with strict CSP & XSS escaping, enforces RBAC/license/audit', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule, 'expected ee/index.ts to load');

    const auth = makeProxyAuth();
    const storeDir = mkdtempSync(join(tempRoot, 'compliance-'));
    const encKey = randomBytes(32).toString('hex');
    const hmacKey = randomBytes(32).toString('hex');

    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-operators=operator,pv-viewers=viewer',
        PV_ENCRYPTION_KEY: encKey,
        AUDIT_HMAC_KEY: hmacKey,
      },
      async () => {
        let now = new Date('2026-06-15T12:00:00.000Z');
        const token = signLicensePayload(
          makeLicensePayload({ org: 'Acme <script>alert("org")</script> Corp' }),
          privateKey,
        );
        const licenseEnv: NodeJS.ProcessEnv = { PV_LICENSE_KEY: token };
        const license = new LicenseManager({
          env: licenseEnv,
          publicKey,
          eeModule,
          now: () => now,
        });

        const store = new Store(storeDir);
        const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
        const connectorId = store.create({
          type: 'fake',
          name: 'prod-k8s',
          enabled: true,
          intervalMinutes: 15,
          config: { label: 'prod' },
        });
        platform.receive(connectorId, makeRichSnapshot({ maliciousNames: true }));

        const app = createApp(platform, { auth, license });

        try {
          // RBAC: viewer -> 403, operator -> 403, auditor -> 200, admin -> 200
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/compliance-export', { user: 'v1', group: 'pv-viewers' })).status,
            403,
          );
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/compliance-export', { user: 'o1', group: 'pv-operators' })).status,
            403,
          );
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/compliance-export', { user: 'a1', group: 'pv-auditors' })).status,
            200,
          );
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/compliance-export', { user: 'adm', group: 'pv-admins' })).status,
            200,
          );

          // Invalid format or framework -> 400
          assert.equal(
            (
              await makeProxyRequest(app, '/api/ee/compliance-export?format=pdf', {
                user: 'a1',
                group: 'pv-auditors',
              })
            ).status,
            400,
          );
          assert.equal(
            (
              await makeProxyRequest(app, '/api/ee/compliance-export?framework=hipaa', {
                user: 'a1',
                group: 'pv-auditors',
              })
            ).status,
            400,
          );

          // JSON export for all|nis2|iso27001|soc2
          for (const fw of ['all', 'nis2', 'iso27001', 'soc2'] as const) {
            const res = await makeProxyRequest(app, `/api/ee/compliance-export?format=json&framework=${fw}`, {
              user: 'a1',
              group: 'pv-auditors',
            });
            assert.equal(res.status, 200);
            const disposition = res.headers.get('content-disposition') ?? '';
            assert.match(disposition, new RegExp(`^attachment; filename="platform-visualizer-compliance-${fw}-\\d{4}-\\d{2}-\\d{2}\\.json"$`));

            const rawText = await res.text();
            // Zero secret values exported from entity attributes
            assert.equal(rawText.includes('super_secret_db_password_never_export'), false);
            assert.equal(rawText.includes('tok_live_never_export_987654'), false);

            const bundle = JSON.parse(rawText) as ComplianceExportBundle;
            assert.equal(bundle.schemaVersion, 'pv-compliance-export/v1');
            assert.equal(bundle.framework, fw);
            assert.equal(bundle.licenseId, 'lic_ee_api_001');
            assert.equal(bundle.tier, 'enterprise');
            assert.ok(bundle.generatedAt);
            assert.ok(bundle.summary.entities >= 4);
            assert.ok((bundle.summary.internetExposedEntities ?? 0) >= 1);
            assert.ok((bundle.summary.spofCount ?? 0) >= 1);
            assert.ok((bundle.summary.highSeverityAccessFindings ?? 0) >= 1);
            assert.equal(bundle.auditIntegrity.valid, true);
            assert.equal(bundle.auditIntegrity.keyed, true);

            assert.ok(Array.isArray(bundle.assetInventory) && bundle.assetInventory.length >= 4);
            assert.ok(bundle.dependencies && bundle.dependencies.singlePointsOfFailure.length >= 1);
            assert.ok(bundle.dependencies && bundle.dependencies.criticalPaths.length >= 1);
            assert.ok(bundle.accessAudit && bundle.accessAudit.excessiveGrants.length >= 1);
            assert.ok(bundle.accessAudit && bundle.accessAudit.wideScopes.length >= 1);
            assert.ok(bundle.accessAudit && bundle.accessAudit.guestAndExternalPrincipals.length >= 1);

            const expectedFrameworks = fw === 'all' ? ['nis2', 'iso27001', 'soc2'] : [fw];
            assert.deepEqual(
              (bundle.frameworks ?? []).map((item) => item.framework),
              expectedFrameworks,
            );
            for (const assessment of bundle.frameworks ?? []) {
              assert.ok(assessment.controls.length >= 5);
              for (const ctrl of assessment.controls) {
                assert.ok(['observed', 'attention_needed', 'not_configured'].includes(ctrl.status));
                assert.ok(ctrl.evidence.length > 0);
              }
            }
          }

          // HTML export (format=html&framework=nis2): strict CSP, attachment filename, no external assets/scripts, XSS escaped
          const htmlRes = await makeProxyRequest(app, '/api/ee/compliance-export?format=html&framework=nis2', {
            user: 'a1',
            group: 'pv-auditors',
          });
          assert.equal(htmlRes.status, 200);
          assert.match(htmlRes.headers.get('content-type') ?? '', /^text\/html/i);
          const csp = htmlRes.headers.get('content-security-policy') ?? '';
          assert.match(csp, /default-src 'none'/);
          assert.match(csp, /script-src 'none'/);
          assert.match(
            htmlRes.headers.get('content-disposition') ?? '',
            /^attachment; filename="platform-visualizer-compliance-nis2-\d{4}-\d{2}-\d{2}\.html"$/,
          );
          const html = await htmlRes.text();
          assert.equal(/<script\b/i.test(html), false, 'HTML report must not contain raw <script> tags');
          assert.equal(/<img\b/i.test(html), false, 'HTML report must not contain raw <img> XSS tags');
          assert.equal(/<svg\b/i.test(html), false, 'HTML report must not contain raw <svg> XSS tags');
          assert.equal(/https?:\/\//i.test(html), false, 'HTML report must not load external CDN/HTTP assets');
          assert.ok(html.includes('&lt;script&gt;alert(&quot;org&quot;)&lt;/script&gt;'));
          assert.ok(html.includes('&lt;script&gt;alert(&quot;ing&quot;)&lt;/script&gt;'));
          assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
          assert.ok(html.includes('&lt;svg onload=alert(2)&gt;'));
          assert.equal(html.includes('super_secret_db_password_never_export'), false);

          // Audit log records ee.compliance.export with { format, framework, licenseId, tier }
          const auditEvents = platform.auditEvents(50) as AuditEvent[];
          const htmlAudit = auditEvents.find(
            (ev) =>
              ev.action === 'ee.compliance.export' &&
              ev.metadata?.format === 'html' &&
              ev.metadata?.framework === 'nis2',
          );
          assert.ok(htmlAudit, 'expected ee.compliance.export audit entry for HTML nis2 export');
          assert.equal(htmlAudit.metadata?.licenseId, 'lic_ee_api_001');
          assert.equal(htmlAudit.metadata?.tier, 'enterprise');

          // License gating: grace -> 200, expired -> 403 license_required, community -> 403 license_required
          now = new Date('2027-01-05T00:00:00.000Z');
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/compliance-export', { user: 'a1', group: 'pv-auditors' })).status,
            200,
          );

          now = new Date('2027-02-01T00:00:00.000Z');
          const expiredRes = await makeProxyRequest(app, '/api/ee/compliance-export', {
            user: 'a1',
            group: 'pv-auditors',
          });
          assert.equal(expiredRes.status, 403);
          assert.equal(((await expiredRes.json()) as { code: string }).code, 'license_required');

          delete licenseEnv.PV_LICENSE_KEY;
          const communityRes = await makeProxyRequest(app, '/api/ee/compliance-export', {
            user: 'a1',
            group: 'pv-auditors',
          });
          assert.equal(communityRes.status, 403);
          assert.equal(((await communityRes.json()) as { code: string }).code, 'license_required');

          // Absent ee/ (eeModule: null) -> 403 license_required with eeModuleLoaded: false
          const absentLicense = new LicenseManager({
            env: { PV_LICENSE_KEY: token },
            publicKey,
            eeModule: null,
            now: () => new Date('2026-06-15T12:00:00.000Z'),
          });
          const absentApp = createApp(platform, { auth, license: absentLicense });
          const absentRes = await makeProxyRequest(absentApp, '/api/ee/compliance-export', {
            user: 'a1',
            group: 'pv-auditors',
          });
          assert.equal(absentRes.status, 403);
          const absentBody = (await absentRes.json()) as { code: string; eeModuleLoaded: boolean };
          assert.equal(absentBody.code, 'license_required');
          assert.equal(absentBody.eeModuleLoaded, false);
        } finally {
          store.close();
        }
      },
    );
  });

  test('demo mode compliance export: unlicensed -> 403 license_required; licensed -> 200 with posture.demoMode=true and zero secrets', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule);

    const store = new Store(':memory:');
    const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), {
      auth: { mode: 'demo' },
      demoMode: true,
    });
    const connectorId = store.create({
      type: 'fake',
      name: 'demo-seed',
      enabled: true,
      intervalMinutes: 15,
      config: { label: 'demo' },
    });
    platform.receive(connectorId, makeRichSnapshot());

    try {
      // Unlicensed demo -> 403 license_required
      const unlicensed = new LicenseManager({ env: {}, publicKey, eeModule, demoMode: true });
      const unlicensedApp = createApp(platform, { license: unlicensed, demoMode: true });
      const deniedRes = await unlicensedApp.request('http://demo.example.com/api/ee/compliance-export');
      assert.equal(deniedRes.status, 403);
      assert.equal(((await deniedRes.json()) as { code: string }).code, 'license_required');

      // Licensed demo -> 200 safe read-only report with posture.demoMode === true and zero secrets
      const token = signLicensePayload(makeLicensePayload(), privateKey);
      const licensed = new LicenseManager({
        env: { PV_LICENSE_KEY: token },
        publicKey,
        eeModule,
        demoMode: true,
        now: () => new Date('2026-06-15T12:00:00.000Z'),
      });
      const licensedApp = createApp(platform, { license: licensed, demoMode: true });
      const okRes = await licensedApp.request('http://demo.example.com/api/ee/compliance-export?format=json&framework=soc2');
      assert.equal(okRes.status, 200);
      const raw = await okRes.text();
      assert.equal(raw.includes('super_secret_db_password_never_export'), false);
      assert.equal(raw.includes('tok_live_never_export_987654'), false);
      const bundle = JSON.parse(raw) as ComplianceExportBundle;
      assert.equal(bundle.posture?.demoMode, true);
      assert.equal(bundle.framework, 'soc2');
    } finally {
      store.close();
    }
  });
});

describe('EE API integration: drift alerts', () => {
  test('CRUD, SQLite AES-256-GCM encryption, env:PV_* allowlist, SSRF 400, RBAC, audit sanitization, and license gating', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule);

    const auth = makeProxyAuth();
    const storeDir = mkdtempSync(join(tempRoot, 'drift-crud-'));
    const encKey = randomBytes(32).toString('hex');

    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-operators=operator,pv-viewers=viewer',
        PV_ENCRYPTION_KEY: encKey,
        PV_ALLOWED_ENV_REFS: 'PV_DRIFT_WEBHOOK=drift_alert,PV_DRIFT_SECRET=host:hooks.example.com',
        PV_DRIFT_WEBHOOK: 'https://hooks.example.com/services/ENV_SECRET_TOKEN_123',
        PV_DRIFT_SECRET: 'env_signing_secret_xyz',
        PV_ALLOW_LOOPBACK_EGRESS: undefined,
        PV_ALLOW_INSECURE_TLS: undefined,
      },
      async () => {
        let now = new Date('2026-06-15T12:00:00.000Z');
        const token = signLicensePayload(makeLicensePayload(), privateKey);
        const licenseEnv: NodeJS.ProcessEnv = { PV_LICENSE_KEY: token };
        const license = new LicenseManager({
          env: licenseEnv,
          publicKey,
          eeModule,
          now: () => now,
        });

        const store = new Store(storeDir);
        const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
        const app = createApp(platform, { auth, license });

        const rawWebhookUrl = 'https://hooks.slack.com/services/T00000/B00000/RAW_SLACK_SECRET_999';
        const rawSigningSecret = 'super_secret_hmac_signing_key_888';

        try {
          // SSRF / egress blocking via API -> 400 (never 500)
          for (const ssrfUrl of [
            'http://169.254.169.254/latest/meta-data',
            'https://169.254.169.254/latest/meta-data',
            'http://127.0.0.1:9999/hook',
            'https://127.0.0.1:9999/hook',
            'not-a-valid-url',
          ]) {
            const ssrfRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
              method: 'POST',
              user: 'adm',
              group: 'pv-admins',
              body: {
                name: 'Blocked Target',
                type: 'webhook',
                webhookUrl: ssrfUrl,
                rules: ['new_spof'],
              },
            });
            assert.equal(ssrfRes.status, 400, `expected 400 for SSRF URL ${ssrfUrl}, got ${ssrfRes.status}`);
          }

          // Disallowed env:PV_* ref -> 400 (never 500)
          const badEnvRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            method: 'POST',
            user: 'adm',
            group: 'pv-admins',
            body: {
              name: 'Bad Env',
              type: 'webhook',
              webhookUrl: 'env:PV_NOT_IN_ALLOWLIST',
              rules: ['new_spof'],
            },
          });
          assert.equal(badEnvRes.status, 400);

          // Allowed env:PV_* ref works via HTTP API
          const envRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            method: 'POST',
            user: 'adm',
            group: 'pv-admins',
            body: {
              name: 'Managed Env Channel',
              type: 'webhook',
              webhookUrl: 'env:PV_DRIFT_WEBHOOK',
              signingSecret: 'env:PV_DRIFT_SECRET',
              rules: ['new_internet_exposure'],
            },
          });
          assert.equal(envRes.status, 201);
          const envChannel = (await envRes.json()) as DriftChannelSummary;
          assert.equal(envChannel.webhookPreview, 'env:PV_DRIFT_WEBHOOK');
          assert.equal(envChannel.signingSecretConfigured, true);

          // Full CRUD lifecycle with inline secrets encrypted at rest in SQLite
          const createRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            method: 'POST',
            user: 'adm',
            group: 'pv-admins',
            body: {
              name: 'SecOps Alert Hook',
              type: 'webhook',
              webhookUrl: rawWebhookUrl,
              signingSecret: rawSigningSecret,
              enabled: true,
              rules: ['new_internet_exposure', 'new_spof'],
              cooldownMinutes: 30,
            },
          });
          assert.equal(createRes.status, 201);
          const createText = await createRes.text();
          assert.equal(createText.includes('RAW_SLACK_SECRET_999'), false);
          assert.equal(createText.includes(rawSigningSecret), false);
          const created = JSON.parse(createText) as DriftChannelSummary;
          assert.equal(created.name, 'SecOps Alert Hook');
          assert.equal(created.webhookPreview, 'https://hooks.slack.com/•••');
          assert.equal(created.signingSecretConfigured, true);

          // Verify AES-256-GCM encryption directly in SQLite
          const rawRow = store
            .eeDatabase()
            .prepare('SELECT webhook_url, signing_secret FROM ee_drift_channels WHERE id = ?')
            .get(created.id) as { webhook_url: string; signing_secret: string };
          assert.ok(rawRow.webhook_url.startsWith('enc:v1:'), 'webhook_url must be AES-256-GCM encrypted in SQLite');
          assert.ok(rawRow.signing_secret.startsWith('enc:v1:'), 'signing_secret must be AES-256-GCM encrypted in SQLite');
          assert.equal(rawRow.webhook_url.includes('RAW_SLACK_SECRET_999'), false);
          assert.equal(rawRow.signing_secret.includes(rawSigningSecret), false);

          // RBAC: viewer, auditor, operator can GET channels & deliveries (200, sanitized) but CANNOT mutate (403)
          for (const [user, group] of [
            ['v1', 'pv-viewers'],
            ['a1', 'pv-auditors'],
            ['o1', 'pv-operators'],
          ] as const) {
            const listRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', { user, group });
            assert.equal(listRes.status, 200);
            const listRaw = await listRes.text();
            assert.equal(listRaw.includes('RAW_SLACK_SECRET_999'), false);
            assert.equal(listRaw.includes(rawSigningSecret), false);
            const listJson = JSON.parse(listRaw) as { channels: DriftChannelSummary[] };
            assert.equal(listJson.channels.length, 2);

            const delivRes = await makeProxyRequest(app, '/api/ee/drift-alerts/deliveries', { user, group });
            assert.equal(delivRes.status, 200);

            assert.equal(
              (
                await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
                  method: 'POST',
                  user,
                  group,
                  body: {
                    name: 'Denied',
                    type: 'webhook',
                    webhookUrl: 'https://hooks.example.com/denied',
                    rules: ['new_spof'],
                  },
                })
              ).status,
              403,
            );
            assert.equal(
              (
                await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${created.id}`, {
                  method: 'PATCH',
                  user,
                  group,
                  body: { enabled: false },
                })
              ).status,
              403,
            );
            assert.equal(
              (
                await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${created.id}`, {
                  method: 'DELETE',
                  user,
                  group,
                })
              ).status,
              403,
            );
            assert.equal(
              (
                await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${created.id}/test`, {
                  method: 'POST',
                  user,
                  group,
                })
              ).status,
              403,
            );
          }

          // Admin PATCH updates channel
          const patchRes = await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${created.id}`, {
            method: 'PATCH',
            user: 'adm',
            group: 'pv-admins',
            body: { name: 'SecOps Renamed', cooldownMinutes: 45, enabled: false },
          });
          assert.equal(patchRes.status, 200);
          const patched = (await patchRes.json()) as DriftChannelSummary;
          assert.equal(patched.name, 'SecOps Renamed');
          assert.equal(patched.cooldownMinutes, 45);
          assert.equal(patched.enabled, false);

          // Missing channel -> 404 (never 500) on PATCH, DELETE, POST /test
          assert.equal(
            (
              await makeProxyRequest(app, '/api/ee/drift-alerts/channels/nonexistent-id', {
                method: 'PATCH',
                user: 'adm',
                group: 'pv-admins',
                body: { enabled: false },
              })
            ).status,
            404,
          );
          assert.equal(
            (
              await makeProxyRequest(app, '/api/ee/drift-alerts/channels/nonexistent-id', {
                method: 'DELETE',
                user: 'adm',
                group: 'pv-admins',
              })
            ).status,
            404,
          );
          assert.equal(
            (
              await makeProxyRequest(app, '/api/ee/drift-alerts/channels/nonexistent-id/test', {
                method: 'POST',
                user: 'adm',
                group: 'pv-admins',
              })
            ).status,
            404,
          );

          // Admin DELETE removes channel
          const delRes = await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${created.id}`, {
            method: 'DELETE',
            user: 'adm',
            group: 'pv-admins',
          });
          assert.equal(delRes.status, 200);
          assert.deepEqual(await delRes.json(), { deleted: true, id: created.id });

          // Tamper-evident audit log contains create/update/delete entries with ZERO secret leakage
          const auditEvents = platform.auditEvents(100);
          const serializedAudit = JSON.stringify(auditEvents);
          assert.equal(serializedAudit.includes('RAW_SLACK_SECRET_999'), false);
          assert.equal(serializedAudit.includes(rawSigningSecret), false);
          assert.ok(auditEvents.some((e) => e.action === 'ee.drift_alerts.channel.create' && e.targetId === created.id));
          assert.ok(auditEvents.some((e) => e.action === 'ee.drift_alerts.channel.update' && e.targetId === created.id));
          assert.ok(auditEvents.some((e) => e.action === 'ee.drift_alerts.channel.delete' && e.targetId === created.id));
          assert.equal(platform.auditIntegrityStatus().valid, true);

          // License gating: grace -> 200, expired -> 403 license_required, community -> 403, absent ee/ -> 403
          now = new Date('2027-01-05T00:00:00.000Z');
          assert.equal(
            (await makeProxyRequest(app, '/api/ee/drift-alerts/channels', { user: 'v1', group: 'pv-viewers' })).status,
            200,
          );

          now = new Date('2027-02-01T00:00:00.000Z');
          const expRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            user: 'v1',
            group: 'pv-viewers',
          });
          assert.equal(expRes.status, 403);
          assert.equal(((await expRes.json()) as { code: string }).code, 'license_required');

          delete licenseEnv.PV_LICENSE_KEY;
          const commRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            user: 'v1',
            group: 'pv-viewers',
          });
          assert.equal(commRes.status, 403);
          assert.equal(((await commRes.json()) as { code: string }).code, 'license_required');

          const absentLicense = new LicenseManager({
            env: { PV_LICENSE_KEY: token },
            publicKey,
            eeModule: null as LoadedEeModule | null,
            now: () => new Date('2026-06-15T12:00:00.000Z'),
          });
          const absentApp = createApp(platform, { auth, license: absentLicense });
          const absentRes = await makeProxyRequest(absentApp, '/api/ee/drift-alerts/channels', {
            user: 'v1',
            group: 'pv-viewers',
          });
          assert.equal(absentRes.status, 403);
          assert.equal(((await absentRes.json()) as { code: string }).code, 'license_required');
        } finally {
          store.close();
        }
      },
    );
  });

  test('demo mode blocks ALL drift alert endpoints with 403 demo_mode_disabled and zero outbound traffic even with a valid license', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule);

    let outboundHits = 0;
    const stubServer = http.createServer((_req, res) => {
      outboundHits += 1;
      res.writeHead(200);
      res.end('ok');
    });
    await new Promise<void>((resolve) => stubServer.listen(0, '127.0.0.1', () => resolve()));

    const store = new Store(':memory:');
    const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), {
      auth: { mode: 'demo' },
      demoMode: true,
    });
    const token = signLicensePayload(makeLicensePayload(), privateKey);
    const license = new LicenseManager({
      env: { PV_LICENSE_KEY: token },
      publicKey,
      eeModule,
      demoMode: true,
      now: () => new Date('2026-06-15T12:00:00.000Z'),
    });
    const app = createApp(platform, { license, demoMode: true });

    try {
      const checks: Array<{ method: string; path: string; body?: unknown }> = [
        { method: 'GET', path: '/api/ee/drift-alerts/channels' },
        { method: 'GET', path: '/api/ee/drift-alerts/deliveries' },
        {
          method: 'POST',
          path: '/api/ee/drift-alerts/channels',
          body: {
            name: 'Blocked',
            type: 'webhook',
            webhookUrl: 'https://hooks.example.com/demo',
            rules: ['new_spof'],
          },
        },
        { method: 'PATCH', path: '/api/ee/drift-alerts/channels/ch-1', body: { enabled: false } },
        { method: 'DELETE', path: '/api/ee/drift-alerts/channels/ch-1' },
        { method: 'POST', path: '/api/ee/drift-alerts/channels/ch-1/test' },
      ];

      for (const check of checks) {
        const res = await app.request(`http://demo.example.com${check.path}`, {
          method: check.method,
          headers: {
            'x-requested-with': 'platform-visualizer',
            ...(check.body !== undefined ? { 'content-type': 'application/json' } : {}),
          },
          ...(check.body !== undefined ? { body: JSON.stringify(check.body) } : {}),
        });
        assert.equal(res.status, 403, `expected 403 for ${check.method} ${check.path}`);
        const data = (await res.json()) as { code: string; demoMode: boolean };
        assert.equal(data.code, 'demo_mode_disabled');
        assert.equal(data.demoMode, true);
      }

      assert.equal(outboundHits, 0);
    } finally {
      store.close();
      await new Promise<void>((resolve) => stubServer.close(() => resolve()));
    }
  });

  test('end-to-end live webhook test delivery, automatic drift detection on sync with HMAC verification, and cooldown deduplication', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule);

    const received: Array<{
      method: string | undefined;
      url: string | undefined;
      headers: http.IncomingHttpHeaders;
      body: string;
    }> = [];

    const stubServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        received.push({
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ received: true }));
      });
    });

    await new Promise<void>((resolve) => stubServer.listen(0, '127.0.0.1', () => resolve()));
    const addr = stubServer.address();
    assert.ok(addr && typeof addr === 'object');
    const webhookUrl = `http://127.0.0.1:${addr.port}/api/drift-receiver`;

    const auth = makeProxyAuth();
    const storeDir = mkdtempSync(join(tempRoot, 'drift-e2e-'));
    const encKey = randomBytes(32).toString('hex');
    const signingSecret = 'e2e_webhook_hmac_signing_secret_2026';

    try {
      await withScopedEnv(
        {
          AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
          AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-operators=operator,pv-viewers=viewer',
          PV_ENCRYPTION_KEY: encKey,
          PV_ALLOW_LOOPBACK_EGRESS: 'true',
          PV_ALLOW_INSECURE_TLS: 'true',
        },
        async () => {
          const token = signLicensePayload(makeLicensePayload(), privateKey);
          const license = new LicenseManager({
            env: { PV_LICENSE_KEY: token },
            publicKey,
            eeModule,
            now: () => new Date('2026-06-15T12:00:00.000Z'),
          });

          const store = new Store(storeDir);
          const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
          const connectorId = store.create({
            type: 'fake',
            name: 'prod-sync',
            enabled: true,
            intervalMinutes: 15,
            config: { label: 'prod' },
          });
          const app = createApp(platform, { auth, license });

          try {
            // 1. Create generic webhook channel via API
            const createRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
              method: 'POST',
              user: 'adm',
              group: 'pv-admins',
              body: {
                name: 'Live Receiver',
                type: 'webhook',
                webhookUrl,
                signingSecret,
                enabled: true,
                rules: ['new_internet_exposure', 'new_spof', 'entity_status_regression'],
                cooldownMinutes: 60,
              },
            });
            assert.equal(createRes.status, 201);
            const channel = (await createRes.json()) as DriftChannelSummary;

            // 2. Run POST /test -> verify stub received signed POST & delivery recorded
            const testRes = await makeProxyRequest(app, `/api/ee/drift-alerts/channels/${channel.id}/test`, {
              method: 'POST',
              user: 'adm',
              group: 'pv-admins',
            });
            assert.equal(testRes.status, 200);
            const { delivery: testDelivery } = (await testRes.json()) as { delivery: DriftDelivery };
            assert.equal(testDelivery.status, 'succeeded');
            assert.equal(testDelivery.httpStatus, 200);
            assert.equal(testDelivery.test, true);
            assert.equal(received.length, 1);

            const testReq = received[0]!;
            assert.equal(testReq.method, 'POST');
            assert.equal(testReq.url, '/api/drift-receiver');
            assert.equal(
              verifyHmacSignature(
                testReq.body,
                String(testReq.headers['x-pv-timestamp'] ?? ''),
                String(testReq.headers['x-pv-signature-256'] ?? ''),
                signingSecret,
              ),
              true,
            );

            // 3. First connector sync establishes baseline silently (zero new deliveries)
            const baselineSnapshot: Snapshot = {
              entities: [
                { id: 'svc-api', kind: 'service', name: 'payments-api', status: 'up' },
                { id: 'svc-worker', kind: 'service', name: 'billing-worker', status: 'up' },
                { id: 'db-1', kind: 'database', name: 'pg-primary', status: 'up' },
                { id: 'db-2', kind: 'database', name: 'pg-standby', status: 'up' },
              ],
              links: [
                { from: 'svc-api', to: 'db-1', relation: 'depends_on', redundant: 'pg-ha' },
                { from: 'svc-api', to: 'db-2', relation: 'depends_on', redundant: 'pg-ha' },
              ],
            };
            platform.receive(connectorId, baselineSnapshot);
            await platform.waitForTopologySyncIdle();
            assert.equal(received.length, 1, 'initial baseline sync must not fire drift alerts');

            // 4. Second connector sync introduces:
            //    - new internet-exposed entity (ing-public)
            //    - new SPOF (db-1 after db-2 removed)
            //    - status regression (svc-worker up -> down)
            const driftedSnapshot: Snapshot = {
              entities: [
                { id: 'svc-api', kind: 'service', name: 'payments-api', status: 'up' },
                { id: 'svc-worker', kind: 'service', name: 'billing-worker', status: 'down' },
                { id: 'db-1', kind: 'database', name: 'pg-primary', status: 'up' },
                { id: 'ing-public', kind: 'ingress', name: 'public-ingress', status: 'up' },
              ],
              links: [{ from: 'svc-api', to: 'db-1', relation: 'depends_on' }],
            };
            platform.receive(connectorId, driftedSnapshot);
            await platform.waitForTopologySyncIdle();
            assert.equal(received.length, 2, 'second sync with drift must fire automatic webhook delivery');

            const driftReq = received[1]!;
            assert.equal(
              verifyHmacSignature(
                driftReq.body,
                String(driftReq.headers['x-pv-timestamp'] ?? ''),
                String(driftReq.headers['x-pv-signature-256'] ?? ''),
                signingSecret,
              ),
              true,
            );
            const driftPayload = JSON.parse(driftReq.body) as {
              schemaVersion: string;
              test: boolean;
              events: Array<{ rule: string; entityId?: string }>;
            };
            assert.equal(driftPayload.schemaVersion, 'pv-drift-alert/v1');
            assert.equal(driftPayload.test, false);
            const firedRules = new Set(driftPayload.events.map((ev) => ev.rule));
            assert.ok(firedRules.has('new_internet_exposure'));
            assert.ok(firedRules.has('new_spof'));
            assert.ok(firedRules.has('entity_status_regression'));

            // 5. Third identical sync (and quick flap back to drifted within cooldown) must be deduplicated
            platform.receive(connectorId, driftedSnapshot);
            await platform.waitForTopologySyncIdle();
            assert.equal(received.length, 2);

            // Flap svc-worker up then down inside 60m cooldown -> still suppressed
            platform.receive(connectorId, {
              ...driftedSnapshot,
              entities: driftedSnapshot.entities.map((e) =>
                e.id === 'svc-worker' ? { ...e, status: 'up' } : e,
              ),
            });
            await platform.waitForTopologySyncIdle();
            platform.receive(connectorId, driftedSnapshot);
            await platform.waitForTopologySyncIdle();
            assert.equal(received.length, 2, 'cooldown must suppress repeated alert for same fingerprint');

            // 6. Verify GET /api/ee/drift-alerts/deliveries returns both test and live deliveries
            const deliveriesRes = await makeProxyRequest(app, '/api/ee/drift-alerts/deliveries?limit=10', {
              user: 'v1',
              group: 'pv-viewers',
            });
            assert.equal(deliveriesRes.status, 200);
            const { deliveries } = (await deliveriesRes.json()) as { deliveries: DriftDelivery[] };
            assert.equal(deliveries.length, 2);
            assert.equal(deliveries[0]!.test, false);
            assert.equal(deliveries[0]!.status, 'succeeded');
            assert.equal(deliveries[0]!.eventCount, 3);
            assert.equal(deliveries[1]!.test, true);
            assert.equal(deliveries[1]!.status, 'succeeded');
          } finally {
            store.close();
          }
        },
      );
    } finally {
      await new Promise<void>((resolve) => stubServer.close(() => resolve()));
    }
  });

  test('platform.rotateEncryptionKey() re-encrypts drift channel secrets under the new primary key', async () => {
    const eeModule = await loadEeModule();
    assert.ok(eeModule);

    const auth = makeProxyAuth();
    const storeDir = mkdtempSync(join(tempRoot, 'drift-rotate-'));
    const key1 = randomBytes(32).toString('hex');
    const key2 = randomBytes(32).toString('hex');
    const token = signLicensePayload(makeLicensePayload(), privateKey);

    let channelId = '';
    let oldWebhookCipher = '';
    let oldSecretCipher = '';

    // Phase 1: create channel encrypted under key1
    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-viewers=viewer',
        PV_ENCRYPTION_KEY: key1,
        PV_ENCRYPTION_KEY_PREVIOUS: undefined,
      },
      async () => {
        const store = new Store(storeDir);
        const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
        const license = new LicenseManager({
          env: { PV_LICENSE_KEY: token },
          publicKey,
          eeModule,
          now: () => new Date('2026-06-15T12:00:00.000Z'),
        });
        const app = createApp(platform, { auth, license });
        try {
          const res = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            method: 'POST',
            user: 'adm',
            group: 'pv-admins',
            body: {
              name: 'Rotation Target',
              type: 'webhook',
              webhookUrl: 'https://hooks.example.com/rotate-me-secret',
              signingSecret: 'rotate-signing-secret-v1',
              rules: ['new_spof'],
            },
          });
          assert.equal(res.status, 201);
          const created = (await res.json()) as DriftChannelSummary;
          channelId = created.id;

          const row = store
            .eeDatabase()
            .prepare('SELECT webhook_url, signing_secret FROM ee_drift_channels WHERE id = ?')
            .get(channelId) as { webhook_url: string; signing_secret: string };
          oldWebhookCipher = row.webhook_url;
          oldSecretCipher = row.signing_secret;
          assert.ok(oldWebhookCipher.startsWith('enc:v1:'));
          assert.ok(oldSecretCipher.startsWith('enc:v1:'));
        } finally {
          store.close();
        }
      },
    );

    // Phase 2: rotate from key1 -> key2 via platform.rotateEncryptionKey()
    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-viewers=viewer',
        PV_ENCRYPTION_KEY: key2,
        PV_ENCRYPTION_KEY_PREVIOUS: key1,
      },
      async () => {
        const store = new Store(storeDir);
        const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
        const license = new LicenseManager({
          env: { PV_LICENSE_KEY: token },
          publicKey,
          eeModule,
          now: () => new Date('2026-06-15T12:00:00.000Z'),
        });
        createApp(platform, { auth, license });
        try {
          const rotated = platform.rotateEncryptionKey();
          assert.equal(rotated.eeSecretsUpdated, 1);

          const row = store
            .eeDatabase()
            .prepare('SELECT webhook_url, signing_secret FROM ee_drift_channels WHERE id = ?')
            .get(channelId) as { webhook_url: string; signing_secret: string };
          assert.ok(row.webhook_url.startsWith('enc:v1:'));
          assert.ok(row.signing_secret.startsWith('enc:v1:'));
          assert.notEqual(row.webhook_url, oldWebhookCipher);
          assert.notEqual(row.signing_secret, oldSecretCipher);
        } finally {
          store.close();
        }
      },
    );

    // Phase 3: drop key1 completely; channel still decrypts cleanly with ONLY key2
    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-viewers=viewer',
        PV_ENCRYPTION_KEY: key2,
        PV_ENCRYPTION_KEY_PREVIOUS: undefined,
      },
      async () => {
        const store = new Store(storeDir);
        const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
        const license = new LicenseManager({
          env: { PV_LICENSE_KEY: token },
          publicKey,
          eeModule,
          now: () => new Date('2026-06-15T12:00:00.000Z'),
        });
        const app = createApp(platform, { auth, license });
        try {
          const listRes = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
            user: 'v1',
            group: 'pv-viewers',
          });
          assert.equal(listRes.status, 200);
          const { channels } = (await listRes.json()) as { channels: DriftChannelSummary[] };
          assert.equal(channels.length, 1);
          assert.equal(channels[0]!.id, channelId);
          assert.equal(channels[0]!.webhookPreview, 'https://hooks.example.com/•••');
          assert.equal(channels[0]!.signingSecretConfigured, true);
        } finally {
          store.close();
        }
      },
    );
  });
});

function makeDriftService(overrides: Partial<DriftServiceLike> = {}): DriftServiceLike {
  const unused = () => assert.fail('unexpected drift service call');
  return {
    listChannels: () => [],
    createChannel: unused,
    updateChannel: unused,
    deleteChannel: unused,
    testChannel: unused,
    listDeliveries: () => [],
    onTopologyUpdated: () => undefined,
    rotateEncryptionKey: () => 0,
    reconcileSecretsForPolicy: () => ({ reencrypted: 0, encryptedPlaintext: 0 }),
    ...overrides,
  };
}

describe('EE server core', () => {
  const secretConnector: ConnectorDefinition = {
    ...fakeConnector,
    type: 'secretive',
    fields: [{ key: 'token', label: 'Token', type: 'secret' }],
  };

  async function withApp(
    t: TestContext,
    options: { driftService?: DriftServiceLike; features?: LicensePayload['features']; ee?: Partial<LoadedEeModule> },
    fn: (ctx: { app: ReturnType<typeof createApp>; platform: Platform; store: Store; connectorId: string }) => Promise<void>,
  ) {
    const loaded = await loadEeModule();
    assert.ok(loaded);
    const auth = makeProxyAuth();
    const store = new Store(mkdtempSync(join(tempRoot, 'core-')));
    t.after(() => store.close());
    const platform = new Platform(store, new Map([[fakeConnector.type, fakeConnector]]), { auth });
    const connectorId = store.create({
      type: 'fake', name: 'prod', enabled: true, intervalMinutes: 15, config: { label: 'prod' },
    });
    const license = new LicenseManager({
      env: {
        PV_LICENSE_KEY: signLicensePayload(
          makeLicensePayload(options.features ? { features: options.features } : {}),
          privateKey,
        ),
      },
      publicKey,
      eeModule: { ...loaded, ...options.ee },
      now: () => new Date('2026-06-15T12:00:00.000Z'),
    });
    const app = createApp(platform, { auth, license, driftService: options.driftService });
    await withScopedEnv(
      {
        AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
        AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-auditors=auditor,pv-operators=operator,pv-viewers=viewer',
      },
      () => fn({ app, platform, store, connectorId }),
    );
  }

  test('delivery history hides IAM principals from viewers only', async (t) => {
    const delivery = (id: string, rules: DriftDelivery['rules'], summary: string): DriftDelivery => ({
      id, channelId: 'c', channelName: 'Ops', channelType: 'webhook', timestamp: '2026-06-15T12:00:00.000Z',
      test: false, status: 'succeeded', eventCount: 1, rules, summary,
    });
    const stored = [
      delivery('d1', ['new_excessive_access'], 'Dana Principal gained admin on prod'),
      delivery('d2', ['new_spof', 'new_excessive_access'], 'Dana Principal and one SPOF'),
      delivery('d3', ['new_spof'], 'db-1 is a single point of failure'),
    ];
    await withApp(t, { driftService: makeDriftService({ listDeliveries: () => stored }) }, async ({ app }) => {
      const read = async (group: string) => {
        const res = await makeProxyRequest(app, '/api/ee/drift-alerts/deliveries', { user: 'u', group });
        assert.equal(res.status, 200);
        return ((await res.json()) as { deliveries: DriftDelivery[] }).deliveries;
      };
      for (const group of ['pv-admins', 'pv-auditors', 'pv-operators']) assert.deepEqual(await read(group), stored);

      const seen = await read('pv-viewers');
      assert.equal(JSON.stringify(seen).includes('Dana'), false);
      const safe = 'Excessive IAM access drift alert (principal details require auditor, operator, or admin role)';
      assert.deepEqual(seen, [{ ...stored[0]!, summary: safe }, { ...stored[1]!, summary: safe }, stored[2]]);
    });
  });

  test('drift errors map to a status by type, never by message text', async (t) => {
    let failure: unknown;
    const driftService = makeDriftService({
      listChannels: () => {
        throw failure;
      },
    });
    t.mock.method(console, 'error', () => undefined);
    await withApp(t, { driftService }, async ({ app }) => {
      for (const [error, status] of [
        [Object.assign(new Error('bad'), { name: 'DriftInputError' }), 400],
        [Object.assign(new Error('bad'), { name: 'InputError' }), 400],
        [Object.assign(new Error('gone'), { name: 'DriftNotFoundError' }), 404],
        [Object.assign(new Error('no'), { name: 'DriftForbiddenError' }), 403],
        [Object.assign(new Error('bad'), { statusCode: 400 }), 400],
        [new Error('could not read table metadata'), 500],
        [new Error('loopback link-local PV_ENCRYPTION_KEY'), 500],
      ] as const) {
        failure = error;
        const res = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', { user: 'v', group: 'pv-viewers' });
        assert.equal(res.status, status, error.message);
      }
    });
  });

  test('a topology sync reaches the drift service only with the drift_alerts feature', async (t) => {
    for (const [features, expected] of [
      [['compliance_export'], 0],
      [['compliance_export', 'drift_alerts'], 1],
    ] as const) {
      let calls = 0;
      const driftService = makeDriftService({ onTopologyUpdated: () => void calls++ });
      await withApp(t, { driftService, features: [...features] }, async ({ platform, connectorId }) => {
        platform.receive(connectorId, makeRichSnapshot());
        await platform.waitForTopologySyncIdle();
        assert.equal(calls, expected, features.join());
      });
    }
  });

  test('a failed evaluation is logged once and does not stop the next one', async (t) => {
    const logged = t.mock.method(console, 'error', () => undefined);
    let calls = 0;
    const driftService = makeDriftService({
      onTopologyUpdated: async () => {
        if (++calls === 1) throw new Error('boom');
      },
    });
    await withApp(t, { driftService }, async ({ platform, connectorId }) => {
      platform.receive(connectorId, makeRichSnapshot());
      platform.receive(connectorId, makeRichSnapshot());
      await platform.waitForTopologySyncIdle();
      assert.equal(calls, 2);
      assert.equal(logged.mock.calls.filter((c) => String(c.arguments[0]).includes('boom')).length, 1);
    });
  });

  test('an export that fails to build or render leaves no audit entry', async (t) => {
    t.mock.method(console, 'error', () => undefined);
    const fail = () => {
      throw new Error('render failed');
    };
    for (const [ee, format] of [
      [{ renderComplianceReportHtml: fail }, 'html'],
      [{ buildComplianceExport: fail }, 'json'],
    ] as const) {
      await withApp(t, { ee }, async ({ app, platform }) => {
        const exportEntries = () => platform.auditEvents(50).filter((e) => e.action === 'ee.compliance.export').length;
        const path = `/api/ee/compliance-export?format=${format}`;
        const res = await makeProxyRequest(app, path, { user: 'a', group: 'pv-auditors' });
        assert.equal(res.status, 500);
        assert.equal(res.headers.get('content-disposition'), null);
        assert.equal(exportEntries(), 0);
      });
    }
  });

  test('a failing ee hook rolls back the whole key rotation', async () => {
    const dir = mkdtempSync(join(tempRoot, 'atomic-rotate-'));
    const types = new Map([[secretConnector.type, secretConnector]]);
    const key1 = randomBytes(32).toString('hex');
    const configOf = (store: Store) =>
      (store.eeDatabase().prepare('SELECT config FROM connectors').get() as { config: string }).config;
    let before = '';
    await withScopedEnv({ PV_ENCRYPTION_KEY: key1, PV_ENCRYPTION_KEY_PREVIOUS: undefined }, () => {
      const store = new Store(dir);
      new Platform(store, types);
      store.create({ type: 'secretive', name: 's', enabled: true, intervalMinutes: 15, config: { token: 'core-secret' } });
      before = configOf(store);
      assert.match(before, /enc:v1:/);
      store.close();
    });
    await withScopedEnv({ PV_ENCRYPTION_KEY: randomBytes(32).toString('hex'), PV_ENCRYPTION_KEY_PREVIOUS: key1 }, () => {
      const store = new Store(dir);
      const platform = new Platform(store, types);
      const db = store.eeDatabase();
      db.exec("CREATE TABLE ee_probe (v TEXT); INSERT INTO ee_probe VALUES ('old')");
      let broken = true;
      store.registerEeSecretHooks(
        makeDriftService({
          rotateEncryptionKey: () => {
            assert.equal(db.isTransaction, true);
            db.exec("SAVEPOINT probe; UPDATE ee_probe SET v = 'new'; RELEASE SAVEPOINT probe");
            if (broken) throw new Error('ee rotation failed');
            return 1;
          },
        }),
      );
      const probe = () => (db.prepare('SELECT v FROM ee_probe').get() as { v: string }).v;
      try {
        assert.throws(() => platform.rotateEncryptionKey(), /ee rotation failed/);
        assert.equal(db.isTransaction, false);
        assert.equal(configOf(store), before);
        assert.equal(probe(), 'old');

        broken = false;
        assert.deepEqual(platform.rotateEncryptionKey(), { connectorsUpdated: 1, advisorUpdated: false, eeSecretsUpdated: 1 });
        assert.notEqual(configOf(store), before);
        assert.equal(probe(), 'new');
      } finally {
        store.close();
      }
    });
  });

  test('erasure and retention reach the ee hooks and report their counts', async (t) => {
    const calls: unknown[] = [];
    const driftService = makeDriftService({
      eraseIdentityData: (identifier) => (calls.push(identifier), 3),
      pruneRetention: (cutoff) => (calls.push(cutoff), 4),
    });
    await withApp(t, { driftService }, async ({ app, platform, store }) => {
      const erased = await makeProxyRequest(app, '/api/admin/erasure', {
        method: 'POST', user: 'adm', group: 'pv-admins', body: { identifier: 'dana@corp.example' },
      });
      assert.equal(erased.status, 200);
      assert.equal(((await erased.json()) as { eeRecordsUpdated: number }).eeRecordsUpdated, 3);

      const pruned = platform.pruneRetention({ changeDays: 30, now: new Date('2026-06-30T00:00:00.000Z') });
      assert.equal(pruned.eeRecordsDeleted, 4);
      assert.deepEqual(calls, ['dana@corp.example', '2026-05-31T00:00:00.000Z']);

      // Both hooks are optional.
      const bare = new Store(mkdtempSync(join(tempRoot, 'bare-')));
      bare.registerEeSecretHooks(makeDriftService());
      assert.equal(bare.eraseIdentityData('dana@corp.example').eeRecordsUpdated, 0);
      assert.equal(bare.pruneRetention().eeRecordsDeleted, 0);
      bare.close();
      assert.equal(store.eeDatabase().isTransaction, false);
    });
  });

  test('stop() waits for a running evaluation', async (t) => {
    let finished = false;
    const driftService = makeDriftService({
      onTopologyUpdated: async () => {
        await new Promise((resolve) => setTimeout(resolve, 50));
        finished = true;
      },
    });
    await withApp(t, { driftService }, async ({ platform, connectorId }) => {
      platform.receive(connectorId, makeRichSnapshot());
      await platform.stop();
      assert.equal(finished, true);
    });
  });

  test('stop() gives up on a hung evaluation after 5 seconds and ignores its late failure', async (t) => {
    const errors = t.mock.method(console, 'error', () => undefined);
    const warnings = t.mock.method(console, 'warn', () => undefined);
    let fail: (error: Error) => void = () => undefined;
    const driftService = makeDriftService({
      onTopologyUpdated: () => new Promise((_, reject) => (fail = reject)),
    });
    await withApp(t, { driftService }, async ({ platform, connectorId }) => {
      platform.receive(connectorId, makeRichSnapshot());
      t.mock.timers.enable({ apis: ['setTimeout'] });
      let stopped = false;
      const stopping = platform.stop().then(() => (stopped = true));
      const settle = () => new Promise((resolve) => setImmediate(resolve));
      await settle();
      t.mock.timers.tick(4_999);
      await settle();
      assert.equal(stopped, false);
      t.mock.timers.tick(1);
      await stopping;
      assert.equal(warnings.mock.callCount(), 1);
      fail(new Error('database is not open'));
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(errors.mock.callCount(), 0);
    });
  });

  test('stop() during a stalled webhook keeps a drift event that came and went meanwhile', async (t) => {
    t.mock.method(console, 'warn', () => undefined);
    const loaded = await loadEeModule();
    assert.ok(loaded);
    let requests = 0;
    const ee: Partial<LoadedEeModule> = {
      createDriftAlertService: (options) =>
        loaded.createDriftAlertService!({
          ...(options as object),
          env: {},
          requestFn: () => {
            requests += 1;
            return new Promise(() => undefined);
          },
        }),
    };
    await withApp(t, { ee }, async ({ app, platform, store, connectorId }) => {
      const created = await makeProxyRequest(app, '/api/ee/drift-alerts/channels', {
        method: 'POST',
        user: 'adm',
        group: 'pv-admins',
        body: {
          name: 'Stalled',
          type: 'webhook',
          webhookUrl: 'https://hooks.example.com/stalled',
          rules: ['entity_status_regression'],
        },
      });
      assert.equal(created.status, 201);
      const receive = (a: 'up' | 'down', b: 'up' | 'down') =>
        platform.receive(connectorId, {
          entities: [
            { id: 'svc-a', kind: 'service', name: 'entity-a', status: a },
            { id: 'svc-b', kind: 'service', name: 'entity-b', status: b },
          ],
          links: [],
        });
      const settle = () => new Promise((resolve) => setImmediate(resolve));

      receive('up', 'up');
      receive('down', 'up');
      await settle();
      assert.equal(requests, 1, 'the alert for entity-a is stalled');
      receive('down', 'down');
      receive('down', 'up');
      t.mock.timers.enable({ apis: ['setTimeout'] });
      const stopping = platform.stop();
      await settle();
      t.mock.timers.tick(5_000);
      await stopping;

      const titles = store
        .eeDatabase()
        .prepare("SELECT event_json ->> '$.title' AS title FROM ee_drift_pending_events ORDER BY title")
        .all()
        .map((row) => row.title);
      assert.deepEqual(titles, ['Entity went down: entity-a', 'Entity went down: entity-b']);
      assert.equal(requests, 1);
    });
  });

  test('request() leaves the upstream body out of errors with redactErrorBody', async (t) => {
    const server = http.createServer((_, res) => res.writeHead(500).end(JSON.stringify({ message: 'upstream detail' })));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const url = `http://127.0.0.1:${address.port}/hook`;
    await withScopedEnv({ PV_ENTERPRISE_MODE: undefined, PV_REDACT_UPSTREAM_ERRORS: undefined }, async () => {
      const options = { allowLoopback: true, allowPlainHttp: true };
      await assert.rejects(request(url, options), /answered 500: upstream detail/);
      await assert.rejects(request(url, { ...options, redactErrorBody: true }), (error: unknown) => {
        assert.ok(error instanceof HttpError);
        assert.equal(error.status, 500);
        assert.match(error.message, /answered 500$/);
        return true;
      });
    });
  });

  test('an ee module that exists but cannot load is reported', async (t) => {
    const warn = t.mock.method(console, 'warn', () => undefined);
    const dir = mkdtempSync(join(tempRoot, 'bad-ee-'));
    assert.equal(await loadEeModule(join(dir, 'missing.ts')), null);
    assert.equal(warn.mock.callCount(), 0, 'a Community build has nothing to report');

    writeFileSync(join(dir, 'throws.mjs'), "throw new Error('broken build');");
    writeFileSync(join(dir, 'empty.mjs'), 'export const nothing = 1;');
    for (const [file, reason] of [
      ['throws.mjs', /broken build/],
      ['empty.mjs', /no valid eeModule/],
    ] as const) {
      warn.mock.resetCalls();
      assert.equal(await loadEeModule(join(dir, file)), null);
      assert.equal(warn.mock.callCount(), 1);
      const entry = JSON.parse(String(warn.mock.calls[0]!.arguments[0])) as { type: string; path: string; reason: string };
      assert.equal(entry.type, 'ee_module_load_failed');
      assert.equal(entry.path, join(dir, file));
      assert.match(entry.reason, reason);
    }
  });
});
