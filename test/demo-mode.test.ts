import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { describe, test } from 'node:test';
import { assertSafeAiUrl, isAiDisabled } from '../src/server/ai.ts';
import { createApp } from '../src/server/app.ts';
import { parseAuthConfig, resolveActor } from '../src/server/auth.ts';
import type { ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { assertStartupCryptoPolicy, assertStartupDemoPolicy, isDemoMode } from '../src/server/crypto.ts';
import { seedDemoState } from '../src/server/demo.ts';
import { assertSafeHostname, isLocalHostAccessAllowed } from '../src/server/egress.ts';
import { LicenseManager, loadEeModule } from '../src/server/license.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import type { Access } from '../src/shared/access.ts';
import type { ConnectorInfo, Topology } from '../src/shared/model.ts';
import type { Incident } from '../src/shared/monitoring.ts';

describe('PV_DEMO_MODE public read-only sandbox', () => {
  test('fails fast when combined with PV_ENTERPRISE_MODE or conflicting auth config', () => {
    assert.equal(isDemoMode({}), false);
    assert.equal(isDemoMode({ PV_DEMO_MODE: 'true' }), true);
    assert.equal(isDemoMode({ PV_DEMO_MODE: 'false' }), false);
    assert.throws(() => isDemoMode({ PV_DEMO_MODE: 'yes' }), /PV_DEMO_MODE/);

    assert.throws(
      () => assertStartupDemoPolicy({ PV_DEMO_MODE: 'true', PV_ENTERPRISE_MODE: 'true' }),
      /cannot be combined with PV_ENTERPRISE_MODE=true/i,
    );
    assert.throws(
      () => assertStartupCryptoPolicy({ PV_DEMO_MODE: 'true', PV_ENTERPRISE_MODE: 'true' }),
      /cannot be combined with PV_ENTERPRISE_MODE=true/i,
    );
    assert.throws(
      () => parseAuthConfig({ PV_DEMO_MODE: 'true', PV_ENTERPRISE_MODE: 'true' }, '0.0.0.0'),
      /cannot be combined with PV_ENTERPRISE_MODE=true/i,
    );
    assert.throws(
      () => parseAuthConfig({ PV_DEMO_MODE: 'true', PLATFORM_PASSWORD: 'a-very-strong-password-1234' }, '0.0.0.0'),
      /cannot be combined/i,
    );
    assert.throws(
      () => parseAuthConfig({ PV_DEMO_MODE: 'true', AUTH_MODE: 'proxy', AUTH_PROXY_HEADER: 'X-User' }, '0.0.0.0'),
      /cannot be combined/i,
    );

    const auth = parseAuthConfig({ PV_DEMO_MODE: 'true' }, '0.0.0.0');
    assert.deepEqual(auth, { mode: 'demo' });
    const actor = resolveActor(auth, { get: () => undefined });
    assert.equal(actor.authMode, 'demo');
    assert.equal(actor.role, 'auditor');

    // Verify real process startup fails fast on PV_DEMO_MODE=true + PV_ENTERPRISE_MODE=true
    const mainPath = resolve(import.meta.dirname, '../src/server/main.ts');
    const proc = spawnSync(process.execPath, [mainPath], {
      env: {
        ...process.env,
        PV_DEMO_MODE: 'true',
        PV_ENTERPRISE_MODE: 'true',
        HOST: '127.0.0.1',
        PORT: '0',
      },
      encoding: 'utf8',
      timeout: 10_000,
    });
    assert.notEqual(proc.status, 0);
    assert.match(proc.stderr, /PV_DEMO_MODE=true cannot be combined with PV_ENTERPRISE_MODE=true/i);
  });

  test('disables outbound egress, local host access, external AI, and connector syncs in demo mode', async () => {
    const demoEnv: NodeJS.ProcessEnv = {
      PV_DEMO_MODE: 'true',
      PV_ALLOW_LOCAL_HOST_ACCESS: 'true',
    };
    assert.equal(isLocalHostAccessAllowed(demoEnv), false);
    assert.equal(isAiDisabled(demoEnv), true);
    assert.throws(() => assertSafeHostname('api.example.com', { env: demoEnv }), /disabled in PV_DEMO_MODE=true/i);
    assert.throws(() => assertSafeAiUrl('https://api.openai.com/v1', demoEnv), /disabled in PV_DEMO_MODE=true/i);

    let collected = 0;
    const probeConnector: ConnectorDefinition = {
      type: 'probe',
      name: 'Probe',
      category: 'Everything else',
      summary: '',
      access: '',
      fields: [{ key: 'url', label: 'URL', type: 'text' }],
      async collect() {
        collected += 1;
        return { entities: [], links: [] };
      },
    };

    const store = new Store(':memory:');
    const id = store.create({
      type: 'probe',
      name: 'Should not sync',
      enabled: true,
      intervalMinutes: 1,
      config: { url: 'https://example.invalid' },
    });
    const platform = new Platform(store, new Map([[probeConnector.type, probeConnector]]), {
      auth: { mode: 'demo' },
      demoMode: true,
    });
    platform.start();
    await platform.sync(id);
    assert.equal(collected, 0, 'connector collect must never run in demo mode');
    assert.deepEqual(await platform.suggestions(), []);
    await platform.stop();
    store.close();
  });

  test('preloads sample company in memory, serves all read routes, and blocks every mutation with HTTP 403', async () => {
    const store = new Store(':memory:');
    const eeModule = await loadEeModule();
    const platform = new Platform(store, new Map(), {
      auth: { mode: 'demo' },
      demoMode: true,
    });
    const seeded = seedDemoState(store, platform);
    assert.ok(seeded.entities >= 25, `expected >= 25 seeded entities, got ${seeded.entities}`);
    assert.ok(seeded.links >= 20, `expected >= 20 seeded links, got ${seeded.links}`);
    assert.ok(seeded.incidents >= 2, `expected >= 2 seeded incidents, got ${seeded.incidents}`);

    const license = new LicenseManager({ env: {}, eeModule, demoMode: true });
    const app = createApp(platform, { auth: { mode: 'demo' }, license, demoMode: true });

    const call = (path: string, method = 'GET', body?: unknown, headers: Record<string, string> = {}) =>
      app.request(`http://demo.example.com${path}`, {
        method,
        headers: {
          host: 'demo.example.com',
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });

    try {
      // Read routes all return 200 without authentication even on a non-loopback Host
      const health = await call('/healthz');
      assert.equal(health.status, 200);
      assert.deepEqual(await health.json(), { ok: true, demoMode: true });

      const topologyRes = await call('/api/topology');
      assert.equal(topologyRes.status, 200);
      const topology = (await topologyRes.json()) as Topology;
      assert.ok(topology.entities.length >= 25);
      assert.ok(topology.entities.some((e) => e.name === 'Warehouse sync' && e.status === 'down'));

      const accessRes = await call('/api/access');
      assert.equal(accessRes.status, 200);
      const access = (await accessRes.json()) as Access;
      assert.ok(access.identities.length >= 10);
      assert.ok(access.grants.length >= 2);

      const connectorsRes = await call('/api/connectors');
      assert.equal(connectorsRes.status, 200);
      const connectors = (await connectorsRes.json()) as ConnectorInfo[];
      assert.equal(connectors.length, 1);
      assert.deepEqual(connectors[0]!.config, {}, 'connector config must be sanitized in demo mode');

      assert.equal((await call('/api/connector-types')).status, 200);
      assert.equal((await call('/api/advisor/config')).status, 200);

      const advisorReportRes = await call('/api/advisor/report');
      assert.equal(advisorReportRes.status, 200);
      const advisorReport = (await advisorReportRes.json()) as { report: { recommendations: unknown[] } | null };
      assert.ok((advisorReport.report?.recommendations.length ?? 0) >= 3);

      const actorRes = await call('/api/monitoring/actor');
      assert.equal(actorRes.status, 200);
      assert.equal(((await actorRes.json()) as { demoMode: boolean }).demoMode, true);

      assert.equal((await call('/api/monitoring/config')).status, 200);
      assert.equal((await call('/api/monitoring/playbooks')).status, 200);

      const incidentsRes = await call('/api/monitoring/incidents');
      assert.equal(incidentsRes.status, 200);
      const incidents = (await incidentsRes.json()) as Incident[];
      assert.ok(incidents.length >= 2);
      assert.ok(incidents.some((i) => i.id === 'inc-demo-warehouse-sync' && Boolean(i.rca)));
      assert.equal((await call('/api/monitoring/incidents/inc-demo-warehouse-sync')).status, 200);
      assert.equal((await call('/api/monitoring/changes')).status, 200);
      assert.equal((await call('/api/monitoring/audit')).status, 200);
      assert.equal((await call('/api/monitoring/audit/verify')).status, 200);

      const licenseRes = await call('/api/license');
      assert.equal(licenseRes.status, 200);
      assert.equal(((await licenseRes.json()) as { demoMode?: boolean }).demoMode, true);

      // Every mutating endpoint returns HTTP 403 with demo_read_only payload
      const mutations: Array<[string, string, unknown?]> = [
        ['POST', '/api/connectors', { type: 'inventory', name: 'x', config: {} }],
        ['PATCH', `/api/connectors/${seeded.connectorId}`, { enabled: false }],
        ['DELETE', `/api/connectors/${seeded.connectorId}`],
        ['POST', '/api/sync'],
        ['POST', `/api/connectors/${seeded.connectorId}/sync`],
        ['PUT', `/api/push/${seeded.connectorId}`, { entities: [] }],
        ['PUT', '/api/advisor/config', { provider: 'openai', model: 'gpt-4o' }],
        ['POST', '/api/advisor/analyze', { frameworks: ['zero_trust'], pillars: ['iam'] }],
        ['DELETE', '/api/advisor/report'],
        ['PUT', '/api/monitoring/config', { enabled: false }],
        ['POST', '/api/monitoring/playbooks', { name: 'bad' }],
        ['PUT', '/api/monitoring/playbooks/builtin-generic-outage-rca', { name: 'bad' }],
        ['DELETE', '/api/monitoring/playbooks/builtin-generic-outage-rca'],
        ['POST', '/api/monitoring/troubleshoot', { entityId: topology.entities[0]!.id }],
        ['POST', '/api/monitoring/incidents/inc-demo-warehouse-sync/approve', { decision: 'approve' }],
        ['POST', '/api/monitoring/incidents/inc-demo-warehouse-sync/resolve'],
        ['DELETE', '/api/monitoring/incidents/inc-demo-warehouse-sync'],
        ['POST', '/api/monitoring/scan'],
        ['POST', '/api/admin/keys/rotate'],
        ['POST', '/api/admin/retention/prune', {}],
        ['POST', '/api/admin/erasure', { identifier: 'anna@example.com' }],
      ];

      for (const [method, path, body] of mutations) {
        const res = await call(path, method, body);
        assert.equal(res.status, 403, `Expected 403 for ${method} ${path}, got ${res.status}`);
        const payload = (await res.json()) as { code: string; demoMode: boolean; error: string };
        assert.equal(payload.code, 'demo_read_only', `Expected demo_read_only code for ${method} ${path}`);
        assert.equal(payload.demoMode, true);
        assert.match(payload.error, /read-only/i);
      }
    } finally {
      store.close();
    }
  });

  test('counts event streams per visitor behind a reverse proxy only when TRUSTED_PROXY_HOPS is set', async () => {
    const original = process.env.TRUSTED_PROXY_HOPS;
    const store = new Store(':memory:');
    const platform = new Platform(store, new Map(), { auth: { mode: 'demo' }, demoMode: true });
    const app = createApp(platform, { auth: { mode: 'demo' }, demoMode: true });
    const open: Response[] = [];
    const connect = async (visitor: string) => {
      const res = await app.request('http://demo.example.com/api/events', {
        headers: { host: 'demo.example.com', 'x-real-ip': visitor },
      });
      open.push(res);
      return res.status;
    };
    const disconnectAll = async () => {
      await Promise.all(open.splice(0).map((res) => res.body?.cancel()));
    };

    try {
      process.env.TRUSTED_PROXY_HOPS = '1';
      for (let visitor = 1; visitor <= 11; visitor += 1) {
        assert.equal(await connect(`203.0.113.${visitor}`), 200, `visitor ${visitor} must get a stream`);
      }
      for (let stream = 2; stream <= 10; stream += 1) assert.equal(await connect('203.0.113.1'), 200);
      assert.equal(await connect('203.0.113.1'), 429, 'one visitor stays limited to 10 streams');
      await disconnectAll();

      for (const hops of [undefined, '0']) {
        if (hops === undefined) delete process.env.TRUSTED_PROXY_HOPS;
        else process.env.TRUSTED_PROXY_HOPS = hops;
        for (let stream = 1; stream <= 10; stream += 1) assert.equal(await connect(`198.51.100.${stream}`), 200);
        assert.equal(await connect('198.51.100.11'), 429, `a spoofed header must not bypass the limit with hops=${hops}`);
        await disconnectAll();
      }
    } finally {
      await disconnectAll();
      if (original === undefined) delete process.env.TRUSTED_PROXY_HOPS;
      else process.env.TRUSTED_PROXY_HOPS = original;
      store.close();
    }
  });
});
