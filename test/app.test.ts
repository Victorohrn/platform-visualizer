import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, beforeEach, describe, test } from 'node:test';
import { createApp } from '../src/server/app.ts';
import type { ConnectorDefinition, Snapshot } from '../src/server/connectors/contract.ts';
import { push } from '../src/server/connectors/inventory.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import type { ConnectorInfo, Topology } from '../src/shared/model.ts';

const directory = mkdtempSync(join(tmpdir(), 'pv-test-'));
after(() => rmSync(directory, { recursive: true }));

let received: Record<string, string | boolean>[] = [];
let outcome: () => Promise<Snapshot> = async () => ({ entities: [{ id: 'a', kind: 'app', name: 'A' }], links: [] });
const fake: ConnectorDefinition = {
  type: 'fake', name: 'Fake', category: 'Everything else', summary: '', access: '',
  fields: [{ key: 'url', label: 'Address', type: 'text', required: true }, { key: 'password', label: 'Password', type: 'secret' }],
  async collect({ config }) {
    received.push(config);
    return outcome();
  },
};

let count = 0;
let store: Store;
let platform: Platform;
let app: ReturnType<typeof createApp>;
beforeEach(() => {
  received = [];
  outcome = async () => ({ entities: [{ id: 'a', kind: 'app', name: 'A' }], links: [] });
  store = new Store(join(directory, String(count++)));
  platform = new Platform(store, new Map([[fake.type, fake], [push.type, push]]));
  app = createApp(platform, {});
});

const call = (path: string, method = 'GET', body?: unknown, headers: Record<string, string> = {}) =>
  app.request(`http://localhost${path}`, { method, headers: { host: 'localhost:4680', ...headers }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
const add = async (config: object, type = 'fake') => (await (await call('/api/connectors', 'POST', { type, name: 'x', config })).json()) as ConnectorInfo;
const only = async () => ((await (await call('/api/connectors')).json()) as ConnectorInfo[])[0]!;
const settled = async (id: string) => (await platform.sync(id), only());

describe('connectors', () => {
  test('secrets reach the connector, never the browser, survive non-endpoint edits, and drop when endpoint changes', async () => {
    const { id } = await add({ url: 'https://x', password: 'hunter2' });
    await settled(id);
    const listed = await (await call('/api/connectors')).text();
    assert.doesNotMatch(listed, /hunter2/);
    assert.deepEqual((await only()).secretsSet, ['password']);
    // Non-endpoint edit preserves stored secret
    await call(`/api/connectors/${id}`, 'PATCH', { name: 'renamed', config: { url: 'https://x' } });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.deepEqual(received.at(-1), { url: 'https://x', password: 'hunter2' });
    // Changing the endpoint drops stored secrets to prevent exfiltration to an attacker host
    await call(`/api/connectors/${id}`, 'PATCH', { config: { url: 'https://y' } });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.deepEqual(received.at(-1), { url: 'https://y', password: '' });
  });

  test('settings of a connector type that is no longer installed stay on the server', async () => {
    await add({ url: 'https://x', password: 'hunter2' });
    app = createApp(new Platform(store, new Map()), {});
    const listed = await (await call('/api/connectors')).text();
    assert.doesNotMatch(listed, /hunter2/);
    assert.match(listed, /"name":"x"/);
  });

  test('a failed sync reports why and keeps the last known state', async () => {
    const { id } = await add({ url: 'https://x' });
    outcome = async () => ({ entities: [{ id: 'a', kind: 'app', name: 'A', status: 'up' }], links: [] });
    await settled(id);
    await settled(id);
    outcome = async () => { throw new Error('Token expired'); };
    const after = await settled(id);
    assert.equal(after.state, 'error');
    assert.equal(after.lastError, 'Token expired');
    const { entities } = (await (await call('/api/topology')).json()) as Topology;
    assert.deepEqual(entities.map((e) => [e.name, e.status]), [['A', 'unknown']], 'still drawn, but nobody knows whether it is up');
  });

  test('turning a connector off takes its entities off the map', async () => {
    const { id } = await add({ url: 'https://x' });
    await settled(id);
    await call(`/api/connectors/${id}`, 'PATCH', { enabled: false });
    assert.deepEqual(await (await call('/api/topology')).json(), { entities: [], links: [] });
  });

  test('env:NAME is read at sync time for PV_* variables, rejects non-PV_* names, and names missing variables', async () => {
    process.env.PV_TEST_SECRET = 'from-env';
    const { id } = await add({ url: 'https://x', password: 'env:PV_TEST_SECRET' });
    await settled(id);
    assert.equal(received.at(-1)!.password, 'from-env');
    delete process.env.PV_TEST_SECRET;
    assert.match((await settled(id)).lastError!, /PV_TEST_SECRET is not set/);

    const savedVars = {
      GITHUB_TOKEN: process.env.GITHUB_TOKEN,
      AZURE_CLIENT_SECRET: process.env.AZURE_CLIENT_SECRET,
      PLATFORM_PASSWORD: process.env.PLATFORM_PASSWORD,
      ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
    };
    process.env.GITHUB_TOKEN = 'ghp_host_secret';
    process.env.AZURE_CLIENT_SECRET = 'az_host_secret';
    process.env.PLATFORM_PASSWORD = 'platform_secret';
    process.env.ANTHROPIC_API_KEY = 'sk-ant-host';
    try {
      for (const disallowed of [
        'env:GITHUB_TOKEN',
        'env:AZURE_CLIENT_SECRET',
        'env:PLATFORM_PASSWORD',
        'env:ANTHROPIC_API_KEY',
        'env:KUBECONFIG',
        'env:HOME',
      ]) {
        const res = await call('/api/connectors', 'POST', {
          type: 'fake',
          name: 'blocked',
          config: { url: 'https://x', password: disallowed },
        });
        assert.equal(res.status, 400, `expected 400 for ${disallowed}`);
        assert.match(await res.text(), /Only PV_\* environment variables are allowed/);
      }

      // Pre-existing DB row with a disallowed env: ref also fails closed at sync time
      const legacyId = store.create({
        type: 'fake',
        name: 'legacy',
        enabled: true,
        intervalMinutes: 15,
        config: { url: 'https://x', password: 'env:GITHUB_TOKEN' },
      });
      await platform.sync(legacyId);
      const legacy = store.get(legacyId)!;
      assert.match(legacy.lastError ?? '', /Only PV_\* environment variables are allowed/);
    } finally {
      for (const [k, v] of Object.entries(savedVars)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  test('missing settings and unknown types are refused', async () => {
    const missing = await call('/api/connectors', 'POST', { type: 'fake', name: 'x', config: {} });
    assert.equal(missing.status, 400);
    assert.deepEqual(await missing.json(), { error: '"Address" is required' });
    assert.equal((await call('/api/connectors', 'POST', { type: 'nope', name: 'x', config: {} })).status, 400);
  });

  test('syncing a nonexistent connector returns 404 without recording a succeeded audit event', async () => {
    const missingSync = await call('/api/connectors/nonexistent-id/sync', 'POST');
    assert.equal(missingSync.status, 404);
    const auditsAfterMissing = store.listAuditEvents(50);
    assert.equal(
      auditsAfterMissing.filter((e) => e.action === 'connector.sync').length,
      0,
      'nonexistent connector sync must NOT record a succeeded audit event',
    );

    const { id } = await add({ url: 'https://x' });
    const existingSync = await call(`/api/connectors/${id}/sync`, 'POST');
    assert.equal(existingSync.status, 202);
    const syncAudits = store.listAuditEvents(50).filter((e) => e.action === 'connector.sync');
    assert.equal(syncAudits.length, 1);
    assert.equal(syncAudits[0]!.targetId, id);
    assert.equal(syncAudits[0]!.outcome, 'succeeded');
    assert.equal(store.verifyAuditLogChain().valid, true);
  });
});

describe('access', () => {
  test('without a password only this machine is served', async () => {
    assert.equal((await call('/api/topology')).status, 200);
    assert.equal((await call('/api/topology', 'GET', undefined, { host: 'attacker.example' })).status, 403);
  });

  test('with a password every page and call needs it', async () => {
    app = createApp(platform, { auth: { mode: 'password', password: 'open sesame' } });
    const as = (password: string) => ({ host: 'viz.example', authorization: `Basic ${Buffer.from(`me:${password}`).toString('base64')}` });
    assert.equal((await call('/api/topology', 'GET', undefined, { host: 'viz.example' })).status, 401);
    assert.equal((await call('/api/topology', 'GET', undefined, as('wrong'))).status, 401);
    assert.equal((await call('/api/topology', 'GET', undefined, as('open sesame'))).status, 200);
  });

  test('other websites cannot change anything', async () => {
    assert.equal((await call('/api/sync', 'POST', undefined, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await call('/api/sync', 'POST', undefined, { 'sec-fetch-site': 'same-origin' })).status, 202);
  });

  test('other websites cannot change anything over plain HTTP either, where browsers only send Origin', async () => {
    app = createApp(platform, { auth: { mode: 'password', password: 'open sesame' } });
    const from = (origin?: string, extra: Record<string, string> = {}) =>
      call('/api/sync', 'POST', undefined, {
        host: 'viz.lan:4680',
        authorization: `Basic ${Buffer.from('me:open sesame').toString('base64')}`,
        ...(origin ? { origin } : {}),
        ...extra,
      });
    assert.equal((await from('http://evil.example')).status, 403);
    assert.equal((await from('http://evil.example', { 'x-forwarded-host': 'evil.example' })).status, 403);
    assert.equal((await from('http://viz.lan:8080')).status, 403, 'another port is another site');
    assert.equal((await from('null')).status, 403);
    assert.equal((await from('http://viz.lan:4680')).status, 202);
    assert.equal((await from()).status, 202, 'scripts send no Origin');
  });

  test('healthz responds without auth in loopback, password, and proxy modes', async () => {
    const loopback = await call('/healthz', 'GET', undefined, { host: '10.244.0.5:4680' });
    assert.equal(loopback.status, 200);
    assert.deepEqual(await loopback.json(), { ok: true });

    app = createApp(platform, { auth: { mode: 'password', password: 'open sesame' } });
    const password = await call('/healthz', 'GET', undefined, { host: 'viz.example' });
    assert.equal(password.status, 200);
    assert.deepEqual(await password.json(), { ok: true });

    app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-forwarded-user' } });
    const proxy = await call('/healthz', 'GET', undefined, { host: 'viz.example' });
    assert.equal(proxy.status, 200);
    assert.deepEqual(await proxy.json(), { ok: true });
  });

  test('proxy mode with a user header rejects missing or blank headers without leaking header names and still allows push tokens', async () => {
    const prevViewerUsers = process.env.MONITORING_VIEWER_USERS;
    process.env.MONITORING_VIEWER_USERS = 'alice@corp.example';
    try {
      const { id } = await add({ token: 'a-long-enough-token' }, 'push');
      app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-forwarded-user' } });

      const missing = await call('/api/topology', 'GET', undefined, { host: 'viz.example' });
      assert.equal(missing.status, 401);
      assert.doesNotMatch(await missing.text(), /x-forwarded-user/);

      const blank = await call('/api/topology', 'GET', undefined, { host: 'viz.example', 'x-forwarded-user': '   ' });
      assert.equal(blank.status, 401);

      const allowed = await call('/api/topology', 'GET', undefined, { host: 'viz.example', 'x-forwarded-user': 'alice@corp.example' });
      assert.equal(allowed.status, 200);

      const pushed = await call(`/api/push/${id}`, 'PUT', { entities: [] }, { host: 'viz.example', authorization: 'Bearer a-long-enough-token' });
      assert.equal(pushed.status, 200);
    } finally {
      if (prevViewerUsers === undefined) delete process.env.MONITORING_VIEWER_USERS;
      else process.env.MONITORING_VIEWER_USERS = prevViewerUsers;
    }
  });

  test('proxy mode with AUTH_PROXY_SHARED_SECRET rejects missing or spoofed secret headers with 401', async () => {
    const prevViewerUsers = process.env.MONITORING_VIEWER_USERS;
    process.env.MONITORING_VIEWER_USERS = 'alice';
    try {
      const { id } = await add({ token: 'a-long-enough-token' }, 'push');
      app = createApp(platform, {
        auth: {
          mode: 'proxy',
          userHeader: 'x-auth-request-user',
          sharedSecret: 'proxy-shared-secret-value',
          sharedSecretHeader: 'x-auth-proxy-secret',
        },
      });

      const missingSecret = await call('/api/topology', 'GET', undefined, {
        host: 'viz.example',
        'x-auth-request-user': 'alice',
      });
      assert.equal(missingSecret.status, 401);

      const wrongSecret = await call('/api/topology', 'GET', undefined, {
        host: 'viz.example',
        'x-auth-request-user': 'alice',
        'x-auth-proxy-secret': 'spoofed-secret',
      });
      assert.equal(wrongSecret.status, 401);

      const validSecret = await call('/api/topology', 'GET', undefined, {
        host: 'viz.example',
        'x-auth-request-user': 'alice',
        'x-auth-proxy-secret': 'proxy-shared-secret-value',
      });
      assert.equal(validSecret.status, 200);

      const health = await call('/healthz', 'GET', undefined, { host: 'viz.example' });
      assert.equal(health.status, 200);

      const pushed = await call(
        `/api/push/${id}`,
        'PUT',
        { entities: [] },
        { host: 'viz.example', authorization: 'Bearer a-long-enough-token' },
      );
      assert.equal(pushed.status, 200);
    } finally {
      if (prevViewerUsers === undefined) delete process.env.MONITORING_VIEWER_USERS;
      else process.env.MONITORING_VIEWER_USERS = prevViewerUsers;
    }
  });

  test('proxy mode with AUTH_PROXY_SHARED_SECRET allows bearer-only PUT /api/push/:id without proxy headers while rejecting invalid bearer tokens and unauthenticated topology calls', async () => {
    const { id } = await add({ token: 'a-long-enough-token' }, 'push');
    app = createApp(platform, {
      auth: {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: 'proxy-shared-secret-value',
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    });

    const validPushOmittedHeaders = await call(
      `/api/push/${id}`,
      'PUT',
      { entities: [{ id: 'svc-1', kind: 'app', name: 'Service 1' }] },
      { host: 'viz.example', authorization: 'Bearer a-long-enough-token' },
    );
    assert.equal(validPushOmittedHeaders.status, 200);
    assert.deepEqual(await validPushOmittedHeaders.json(), { entities: 1, links: 0 });

    const validPushStrippedHeaders = await call(
      `/api/push/${id}`,
      'PUT',
      { entities: [{ id: 'svc-2', kind: 'app', name: 'Service 2' }] },
      {
        host: 'viz.example',
        authorization: 'Bearer a-long-enough-token',
        'x-auth-request-user': '',
        'x-auth-request-groups': '',
        'x-auth-proxy-secret': '',
      },
    );
    assert.equal(validPushStrippedHeaders.status, 200);

    const invalidBearerPush = await call(
      `/api/push/${id}`,
      'PUT',
      { entities: [] },
      { host: 'viz.example', authorization: 'Bearer wrong-token' },
    );
    assert.equal(invalidBearerPush.status, 401);

    const topologyWithoutProxySecret = await call('/api/topology', 'GET', undefined, {
      host: 'viz.example',
      'x-auth-request-user': 'alice',
      'x-auth-request-groups': 'pv-admins',
    });
    assert.equal(topologyWithoutProxySecret.status, 401);
  });

  test('proxy mode with AUTH_PROXY_SHARED_SECRET accepts >1 MiB PUT /api/push/:id snapshots with bearer token and empty proxy headers', async () => {
    const { id } = await add({ token: 'a-long-enough-token' }, 'push');
    app = createApp(platform, {
      auth: {
        mode: 'proxy',
        userHeader: 'x-auth-request-user',
        sharedSecret: 'proxy-shared-secret-value',
        sharedSecretHeader: 'x-auth-proxy-secret',
      },
    });

    const padding = 'x'.repeat(2048);
    const entities = Array.from({ length: 1024 }, (_, index) => ({
      id: `svc-${index}`,
      kind: 'app',
      name: `Service ${index}`,
      attributes: { summary: padding },
    }));
    const payload = JSON.stringify({ entities });
    assert.ok(Buffer.byteLength(payload, 'utf8') > 2 * 1024 * 1024, 'expected >2 MiB push snapshot');

    const response = await app.request(`http://localhost/api/push/${id}`, {
      method: 'PUT',
      headers: {
        host: 'viz.example',
        'content-type': 'application/json',
        authorization: 'Bearer a-long-enough-token',
        'x-auth-request-user': '',
        'x-auth-request-groups': '',
        'x-auth-proxy-secret': '',
      },
      body: payload,
    });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { entities: entities.length, links: 0 });
  });

  test('proxy mode with AUTH_PROXY_ROLE_MAP enforces mapped roles and denies unmapped admin group', async () => {
    const prevRoleHeader = process.env.AUTH_PROXY_ROLE_HEADER;
    const prevRoleMap = process.env.AUTH_PROXY_ROLE_MAP;
    process.env.AUTH_PROXY_ROLE_HEADER = 'X-Auth-Request-Groups';
    process.env.AUTH_PROXY_ROLE_MAP = 'pv-admins=admin,pv-ops=operator';
    try {
      app = createApp(platform, {
        auth: { mode: 'proxy', userHeader: 'x-auth-request-user', sharedSecret: 's3cr3t' },
      });

      const unmappedActor = await call('/api/monitoring/actor', 'GET', undefined, {
        host: 'viz.example',
        'x-auth-proxy-secret': 's3cr3t',
        'x-auth-request-user': 'bob',
        'x-auth-request-groups': 'admin',
      });
      assert.equal(unmappedActor.status, 200);
      assert.equal(((await unmappedActor.json()) as { role: string }).role, 'none');

      const deniedCreate = await call(
        '/api/connectors',
        'POST',
        { type: 'fake', name: 'blocked', config: { url: 'https://x' } },
        {
          host: 'viz.example',
          'x-auth-proxy-secret': 's3cr3t',
          'x-auth-request-user': 'bob',
          'x-auth-request-groups': 'admin',
        },
      );
      assert.equal(deniedCreate.status, 403);

      const allowedCreate = await call(
        '/api/connectors',
        'POST',
        { type: 'fake', name: 'allowed', config: { url: 'https://x' } },
        {
          host: 'viz.example',
          'x-auth-proxy-secret': 's3cr3t',
          'x-auth-request-user': 'alice',
          'x-auth-request-groups': 'Billing Admin, pv-admins',
        },
      );
      assert.equal(allowedCreate.status, 201);

      const spaceGroupDenied = await call(
        '/api/connectors',
        'POST',
        { type: 'fake', name: 'space-blocked', config: { url: 'https://x' } },
        {
          host: 'viz.example',
          'x-auth-proxy-secret': 's3cr3t',
          'x-auth-request-user': 'charlie',
          'x-auth-request-groups': 'Billing Admin, super pv-admins',
        },
      );
      assert.equal(spaceGroupDenied.status, 403);
    } finally {
      if (prevRoleHeader === undefined) delete process.env.AUTH_PROXY_ROLE_HEADER;
      else process.env.AUTH_PROXY_ROLE_HEADER = prevRoleHeader;
      if (prevRoleMap === undefined) delete process.env.AUTH_PROXY_ROLE_MAP;
      else process.env.AUTH_PROXY_ROLE_MAP = prevRoleMap;
    }
  });

  test('proxy mode requires user header and denies unmapped identities by default', async () => {
    const prevViewerUsers = process.env.MONITORING_VIEWER_USERS;
    process.env.MONITORING_VIEWER_USERS = 'viewer-user';
    try {
      app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-forwarded-user' } });
      assert.equal((await call('/api/topology', 'GET', undefined, { host: 'viz.internal:4680' })).status, 401);
      assert.equal(
        (await call('/api/topology', 'GET', undefined, { host: 'viz.internal:4680', 'x-forwarded-user': 'unmapped' })).status,
        403,
      );
      assert.equal(
        (await call('/api/topology', 'GET', undefined, { host: 'viz.internal:4680', 'x-forwarded-user': 'viewer-user' })).status,
        200,
      );
    } finally {
      if (prevViewerUsers === undefined) delete process.env.MONITORING_VIEWER_USERS;
      else process.env.MONITORING_VIEWER_USERS = prevViewerUsers;
    }
  });

  test('proxy mode compares Origin against X-Forwarded-Host when present', async () => {
    const prevOperatorUsers = process.env.MONITORING_OPERATOR_USERS;
    process.env.MONITORING_OPERATOR_USERS = 'alice';
    try {
      app = createApp(platform, { auth: { mode: 'proxy', userHeader: 'x-forwarded-user' } });
      const send = (headers: Record<string, string>) =>
        call('/api/sync', 'POST', undefined, { host: 'platform-visualizer:4680', 'x-forwarded-user': 'alice', ...headers });

      assert.equal((await send({ 'x-forwarded-host': 'viz.corp.example', origin: 'https://viz.corp.example' })).status, 202);
      assert.equal((await send({ 'x-forwarded-host': 'viz.corp.example, proxy.internal', origin: 'https://viz.corp.example' })).status, 202);
      assert.equal((await send({ 'x-forwarded-host': 'viz.corp.example', origin: 'https://evil.example' })).status, 403);
      assert.equal((await send({ origin: 'http://platform-visualizer:4680' })).status, 202);
      assert.equal((await send({ origin: 'http://evil.example' })).status, 403);
    } finally {
      if (prevOperatorUsers === undefined) delete process.env.MONITORING_OPERATOR_USERS;
      else process.env.MONITORING_OPERATOR_USERS = prevOperatorUsers;
    }
  });

  test('SSE events disable proxy buffering', async () => {
    const response = await call('/api/events');
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('x-accel-buffering'), 'no');
    await response.body?.cancel();
  });

  test('the push API needs the token of its own connector', async () => {
    const { id } = await add({ token: 'a-long-enough-token' }, 'push');
    const send = (token: string, body: unknown = { entities: [{ id: 'crm', kind: 'app' }] }) => call(`/api/push/${id}`, 'PUT', body, { authorization: `Bearer ${token}`, host: 'viz.example' });
    assert.equal((await send('wrong')).status, 401);
    assert.equal((await send('a-long-enough-token', { entities: [{ id: 'crm' }] })).status, 400);
    assert.equal((await send('a-long-enough-token')).status, 200);
    assert.equal(((await (await call('/api/topology')).json()) as Topology).entities[0]!.name, 'crm');
  });

  test('the push API does not ask for the password of the map', async () => {
    const { id } = await add({ token: 'a-long-enough-token' }, 'push');
    app = createApp(platform, { auth: { mode: 'password', password: 'open sesame' } });
    assert.equal((await call(`/api/push/${id}`, 'PUT', { entities: [] }, { authorization: 'Bearer a-long-enough-token' })).status, 200);
  });

  test('a push token from the environment is held to the same rules as a typed one', async () => {
    const create = () => call('/api/connectors', 'POST', { type: 'push', name: 'x', config: { token: 'env:PV_PUSH' } });
    delete process.env.PV_PUSH;
    assert.match(((await (await create()).json()) as { error: string }).error, /PV_PUSH is not set/);
    process.env.PV_PUSH = 'short';
    assert.match(((await (await create()).json()) as { error: string }).error, /at least 16 characters/);
    process.env.PV_PUSH = 'a-long-enough-token';
    const { id } = (await (await create()).json()) as ConnectorInfo;
    const send = (authorization?: string) => call(`/api/push/${id}`, 'PUT', { entities: [] }, authorization ? { authorization } : {});
    assert.equal((await send('Bearer a-long-enough-token')).status, 200);
    process.env.PV_PUSH = '';
    assert.equal((await send()).status, 401, 'emptied after the connector was made');
    delete process.env.PV_PUSH;
    assert.equal((await send()).status, 401);
  });
});
