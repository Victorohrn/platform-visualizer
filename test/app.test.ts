import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, beforeEach, describe, test } from 'node:test';
import { createApp } from '../src/server/app.ts';
import type { ConnectorDefinition } from '../src/server/connectors/contract.ts';
import { push } from '../src/server/connectors/inventory.ts';
import { Platform } from '../src/server/platform.ts';
import { Store } from '../src/server/store.ts';
import type { ConnectorInfo, Topology } from '../src/shared/model.ts';

const directory = mkdtempSync(join(tmpdir(), 'pv-test-'));
after(() => rmSync(directory, { recursive: true }));

let received: Record<string, string | boolean>[] = [];
let outcome: () => Promise<any> = async () => ({ entities: [{ id: 'a', kind: 'app', name: 'A' }], links: [] });
const fake: ConnectorDefinition = {
  type: 'fake', name: 'Fake', category: 'Everything else', summary: '', access: '',
  fields: [{ key: 'url', label: 'Address', type: 'text', required: true }, { key: 'password', label: 'Password', type: 'secret' }],
  collect: async ({ config }) => (received.push(config), outcome()),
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
  test('secrets reach the connector and never the browser, and survive an edit that omits them', async () => {
    const { id } = await add({ url: 'https://x', password: 'hunter2' });
    await settled(id);
    const listed = await (await call('/api/connectors')).text();
    assert.doesNotMatch(listed, /hunter2/);
    assert.deepEqual((await only()).secretsSet, ['password']);
    await call(`/api/connectors/${id}`, 'PATCH', { config: { url: 'https://y' } });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.deepEqual(received.at(-1), { url: 'https://y', password: 'hunter2' });
  });

  test('a failed sync reports why and keeps the last known state', async () => {
    const { id } = await add({ url: 'https://x' });
    await settled(id);
    outcome = async () => { throw new Error('Token expired'); };
    const after = await settled(id);
    assert.equal(after.state, 'error');
    assert.equal(after.lastError, 'Token expired');
    assert.equal(((await (await call('/api/topology')).json()) as Topology).entities.length, 1);
  });

  test('turning a connector off takes its entities off the map', async () => {
    const { id } = await add({ url: 'https://x' });
    await settled(id);
    await call(`/api/connectors/${id}`, 'PATCH', { enabled: false });
    assert.deepEqual(await (await call('/api/topology')).json(), { entities: [], links: [] });
  });

  test('env:NAME is read at sync time and a missing variable is named', async () => {
    process.env.PV_TEST_SECRET = 'from-env';
    const { id } = await add({ url: 'https://x', password: 'env:PV_TEST_SECRET' });
    await settled(id);
    assert.equal(received.at(-1)!.password, 'from-env');
    delete process.env.PV_TEST_SECRET;
    assert.match((await settled(id)).lastError!, /PV_TEST_SECRET is not set/);
  });

  test('missing settings and unknown types are refused', async () => {
    const missing = await call('/api/connectors', 'POST', { type: 'fake', name: 'x', config: {} });
    assert.equal(missing.status, 400);
    assert.deepEqual(await missing.json(), { error: '"Address" is required' });
    assert.equal((await call('/api/connectors', 'POST', { type: 'nope', name: 'x', config: {} })).status, 400);
  });
});

describe('access', () => {
  test('without a password only this machine is served', async () => {
    assert.equal((await call('/api/topology')).status, 200);
    assert.equal((await call('/api/topology', 'GET', undefined, { host: 'attacker.example' })).status, 403);
  });

  test('with a password every page and call needs it', async () => {
    app = createApp(platform, { password: 'open sesame' });
    const as = (password: string) => ({ host: 'viz.example', authorization: `Basic ${Buffer.from(`me:${password}`).toString('base64')}` });
    assert.equal((await call('/api/topology', 'GET', undefined, { host: 'viz.example' })).status, 401);
    assert.equal((await call('/api/topology', 'GET', undefined, as('wrong'))).status, 401);
    assert.equal((await call('/api/topology', 'GET', undefined, as('open sesame'))).status, 200);
  });

  test('other websites cannot change anything', async () => {
    assert.equal((await call('/api/sync', 'POST', undefined, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await call('/api/sync', 'POST', undefined, { 'sec-fetch-site': 'same-origin' })).status, 202);
  });

  test('the push API needs the token of its own connector', async () => {
    const { id } = await add({ token: 'a-long-enough-token' }, 'push');
    const send = (token: string, body: unknown = { entities: [{ id: 'crm', kind: 'app' }] }) => call(`/api/push/${id}`, 'PUT', body, { authorization: `Bearer ${token}`, host: 'viz.example' });
    assert.equal((await send('wrong')).status, 401);
    assert.equal((await send('a-long-enough-token', { entities: [{ id: 'crm' }] })).status, 400);
    assert.equal((await send('a-long-enough-token')).status, 200);
    assert.equal(((await (await call('/api/topology')).json()) as Topology).entities[0]!.name, 'crm');
  });
});
