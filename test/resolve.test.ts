import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { FoundEntity, FoundLink, Snapshot } from '../src/server/connectors/contract.ts';
import { resolveSources } from '../src/server/resolve.ts';
import { entity, resolveAll, sentences } from './helpers.ts';

const snapshot = (entities: FoundEntity[], links: FoundLink[] = []): Snapshot => ({ entities, links });
const observed = (from: FoundLink['from'], to: FoundLink['to']): FoundLink => ({ from, to, relation: 'connects_to', evidence: 'observed' });

test('one machine reported by three connectors becomes one entity with the most specific kind', () => {
  const topology = resolveAll(
    snapshot([{ id: 'd', kind: 'device', name: 'laptop-7', keys: ['tailnet:100.64.0.1'], addresses: ['100.64.0.1'] }]),
    snapshot([{ id: 'h', kind: 'server', name: 'web', status: 'up', keys: ['tailnet:100.64.0.1', 'mac:aa'], attributes: { CPUs: 4 } }]),
    snapshot([{ id: 'v', kind: 'vm', name: 'web-vm', keys: ['mac:aa'], attributes: { ID: 101 } }]),
  );
  assert.equal(topology.entities.length, 1);
  const machine = entity(topology, 'web-vm');
  assert.equal(machine.kind, 'vm');
  assert.equal(machine.status, 'up');
  assert.deepEqual(machine.sources, ['c0', 'c1', 'c2']);
  assert.deepEqual(machine.attributes, { CPUs: 4, ID: 101 });
});

test('cloned machines and containers that see their host are not merged', () => {
  const host = (id: string, machine: string, uuid: string): FoundEntity => ({ id, kind: 'vm', name: id, keys: [`machine-id:${machine}`, `uuid:${uuid}`] });
  assert.equal(resolveAll(snapshot([host('a', 'same', '1'), host('clone', 'same', '2')])).entities.length, 2);
  assert.equal(resolveAll(snapshot([host('a', '1', 'same'), host('container', '2', 'same')])).entities.length, 2);
  assert.equal(resolveAll(snapshot([host('a', '1', '1')]), snapshot([host('b', '1', '1')])).entities.length, 1);
});

const machine = (id: string, ...keys: string[]): FoundEntity => ({ id, kind: 'vm', name: id, keys });

test('clones that only differ in their network card stay apart, and nothing is guessed for reports that fit both', () => {
  const clones = [machine('a', 'machine-id:1', 'mac:a'), machine('b', 'machine-id:1', 'mac:b')];
  assert.equal(resolveAll(snapshot(clones)).entities.length, 2);
  const hypervisor = snapshot([machine('vm-a', 'mac:a', 'uuid:a'), machine('vm-b', 'mac:b', 'uuid:b')]);
  assert.equal(resolveAll(snapshot(clones), hypervisor).entities.length, 2);
  const withNode = resolveAll(snapshot(clones), hypervisor, snapshot([machine('node-b', 'machine-id:1', 'uuid:b')]));
  assert.deepEqual(withNode.entities.map((e) => e.sources), [['c0', 'c1'], ['c0', 'c1', 'c2']]);
  assert.equal(resolveAll(snapshot(clones), snapshot([machine('docker', 'machine-id:1')])).entities.length, 3);
});

test('the result does not depend on which connector was added first', () => {
  const [node, seen, vm] = [snapshot([machine('node', 'machine-id:1', 'uuid:b')]), snapshot([machine('a', 'machine-id:1', 'mac:a')]), snapshot([machine('vm-b', 'mac:b', 'uuid:b')])];
  for (const order of [[node, seen, vm], [seen, node, vm], [vm, seen, node], [node, vm, seen]]) assert.equal(resolveAll(...order).entities.length, 2);
});

test('a machine that others only know as their gateway or neighbour is drawn once, as itself', () => {
  const lan = (id: string, key: string): FoundEntity => ({ id, kind: 'network', name: 'lan', cidr: '10.0.0.0/24', keys: [`lan:${key}`] });
  const viewer = snapshot(
    [{ ...machine('web', 'mac:w'), addresses: ['10.0.0.5'] }, lan('n', '1'), { id: 'gw', kind: 'router', name: 'Gateway 10.0.0.1', placeholder: true, keys: ['mac:f'], addresses: ['10.0.0.1'] }, { id: 'x', kind: 'device', name: '10.0.0.7', placeholder: true, addresses: ['10.0.0.7'] }],
    [{ from: 'web', to: 'n', relation: 'attached_to' }, { from: 'n', to: 'gw', relation: 'routes_to', evidence: 'observed' }, { from: 'x', to: 'n', relation: 'attached_to' }],
  );
  const topology = resolveAll(viewer, snapshot([machine('opnsense', 'mac:f')]), snapshot([{ ...machine('nas', 'mac:n'), addresses: ['10.0.0.7'] }, lan('n', '1')], [{ from: 'nas', to: 'n', relation: 'attached_to' }]));
  assert.deepEqual(sentences(topology), ['lan routes_to opnsense', 'nas attached_to lan', 'web attached_to lan']);
  assert.equal(entity(topology, 'opnsense').kind, 'vm');
  assert.equal(topology.entities.length, 4);
});

test('traffic from a machine that routes for others is not blamed on it', () => {
  const [web, webOn] = listener('web', 'h', 443);
  const topology = resolveAll(snapshot([host('h', '10.0.0.2'), { id: 'fw', kind: 'vm', name: 'fw', addresses: ['10.0.0.1'] }, { id: 'n', kind: 'network', name: 'lan' }, web], [webOn, { from: 'n', to: 'fw', relation: 'routes_to' }, observed({ address: '10.0.0.1' }, 'web')]));
  assert.deepEqual(sentences(topology), ['lan routes_to fw', 'web runs_on h']);
});

test('what someone reports as down is down, and a source that stopped answering says nothing', () => {
  const report = (status: 'up' | 'down', stale = false) => ({ stale, snapshot: snapshot([{ ...machine('m', 'mac:m'), status }]) });
  const status = (...reports: ReturnType<typeof report>[]) => entity(resolveSources(reports.map((r, i) => ({ connectorId: `c${i}`, ...r }))).topology, 'm').status;
  assert.equal(status(report('up'), report('down')), 'down');
  assert.equal(status(report('up', true), report('down')), 'down');
  assert.equal(status(report('down', true), report('up')), 'up');
  assert.equal(status(report('up', true)), 'unknown');
});

test('networks with the same range merge only when one server is on both', () => {
  const net = (id: string): FoundEntity => ({ id, kind: 'network', name: id, cidr: '192.168.1.0/24' });
  const on = (from: string, to: string): FoundLink => ({ from, to, relation: 'attached_to' });
  const topology = resolveAll(
    snapshot([{ id: 's', kind: 'server', name: 's', keys: ['mac:1'] }, net('lan')], [on('s', 'lan')]),
    snapshot([{ id: 's', kind: 'vm', name: 's', keys: ['mac:1'] }, { ...net('office'), kind: 'subnet' }], [on('s', 'office')]),
    snapshot([{ id: 't', kind: 'server', name: 't' }, net('elsewhere')], [on('t', 'elsewhere')]),
  );
  assert.deepEqual(sentences(topology), ['s attached_to office', 't attached_to elsewhere']);
});

const host = (id: string, address: string): FoundEntity => ({ id, kind: 'server', name: id, addresses: [address] });
const listener = (id: string, on: string, port: number, extra: Partial<FoundEntity> = {}): [FoundEntity, FoundLink] => [{ id, kind: 'process', name: id, listens: [{ port, on }], ...extra }, { from: id, to: on, relation: 'runs_on' }];

test('a connection to an address and port reaches the program listening there', () => {
  const [db, dbOn] = listener('postgres', 'db-host', 5432);
  const [app, appOn] = listener('app', 'app-host', 80);
  const topology = resolveAll(snapshot([host('db-host', '10.0.0.5'), db], [dbOn]), snapshot([host('app-host', '10.0.0.6'), app], [appOn, observed('app', { address: '10.0.0.5', port: 5432 }), observed('app', { address: '10.0.0.5', port: 22 })]));
  assert.ok(sentences(topology).includes('app connects_to postgres'));
  assert.ok(sentences(topology).includes('app connects_to db-host'), 'an unknown port still points at the machine');
});

test('localhost means the machine of whoever is asking', () => {
  const [cache, cacheOn] = listener('cache', 'a', 6379);
  const [app, appOn] = listener('app', 'a', 80);
  assert.ok(sentences(resolveAll(snapshot([host('a', '10.0.0.1'), host('b', '10.0.0.2'), cache, app], [cacheOn, appOn, observed('app', { address: '127.0.0.1', port: 6379 })]))).includes('app connects_to cache'));
});

test('container addresses are only believed on their own host', () => {
  const docker = (name: string): Snapshot => snapshot([host(name, `10.0.0.${name.length}`), { id: 'c', kind: 'container', name: `db@${name}`, addresses: ['172.18.0.2'], addressScope: name, listens: [{ port: 5432 }] }, { id: 'app', kind: 'process', name: `app@${name}` }], [{ from: 'c', to: name, relation: 'runs_on' }, { from: 'app', to: name, relation: 'runs_on' }, observed('app', { address: '172.18.0.2', port: 5432 })]);
  const lines = sentences(resolveAll(docker('one'), docker('three')));
  assert.ok(lines.includes('app@one connects_to db@one'));
  assert.ok(lines.includes('app@three connects_to db@three'));
  assert.equal(lines.filter((l) => l.includes('connects_to')).length, 2);
});

test('an ambiguous private address is not guessed', () => {
  const [app, appOn] = listener('app', 'client', 80);
  const topology = resolveAll(snapshot([host('site-a', '192.168.1.10')]), snapshot([host('site-b', '192.168.1.10')]), snapshot([host('client', '10.0.0.1'), app], [appOn, observed('app', { address: '192.168.1.10', port: 443 })]));
  assert.ok(sentences(topology).includes('app connects_to 192.168.1.10'));
  assert.equal(entity(topology, '192.168.1.10').kind, 'external');
});

const site = (name: string, address: string, range = '192.168.1.0/24', extra: FoundEntity[] = [], links: FoundLink[] = []): Snapshot =>
  snapshot([host(name, address), { id: 'n', kind: 'network', name: `lan of ${name}`, cidr: range, keys: [`lan:${name}`] }, ...extra], [{ from: name, to: 'n', relation: 'attached_to' }, ...links]);

test('a private address in the range of the own network is never looked for at another site', () => {
  const [shop, shopOn] = listener('shop', 'rome', 80);
  const rome = site('rome', '192.168.1.20', '192.168.1.0/24', [shop], [shopOn, observed('shop', { address: '192.168.1.10', port: 5432 })]);
  assert.ok(sentences(resolveAll(site('oslo-db', '192.168.1.10'), rome)).includes('shop connects_to 192.168.1.10'));
  assert.ok(sentences(resolveAll(site('oslo-db', '192.168.7.10', '192.168.7.0/24'), site('rome', '192.168.1.20', '192.168.1.0/24', [shop], [shopOn, observed('shop', { address: '192.168.7.10', port: 5432 })]))).includes('shop connects_to oslo-db'), 'a routed address with one owner is');
});

test('two reports of one range that nobody could match up do not hide an address', () => {
  const [shop, shopOn] = listener('shop', 'web', 80);
  const plain = (s: Snapshot): Snapshot => ({ ...s, entities: s.entities.map((e) => (e.cidr ? { ...e, keys: [] } : e)) });
  assert.ok(sentences(resolveAll(plain(site('nas', '192.168.1.10')), plain(site('web', '192.168.1.20', '192.168.1.0/24', [shop], [shopOn, observed('shop', { address: '192.168.1.10', port: 5432 })])))).includes('shop connects_to nas'));
});

test('an unknown private address is one host per network', () => {
  const at = (name: string) => site(name, '192.168.1.20', '192.168.1.0/24', [{ id: 'app', kind: 'process', name: `app of ${name}` }], [{ from: 'app', to: name, relation: 'runs_on' }, observed('app', { address: '192.168.1.10', port: 5432 })]);
  assert.equal(resolveAll(at('rome'), at('bern')).entities.filter((e) => e.name === '192.168.1.10').length, 2);
});

test('host.docker.internal is the machine the container is on', () => {
  const [db, dbOn] = listener('postgres', 'a', 5432);
  const topology = resolveAll(snapshot([host('a', '10.0.0.1'), host('b', '10.0.0.2'), db, { id: 'shop', kind: 'container', name: 'shop' }], [dbOn, { from: 'shop', to: 'a', relation: 'runs_on' }, { from: 'shop', to: { address: 'host.docker.internal', port: 5432 }, relation: 'connects_to', evidence: 'configured' }]));
  assert.ok(sentences(topology).includes('shop connects_to postgres'));
});

test('a name with several owners leads to its DNS record, or else to all of them as alternatives', () => {
  const ingress = (id: string): FoundEntity => ({ id, kind: 'ingress', name: `shop@${id}`, addresses: ['shop.example.com'] });
  const asks: FoundLink = { from: 'app', to: { address: 'shop.example.com', port: 443 }, relation: 'connects_to', evidence: 'configured' };
  const app: FoundEntity = { id: 'app', kind: 'app', name: 'app' };
  const both = resolveAll(snapshot([app, ingress('prod'), ingress('standby')], [asks]));
  assert.deepEqual(both.links.map((l) => l.redundant), ['shop.example.com', 'shop.example.com']);
  const record: FoundEntity = { id: 'r', kind: 'dns_record', name: 'record', addresses: ['shop.example.com'] };
  assert.deepEqual(sentences(resolveAll(snapshot([app, ingress('prod'), record], [asks]))), ['app connects_to record']);
});

test('programs that share a port are told apart by the address they listen on', () => {
  const on = (id: string, address?: string): [FoundEntity, FoundLink] => listener(id, 'h', 5432, { listens: [{ port: 5432, on: 'h', address }] });
  const [postgres, postgresOn] = on('postgres', '127.0.0.1');
  const [pool, poolOn] = on('pgbouncer', '10.0.0.5');
  const [app, appOn] = listener('app', 'client', 80);
  const topology = resolveAll(snapshot([host('h', '10.0.0.5'), postgres, pool, { id: 'local', kind: 'process', name: 'local' }], [postgresOn, poolOn, { from: 'local', to: 'h', relation: 'runs_on' }, observed('local', { address: '127.0.0.1', port: 5432 })]), snapshot([host('client', '10.0.0.6'), app], [appOn, observed('app', { address: '10.0.0.5', port: 5432 })]));
  assert.deepEqual(sentences(topology).filter((l) => l.includes('connects_to')), ['app connects_to pgbouncer', 'local connects_to postgres']);
});

test('an open port gives way to the container that publishes it', () => {
  const [port, portOn] = listener('Port 5432', 'h', 5432, { placeholder: true });
  const topology = resolveAll(
    snapshot([{ ...host('h', '10.0.0.1'), keys: ['machine-id:1'] }, port], [portOn]),
    snapshot([{ id: 'x', kind: 'server', name: 'h', keys: ['machine-id:1'] }, { id: 'db', kind: 'container', name: 'db', listens: [{ port: 5432, on: 'x' }] }], [{ from: 'db', to: 'x', relation: 'runs_on' }]),
  );
  assert.deepEqual(sentences(topology), ['db runs_on h']);
});

test('public addresses become one Internet, configured names stay visible', () => {
  const topology = resolveAll(snapshot([{ id: 'app', kind: 'app', name: 'app' }], [observed('app', { address: '1.1.1.1', port: 443 }), observed('app', { address: '8.8.8.8', port: 443 }), { from: 'app', to: { address: 'api.stripe.com', port: 443 }, relation: 'connects_to', evidence: 'configured' }]));
  assert.deepEqual(sentences(topology), ['app connects_to Internet', 'app connects_to api.stripe.com']);
});

test('an arriving connection is attributed once, to the best known client', () => {
  const [db, dbOn] = listener('db', 'server', 5432);
  const arriving = observed({ address: '10.0.0.9' }, 'db');
  const blind = resolveAll(snapshot([host('server', '10.0.0.1'), host('client', '10.0.0.9'), db], [dbOn, arriving]));
  assert.deepEqual(sentences(blind), ['Unidentified client connects_to db', 'Unidentified client runs_on client', 'db runs_on server']);

  const [app, appOn] = listener('app', 'client', 80);
  const seen = resolveAll(snapshot([host('server', '10.0.0.1'), host('client', '10.0.0.9'), db, app], [arriving, dbOn, appOn, observed('app', { address: '10.0.0.1', port: 5432 })]));
  assert.deepEqual(sentences(seen), ['app connects_to db', 'app runs_on client', 'db runs_on server']);
});

test('traffic arriving through a router is not blamed on the router', () => {
  const [web, webOn] = listener('web', 'h', 443);
  assert.deepEqual(sentences(resolveAll(snapshot([host('h', '10.0.0.2'), { id: 'gw', kind: 'router', name: 'gw', addresses: ['10.0.0.1'] }, web], [webOn, observed({ address: '10.0.0.1' }, 'web')]))), ['web runs_on h']);
});

test('several reports of one link keep the strongest evidence and all details', () => {
  const pair: FoundEntity[] = [{ id: 'a', kind: 'app', name: 'a' }, { id: 'b', kind: 'database', name: 'b' }];
  const { links } = resolveAll(snapshot(pair, [{ ...observed('a', 'b'), detail: 'port 5432' }, { from: 'a', to: 'b', relation: 'depends_on', evidence: 'declared', detail: 'compose' }, { from: 'a', to: 'b', relation: 'connects_to', evidence: 'configured', detail: 'DATABASE_URL' }]));
  assert.equal(links.length, 1);
  assert.deepEqual([links[0]!.relation, links[0]!.evidence, links[0]!.detail], ['depends_on', 'declared', 'port 5432, compose, DATABASE_URL']);
});

test('links to things a connector did not report are dropped', () => {
  assert.deepEqual(resolveAll(snapshot([{ id: 'a', kind: 'app', name: 'a' }], [{ from: 'a', to: 'gone', relation: 'runs_on' }])).links, []);
});
