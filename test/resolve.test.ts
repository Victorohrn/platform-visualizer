import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { FoundEntity, FoundLink, Snapshot } from '../src/server/connectors/contract.ts';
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
