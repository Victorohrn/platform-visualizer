import assert from 'node:assert/strict';
import { test } from 'node:test';
import { indexLinks, simulateFailure, trace } from '../src/shared/analysis.ts';
import type { Link } from '../src/shared/model.ts';

const link = (from: string, to: string, extra: Partial<Link> = {}): Link => ({ id: `${from}>${to}`, from, to, relation: 'depends_on', evidence: 'declared', redundant: false, sources: [], ...extra });
const fail = (links: Link[], id: string, alreadyDown: string[] = []) => Object.fromEntries(simulateFailure(indexLinks(links), id, new Set(alreadyDown)));

test('trace follows links in one direction and counts hops, also around cycles', () => {
  const index = indexLinks([link('web', 'api'), link('api', 'db'), link('db', 'api'), link('other', 'db')]);
  assert.deepEqual(Object.fromEntries(trace(index, 'web', 'dependencies')), { api: 1, db: 2 });
  assert.deepEqual(Object.fromEntries(trace(index, 'db', 'dependents')), { api: 1, other: 1, web: 2 });
});

test('a required dependency takes everything above it down', () => {
  assert.deepEqual(fail([link('web', 'api'), link('api', 'db'), link('db', 'host')], 'host'), { db: 'down', api: 'down', web: 'down' });
});

test('losing one of several replicas is a risk, losing what they all share is an outage', () => {
  const links = [
    link('lb', 'a', { relation: 'routes_to', redundant: true }), link('lb', 'b', { relation: 'routes_to', redundant: true }),
    link('a', 'host1'), link('b', 'host2'), link('host1', 'power'), link('host2', 'power'),
  ];
  assert.deepEqual(fail(links, 'host1'), { a: 'down', lb: 'at_risk' });
  assert.deepEqual(fail(links, 'power'), { host1: 'down', host2: 'down', a: 'down', b: 'down', lb: 'down' });
});

test('redundancy is judged per relation, so replicas do not make up for a missing database', () => {
  const links = [link('api', 'n1', { relation: 'runs_on', redundant: true }), link('api', 'n2', { relation: 'runs_on', redundant: true }), link('api', 'db')];
  assert.deepEqual(fail(links, 'db'), { api: 'down' });
});

test('replicas of one thing do not make up for another', () => {
  const links = [link('api', 'db-1', { redundant: 'db' }), link('api', 'db-2', { redundant: 'db' }), link('api', 'cache-1', { redundant: 'cache' }), link('api', 'cache-2', { redundant: 'cache' }), link('db-1', 'rack'), link('db-2', 'rack')];
  assert.deepEqual(fail(links, 'rack'), { 'db-1': 'down', 'db-2': 'down', api: 'down' });
  assert.deepEqual(fail(links, 'db-1'), { api: 'at_risk' });
});

test('a replica that is already down does not help', () => {
  const links = [link('lb', 'a', { redundant: true }), link('lb', 'b', { redundant: true }), link('lb', 'dns')];
  assert.deepEqual(fail(links, 'a', ['b']), { lb: 'down' });
  assert.deepEqual(fail(links, 'dns', ['a']), { lb: 'down' });
  assert.deepEqual(fail([...links, link('lb', 'metrics', { evidence: 'observed' })], 'metrics', ['a', 'b']), { lb: 'at_risk' }, 'what was broken before is not blamed on this failure');
});

test('an observed connection only ever puts its client at risk', () => {
  assert.deepEqual(fail([link('app', 'metrics', { relation: 'connects_to', evidence: 'observed' }), link('ui', 'app')], 'metrics'), { app: 'at_risk', ui: 'at_risk' });
});

test('a cycle does not hang the simulation', () => {
  assert.deepEqual(fail([link('a', 'b'), link('b', 'a'), link('a', 'c')], 'c'), { a: 'down', b: 'down' });
});
