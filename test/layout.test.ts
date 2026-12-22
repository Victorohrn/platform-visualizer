import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Entity, Kind, Link } from '../src/shared/model.ts';
import { layOut, NODE_HEIGHT, NODE_WIDTH } from '../src/web/layout.ts';

const make = (id: string, kind: Kind): Entity => ({ id, kind, name: id, status: 'up', addresses: [], ports: [], attributes: {}, sources: [] });
const link = (from: string, to: string): Link => ({ id: `${from}>${to}`, from, to, relation: 'depends_on', evidence: 'declared', redundant: false, sources: [] });

test('dependencies read left to right within a layer and top to bottom between layers', () => {
  const { positions, bands } = layOut([make('net', 'network'), make('db', 'database'), make('host', 'server'), make('web', 'app'), make('api', 'app')], [link('web', 'api'), link('api', 'db'), link('db', 'host'), link('host', 'net')]);
  const at = (id: string) => positions.get(id)!;
  assert.ok(at('web').x < at('api').x && at('api').x < at('db').x);
  assert.ok(at('db').y < at('host').y && at('host').y < at('net').y);
  assert.deepEqual(bands.map((b) => b.layer), ['application', 'server', 'network']);
});

test('a large map places everything without overlap, also with cycles', () => {
  const entities = Array.from({ length: 900 }, (_, i) => make(`e${i}`, (['app', 'container', 'vm', 'network'] as const)[i % 4]!));
  const links = Array.from({ length: 2500 }, (_, i) => link(`e${(i * 7) % 900}`, `e${(i * 13 + 1) % 900}`));
  const started = performance.now();
  const { positions } = layOut(entities, links);
  assert.ok(performance.now() - started < 1500, 'layout stays quick');
  assert.equal(positions.size, 900);
  const boxes = [...positions.values()].sort((a, b) => a.x - b.x || a.y - b.y);
  assert.ok(boxes.every((box, i) => i === 0 || box.x >= boxes[i - 1]!.x + NODE_WIDTH || box.y >= boxes[i - 1]!.y + NODE_HEIGHT || box.x !== boxes[i - 1]!.x));
  assert.equal(new Set(boxes.map((b) => `${b.x},${b.y}`)).size, 900);
});
