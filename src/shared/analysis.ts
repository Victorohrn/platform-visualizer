import type { Link } from './model.ts';

export interface GraphIndex {
  dependencies: Map<string, Link[]>;
  dependents: Map<string, Link[]>;
}

export function indexLinks(links: Link[]): GraphIndex {
  const dependencies = new Map<string, Link[]>();
  const dependents = new Map<string, Link[]>();
  for (const link of links) {
    push(dependencies, link.from, link);
    push(dependents, link.to, link);
  }
  return { dependencies, dependents };
}

export function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

export type Direction = 'dependencies' | 'dependents';

export function trace(index: GraphIndex, start: string, direction: Direction): Map<string, number> {
  const depth = new Map<string, number>([[start, 0]]);
  const queue = [start];
  for (let i = 0; i < queue.length; i++) {
    const current = queue[i]!;
    for (const link of index[direction].get(current) ?? []) {
      const next = direction === 'dependencies' ? link.to : link.from;
      if (depth.has(next)) continue;
      depth.set(next, depth.get(current)! + 1);
      queue.push(next);
    }
  }
  depth.delete(start);
  return depth;
}

export type Impact = 'down' | 'at_risk';

export function simulateFailure(index: GraphIndex, failed: string, alreadyDown: ReadonlySet<string>): Map<string, Impact> {
  const impact = new Map<string, Impact>([[failed, 'down']]);
  const queue = [failed];
  while (queue.length > 0) {
    const current = queue.pop()!;
    for (const { from } of index.dependents.get(current) ?? []) {
      if (impact.get(from) === 'down') continue;
      const next = assess(index.dependencies.get(from) ?? [], impact, alreadyDown);
      if (next && next !== impact.get(from)) {
        impact.set(from, next);
        queue.push(from);
      }
    }
  }
  impact.delete(failed);
  return impact;
}

function assess(dependencies: Link[], impact: Map<string, Impact>, alreadyDown: ReadonlySet<string>): Impact | undefined {
  let affected = false;
  const groups = new Map<string, { hit: boolean; left: boolean }>();
  for (const link of dependencies) {
    const state = impact.get(link.to);
    if (state) affected = true;
    if (link.redundant) {
      const key = `${link.relation} ${link.redundant}`;
      const group = groups.get(key) ?? { hit: false, left: false };
      if (state === 'down') group.hit = true;
      else if (!alreadyDown.has(link.to)) group.left = true;
      groups.set(key, group);
    } else if (state === 'down' && link.evidence !== 'observed') {
      return 'down';
    }
  }
  for (const group of groups.values()) if (group.hit && !group.left) return 'down';
  return affected ? 'at_risk' : undefined;
}
