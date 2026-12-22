import type { Link } from './model.ts';

export interface GraphIndex {
  /** Links leaving an entity: what it depends on. */
  dependencies: Map<string, Link[]>;
  /** Links entering an entity: what depends on it. */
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

function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

export type Direction = 'dependencies' | 'dependents';

/** Everything reachable from `start` in one direction, with its distance in hops. Excludes `start`. */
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

/** down: cannot work. at_risk: lost redundancy, or lost something it was merely seen talking to. */
export type Impact = 'down' | 'at_risk';

/**
 * What happens to everything else when `failed` goes away.
 *
 * - A required dependency that is down takes its dependent down.
 * - Redundant links form groups (replicas, load balancer targets, multiple network
 *   attachments): the dependent goes down only when the whole group is down. Members that were
 *   down before the failure do not help.
 * - A connection that was only observed does not prove the dependent cannot live without it,
 *   so it never does more than put the dependent at risk.
 *
 * Impact only ever worsens, so revisiting dependents until nothing changes terminates.
 */
export function simulateFailure(index: GraphIndex, failed: string, alreadyDown: ReadonlySet<string> = new Set()): Map<string, Impact> {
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
