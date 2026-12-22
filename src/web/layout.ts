import { LAYERS, layerOf, type Entity, type Layer, type Link } from '../shared/model.ts';

export const NODE_WIDTH = 208;
export const NODE_HEIGHT = 46;
export const GUTTER = 56;
export const ROW_GAP = 18;
const COLUMN = NODE_WIDTH + GUTTER;
const ROW = NODE_HEIGHT + ROW_GAP;
const BAND_GAP = 92;
const MIN_COLUMNS = 6;
const SWEEPS = 8;

export interface LayerBand {
  layer: Layer;
  y: number;
  count: number;
}

export interface Layout {
  positions: Map<string, { x: number; y: number }>;
  bands: LayerBand[];
}

/**
 * Stacks the layers: applications on top, the servers they run on below, then networks. Inside a
 * layer, an entity sits to the left of whatever it depends on. All layers share one grid, so the
 * gutters line up and links can run through them without passing behind a card.
 */
export function layOut(entities: Entity[], links: Link[]): Layout {
  const layers = new Map<Layer, Entity[]>(LAYERS.map((layer) => [layer, []]));
  for (const entity of entities) layers.get(layerOf(entity.kind))!.push(entity);
  const layerById = new Map(entities.map((e) => [e.id, layerOf(e.kind)]));
  const visible = links.filter((l) => layerById.has(l.from) && layerById.has(l.to));

  const stacked: { layer: Layer; count: number; ranks: string[][] }[] = [];
  for (const [layer, members] of layers) {
    if (members.length === 0) continue;
    const inside = visible.filter((l) => layerById.get(l.from) === layer && layerById.get(l.to) === layer);
    const heights = dependencyHeights(members.map((m) => m.id), inside);
    const tallest = Math.max(...heights.values());
    const ranks: string[][] = Array.from({ length: tallest + 1 }, () => []);
    const ordered = members.toSorted((a, b) => (a.group ?? '').localeCompare(b.group ?? '') || a.name.localeCompare(b.name, undefined, { numeric: true }));
    for (const { id } of ordered) ranks[tallest - heights.get(id)!]!.push(id);
    stacked.push({ layer, count: members.length, ranks });
  }
  reduceCrossings(stacked.flatMap((s) => s.ranks), visible);

  // A row is about four times wider than it is high, so this keeps the map near the shape of a screen.
  const columns = Math.max(MIN_COLUMNS, Math.ceil(Math.sqrt(entities.length / 2.5)), ...stacked.map((s) => s.ranks.length));
  const positions = new Map<string, { x: number; y: number }>();
  const bands: LayerBand[] = [];
  let y = 0;
  for (const { layer, count, ranks } of stacked) {
    const columnsWith = (rows: number) => ranks.reduce((sum, ids) => sum + Math.ceil(ids.length / rows), 0);
    let rows = 1;
    while (columnsWith(rows) > columns) rows++;
    let column = 0;
    for (const ids of ranks) {
      const used = Math.ceil(ids.length / rows);
      const each = Math.ceil(ids.length / used);
      ids.forEach((id, i) => positions.set(id, { x: (column + Math.floor(i / each)) * COLUMN, y: y + (i % each) * ROW }));
      column += used;
    }
    bands.push({ layer, y, count });
    y += rows * ROW - ROW_GAP + BAND_GAP;
  }
  return { positions, bands };
}

/** Spreads links over parallel lanes so that unrelated ones do not lie on top of each other. */
function lane(id: string, lanes: number): number {
  let hash = 0;
  for (let i = 0; i < id.length; i++) hash = (hash * 31 + id.charCodeAt(i)) | 0;
  return Math.abs(hash) % lanes;
}

/**
 * Right out of the source, through the gutter to the gap above the target's row, along that gap,
 * and into the target from the left. Links to the same target share their last stretch.
 */
export function routeLink(from: string, to: string, sourceX: number, sourceY: number, targetX: number, targetY: number): string {
  const out = sourceX + 8 + lane(from, 6) * 4;
  const into = targetX - 8 - lane(to, 5) * 4;
  if (targetX - sourceX > 0 && targetX - sourceX <= GUTTER) return rounded([[sourceX, sourceY], [out, sourceY], [out, targetY], [targetX, targetY]]);
  const gap = targetY - NODE_HEIGHT / 2 - ROW_GAP / 2 + (lane(to, 3) - 1) * 4;
  return rounded([[sourceX, sourceY], [out, sourceY], [out, gap], [into, gap], [into, targetY], [targetX, targetY]]);
}

function rounded(points: [number, number][]): string {
  let path = `M${points[0]![0]},${points[0]![1]}`;
  for (let i = 1; i < points.length - 1; i++) {
    const [px, py] = points[i - 1]!;
    const [x, y] = points[i]!;
    const [nx, ny] = points[i + 1]!;
    const before = Math.hypot(x - px, y - py);
    const after = Math.hypot(nx - x, ny - y);
    const radius = Math.min(6, before / 2, after / 2);
    if (radius < 0.5) {
      path += `L${x},${y}`;
      continue;
    }
    path += `L${x + ((px - x) / before) * radius},${y + ((py - y) / before) * radius}Q${x},${y} ${x + ((nx - x) / after) * radius},${y + ((ny - y) / after) * radius}`;
  }
  const [x, y] = points.at(-1)!;
  return `${path}L${x},${y}`;
}

/** Longest chain of dependencies below each entity. Links that would close a cycle are ignored. */
function dependencyHeights(ids: string[], links: Link[]): Map<string, number> {
  const next = new Map<string, string[]>(ids.map((id) => [id, []]));
  for (const link of links) next.get(link.from)!.push(link.to);
  const heights = new Map<string, number>();
  const open = new Set<string>();
  for (const start of ids) {
    const stack = [start];
    while (stack.length > 0) {
      const id = stack.at(-1)!;
      if (heights.has(id)) {
        stack.pop();
        continue;
      }
      const pending = open.has(id) ? [] : next.get(id)!.filter((n) => !heights.has(n) && !open.has(n));
      open.add(id);
      if (pending.length > 0) stack.push(...pending);
      else {
        heights.set(id, Math.max(-1, ...next.get(id)!.map((n) => heights.get(n) ?? -1)) + 1);
        open.delete(id);
        stack.pop();
      }
    }
  }
  return heights;
}

/** Repeatedly moves every entity next to the average position of what it is linked to. */
function reduceCrossings(columns: string[][], links: Link[]) {
  const neighbours = new Map<string, string[]>();
  for (const { from, to } of links) {
    neighbours.set(from, [...(neighbours.get(from) ?? []), to]);
    neighbours.set(to, [...(neighbours.get(to) ?? []), from]);
  }
  const columnOf = new Map<string, number>();
  const position = new Map<string, number>();
  const measure = (ids: string[]) => ids.forEach((id, i) => position.set(id, i - (ids.length - 1) / 2));
  columns.forEach((ids, column) => {
    ids.forEach((id) => columnOf.set(id, column));
    measure(ids);
  });
  for (let sweep = 0; sweep < SWEEPS; sweep++) {
    const order = sweep % 2 === 0 ? columns : columns.toReversed();
    for (const ids of order) {
      const pull = new Map(
        ids.map((id) => {
          const others = (neighbours.get(id) ?? []).filter((n) => columnOf.get(n) !== columnOf.get(id));
          const own = position.get(id)!;
          return [id, others.length === 0 ? own : others.reduce((sum, n) => sum + position.get(n)!, 0) / others.length];
        }),
      );
      ids.sort((a, b) => pull.get(a)! - pull.get(b)! || position.get(a)! - position.get(b)!);
      measure(ids);
    }
  }
}
