// Writes src/proof/company.json: what the real server answers in demo mode for examples/company.yaml.
// Run with --check to only compare it with the committed file.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Access } from '../../src/shared/access.ts';
import type { Topology } from '../../src/shared/model.ts';
import { layOut } from '../../src/web/layout.ts';
import type { Company } from '../src/proof/company.ts';
import { REPO, run, SITE, startProduct } from './lib.mjs';

const file = join(SITE, 'src/proof/company.json');

await run(async () => {
  const url = await startProduct(REPO, { PV_DEMO_MODE: 'true' });
  const read = async <T>(path: string): Promise<T> => {
    const response = await fetch(`${url}${path}`, { signal: AbortSignal.timeout(5_000) });
    if (!response.ok) throw new Error(`${path} answered ${response.status}`);
    return (await response.json()) as T;
  };
  const topology = await read<Topology>('/api/topology');
  const access = await read<Access>('/api/access');

  // The server prefixes every id with the random id of the connector. Without it the file only changes when the data does.
  const [connector] = access.sources;
  const plain = <T>(value: T): T =>
    JSON.parse(JSON.stringify(value).replaceAll(`${connector}:`, '').replaceAll(connector!, 'example')) as T;
  const { entities, links } = plain(topology);

  // Where the product itself would draw each of them, as a column and a row within its layer.
  const layout = layOut(entities, links);
  const columns = [...new Set([...layout.positions.values()].map((p) => p.x))].sort((a, b) => a - b);
  const rows = (layer: number) =>
    [...new Set([...layout.positions.values()].map((p) => p.y))].filter((y) => y >= layer).sort((a, b) => a - b);

  const company: Company = {
    entities: entities.map((entity) => {
      const { x, y } = layout.positions.get(entity.id)!;
      const band = layout.bands.findLast((b) => b.y <= y)!;
      return {
        id: entity.id,
        kind: entity.kind,
        name: entity.name,
        ...(entity.group ? { group: entity.group } : {}),
        status: entity.status,
        layer: band.layer,
        column: columns.indexOf(x),
        row: rows(band.y).indexOf(y),
      };
    }),
    links: links.map(({ id, from, to, relation, evidence, redundant }) => ({
      id,
      from,
      to,
      relation,
      evidence,
      redundant,
    })),
    access: plain(access),
  };

  const next = `${JSON.stringify(company, null, 1)}\n`;
  if (process.argv.includes('--check')) {
    if (!existsSync(file) || readFileSync(file, 'utf8') !== next)
      throw new Error('src/proof/company.json is out of date. Run "pnpm snapshot".');
    console.log('src/proof/company.json matches the server.');
  } else {
    writeFileSync(file, next);
    console.log(
      `Wrote ${company.entities.length} entities, ${company.links.length} links, ${company.access.grants.length} permissions.`,
    );
  }
});
