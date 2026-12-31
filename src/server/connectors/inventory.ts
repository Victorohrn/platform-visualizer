import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { z } from 'zod';
import { EVIDENCE, KIND_NAMES, RELATION_NAMES, type Relation } from '../../shared/model.ts';
import { safeReadLocalFile } from '../egress.ts';
import { parseYaml } from '../parse.ts';
import { accessSchema, danglingReference, text, type ConnectorDefinition, type FoundLink, type Snapshot, type Target } from './contract.ts';

const EXAMPLE_FILE = resolve(import.meta.dirname, '../../../examples/company.yaml');

const reference = z.union([z.string().min(1), z.strictObject({ address: z.string().min(1), port: z.number().int().optional() })]);
const references = z.union([reference, z.array(reference)]).optional();

const inventorySchema = z.strictObject({
  entities: z.array(
    z.strictObject({
      id: z.string().min(1),
      kind: z.enum(KIND_NAMES),
      name: z.string().optional(),
      group: z.string().optional(),
      status: z.enum(['up', 'down', 'unknown']).optional(),
      addresses: z.array(z.string()).optional(),
      listens: z.array(z.number().int()).optional(),
      cidr: z.string().optional(),
      keys: z.array(z.string()).optional(),
      attributes: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
      evidence: z.enum(EVIDENCE).optional(),
      ...(Object.fromEntries(RELATION_NAMES.map((r) => [r, references])) as Record<Relation, typeof references>),
    }),
  ),
  access: accessSchema.optional(),
});

export function inventorySnapshot(input: unknown): Snapshot {
  const parsed = inventorySchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    const [, index] = issue.path;
    const id = typeof index === 'number' ? (input as { entities: ({ id?: unknown } | null)[] }).entities[index]?.id : undefined;
    throw new Error(`${id ? `Entity "${id}"` : 'Inventory'}: ${issue.message}${issue.path.length > 0 ? ` (at ${issue.path.join('.')})` : ''}`);
  }
  const { entities, access } = parsed.data;
  const ids = new Set<string>();
  for (const { id } of entities) {
    if (ids.has(id)) throw new Error(`Entity "${id}" is listed twice`);
    ids.add(id);
  }
  const problem = access && danglingReference(access, entities);
  if (problem) throw new Error(`Access: ${problem}`);
  const target = (r: z.infer<typeof reference>): Target => (typeof r === 'string' && !ids.has(r) ? { name: r } : r);
  const links: FoundLink[] = [];
  for (const entity of entities) {
    for (const relation of RELATION_NAMES) {
      const targets = [entity[relation] ?? []].flat();
      for (const to of targets) links.push({ from: entity.id, to: target(to), relation, evidence: entity.evidence, redundant: targets.length > 1 && (relation === 'runs_on' || relation === 'routes_to') ? true : undefined });
    }
  }
  return {
    entities: entities.map(({ id, kind, name, group, status, addresses, listens, cidr, keys, attributes, runs_on }) => ({
      id, kind, name: name ?? id, group, status, addresses, cidr, keys, attributes,
      listens: listens?.flatMap((port) => [{ port }, ...[runs_on ?? []].flat().filter((r) => typeof r === 'string' && ids.has(r)).map((on) => ({ port, on: on as string }))]),
    })),
    links,
    access,
  };
}

export const EXAMPLE_INVENTORY = `# Describe anything that has no connector of its own.
# A name that is not in this list points at something another connector found.
entities:
  - id: office
    kind: network
    name: Office LAN
    cidr: 192.168.10.0/24

  - id: printserver
    kind: server
    name: Print server
    addresses: [192.168.10.5]
    attached_to: office

  - id: payroll
    kind: app
    name: Payroll
    runs_on: printserver
    depends_on:
      - address: api.bank.example
        port: 443
`;

export const inventory: ConnectorDefinition = {
  type: 'inventory',
  name: 'Inventory file',
  category: 'Everything else',
  summary: 'Your own YAML or JSON list, for things without an API and dependencies only people know about.',
  access: 'None. Write the list here or point at a file, for example one kept in Git.',
  fields: [
    { key: 'path', label: 'File', type: 'text', placeholder: '/srv/infra/inventory.yaml', help: 'On the machine Platform Visualizer runs on. Leave empty to write the list below.' },
    { key: 'content', label: 'Inventory', type: 'textarea', default: EXAMPLE_INVENTORY },
  ],
  async collect({ config }) {
    const path = text(config, 'path').replace(/^~(?=\/)/, homedir());
    return inventorySnapshot(
      parseYaml('The inventory', path ? await safeReadLocalFile(path, 'Local inventory file reading') : text(config, 'content')),
    );
  },
  async detect() {
    return { name: 'Example company', reason: 'Made-up infrastructure to explore with. Remove it when you are done.', config: { path: EXAMPLE_FILE } };
  },
};

export const push: ConnectorDefinition = {
  type: 'push',
  name: 'Push API',
  category: 'Everything else',
  summary: 'Your scripts, pipelines or monitoring send what they know, in the same format as an inventory file.',
  access: 'Nothing is fetched. Senders authenticate with the token below.',
  fields: [{ key: 'token', label: 'Token', type: 'secret', required: true, generate: true, help: 'At least 16 characters. Senders pass it as "Authorization: Bearer <token>".' }],
};
