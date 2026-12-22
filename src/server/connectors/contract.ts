import { z } from 'zod';
import { EVIDENCE, KIND_NAMES, RELATION_NAMES, type ConnectorTypeInfo } from '../../shared/model.ts';

/** What a connector reports. Ids only need to be unique within one snapshot. */

const target = z.union([
  z.string().min(1),
  /** Whatever answers at this address. Becomes an external host when nothing known does. */
  z.strictObject({ address: z.string().min(1), port: z.number().int().optional() }),
  /** The one entity with this name, from any connector. */
  z.strictObject({ name: z.string().min(1) }),
]);

const foundEntity = z.strictObject({
  id: z.string().min(1),
  kind: z.enum(KIND_NAMES),
  name: z.string().min(1),
  group: z.string().optional(),
  status: z.enum(['up', 'down', 'unknown']).optional(),
  /**
   * Globally unique identities, such as "mac:…" or "machine-id:…". Entities that share a key are
   * the same thing, whichever connector they came from.
   */
  keys: z.array(z.string()).optional(),
  addresses: z.array(z.string()).optional(),
  /** Id of the host or cluster that `addresses` are private to. Omit when they are routable. */
  addressScope: z.string().optional(),
  /**
   * Ports it answers on. `on` is the id of the entity whose addresses it uses, if not its own.
   * `address` is the only one of those it answers at. Omit it for all of them.
   */
  listens: z.array(z.strictObject({ port: z.number().int(), on: z.string().optional(), address: z.string().optional() })).optional(),
  attributes: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional(),
  /** Networks only. Two networks with the same range on one server are the same network. */
  cidr: z.string().optional(),
  /**
   * Known only from the outside, as an open port or a neighbour. Gives way to the entity that
   * claims the same port, or has the same address on the same network.
   */
  placeholder: z.boolean().optional(),
});

const foundLink = z.strictObject({
  from: target,
  to: target,
  relation: z.enum(RELATION_NAMES),
  evidence: z.enum(EVIDENCE).optional(),
  /** One of several interchangeable targets. Name the set when `from` has more than one. */
  redundant: z.union([z.boolean(), z.string().min(1)]).optional(),
  detail: z.string().optional(),
});

export const snapshotSchema = z.strictObject({
  entities: z.array(foundEntity),
  links: z.array(foundLink).default([]),
});

export type Target = z.infer<typeof target>;
export type FoundEntity = z.infer<typeof foundEntity>;
export type FoundLink = z.infer<typeof foundLink>;
export type Snapshot = z.infer<typeof snapshotSchema>;

export type Config = Record<string, string | boolean>;

export interface CollectContext {
  config: Config;
  signal: AbortSignal;
  /** Report something the connector could not read without failing the whole sync. */
  warn(message: string): void;
}

export interface ConnectorDefinition extends ConnectorTypeInfo {
  /** Absent for connectors that receive data instead of fetching it. */
  collect?(context: CollectContext): Promise<Snapshot>;
  /** Looks for something on this machine that could be connected right away. */
  detect?(): Promise<{ reason: string; name: string; config: Config } | undefined>;
}

export const text = (config: Config, key: string): string => {
  const value = config[key];
  return typeof value === 'string' ? value.trim() : '';
};

/** Splits a comma, space or newline separated setting. */
export const list = (config: Config, key: string): string[] =>
  text(config, key).split(/[\s,]+/).filter(Boolean);

/** Runs `read`, turning a failure into a warning so one denied API does not hide the rest. */
export async function optional<T>(context: CollectContext, what: string, fallback: T, read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (error) {
    if (context.signal.aborted) throw error;
    context.warn(`Could not read ${what}: ${messageOf(error)}`);
    return fallback;
  }
}

export const messageOf = (error: unknown): string => {
  if (error instanceof AggregateError && error.errors.length > 0) return messageOf(error.errors[0]);
  return error instanceof Error ? error.message : String(error);
};

/** Drops empty values so attributes only hold facts. */
export function facts(values: Record<string, string | number | boolean | null | undefined>) {
  const result: Record<string, string | number | boolean> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') result[key] = value;
  }
  return result;
}

export async function mapLimit<T, R>(items: T[], limit: number, map: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const index = next++;
        results[index] = await map(items[index]!);
      }
    }),
  );
  return results;
}
