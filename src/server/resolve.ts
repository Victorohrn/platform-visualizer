import {
  EVIDENCE, KINDS, layerOf,
  type Entity, type Link, type Relation, type Topology,
} from '../shared/model.ts';
import type { FoundEntity, FoundLink, Snapshot, Target } from './connectors/contract.ts';
import { classify, normalizeAddress } from './net.ts';

export interface Source {
  connectorId: string;
  snapshot: Snapshot;
}

interface Member {
  ref: string;
  connectorId: string;
  found: FoundEntity;
}

/** Relations that say where something lives, used to tell which host "localhost" means. */
const LIVES_IN: ReadonlySet<Relation> = new Set(['runs_on', 'part_of']);
/** Different ways of saying "talks to". One pair of entities gets one such link. */
const TALKS_TO: Relation[] = ['routes_to', 'depends_on', 'connects_to'];

const ONE_PER_MACHINE = ['machine-id:', 'uuid:'];

const INTERNET = 'internet';

/** Merges the snapshots of all connectors into one graph. */
export function resolveTopology(sources: Source[]): Topology {
  return new Resolver(sources).run();
}

class Resolver {
  private readonly sources: Source[];
  private readonly members = new Map<string, Member>();
  private readonly parent = new Map<string, string>();
  private readonly homes = new Map<string, Set<string>>();
  private readonly livesIn = new Map<string, Set<string>>();
  private readonly networksOf = new Map<string, Set<string>>();
  private readonly byAddress = new Map<string, { root: string; scope?: string }[]>();
  private readonly byName = new Map<string, Set<string>>();
  private readonly listeners = new Map<string, string>();
  private readonly links = new Map<string, Link>();
  private readonly inferred = new Map<string, Entity>();

  constructor(sources: Source[]) {
    this.sources = sources;
  }

  run(): Topology {
    this.loadMembers();
    this.mergeByKey();
    this.mergeNetworksByRange();
    this.mergePlaceholders();
    this.indexPlaces();
    this.indexAddresses();

    // Links that start at an address are what a server saw arriving. They only add something
    // when the other end did not already report the connection itself, so they go last.
    const arriving: [Source, FoundLink][] = [];
    for (const source of this.sources) {
      for (const link of source.snapshot.links) {
        if (typeof link.from === 'object' && 'address' in link.from) arriving.push([source, link]);
        else this.addLink(source, link);
      }
    }
    for (const [source, link] of arriving) this.addArrivingLink(source, link);

    return { entities: [...this.mergedEntities(), ...this.inferred.values()], links: [...this.links.values()] };
  }

  // ---- identity -------------------------------------------------------------------------------

  private loadMembers() {
    for (const { connectorId, snapshot } of this.sources) {
      for (const found of snapshot.entities) {
        const ref = refOf(connectorId, found.id);
        this.members.set(ref, { ref, connectorId, found });
        this.parent.set(ref, ref);
      }
    }
  }

  private root(ref: string): string {
    let current = ref;
    while (this.parent.get(current) !== current) current = this.parent.get(current)!;
    this.parent.set(ref, current);
    return current;
  }

  private lookup(connectorId: string, id: string): string | undefined {
    const ref = refOf(connectorId, id);
    return this.members.has(ref) ? this.root(ref) : undefined;
  }

  /** The first member loaded stays the root, which keeps ids stable as connectors are added. */
  private union(a: string, b: string) {
    this.parent.set(this.root(b), this.root(a));
  }

  private mergeByKey() {
    const seen = new Map<string, string>();
    for (const { ref, found } of this.members.values()) {
      for (const key of found.keys ?? []) {
        const scoped = `${layerOf(found.kind)} ${key}`;
        const first = seen.get(scoped);
        if (!first) seen.set(scoped, ref);
        else if (!this.contradicts(first, ref)) this.union(first, ref);
      }
    }
  }

  /**
   * Cloned machines share a machine ID but not a hardware UUID. A container used as a server shares
   * its host's hardware UUID but not the machine ID. In both cases they are different machines.
   */
  private contradicts(a: string, b: string): boolean {
    const [ours, theirs] = [this.root(a), this.root(b)].map((root) =>
      [...this.members.values()].filter((m) => this.root(m.ref) === root).flatMap((m) => m.found.keys ?? []),
    );
    return ONE_PER_MACHINE.some((prefix) => {
      const mine = ours!.filter((k) => k.startsWith(prefix));
      const other = theirs!.filter((k) => k.startsWith(prefix));
      return mine.length > 0 && other.length > 0 && !mine.some((k) => other.includes(k));
    });
  }

  private mergeNetworksByRange() {
    const seen = new Map<string, string>();
    for (const [from, to] of this.idLinks('attached_to')) {
      const network = this.members.get(to)!.found;
      if (!network.cidr || layerOf(this.members.get(from)!.found.kind) !== 'server') continue;
      const slot = `${this.root(from)} ${network.cidr}`;
      const first = seen.get(slot);
      if (first) this.union(first, to);
      else seen.set(slot, to);
    }
  }

  private mergePlaceholders() {
    const slots = new Map<string, string>();
    const ordered = [...this.members.values()].sort((a, b) => Number(a.found.placeholder ?? false) - Number(b.found.placeholder ?? false));
    for (const { ref, connectorId, found } of ordered) {
      for (const { port, on } of found.listens ?? []) {
        const host = on === undefined ? this.root(ref) : this.lookup(connectorId, on);
        if (!host) continue;
        const slot = `${host} ${port}`;
        const owner = slots.get(slot);
        if (!owner) slots.set(slot, ref);
        else if (found.placeholder) this.union(owner, ref);
      }
    }
    for (const [slot, ref] of slots) this.listeners.set(slot, this.root(ref));
  }

  private *idLinks(...relations: Relation[]): Generator<[from: string, to: string]> {
    for (const { connectorId, snapshot } of this.sources) {
      for (const link of snapshot.links) {
        if (!relations.includes(link.relation) || typeof link.from !== 'string' || typeof link.to !== 'string') continue;
        const from = refOf(connectorId, link.from);
        const to = refOf(connectorId, link.to);
        if (this.members.has(from) && this.members.has(to)) yield [from, to];
      }
    }
  }

  // ---- places and addresses -------------------------------------------------------------------

  private indexPlaces() {
    for (const [from, to] of this.idLinks(...LIVES_IN)) add(this.livesIn, this.root(from), this.root(to));
    for (const [from, to] of this.idLinks('attached_to')) add(this.networksOf, this.root(from), this.root(to));
  }

  /** The entity itself plus everything it lives in, nearest first. */
  private homesOf(root: string): Set<string> {
    const known = this.homes.get(root);
    if (known) return known;
    const homes = new Set([root]);
    for (const home of homes) for (const next of this.livesIn.get(home) ?? []) homes.add(next);
    this.homes.set(root, homes);
    return homes;
  }

  private serverOf(root: string): string | undefined {
    for (const home of this.homesOf(root)) {
      const member = this.members.get(home);
      if (member && layerOf(member.found.kind) === 'server' && member.found.kind !== 'cluster') return home;
    }
    return undefined;
  }

  private indexAddresses() {
    for (const { ref, connectorId, found } of this.members.values()) {
      const root = this.root(ref);
      add(this.byName, found.name.toLowerCase(), root);
      const scope = found.addressScope === undefined ? undefined : this.lookup(connectorId, found.addressScope);
      for (const raw of found.addresses ?? []) {
        const address = normalizeAddress(raw);
        const candidates = this.byAddress.get(address) ?? [];
        if (!candidates.some((c) => c.root === root && c.scope === scope)) candidates.push({ root, scope });
        this.byAddress.set(address, candidates);
      }
    }
  }

  /** What answers at `address:port`, as seen from `viewer`. */
  private answering(viewer: string | undefined, address: string, port: number | undefined): string | undefined {
    const host = this.hostAt(viewer, address, port);
    return host === undefined || port === undefined ? host : (this.listeners.get(`${host} ${port}`) ?? host);
  }

  private hostAt(viewer: string | undefined, address: string, port: number | undefined): string | undefined {
    const kind = classify(address);
    if (kind === 'loopback') return viewer && this.serverOf(viewer);
    const homes = viewer ? this.homesOf(viewer) : new Set<string>();
    const server = viewer && this.serverOf(viewer);
    const inside = (scope: string) => homes.has(scope) || (server !== undefined && this.homesOf(scope).has(server));
    const reachable = (this.byAddress.get(address) ?? []).filter((c) => c.scope === undefined || inside(c.scope));
    const scoped = reachable.filter((c) => c.scope !== undefined);
    const candidates = [...new Set((scoped.length > 0 ? scoped : reachable).map((c) => c.root))];
    if (candidates.length <= 1) return candidates[0];
    if (kind === 'private') {
      // The same private address exists in several places. Only believe one the viewer can reach.
      const viewerNetworks = new Set([...homes].flatMap((home) => [...(this.networksOf.get(home) ?? [])]));
      const neighbours = candidates.filter((c) => [...(this.networksOf.get(c) ?? [])].some((n) => viewerNetworks.has(n)));
      return neighbours.length === 1 ? neighbours[0] : undefined;
    }
    return candidates.find((c) => port !== undefined && this.listeners.has(`${c} ${port}`)) ?? candidates[0];
  }

  // ---- links ----------------------------------------------------------------------------------

  private endpoint(source: Source, target: Target, viewer: string | undefined, link: FoundLink): string | undefined {
    if (typeof target === 'string') return this.lookup(source.connectorId, target);
    if ('name' in target) {
      const matches = this.byName.get(target.name.toLowerCase());
      return matches?.size === 1 ? [...matches][0] : this.externalHost(target.name);
    }
    const address = normalizeAddress(target.address);
    const known = this.answering(viewer, address, target.port);
    if (known) return known;
    const kind = classify(address);
    if (kind === 'loopback' || kind === 'meaningless') return undefined;
    return kind === 'public' && link.evidence === 'observed' ? this.internet() : this.externalHost(address, target.port);
  }

  private addLink(source: Source, link: FoundLink) {
    const from = this.endpoint(source, link.from, undefined, link);
    const to = from && this.endpoint(source, link.to, from, link);
    if (from && to) this.connect(from, to, link, source.connectorId);
  }

  private addArrivingLink(source: Source, link: FoundLink) {
    const to = this.endpoint(source, link.to, undefined, link);
    if (!to || typeof link.from !== 'object' || !('address' in link.from)) return;
    const address = normalizeAddress(link.from.address);
    const kind = classify(address);
    if (kind === 'loopback' || kind === 'meaningless') return;
    const peer = this.hostAt(to, address, undefined);
    if (!peer) {
      if (kind !== 'public') this.connect(this.externalHost(address), to, link, source.connectorId);
      return;
    }
    const peerLayer = layerOf(this.members.get(peer)!.found.kind);
    // Traffic from a router is somebody behind it, not the router itself.
    if (peerLayer === 'network') return;
    if (peerLayer !== 'server') return this.connect(peer, to, link, source.connectorId);
    const alreadyKnown = [...this.links.values()].some((l) => l.to === to && l.relation !== 'attached_to' && this.homesOf(l.from).has(peer));
    if (!alreadyKnown) this.connect(this.unidentifiedClient(peer, source.connectorId), to, link, source.connectorId);
  }

  private connect(from: string, to: string, link: FoundLink, connectorId: string) {
    if (from === to) return;
    const evidence = link.evidence ?? 'declared';
    const slot = TALKS_TO.includes(link.relation) ? 'talks_to' : link.relation;
    const id = `${from} ${slot} ${to}`;
    const known = this.links.get(id);
    if (!known) {
      this.links.set(id, {
        id, from, to, relation: link.relation, evidence,
        // Losing one of several networks leaves the others, so attachments always back each other up.
        redundant: link.redundant ?? link.relation === 'attached_to',
        detail: link.detail,
        sources: [connectorId],
      });
      return;
    }
    if (!known.sources.includes(connectorId)) known.sources.push(connectorId);
    const stronger =
      EVIDENCE.indexOf(evidence) - EVIDENCE.indexOf(known.evidence) ||
      TALKS_TO.indexOf(link.relation) - TALKS_TO.indexOf(known.relation);
    if (stronger < 0) {
      known.relation = link.relation;
      known.evidence = evidence;
      known.redundant = link.redundant ?? known.redundant;
    }
    if (link.detail && !known.detail?.split(', ').includes(link.detail)) {
      known.detail = known.detail ? `${known.detail}, ${link.detail}` : link.detail;
    }
  }

  // ---- entities ------------------------------------------------------------------------------

  private infer(entity: Pick<Entity, 'id' | 'kind' | 'name'> & Partial<Entity>): string {
    if (!this.inferred.has(entity.id)) {
      this.inferred.set(entity.id, { status: 'unknown', addresses: [], ports: [], attributes: {}, sources: [], ...entity });
    }
    return entity.id;
  }

  private externalHost(name: string, port?: number): string {
    const id = this.infer({ id: `external:${name}`, kind: 'external', name });
    const { ports } = this.inferred.get(id)!;
    if (port !== undefined && !ports.includes(String(port))) ports.push(String(port));
    return id;
  }

  private internet(): string {
    return this.infer({ id: INTERNET, kind: 'internet', name: 'Internet' });
  }

  private unidentifiedClient(server: string, connectorId: string): string {
    const id = `client:${server}`;
    if (!this.inferred.has(id)) {
      this.infer({ id, kind: 'process', name: 'Unidentified client' });
      this.connect(id, server, { from: id, to: server, relation: 'runs_on' }, connectorId);
      this.homes.set(id, new Set([id, server]));
    }
    return id;
  }

  private *mergedEntities(): Generator<Entity> {
    const clusters = new Map<string, Member[]>();
    for (const member of this.members.values()) {
      const root = this.root(member.ref);
      const cluster = clusters.get(root);
      if (cluster) cluster.push(member);
      else clusters.set(root, [member]);
    }
    for (const [id, members] of clusters) {
      const ranked = members.toSorted((a, b) => rankOf(b.found) - rankOf(a.found)).map((m) => m.found);
      const best = ranked[0]!;
      yield {
        id,
        kind: best.kind,
        name: best.name,
        group: ranked.find((f) => f.group)?.group,
        status: ranked.find((f) => f.status && f.status !== 'unknown')?.status ?? 'unknown',
        addresses: unique(ranked.flatMap((f) => f.addresses ?? []).map(normalizeAddress)),
        ports: unique(ranked.flatMap((f) => f.listens ?? []).map((l) => l.port)).sort((a, b) => a - b).map(String),
        attributes: Object.assign({}, ...ranked.toReversed().map((f) => f.attributes ?? {})),
        sources: unique(members.map((m) => m.connectorId)),
      };
    }
  }
}

const refOf = (connectorId: string, id: string) => `${connectorId}:${id}`;
const rankOf = (found: FoundEntity) => (found.placeholder ? -1 : KINDS[found.kind].rank);
const unique = <T>(values: T[]): T[] => [...new Set(values)];

function add<K, V>(map: Map<K, Set<V>>, key: K, value: V) {
  const set = map.get(key);
  if (set) set.add(value);
  else map.set(key, new Set([value]));
}
