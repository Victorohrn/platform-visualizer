import {
  EVIDENCE, KINDS, layerOf,
  type Entity, type Kind, type Link, type Relation, type Status, type Topology,
} from '../shared/model.ts';
import type { FoundEntity, FoundLink, Snapshot, Target } from './connectors/contract.ts';
import { classify, inRange, isHostAlias, normalizeAddress } from './net.ts';

export interface Source {
  connectorId: string;
  snapshot: Snapshot;
  /** The source has stopped answering since. */
  stale?: boolean;
}

interface Member {
  ref: string;
  connectorId: string;
  found: FoundEntity;
  order: number;
  stale: boolean;
}

interface Listener {
  ref: string;
  address?: string;
}

/** Relations that say where something lives, used to tell which host "localhost" means. */
const LIVES_IN: ReadonlySet<Relation> = new Set(['runs_on', 'part_of']);
/** Different ways of saying "talks to". One pair of entities gets one such link. */
const TALKS_TO: Relation[] = ['routes_to', 'depends_on', 'connects_to'];

/** Something has either none of these or its own. Two different values mean two different things. */
const EXCLUSIVE_KEYS = ['machine-id:', 'uuid:', 'mac:', 'gcp:'];
/** Copied along when a machine is cloned, so everything else is looked at first. */
const CLONED_KEY = 'machine-id:';

const INTERNET = 'internet';

/** Merges the snapshots of all connectors into one graph. */
export function resolveTopology(sources: Source[]): Topology {
  return new Resolver(sources).run();
}

class Resolver {
  private readonly sources: Source[];
  private readonly members = new Map<string, Member>();
  private readonly parent = new Map<string, string>();
  private readonly keysOf = new Map<string, Set<string>>();
  private readonly homes = new Map<string, Set<string>>();
  private readonly livesIn = new Map<string, Set<string>>();
  private readonly networksOf = new Map<string, Set<string>>();
  private readonly byAddress = new Map<string, { root: string; scope?: string }[]>();
  private readonly byName = new Map<string, Set<string>>();
  private readonly gateways = new Set<string>();
  private readonly merged = new Map<string, Member[]>();
  private readonly listeners = new Map<string, Listener[]>();
  private readonly links = new Map<string, Link>();
  private readonly inferred = new Map<string, Entity>();

  constructor(sources: Source[]) {
    this.sources = sources;
  }

  run(): Topology {
    this.loadMembers();
    this.mergeByKey();
    this.mergeNetworksByRange();
    this.mergeNeighbours();
    this.mergeOpenPorts();
    this.groupMembers();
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
    for (const { connectorId, snapshot, stale = false } of this.sources) {
      for (const found of snapshot.entities) {
        const ref = refOf(connectorId, found.id);
        this.members.set(ref, { ref, connectorId, found, stale, order: this.members.size });
        this.parent.set(ref, ref);
        this.keysOf.set(ref, new Set(found.keys));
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
    const [first, second] = [this.root(a), this.root(b)].sort((x, y) => this.members.get(x)!.order - this.members.get(y)!.order);
    if (first === second) return;
    this.parent.set(second!, first!);
    for (const key of this.keysOf.get(second!)!) this.keysOf.get(first!)!.add(key);
  }

  private mergeByKey() {
    const holders = new Map<string, Set<string>>();
    for (const { ref, found } of this.members.values()) for (const key of found.keys ?? []) add(holders, key, ref);
    const cloned = (key: string) => Number(key.startsWith(CLONED_KEY));
    for (const [, refs] of [...holders].sort(([a], [b]) => cloned(a) - cloned(b))) {
      const roots = unique([...refs].map((ref) => this.root(ref)));
      // A key that different things turn out to share says nothing about any of its holders.
      if (roots.some((a, i) => roots.slice(i + 1).some((b) => this.contradict(a, b)))) continue;
      for (const root of roots) this.union(roots[0]!, root);
    }
  }

  /**
   * Cloned machines share a machine ID but not a hardware UUID or network card. A container used
   * as a server shares its host's hardware UUID but not the machine ID. They are different machines.
   */
  private contradict(a: string, b: string): boolean {
    const [ours, theirs] = [this.keysOf.get(a)!, this.keysOf.get(b)!];
    return EXCLUSIVE_KEYS.some((prefix) => {
      const mine = [...ours].filter((k) => k.startsWith(prefix));
      return mine.length > 0 && [...theirs].some((k) => k.startsWith(prefix)) && !mine.some((k) => theirs.has(k));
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

  /** What is on a network, including the gateways it routes to. */
  private *onNetworks(): Generator<[ref: string, network: string]> {
    yield* this.idLinks('attached_to');
    for (const [from, to] of this.idLinks('routes_to')) if (layerOf(this.members.get(from)!.found.kind) === 'network') yield [to, from];
  }

  /** On one network an address belongs to one machine. */
  private mergeNeighbours() {
    const slots = new Map<string, string>();
    for (const [ref, network] of [...this.onNetworks()].sort(([a], [b]) => this.placeholderLast(a, b))) {
      const { cidr } = this.members.get(network)!.found;
      const { addresses, placeholder } = this.members.get(ref)!.found;
      if (!cidr) continue;
      for (const address of (addresses ?? []).map(normalizeAddress).filter((a) => inRange(a, cidr))) {
        const slot = `${this.root(network)} ${address}`;
        const owner = slots.get(slot);
        if (!owner) slots.set(slot, ref);
        else if (placeholder && !this.contradict(this.root(owner), this.root(ref))) this.union(owner, ref);
      }
    }
  }

  private mergeOpenPorts() {
    const slots = new Map<string, Listener[]>();
    for (const ref of [...this.members.keys()].sort((a, b) => this.placeholderLast(a, b))) {
      const { connectorId, found } = this.members.get(ref)!;
      for (const { port, on, address } of found.listens ?? []) {
        const host = on === undefined ? this.root(ref) : this.lookup(connectorId, on);
        if (!host) continue;
        const slot = `${host} ${port}`;
        const listeners = slots.get(slot) ?? [];
        slots.set(slot, listeners);
        const owner = found.placeholder && listeners.find((l) => !l.address || !address || l.address === address);
        if (owner) this.union(owner.ref, ref);
        else listeners.push({ ref, address });
      }
    }
    for (const [slot, listeners] of slots) this.listeners.set(slot, listeners.map((l) => ({ ...l, ref: this.root(l.ref) })));
  }

  private placeholderLast(a: string, b: string): number {
    return Number(this.members.get(a)!.found.placeholder ?? false) - Number(this.members.get(b)!.found.placeholder ?? false);
  }

  /** Every entity with its reports, the most specific one first. */
  private groupMembers() {
    for (const member of this.members.values()) {
      const root = this.root(member.ref);
      const members = this.merged.get(root);
      if (members) members.push(member);
      else this.merged.set(root, [member]);
    }
    for (const members of this.merged.values()) members.sort((a, b) => rankOf(b.found) - rankOf(a.found));
  }

  private kindOf(root: string): Kind {
    return this.merged.get(root)![0]!.found.kind;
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
    for (const [ref, network] of this.onNetworks()) add(this.networksOf, this.root(ref), this.root(network));
    for (const [from, to] of this.idLinks('routes_to')) if (layerOf(this.kindOf(this.root(from))) === 'network') this.gateways.add(this.root(to));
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
      const kind = this.merged.has(home) ? this.kindOf(home) : undefined;
      if (kind && layerOf(kind) === 'server' && kind !== 'cluster') return home;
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

  /** What answers at `address:port`, as seen from `viewer`. More than one when the address has several owners. */
  private answering(viewer: string | undefined, address: string, port: number | undefined): string[] {
    const hosts = this.hostsAt(viewer, address);
    if (port === undefined) return hosts;
    const programs = hosts.map((host) => this.listenerAt(host, port, address));
    const answered = programs.filter((p) => p !== undefined);
    // When the port is only open on some of them, those are the ones meant.
    return unique(answered.length > 0 ? answered : hosts);
  }

  private listenerAt(host: string, port: number, address: string): string | undefined {
    const listeners = this.listeners.get(`${host} ${port}`) ?? [];
    const everywhere = listeners.find((l) => l.address === undefined);
    // A name or a public address can lead to any of the machine's own addresses.
    const exact = listeners.find((l) => l.address === address) ?? (['hostname', 'public'].includes(classify(address)) ? listeners.find((l) => l.address && classify(l.address) !== 'loopback') : undefined);
    return (exact ?? everywhere)?.ref;
  }

  private hostsAt(viewer: string | undefined, address: string): string[] {
    const kind = classify(address);
    const server = viewer && this.serverOf(viewer);
    if (kind === 'loopback' || isHostAlias(address)) return server ? [server] : [];
    const homes = viewer ? this.homesOf(viewer) : new Set<string>();
    const inside = (scope: string) => homes.has(scope) || (server !== undefined && this.homesOf(scope).has(server));
    const reachable = (this.byAddress.get(address) ?? []).filter((c) => c.scope === undefined || inside(c.scope));
    const scoped = reachable.filter((c) => c.scope !== undefined);
    const candidates = unique((scoped.length > 0 ? scoped : reachable).map((c) => c.root));
    if (scoped.length > 0 || kind === 'tailnet') return candidates;
    if (kind === 'private') return this.withinReach(viewer, address, candidates);
    const records = candidates.filter((c) => this.kindOf(c) === 'dns_record');
    return records.length > 0 ? records : candidates;
  }

  /** The same private address exists in many places. Only believes one that `viewer` can mean. */
  private withinReach(viewer: string | undefined, address: string, candidates: string[]): string[] {
    const around = this.networksAround(viewer);
    const on = (candidate: string) => [...(this.networksOf.get(candidate) ?? [])];
    const neighbours = candidates.filter((c) => on(c).some((n) => around.includes(n)));
    if (neighbours.length > 0) return neighbours.length === 1 ? neighbours : [];
    const local = around.filter((n) => this.covers(n, address));
    // An address in the range of an own network is on that network, so it is not on a different one.
    const possible = candidates.filter((c) => !on(c).some((n) => this.covers(n, address) && local.some((l) => this.differ(l, n))));
    return possible.length === 1 ? possible : [];
  }

  private networksAround(viewer: string | undefined): string[] {
    return viewer ? unique([...this.homesOf(viewer)].flatMap((home) => [...(this.networksOf.get(home) ?? [])])) : [];
  }

  private covers(network: string, address: string): boolean {
    return this.merged.get(network)!.some((m) => m.found.cidr !== undefined && inRange(address, m.found.cidr));
  }

  /** Whether two networks are known to be separate, rather than two reports nobody could match up. */
  private differ(a: string, b: string): boolean {
    const located = (n: string) => [...this.keysOf.get(n)!].some((k) => k.startsWith('lan:'));
    return (located(a) && located(b)) || this.merged.get(a)!.some((m) => this.merged.get(b)!.some((o) => o.connectorId === m.connectorId));
  }

  // ---- links ----------------------------------------------------------------------------------

  private endpoints(source: Source, target: Target, viewer: string | undefined, link: FoundLink): string[] {
    if (typeof target === 'string') return [this.lookup(source.connectorId, target) ?? []].flat();
    if ('name' in target) {
      const matches = this.byName.get(target.name.toLowerCase());
      return matches?.size === 1 ? [...matches] : [this.externalHost(target.name)];
    }
    const address = normalizeAddress(target.address);
    const known = this.answering(viewer, address, target.port);
    if (known.length > 0) return known;
    const kind = classify(address);
    if (kind === 'loopback' || kind === 'meaningless') return [];
    return [kind === 'public' && link.evidence === 'observed' ? this.internet() : this.unknownHost(viewer, address, target.port)];
  }

  private addLink(source: Source, link: FoundLink) {
    const [from] = this.endpoints(source, link.from, undefined, link);
    if (!from) return;
    const targets = this.endpoints(source, link.to, from, link);
    const alternatives = targets.length > 1 && link.evidence !== 'observed' && typeof link.to === 'object' && 'address' in link.to ? link.to.address : undefined;
    for (const to of targets) this.connect(from, to, { ...link, redundant: link.redundant ?? alternatives }, source.connectorId);
  }

  private addArrivingLink(source: Source, link: FoundLink) {
    const [to] = this.endpoints(source, link.to, undefined, link);
    if (!to || typeof link.from !== 'object' || !('address' in link.from)) return;
    const address = normalizeAddress(link.from.address);
    const kind = classify(address);
    if (kind === 'loopback' || kind === 'meaningless') return;
    const peers = this.hostsAt(to, address);
    if (peers.length === 0 && kind !== 'public') this.connect(this.unknownHost(to, address), to, link, source.connectorId);
    if (peers.length !== 1) return;
    const peer = peers[0]!;
    const layer = layerOf(this.kindOf(peer));
    // Traffic from a router is somebody behind it, not the router itself.
    if (layer === 'network' || this.gateways.has(peer)) return;
    if (layer !== 'server') return this.connect(peer, to, link, source.connectorId);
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

  /** A private address is a different host on every network that has it in its range. */
  private unknownHost(viewer: string | undefined, address: string, port?: number): string {
    const network = classify(address) === 'private' ? this.networksAround(viewer).find((n) => this.covers(n, address)) : undefined;
    return this.externalHost(address, port, network && `external:${address}@${network}`);
  }

  private externalHost(name: string, port?: number, id = `external:${name}`): string {
    this.infer({ id, kind: 'external', name });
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
    for (const [id, members] of this.merged) {
      const ranked = members.map((m) => m.found);
      const best = ranked[0]!;
      yield {
        id,
        kind: best.kind,
        name: best.name,
        group: ranked.find((f) => f.group)?.group,
        status: statusOf(members),
        addresses: unique(ranked.flatMap((f) => f.addresses ?? []).map(normalizeAddress)),
        ports: unique(ranked.flatMap((f) => f.listens ?? []).map((l) => l.port)).sort((a, b) => a - b).map(String),
        attributes: Object.assign({}, ...ranked.toReversed().map((f) => f.attributes ?? {})),
        sources: unique(members.toSorted((a, b) => a.order - b.order).map((m) => m.connectorId)),
      };
    }
  }
}

const refOf = (connectorId: string, id: string) => `${connectorId}:${id}`;
const rankOf = (found: FoundEntity) => (found.placeholder ? -1 : KINDS[found.kind].rank);

/** One report of trouble outweighs the rest: a VM can be powered on while its cluster has lost it. */
function statusOf(members: Member[]): Status {
  const reports = members.filter((m) => !m.stale).map((m) => m.found.status);
  return reports.includes('down') ? 'down' : reports.includes('up') ? 'up' : 'unknown';
}

const unique = <T>(values: T[]): T[] => [...new Set(values)];

function add<K, V>(map: Map<K, Set<V>>, key: K, value: V) {
  const set = map.get(key);
  if (set) set.add(value);
  else map.set(key, new Set([value]));
}
