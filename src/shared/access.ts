export const IDENTITY_KINDS = {
  user: 'User',
  group: 'Group',
  role: 'Role',
  service: 'Service account',
  outside: 'Outside account',
  anyone: 'Anyone',
} as const;
export type IdentityKind = keyof typeof IDENTITY_KINDS;

/**
 * What a grant allows, from least to most.
 * - read: look, without changing anything
 * - write: change some kinds of things
 * - full: change everything, except who has access
 * - admin: also decide who has access, and so get any other permission
 */
export const LEVELS = ['read', 'write', 'full', 'admin'] as const;
export type Level = (typeof LEVELS)[number];

export interface Identity {
  id: string;
  kind: IdentityKind;
  name: string;
  email?: string;
  /** From another organisation. */
  guest: boolean;
  /** Groups it is in and roles it can take on. */
  memberOf: string[];
  sources: string[];
}

/** Something access is given on that is not itself on the map, such as a subscription or a namespace. */
export interface Scope {
  id: string;
  kind: string;
  name: string;
  /** Spans a whole account, cluster or service, not a part set aside for one purpose. */
  wide: boolean;
  /** Ids of the scopes and entities directly inside. */
  contains: string[];
}

export interface Grant {
  id: string;
  identity: string;
  /** Ids of scopes and entities. Reaches everything inside them too. */
  on: string[];
  role: string;
  level: Level;
  /** Can read passwords, keys or other secrets. */
  secrets: boolean;
  /** Why it may allow less than it says, such as a condition. */
  limits?: string;
  source: string;
}

export interface Access {
  identities: Identity[];
  scopes: Scope[];
  grants: Grant[];
  /** Connectors that reported who has access. */
  sources: string[];
}

export const SEVERITIES = ['high', 'medium', 'low'] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface Finding {
  severity: Severity;
  title: string;
  advice: string;
}

/** A grant as one identity has it, directly or through the groups and roles in `via`. */
export interface Holding {
  holder: Identity;
  grant: Grant;
  via: Identity[];
  findings: Finding[];
}

export interface Audit {
  byIdentity: Map<string, Holding[]>;
  /** Whoever the grant was given to comes first, then the members that get it from there. */
  byGrant: Map<string, Holding[]>;
  /** Grants given on exactly this scope or entity. */
  grantsOn: Map<string, Grant[]>;
  /** The id itself, then everything it is inside of, nearest first. */
  around(id: string): string[];
}

export function auditAccess({ identities, scopes, grants }: Access): Audit {
  const scopeById = new Map(scopes.map((s) => [s.id, s]));
  const identityById = new Map(identities.map((i) => [i.id, i]));
  const holders = new Map<string, string[]>();
  for (const scope of scopes) for (const id of scope.contains) push(holders, id, scope.id);
  const grantsOf = Map.groupBy(grants, (g) => g.identity);
  const grantsOn = new Map<string, Grant[]>();
  for (const grant of grants) for (const id of grant.on) push(grantsOn, id, grant);

  const known = new Map<string, string[]>();
  const around = (id: string): string[] => {
    const cached = known.get(id);
    if (cached) return cached;
    const found = new Set([id]);
    for (const current of found) for (const next of holders.get(current) ?? []) found.add(next);
    const result = [...found];
    known.set(id, result);
    return result;
  };
  const covers = (a: Grant, b: Grant) => b.on.every((id) => around(id).some((outer) => a.on.includes(outer)));

  const byIdentity = new Map<string, Holding[]>();
  const byGrant = new Map<string, Holding[]>();
  for (const holder of identities) {
    const held = [...pathsFrom(holder, identityById)].flatMap(([id, via]) => (grantsOf.get(id) ?? []).map((grant) => ({ holder, grant, via })));
    const holdings = held.map((one) => ({ ...one, findings: assess(one, held, scopeById, covers) }));
    byIdentity.set(holder.id, holdings);
    for (const holding of holdings) {
      const list = byGrant.get(holding.grant.id) ?? [];
      byGrant.set(holding.grant.id, holding.via.length === 0 ? [holding, ...list] : [...list, holding]);
    }
  }
  return { byIdentity, byGrant, grantsOn, around };
}

function pathsFrom(holder: Identity, identities: Map<string, Identity>): Map<string, Identity[]> {
  const paths = new Map<string, Identity[]>([[holder.id, []]]);
  for (const [id, path] of paths) {
    for (const next of identities.get(id)!.memberOf) if (!paths.has(next)) paths.set(next, [...path, identities.get(next)!]);
  }
  return paths;
}

type Held = Omit<Holding, 'findings'>;

function assess(held: Held, all: Held[], scopes: Map<string, Scope>, covers: (a: Grant, b: Grant) => boolean): Finding[] {
  const { holder, grant, via } = held;
  const findings: Finding[] = [];
  const wide = grant.on.flatMap((id) => scopes.get(id) ?? []).filter((s) => s.wide);
  const place = wide.length > 0 ? nameSome(wide.map((s) => s.name)) : '';
  const narrower = 'Give it only on the parts that are needed.';

  if (holder.kind === 'anyone') {
    findings.push({ severity: grant.level === 'read' ? 'medium' : 'high', title: grant.level === 'read' ? 'Anyone can read this' : 'Anyone can change this', advice: 'Remove it, unless this is meant to be public.' });
  } else if ((holder.guest || holder.kind === 'outside') && grant.level !== 'read') {
    findings.push({ severity: grant.level === 'admin' ? 'high' : 'medium', title: grant.level === 'admin' ? 'Someone from outside decides who has access' : 'Someone from outside can make changes', advice: 'Check that they still need it, and lower it to read access if they do not.' });
  }

  if (grant.level === 'admin') {
    findings.push(
      place
        ? { severity: 'high', title: `Full control of all of ${place}`, advice: `Keep this for the few who manage access. ${narrower}` }
        : { severity: 'low', title: 'Decides who has access here', advice: 'A role that cannot hand out access is enough for most work.' },
    );
  } else if (place && grant.level === 'full') {
    findings.push({ severity: 'medium', title: `Can change everything in ${place}`, advice: narrower });
  } else if (place && grant.level === 'write') {
    findings.push({ severity: 'low', title: `Can make changes across ${place}`, advice: narrower });
  }
  if (place && grant.secrets && grant.level !== 'admin') {
    findings.push({ severity: 'medium', title: `Can read every secret in ${place}`, advice: 'Give access to the individual secrets that are needed.' });
  }

  if (via.length === 0) {
    const other = all.find((o) => {
      if (o.grant === grant || o.grant.role !== grant.role || o.grant.level !== grant.level || o.grant.source !== grant.source || o.grant.limits || !covers(o.grant, grant)) return false;
      const twins = o.via.length === 0 && covers(grant, o.grant) && !grant.limits;
      return !twins || all.indexOf(o) < all.indexOf(held);
    });
    if (other) {
      const from = other.via[0];
      findings.push({ severity: 'low', title: from ? `Already has ${grant.role} through ${from.name}` : `Already has ${grant.role} from a wider grant`, advice: 'Removing this one changes nothing.' });
    }
  }
  return findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
}

export function worst(findings: Finding[]): Severity | undefined {
  return SEVERITIES.find((s) => findings.some((f) => f.severity === s));
}

export function nameSome(names: string[]): string {
  if (names.length <= 2) return names.join(' and ');
  return `${names[0]}, ${names[1]} and ${names.length - 2} more`;
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V) {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}
