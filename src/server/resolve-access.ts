import type { Access, Grant, Identity, Scope } from '../shared/access.ts';
import type { Source } from './resolve.ts';

/** `placeOf` gives the id on the map of an entity, or a unique id for a scope that is not on it. */
export function resolveAccess(sources: Source[], placeOf: (connectorId: string, id: string) => string): Access {
  const identities = new Map<string, Identity>();
  const scopes = new Map<string, Scope>();
  const grants: Grant[] = [];
  const reporting: string[] = [];

  for (const { connectorId, snapshot } of sources) {
    const { access } = snapshot;
    if (!access) continue;
    reporting.push(connectorId);
    const place = (id: string) => placeOf(connectorId, id);
    // Within one system an address on several accounts means one person has several, such as one for administration.
    const accountsWith = Map.groupBy(access.identities, ({ email }) => email?.toLowerCase());
    const identityIds = new Map(access.identities.map(({ id, email }) => [id, email && accountsWith.get(email.toLowerCase())!.length === 1 ? `email:${email.toLowerCase()}` : `${connectorId}:${id}`]));

    for (const { id, kind, name, email, guest = false, memberOf = [] } of access.identities) {
      const resolved = identityIds.get(id)!;
      const groups = memberOf.map((group) => identityIds.get(group)!);
      const known = identities.get(resolved);
      if (known) {
        known.guest ||= guest;
        known.memberOf = union(known.memberOf, groups);
        known.sources = union(known.sources, [connectorId]);
      } else {
        identities.set(resolved, { id: resolved, kind, name, email, guest, memberOf: union(groups), sources: [connectorId] });
      }
    }
    for (const { id, kind, name, wide = false, contains = [] } of access.scopes) {
      const resolved = place(id);
      const inside = contains.map(place);
      const known = scopes.get(resolved);
      if (known) {
        known.wide ||= wide;
        known.contains = union(known.contains, inside);
      } else {
        scopes.set(resolved, { id: resolved, kind, name, wide, contains: union(inside) });
      }
    }
    for (const [index, { identity, on, role, level, secrets = false, limits }] of access.grants.entries()) {
      grants.push({ id: `${connectorId}:${index}`, identity: identityIds.get(identity)!, on: union(on.map(place)), role, level, secrets, limits, source: connectorId });
    }
  }
  return { identities: [...identities.values()], scopes: [...scopes.values()], grants, sources: reporting };
}

const union = (...lists: string[][]): string[] => [...new Set(lists.flat())];
