import type { Access, Grant, Identity, Scope } from '../shared/access.ts';
import type { Source } from './resolve.ts';

const UNTRUSTED_ACCESS_CONNECTORS = new Set(['push', 'inventory']);

export function resolveAccess(sources: Source[], placeOf: (connectorId: string, id: string) => string): Access {
  const identities = new Map<string, Identity>();
  const scopes = new Map<string, Scope>();
  const grants: Grant[] = [];
  const reporting: string[] = [];

  for (const { connectorId, connectorType, snapshot } of sources) {
    const { access } = snapshot;
    if (!access) continue;
    reporting.push(connectorId);
    const untrusted = connectorType !== undefined && UNTRUSTED_ACCESS_CONNECTORS.has(connectorType);
    const place = (id: string) => placeOf(connectorId, id);
    const usableEmail = (email?: string): string | undefined => {
      const normalized = email?.trim().toLowerCase();
      if (!normalized || normalized.includes('[erased]')) return undefined;
      return normalized;
    };
    const accountsWith = Map.groupBy(access.identities, ({ email }) => usableEmail(email));
    const identityIds = new Map(
      access.identities.map(({ id, email }) => {
        const key = usableEmail(email);
        return [
          id,
          !untrusted && key && accountsWith.get(key)!.length === 1
            ? `email:${key}`
            : `${connectorId}:${id}`,
        ];
      }),
    );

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
