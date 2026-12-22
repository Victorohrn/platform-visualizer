import { Folder, type LucideIcon } from 'lucide-react';
import { auditAccess, IDENTITY_KINDS, nameSome, SEVERITIES, worst, type Access, type Audit, type Finding, type Holding, type Severity } from '../shared/access.ts';
import { KINDS, type Entity } from '../shared/model.ts';
import { IDENTITY_ICONS, KIND_ICONS } from './icons.tsx';

/** Someone or something in the audit, as it appears in a list. */
export interface Entry {
  id: string;
  name: string;
  note: string;
  Icon: LucideIcon;
  severity: Severity | undefined;
  summary: string;
}

/** Entries are sorted from the most excessive to the least. */
export interface AccessIndex {
  audit: Audit;
  identity: Map<string, Entry>;
  resource: Map<string, Entry>;
}

interface Flagged {
  holdings: Holding[];
  findings: Finding[];
}

const order = new Intl.Collator('en', { numeric: true });
export const rank = (severity: Severity | undefined) => (severity ? SEVERITIES.indexOf(severity) : SEVERITIES.length);
export const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`;

export function indexAccess(access: Access, entities: Map<string, Entity>): AccessIndex {
  const audit = auditAccess(access);
  const scopes = new Map(access.scopes.map((s) => [s.id, s]));
  const nameOf = (id: string) => entities.get(id)?.name ?? scopes.get(id)?.name ?? id;

  const identities = access.identities.map(({ id, name, kind, guest, email }): Entry => {
    const holdings = audit.byIdentity.get(id) ?? [];
    const excess = sumUp(holdings.map((h) => ({ holdings: [h], findings: h.findings })), ({ grant }) => grant.on.map(nameOf));
    return {
      id, name, Icon: IDENTITY_ICONS[kind], note: [IDENTITY_KINDS[kind], guest && 'Guest', email].filter(Boolean).join(' · '),
      ...(excess ?? { severity: undefined, summary: holdings.length > 0 ? count(holdings.length, 'permission') : 'No permissions reported' }),
    };
  });

  const ids = new Set([...scopes.keys(), ...access.scopes.flatMap((s) => s.contains), ...access.grants.flatMap((g) => g.on)]);
  const resources = [...ids].flatMap((id): Entry[] => {
    const entity = entities.get(id);
    const scope = scopes.get(id);
    if (!entity && !scope) return [];
    const grants = audit.grantsOn.get(id) ?? [];
    const flagged = grants.flatMap((grant) => {
      const { direct, flagged: members } = splitHolders(audit, grant.id);
      return [{ holdings: [direct], findings: direct.findings }, ...members];
    });
    const otherwise = grants.length > 0 ? `${count(grants.length, 'permission')} given here` : audit.around(id).some((outer) => audit.grantsOn.has(outer)) ? 'Only inherited access' : 'No access reported';
    return [{
      id,
      ...(entity ? { name: entity.name, Icon: KIND_ICONS[entity.kind], note: [KINDS[entity.kind].label, entity.group].filter(Boolean).join(' in ') } : { name: scope!.name, Icon: Folder, note: scope!.kind }),
      ...(sumUp(flagged, ({ holder }) => [holder.name]) ?? { severity: undefined, summary: otherwise }),
    }];
  });

  const sorted = (entries: Entry[]) => new Map(entries.sort((a, b) => rank(a.severity) - rank(b.severity) || order.compare(a.name, b.name)).map((e) => [e.id, e]));
  return { audit, identity: sorted(identities), resource: sorted(resources) };
}

/** Flagged members have a problem of their own, on top of what is wrong with the grant itself. They are put together by path and problem. */
export function splitHolders(audit: Audit, grantId: string): { direct: Holding; flagged: Flagged[]; others: Holding[] } {
  const [direct, ...members] = audit.byGrant.get(grantId)! as [Holding, ...Holding[]];
  const known = new Set(direct.findings.map((f) => f.title));
  const own = (holding: Holding) => holding.findings.filter((f) => !known.has(f.title));
  const { flagged = [], others = [] } = Object.groupBy(members, (h) => (own(h).length > 0 ? 'flagged' : 'others'));
  const alike = Map.groupBy(flagged, (h) => [...h.via.map((v) => v.id), ...own(h).map((f) => f.title)].join('\n'));
  return { direct, others, flagged: [...alike.values()].map((holdings) => ({ holdings, findings: own(holdings[0]!) })) };
}

function sumUp(flagged: Flagged[], subjectsOf: (holding: Holding) => string[]): Pick<Entry, 'severity' | 'summary'> | undefined {
  const findings = flagged.flatMap((f) => f.findings);
  const severity = worst(findings);
  if (!severity) return undefined;
  const { title } = findings.find((f) => f.severity === severity)!;
  const subjects = [...new Set(flagged.filter((f) => f.findings.some((one) => one.title === title)).flatMap((f) => f.holdings.flatMap(subjectsOf)))].filter((name) => !title.includes(name));
  const more = new Set(findings.map((f) => f.title)).size - 1;
  return { severity, summary: [title, nameSome(subjects), more > 0 && count(more, 'more finding').replaceAll(' ', '\u00a0')].filter(Boolean).join(' · ') };
}

export function find(entries: Entry[], query: string): Entry[] {
  const wanted = query.trim().toLowerCase();
  if (!wanted) return entries;
  const words = wanted.split(/\s+/);
  return entries
    .flatMap((entry) => {
      const name = entry.name.toLowerCase();
      const text = `${name}\n${entry.note.toLowerCase()}`;
      return words.every((w) => text.includes(w)) ? [{ entry, score: name === wanted ? 0 : name.startsWith(wanted) ? 1 : 2 }] : [];
    })
    .sort((a, b) => a.score - b.score)
    .map((m) => m.entry);
}
