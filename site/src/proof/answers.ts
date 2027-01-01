import { auditAccess, nameSome, worst, type Holding, type Severity } from '../../../src/shared/access.ts';
import { indexLinks, simulateFailure, trace, type Impact } from '../../../src/shared/analysis.ts';
import { RELATIONS, type Link, type Relation } from '../../../src/shared/model.ts';
import type { Company } from './company.ts';
import json from './company.json' with { type: 'json' };

/** Every answer on the page comes from the analysis of the product, in src/shared. This file only puts it into words. */
export const company = json as unknown as Company;
const links: Link[] = company.links.map((link) => ({ ...link, sources: [] }));
const index = indexLinks(links);
const entities = new Map(company.entities.map((e) => [e.id, e]));
const alreadyDown = new Set(company.entities.filter((e) => e.status === 'down').map((e) => e.id));
const audit = auditAccess(company.access);
const scopes = new Map(company.access.scopes.map((s) => [s.id, s]));
const nameOf = (id: string) => entities.get(id)?.name ?? scopes.get(id)?.name ?? id;

export const QUESTIONS = { needs: 'Dependencies', fails: 'If this fails', access: 'Who has access' } as const;
export type Question = keyof typeof QUESTIONS;
export const START: { id: string; question: Question } = { id: 'app-01', question: 'fails' };

export type Tone = 'failed' | 'down' | 'at-risk' | 'selected' | 'needs' | 'needed-by' | 'plain';
export const TONE_WORDS: Record<Tone, string> = {
  failed: 'failed',
  down: 'goes down',
  'at-risk': 'at risk',
  selected: 'selected',
  needs: 'needed',
  'needed-by': 'needs it',
  plain: '',
};

export interface Row {
  name: string;
  note: string;
  severity?: Severity;
}
export interface Group {
  tone: Tone;
  title: string;
  note: string;
  rows: Row[];
}
export interface Answer {
  /** Text with a tone is the part that counts. */
  headline: (string | { tone: Tone; text: string })[];
  groups: Group[];
  tones: Map<string, Tone>;
  links: Map<string, Tone>;
  /** How many steps away from the selection, for showing how a failure spreads. */
  steps: Map<string, number>;
}

export function answer(id: string, question: Question): Answer {
  switch (question) {
    case 'needs':
      return needs(id);
    case 'fails':
      return fails(id);
    case 'access':
      return access(id);
    default: {
      const never: never = question;
      return never;
    }
  }
}

const byStep = (steps: Map<string, number>) => (a: string, b: string) =>
  steps.get(a)! - steps.get(b)! || nameOf(a).localeCompare(nameOf(b), 'en', { numeric: true });

function fails(id: string): Answer {
  const impact = simulateFailure(index, id, alreadyDown);
  const steps = trace(index, id, 'dependents');
  const isHit = (other: string) => other === id || impact.has(other);
  const isDown = (other: string) => other === id || impact.get(other) === 'down';
  const affected = (wanted: Impact) =>
    [...impact]
      .filter(([, state]) => state === wanted)
      .map(([other]) => other)
      .sort(byStep(steps));
  const [down, atRisk] = [affected('down'), affected('at_risk')];

  const because = (other: string): string => {
    const dependencies = index.dependencies.get(other) ?? [];
    const only = dependencies.find((l) => !l.redundant && l.evidence !== 'observed' && isDown(l.to));
    if (only) return `${RELATIONS[only.relation]} ${nameOf(only.to)}`;
    const shared = dependencies.find((l) => l.redundant && isDown(l.to));
    if (shared) {
      const group = dependencies.filter((l) => l.redundant === shared.redundant && l.relation === shared.relation);
      const left = group.filter((l) => !isDown(l.to) && !alreadyDown.has(l.to));
      return left.length > 0
        ? `${RELATIONS[shared.relation]} ${nameOf(shared.to)}, still has ${nameSome(left.map((l) => nameOf(l.to)))}`
        : `${RELATIONS[shared.relation]} ${nameSome(group.map((l) => nameOf(l.to)))}, ${group.length === 2 ? 'both' : 'all'} down`;
    }
    const indirect = dependencies.find((l) => impact.get(l.to) === 'at_risk');
    return indirect
      ? `${RELATIONS[indirect.relation]} ${nameOf(indirect.to)}, which is at risk`
      : 'was seen talking to something that is affected';
  };
  const rows = (ids: string[]) =>
    ids.map((other): Row => ({
      name: nameOf(other),
      note: `${because(other)}${alreadyDown.has(other) ? '. Already down before this' : ''}`,
    }));

  const name = nameOf(id);
  const downText = { tone: 'down' as const, text: `${down.length} ${down.length === 1 ? 'goes' : 'go'} down` };
  const riskText = { tone: 'at-risk' as const, text: `${atRisk.length} ${atRisk.length === 1 ? 'is' : 'are'} at risk` };
  const headline: Answer['headline'] =
    down.length > 0 && atRisk.length > 0
      ? [`If ${name} fails, `, downText, ' and ', riskText, '.']
      : down.length > 0
        ? [`If ${name} fails, `, downText, ' with it.']
        : atRisk.length > 0
          ? [`If ${name} fails, `, riskText, '. Nothing else goes down.']
          : [`If ${name} fails, nothing else does.`];

  return {
    headline,
    groups:
      impact.size === 0
        ? [
            {
              tone: 'plain',
              title: 'No known effect',
              note: 'No connector reports anything that depends on this.',
              rows: [],
            },
          ]
        : [
            {
              tone: 'down' as const,
              title: 'Goes down',
              note: 'Needs this and has nothing to fall back on.',
              rows: rows(down),
            },
            {
              tone: 'at-risk' as const,
              title: 'At risk',
              note: 'Loses a replica or a network, but something is left.',
              rows: rows(atRisk),
            },
          ].filter((group) => group.rows.length > 0),
    tones: new Map<string, Tone>([
      [id, 'failed'],
      ...[...impact].map(([other, state]): [string, Tone] => [other, state === 'down' ? 'down' : 'at-risk']),
    ]),
    links: new Map(
      links.flatMap((l): [string, Tone][] =>
        l.from !== id && isHit(l.from) && isHit(l.to)
          ? [[l.id, isDown(l.from) && isDown(l.to) ? 'down' : 'at-risk']]
          : [],
      ),
    ),
    steps,
  };
}

const REVERSED: Record<Relation, string> = {
  runs_on: 'runs on this',
  attached_to: 'attached to this',
  part_of: 'part of this',
  routes_to: 'routes to this',
  depends_on: 'depends on this',
  connects_to: 'connects to this',
};

function needs(id: string): Answer {
  const [below, above] = [trace(index, id, 'dependencies'), trace(index, id, 'dependents')];
  const rows = (steps: Map<string, number>, direction: 'dependencies' | 'dependents') =>
    [...steps.keys()].sort(byStep(steps)).map((other): Row => {
      const [back, near] =
        direction === 'dependencies' ? (['dependents', 'from'] as const) : (['dependencies', 'to'] as const);
      const toward = (index[back].get(other) ?? []).find(
        (l) => l[near] === id || steps.get(l[near]) === steps.get(other)! - 1,
      )!;
      const note =
        toward[near] !== id
          ? `through ${nameOf(toward[near])}`
          : direction === 'dependencies'
            ? RELATIONS[toward.relation]
            : REVERSED[toward.relation];
      return { name: nameOf(other), note };
    });
  const things = (n: number) => (n === 0 ? 'nothing' : n === 1 ? '1 thing' : `${n} things`);
  return {
    headline: [
      `${nameOf(id)} needs `,
      { tone: 'needs', text: things(below.size) },
      '. ',
      { tone: 'needed-by', text: above.size === 0 ? 'Nothing' : things(above.size) },
      ` ${above.size > 1 ? 'need' : 'needs'} it.`,
    ],
    groups: [
      { tone: 'needs', title: 'Depends on', note: 'Directly, or further along.', rows: rows(below, 'dependencies') },
      { tone: 'needed-by', title: 'Needed by', note: 'Directly, or further along.', rows: rows(above, 'dependents') },
    ].filter((group) => group.rows.length > 0) as Group[],
    tones: new Map<string, Tone>([
      ...[...above.keys()].map((other): [string, Tone] => [other, 'needed-by']),
      ...[...below.keys()].map((other): [string, Tone] => [other, 'needs']),
      [id, 'selected'],
    ]),
    links: new Map(
      links.flatMap((l): [string, Tone][] =>
        (l.from === id || below.has(l.from)) && below.has(l.to)
          ? [[l.id, 'needs']]
          : (l.to === id || above.has(l.to)) && above.has(l.from)
            ? [[l.id, 'needed-by']]
            : [],
      ),
    ),
    steps: new Map([...above, ...below]),
  };
}

function access(id: string): Answer {
  const grants = audit.selfAndSurroundings(id).flatMap((outer) => audit.grantsOn.get(outer) ?? []);
  const holdings = grants.flatMap((grant) => {
    const { direct, members } = audit.byGrant.get(grant.id)!;
    return direct.holder.kind === 'group' ? members : [direct, ...members];
  });
  const row = ({ holder, grant, via, findings }: Holding): Row => {
    const severity = worst(findings);
    const given = `${grant.role} on ${nameSome(grant.on.map(nameOf))}${via.length > 0 ? `, through ${via.map((v) => v.name).join(', ')}` : ''}`;
    return {
      name: holder.name,
      note: severity ? `${findings.find((f) => f.severity === severity)!.title}. ${given}` : given,
      ...(severity ? { severity } : {}),
    };
  };
  const rank = ({ findings }: Holding) => ['high', 'medium', 'low'].indexOf(worst(findings)!);
  const excessive = holdings.filter((h) => h.findings.length > 0).sort((a, b) => rank(a) - rank(b));
  const others = holdings.filter((h) => h.findings.length === 0);
  const count = (list: Holding[]) => new Set(list.map((h) => h.holder.id)).size;
  const [all, flagged] = [count(holdings), count(excessive)];
  const selected: Answer['tones'] = new Map([[id, 'selected']]);

  if (all === 0) {
    return {
      headline: [`No source reports who has access to ${nameOf(id)}.`],
      groups: [
        {
          tone: 'plain',
          title: 'No access reported',
          note: 'In this example only the inventory file reports access, and it covers the production account: the virtual machines and the applications.',
          rows: [],
        },
      ],
      tones: selected,
      links: new Map(),
      steps: new Map(),
    };
  }
  return {
    headline: [
      `${all} ${all === 1 ? 'account' : 'accounts'} can reach ${nameOf(id)}. `,
      ...(flagged > 0
        ? [
            'For ',
            { tone: 'at-risk' as const, text: flagged === all ? 'all of them' : String(flagged) },
            ', it looks excessive.',
          ]
        : ['None of it looks excessive.']),
    ],
    groups: [
      {
        tone: 'at-risk' as const,
        title: 'Permissions that look excessive',
        note: 'A question to ask, not proof of a mistake.',
        rows: excessive.map(row),
      },
      {
        tone: 'plain' as const,
        title: 'Other permissions',
        note: 'What was given, not what is used. One account can have several.',
        rows: others.map(row),
      },
    ].filter((group) => group.rows.length > 0),
    tones: selected,
    links: new Map(),
    steps: new Map(),
  };
}
