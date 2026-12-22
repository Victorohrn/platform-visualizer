import { useEffect, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';
import type { GraphIndex } from '../shared/analysis.ts';
import { KINDS, RELATIONS, type ConnectorInfo, type Entity, type Evidence, type Link, type Relation } from '../shared/model.ts';
import { KIND_ICONS } from './icons.tsx';
import type { Highlight } from './Map.tsx';

export type Question = Highlight['question'];

const STATUS_WORDS = { up: 'Up', down: 'Down', unknown: 'Status unknown' };
const EVIDENCE_WORDS: Record<Evidence, string> = {
  declared: '',
  configured: 'found in configuration',
  observed: 'seen at the last sync',
};
/** The same relation read from the other end. */
const REVERSED: Record<Relation, string> = {
  runs_on: 'runs on this', attached_to: 'attached to this', part_of: 'part of this', routes_to: 'routes to this', depends_on: 'depends on this', connects_to: 'connects to this',
};

interface Props {
  entity: Entity;
  entities: Map<string, Entity>;
  index: GraphIndex;
  highlight: Highlight;
  connectors: ConnectorInfo[];
  isolated: boolean;
  onIsolate(isolated: boolean): void;
  onQuestion(question: Question): void;
  onSelect(id: string | undefined): void;
}

export function Inspector({ entity, entities, index, highlight, connectors, isolated, onIsolate, onQuestion, onSelect }: Props) {
  const Icon = KIND_ICONS[entity.kind];
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    if (panel.current) panel.current.scrollTop = 0;
  }, [highlight.question]);
  const sources = connectors.filter((c) => entity.sources.includes(c.id)).map((c) => c.name);

  return (
    <aside className="inspector" aria-label={`About ${entity.name}`} ref={panel}>
      <div className="inspector-head">
        <Icon size={20} strokeWidth={1.75} aria-hidden />
        <div>
          <h1>{entity.name}</h1>
          <p>{KINDS[entity.kind].label}{entity.group && ` in ${entity.group}`} · <span className={`status ${entity.status}`}>{STATUS_WORDS[entity.status]}</span></p>
        </div>
        <button type="button" className="icon-button" onClick={() => onSelect(undefined)} aria-label="Close"><X size={18} aria-hidden /></button>
      </div>

      <div className="switch" role="group" aria-label="Show">
        <button type="button" aria-pressed={highlight.question === 'links'} onClick={() => onQuestion('links')}>Dependencies</button>
        <button type="button" aria-pressed={highlight.question === 'failure'} onClick={() => onQuestion('failure')}>If this fails</button>
      </div>
      <label className="check">
        <input type="checkbox" checked={isolated} onChange={(e) => onIsolate(e.target.checked)} />
        Hide everything else on the map
      </label>

      {highlight.question === 'links' ? (
        <>
          <LinkList tone="needs" title="Depends on" total={highlight.needs.size} links={index.dependencies.get(entity.id) ?? []} end="to" entities={entities} onSelect={onSelect} empty="Nothing that any connector knows of." />
          <LinkList tone="needed-by" title="Needed by" total={highlight.neededBy.size} links={index.dependents.get(entity.id) ?? []} end="from" entities={entities} onSelect={onSelect} empty="Nothing that any connector knows of." />
        </>
      ) : (
        <Failure highlight={highlight} entities={entities} onSelect={onSelect} />
      )}

      <Section title="Details">
        <dl className="facts">
          {entity.addresses.length > 0 && <Fact name={entity.addresses.length > 1 ? 'Addresses' : 'Address'}>{entity.addresses.map((a) => <code key={a}>{a}</code>)}</Fact>}
          {entity.ports.length > 0 && <Fact name={entity.ports.length > 1 ? 'Ports' : 'Port'}><code>{entity.ports.join(', ')}</code></Fact>}
          {Object.entries(entity.attributes).map(([name, value]) => <Fact key={name} name={name}>{typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value)}</Fact>)}
          <Fact name="Reported by">{sources.length > 0 ? sources.join(', ') : 'Nobody directly. Something else points at it.'}</Fact>
        </dl>
      </Section>
    </aside>
  );
}

function Section({ title, note, tone, children }: { title: string; note?: string; tone?: string; children: ReactNode }) {
  return (
    <section className={tone}>
      <h2>{title}{note && <span>{note}</span>}</h2>
      {children}
    </section>
  );
}

const Fact = ({ name, children }: { name: string; children: ReactNode }) => (<><dt>{name}</dt><dd>{children}</dd></>);

interface LinkListProps { tone: string; title: string; total: number; links: Link[]; end: 'from' | 'to'; entities: Map<string, Entity>; empty: string; onSelect(id: string): void }

function LinkList({ tone, title, total, links, end, entities, empty, onSelect }: LinkListProps) {
  const rows = links
    .flatMap((link) => {
      const entity = entities.get(link[end]);
      return entity ? [{ entity, link }] : [];
    })
    .toSorted((a, b) => a.link.relation.localeCompare(b.link.relation) || a.entity.name.localeCompare(b.entity.name, undefined, { numeric: true }));
  const indirect = total - new Set(rows.map((r) => r.entity.id)).size;
  return (
    <Section title={title} tone={tone} note={total === 0 ? undefined : indirect > 0 ? `${total - indirect} directly, ${indirect} further along` : `${total}`}>
      {rows.length === 0 ? <p className="quiet">{empty}</p> : (
        <ul className="rows">
          {rows.map(({ entity, link }) => {
            const how = [end === 'to' ? RELATIONS[link.relation] : REVERSED[link.relation], link.detail, EVIDENCE_WORDS[link.evidence]].filter(Boolean).join(', ');
            return <Row key={link.id} entity={entity} note={how} onSelect={onSelect} />;
          })}
        </ul>
      )}
    </Section>
  );
}

function Row({ entity, note, onSelect }: { entity: Entity; note: string; onSelect(id: string): void }) {
  const Icon = KIND_ICONS[entity.kind];
  return (
    <li>
      <button type="button" onClick={() => onSelect(entity.id)}>
        <Icon size={16} strokeWidth={1.75} aria-hidden />
        <span><strong>{entity.name}</strong><small>{note}</small></span>
      </button>
    </li>
  );
}

function Failure({ highlight, entities, onSelect }: { highlight: Highlight & { question: 'failure' }; entities: Map<string, Entity>; onSelect(id: string): void }) {
  const affected = (wanted: 'down' | 'at_risk') =>
    [...highlight.impact].filter(([, impact]) => impact === wanted).flatMap(([id]) => entities.get(id) ?? []).toSorted((a, b) => KINDS[a.kind].label.localeCompare(KINDS[b.kind].label) || a.name.localeCompare(b.name, undefined, { numeric: true }));
  const groups = [
    { tone: 'down', title: 'Goes down', note: 'Needs this and has nothing to fall back on.', members: affected('down') },
    { tone: 'at-risk', title: 'At risk', note: 'Loses a replica or a network, or was seen talking to something affected.', members: affected('at_risk') },
  ];
  if (highlight.impact.size === 0) return <Section title="No known effect"><p className="quiet">No connector reports anything that depends on this.</p></Section>;
  return groups.filter((g) => g.members.length > 0).map((group) => (
    <Section key={group.tone} title={group.title} tone={group.tone} note={String(group.members.length)}>
      <p className="quiet">{group.note}</p>
      <ul className="rows">{group.members.map((entity) => <Row key={entity.id} entity={entity} note={[KINDS[entity.kind].label, entity.group].filter(Boolean).join(' in ')} onSelect={onSelect} />)}</ul>
    </Section>
  ));
}
