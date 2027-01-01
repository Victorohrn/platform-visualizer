import { Fragment, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Search as SearchIcon, ShieldCheck, X } from 'lucide-react';
import { IDENTITY_KINDS, SEVERITIES, worst, type Access, type Finding, type Grant, type Holding, type Identity, type Level } from '../shared/access.ts';
import type { ConnectorInfo, Entity } from '../shared/model.ts';
import { count, find, rank, splitHolders, type AccessIndex, type Entry } from './access-index.ts';
import { accessHash, Fact, mapHash, Row, Section, SeverityTag, TONES, useFirst, type AccessView } from './parts.tsx';
import { useSearchKey } from './Search.tsx';

const REPORTERS: Record<string, string> = { aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud', kubernetes: 'Kubernetes' };
const VIEWS: Record<AccessView, { title: string; noun: string; hint: string }> = {
  identity: { title: 'Users and accounts', noun: 'users and accounts', hint: 'Name, e-mail or kind' },
  resource: { title: 'Resources', noun: 'resources', hint: 'Name or kind' },
};
const LEVEL_WORDS: Record<Level, string> = {
  read: 'Can look, without changing anything.',
  write: 'Can change some things.',
  full: 'Can change everything except who has access.',
  admin: 'Can change everything, and decide who has access.',
};

const all = new Intl.ListFormat('en-GB');
const namesOf = (connectors: ConnectorInfo[]) => all.format(connectors.map((c) => c.name));

interface Props {
  access: Access;
  index: AccessIndex;
  entities: Map<string, Entity>;
  connectors: ConnectorInfo[];
  view: AccessView;
  id: string | undefined;
}

export function AccessPage({ access, index, entities, connectors, view, id }: Props) {
  const [queries, setQueries] = useState<Record<AccessView, string>>({ identity: '', resource: '' });
  const pane = useRef<HTMLDivElement>(null);
  const covered = connectors.filter((c) => access.sources.includes(c.id));
  const selected = id === undefined ? undefined : index[view].get(id);

  const opened = useRef<string>(undefined);
  useEffect(() => {
    const row = (hash: string) => pane.current?.querySelector<HTMLElement>(`a[href="${hash}"]`);
    if (selected) row(accessHash(view, selected.id))?.scrollIntoView({ block: 'nearest' });
    else if (opened.current) row(opened.current)?.focus();
    opened.current = selected && accessHash(view, selected.id);
  }, [view, selected?.id]);

  if (access.sources.length === 0) return <NothingReported connectors={connectors} />;
  const shared: Shared = { access, index, connectors, nothing: `Nothing excessive found in what ${namesOf(covered)} ${covered.length === 1 ? 'reports' : 'report'}.` };
  return (
    <main className="workspace">
      <div className="audit" ref={pane}>
        <div className="audit-head">
          <h1>Access</h1>
          <a className="audit-export-link" href="#monitor/settings">
            <ShieldCheck size={14} aria-hidden />
            <span>
              Compliance export<span className="visually-hidden"> in monitoring settings</span>
            </span>
          </a>
        </div>
        <Coverage connectors={connectors} covered={covered} />
        <nav className="switch" aria-label="Show">
          {(['identity', 'resource'] as const).map((v) => <a key={v} href={accessHash(v)} aria-current={v === view ? 'page' : undefined}>{VIEWS[v].title}</a>)}
        </nav>
        <Results
          view={view}
          entries={index[view]}
          selected={selected?.id}
          query={queries[view]}
          onQuery={(query) => setQueries({ ...queries, [view]: query })}
          nothing={shared.nothing}
        />
      </div>
      {selected && (
        <Panel key={accessHash(view, selected.id)} entry={selected} view={view}>
          {view === 'identity'
            ? <IdentityDetail identity={access.identities.find((i) => i.id === selected.id)!} {...shared} />
            : <ResourceDetail id={selected.id} onMap={entities.has(selected.id)} {...shared} />}
        </Panel>
      )}
    </main>
  );
}

interface Shared {
  access: Access;
  index: AccessIndex;
  connectors: ConnectorInfo[];
  nothing: string;
}

function NothingReported({ connectors }: { connectors: ConnectorInfo[] }) {
  return (
    <main className="page welcome">
      <h1>{connectors.some((c) => c.state === 'running') ? 'Reading who has access' : 'No connector reports who has access yet'}</h1>
      <p>Here you see who can reach what, and where that looks like more than needed.</p>
      <p>{all.format(Object.values(REPORTERS))} connectors can report it. They may need more rights for that than for the map, and their forms say which. For everything else, write it in an inventory file or send it with the push API.</p>
      <Problems connectors={connectors} covered={[]} />
      <p><a className="button primary" href="#connectors">Open connectors</a></p>
    </main>
  );
}

function Coverage({ connectors, covered }: { connectors: ConnectorInfo[]; covered: ConnectorInfo[] }) {
  const missing = connectors.filter((c) => c.enabled && !covered.includes(c));
  return (
    <>
      <p>Who was given access to what, and where that looks like more than needed. It does not show what is used.</p>
      <p className="quiet">Covers {namesOf(covered)}.{missing.length > 0 && ` Leaves out ${namesOf(missing)}, where nothing about access was reported.`} <a href="#connectors">See connectors</a></p>
      <Problems connectors={connectors} covered={covered} />
    </>
  );
}

function Problems({ connectors, covered }: { connectors: ConnectorInfo[]; covered: ConnectorInfo[] }) {
  const problems = connectors
    .filter((c) => c.enabled && (covered.includes(c) || c.state === 'error' || c.type in REPORTERS))
    .flatMap((c) => (c.lastError ? [{ connector: c, failed: true, text: c.lastError }] : c.warnings.map((text) => ({ connector: c, failed: false, text }))));
  if (problems.length === 0) return null;
  return (
    <details className="coverage" open={problems.length <= 2}>
      <summary>{count(problems.length, 'problem')}, so some access may be missing</summary>
      <ul className="problems">
        {problems.map(({ connector, failed, text }) => (
          <li key={`${connector.id} ${text}`} className={failed ? undefined : 'warning'}>
            <strong>{connector.name}</strong> {failed && covered.includes(connector) && 'The last sync failed, so this shows what it reported before. '}{text}
          </li>
        ))}
      </ul>
    </details>
  );
}

interface ResultsProps { view: AccessView; entries: Map<string, Entry>; selected: string | undefined; query: string; onQuery(query: string): void; nothing: string }

function Results({ view, entries, selected, query, onQuery, nothing }: ResultsProps) {
  const input = useRef<HTMLInputElement>(null);
  useSearchKey(input);
  const listed = useMemo(() => [...entries.values()], [entries]);
  const matches = useMemo(() => find(listed, query), [listed, query]);
  const { noun, hint } = VIEWS[view];
  const typed = query.trim();

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    const step = event.key === 'ArrowDown' ? 1 : event.key === 'ArrowUp' ? -1 : 0;
    const stops = [...event.currentTarget.querySelectorAll<HTMLElement>('input, .rows a, .text-button')];
    const next = step ? stops[stops.indexOf(document.activeElement as HTMLElement) + step] : undefined;
    if (!next) return;
    next.focus();
    event.preventDefault();
  };
  const onInputKey = (event: KeyboardEvent) => {
    if (event.key === 'Enter' && typed && matches[0]) location.hash = accessHash(view, matches[0].id);
    else if (event.key === 'Escape') {
      onQuery('');
      input.current?.blur();
    } else return;
    event.preventDefault();
  };

  const tally = SEVERITIES.flatMap((severity) => {
    const n = listed.filter((e) => e.severity === severity).length;
    return n > 0 ? [`${n} ${severity}`] : [];
  });
  return (
    <div onKeyDown={onKeyDown}>
      <div className="search">
        <SearchIcon size={15} aria-hidden />
        <input ref={input} type="search" aria-label={`Search ${noun} by ${hint.toLowerCase()}`} aria-controls="audit-results" placeholder={hint} value={query} onChange={(e) => onQuery(e.target.value)} onKeyDown={onInputKey} />
        {query === '' && <kbd className="kbd" aria-hidden="true">/</kbd>}
      </div>
      <p className="quiet" role="status">
        {typed
          ? matches.length > 0 ? `${matches.length} of ${listed.length}` : `Nothing matches “${typed}”.`
          : `${listed.length} ${noun}. ${tally.length > 0 ? `${all.format(tally)} risk.` : nothing}`}
      </p>
      <div id="audit-results">
        <EntryList key={`${view} ${query}`} entries={matches} view={view} selected={selected} />
      </div>
    </div>
  );
}

function EntryList({ entries, view, selected }: { entries: Entry[]; view: AccessView; selected: string | undefined }) {
  const [shown, more] = useFirst(entries, 100);
  return (
    <>
      <ul className="rows entries">
        {shown.map(({ id, name, note, Icon, severity, summary }) => (
          <Row key={id} href={accessHash(view, id)} Icon={Icon} name={name} note={note} current={id === selected}>
            <span className={severity ? undefined : 'quiet'}>{severity && <SeverityTag severity={severity} />}{summary}</span>
          </Row>
        ))}
      </ul>
      {more}
    </>
  );
}

function Panel({ entry: { name, note, Icon }, view, children }: { entry: Entry; view: AccessView; children: ReactNode }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), []);
  return (
    <aside className="inspector" aria-label={`${view === 'identity' ? 'What this can reach' : 'Who can reach this'}: ${name}`}>
      <div className="inspector-head">
        <Icon size={20} strokeWidth={1.75} aria-hidden />
        <div>
          <h1 ref={heading} tabIndex={-1}>{name}</h1>
          <p>{note}</p>
        </div>
        <a className="icon-button" href={accessHash(view)} aria-label="Close"><X size={18} aria-hidden /></a>
      </div>
      {children}
    </aside>
  );
}

function IdentityDetail({ identity, access, index, connectors, nothing }: Shared & { identity: Identity }) {
  const holdings = index.audit.byIdentity.get(identity.id) ?? [];
  const excessive = holdings.filter((h) => h.findings.length > 0).sort((a, b) => rank(worst(a.findings)) - rank(worst(b.findings)));
  const rest = holdings.filter((h) => h.findings.length === 0);
  const inside = new Set(access.identities.filter((i) => i.memberOf.includes(identity.id)).map((i) => i.id));
  const members = [...index.identity.values()].filter((e) => inside.has(e.id));
  const list = (held: Holding[]) => <Permissions held={held} index={index} connectors={access.sources.length > 1 ? connectors : []} />;
  return (
    <>
      <dl className="facts">
        {identity.memberOf.length > 0 && <Fact name="Groups and roles"><Links view="identity" ids={identity.memberOf} index={index} /></Fact>}
        <Fact name="Reported by">{namesOf(connectors.filter((c) => identity.sources.includes(c.id)))}</Fact>
      </dl>
      {excessive.length > 0
        ? <Section title="Looks excessive" note={count(excessive.length, 'permission')} tone={TONES[worst(excessive[0]!.findings)!]}>{list(excessive)}</Section>
        : holdings.length > 0 && <p className="verdict">{nothing}</p>}
      {rest.length > 0 && <Section title={excessive.length > 0 ? 'Other permissions' : 'Permissions'} note={String(rest.length)}>{list(rest)}</Section>}
      {holdings.length === 0 && <Section title="Permissions"><p className="quiet">None that any connector reports.</p></Section>}
      {(members.length > 0 || identity.kind === 'group') && (
        <Section title={identity.kind === 'group' ? 'Members' : 'Who can use it'} note={String(members.length)}>
          {members.length > 0 ? <Members entries={members} /> : <p className="quiet">None that any connector reports.</p>}
        </Section>
      )}
    </>
  );
}

function Permissions({ held, index, connectors }: { held: Holding[]; index: AccessIndex; connectors: ConnectorInfo[] }) {
  const [shown, more] = useFirst(held, 100);
  return (
    <>
      <ul className="permissions">
        {shown.map(({ grant, via, findings }) => {
          const source = connectors.find((c) => c.id === grant.source);
          return (
            <li key={grant.id}>
              <p><strong>{grant.role}</strong> on <Links view="resource" ids={grant.on} index={index} /></p>
              <Allows grant={grant} />
              <p className="quiet">{via.length > 0 ? <>Through <Path via={via} /></> : 'Given directly'}{source && ` · ${source.name}`}</p>
              <Findings findings={findings} />
            </li>
          );
        })}
      </ul>
      {more}
    </>
  );
}

function ResourceDetail({ id, onMap, access, index, connectors, nothing }: Shared & { id: string; onMap: boolean }) {
  const { audit } = index;
  const around = audit.selfAndSurroundings(id);
  const seen = new Set<Grant>();
  const places = around.flatMap((outer) => {
    const grants = (audit.grantsOn.get(outer) ?? []).filter((g) => !seen.has(g));
    for (const grant of grants) seen.add(grant);
    const given = grants
      .map((grant) => ({ grant, severity: worst(Object.values(audit.byGrant.get(grant.id)!).flat().flatMap((h) => h.findings)) }))
      .sort((a, b) => rank(a.severity) - rank(b.severity));
    return given.length > 0 ? [{ outer, given }] : [];
  });
  const surrounding = around.filter((outer) => outer !== id);
  return (
    <>
      {onMap && <p className="aside-link"><a href={mapHash(id)}>Show on the map</a></p>}
      {surrounding.length > 0 && <dl className="facts"><Fact name="Inside"><Links view="resource" ids={surrounding} index={index} /></Fact></dl>}
      {places.length === 0 && <Section title="Permissions"><p className="quiet">None that any connector reports.</p></Section>}
      {places.length > 0 && places.every(({ given }) => given[0]!.severity === undefined) && <p className="verdict">{nothing}</p>}
      {places.map(({ outer, given }) => {
        const worstHere = given[0]!.severity;
        return (
          <Section
            key={outer}
            title={outer === id ? 'Given here' : <>Inherited from <Links view="resource" ids={[outer]} index={index} /></>}
            note={count(given.length, 'permission')}
            tone={worstHere && TONES[worstHere]}
          >
            <GivenTo grants={given.map((g) => g.grant)} index={index} connectors={access.sources.length > 1 ? connectors : []} />
          </Section>
        );
      })}
    </>
  );
}

function GivenTo({ grants, index, connectors }: { grants: Grant[]; index: AccessIndex; connectors: ConnectorInfo[] }) {
  const [shown, more] = useFirst(grants, 100);
  return (
    <>
      <ul className="permissions">
        {shown.map((grant) => <GivenGrant key={grant.id} grant={grant} index={index} source={connectors.find((c) => c.id === grant.source)?.name} />)}
      </ul>
      {more}
    </>
  );
}

function GivenGrant({ grant, index, source }: { grant: Grant; index: AccessIndex; source: string | undefined }) {
  const { direct, flagged, others } = useMemo(() => splitHolders(index.audit, grant.id), [index, grant.id]);
  const [open, setOpen] = useState(false);
  const [shown, more] = useFirst(flagged, 10);
  const { holder } = direct;
  const members = open ? others.flatMap(({ holder: { id }, via }) => {
    const entry = index.identity.get(id);
    return entry ? [{ ...entry, note: [entry.note, ...via.slice(0, -1).map((v) => `through ${v.name}`)].join(' · ') }] : [];
  }) : [];
  return (
    <li>
      <p><strong><Links view="identity" ids={[holder.id]} index={index} /></strong> has <strong>{grant.role}</strong></p>
      <Allows grant={grant} />
      <p className="quiet">{index.identity.get(holder.id)?.note}{source && ` · ${source}`}</p>
      <Findings findings={direct.findings} />
      {shown.map(({ holdings, findings }) => (
        <div key={holdings[0]!.holder.id} className="flagged">
          <p><Links view="identity" ids={holdings.map((h) => h.holder.id)} index={index} /></p>
          <p className="quiet">Through <Path via={holdings[0]!.via} /></p>
          <Findings findings={findings} />
        </div>
      ))}
      {more}
      {others.length > 0 && (
        <details onToggle={(e) => setOpen(e.currentTarget.open)}>
          <summary>{others.length}{flagged.length > 0 && ' more'} {others.length === 1 ? 'gets' : 'get'} it through this {IDENTITY_KINDS[holder.kind].toLowerCase()}</summary>
          {open && <Members entries={members} />}
        </details>
      )}
    </li>
  );
}

function Members({ entries }: { entries: Entry[] }) {
  const [shown, more] = useFirst(entries, 50);
  return (
    <>
      <ul className="rows">{shown.map((e) => <Row key={e.id} href={accessHash('identity', e.id)} Icon={e.Icon} name={e.name} note={e.note} />)}</ul>
      {more}
    </>
  );
}

const Allows = ({ grant }: { grant: Grant }) => (
  <>
    <p>{LEVEL_WORDS[grant.level]}{grant.secrets && ' Can read secrets.'}</p>
    {grant.limits && <p>Limit: {grant.limits}</p>}
  </>
);

function Findings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return null;
  return (
    <ul className="findings">
      {findings.map(({ severity, title, advice }) => <li key={title}><SeverityTag severity={severity} /><span><strong>{title}.</strong> {advice}</span></li>)}
    </ul>
  );
}

function Links({ view, ids, index }: { view: AccessView; ids: string[]; index: AccessIndex }) {
  const [shown, more] = useFirst(ids.flatMap((id) => index[view].get(id) ?? []), 5);
  return <>{shown.map(({ id, name }, i) => <Fragment key={id}>{i > 0 && ', '}<a href={accessHash(view, id)}>{name}</a></Fragment>)}{more && <> {more}</>}</>;
}

const Path = ({ via }: { via: Identity[] }) => via.map(({ id, name }, i) => <Fragment key={id}>{i > 0 && ', then '}<a href={accessHash('identity', id)}>{name}</a></Fragment>);
