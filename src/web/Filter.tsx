import { useMemo } from 'react';
import { ListFilter } from 'lucide-react';
import { KIND_NAMES, KINDS, LAYERS, type Entity, type Kind, type Layer } from '../shared/model.ts';

const HEADINGS: Record<Layer, string> = { application: 'Applications', server: 'Servers', network: 'Networks', external: 'Outside' };

export function Filter({ entities, hidden, onChange }: { entities: Entity[]; hidden: Set<Kind>; onChange(hidden: Set<Kind>): void }) {
  const counts = useMemo(() => {
    const result = new Map<Kind, number>();
    for (const { kind } of entities) result.set(kind, (result.get(kind) ?? 0) + 1);
    return result;
  }, [entities]);
  const active = [...hidden].filter((k) => counts.has(k)).length;
  const set = (kinds: Kind[], visible: boolean) => {
    const next = new Set(hidden);
    for (const kind of kinds) visible ? next.delete(kind) : next.add(kind);
    onChange(next);
  };
  return (
    <>
      <button type="button" className="button" popoverTarget="filter">
        <ListFilter size={15} aria-hidden />
        <span className="wide-only">Filter</span>
        {active > 0 && <span className="count">{active} hidden</span>}
      </button>
      <div id="filter" popover="auto" className="popover" aria-label="Filter the map">
        {LAYERS.map((layer) => {
          const kinds = KIND_NAMES.filter((k) => KINDS[k].layer === layer && counts.has(k));
          if (kinds.length === 0) return null;
          const shown = kinds.filter((k) => !hidden.has(k)).length;
          return (
            <fieldset key={layer}>
              <legend>
                <label className="check">
                  <input type="checkbox" checked={shown > 0} ref={(el) => { if (el) el.indeterminate = shown > 0 && shown < kinds.length; }} onChange={() => set(kinds, shown < kinds.length)} />
                  {HEADINGS[layer]}
                </label>
              </legend>
              {kinds.map((kind) => (
                <label key={kind} className="check">
                  <input type="checkbox" checked={!hidden.has(kind)} onChange={(e) => set([kind], e.target.checked)} />
                  {KINDS[kind].label}<span className="tally">{counts.get(kind)}</span>
                </label>
              ))}
            </fieldset>
          );
        })}
        <p className="quiet">Dashed lines are live connections seen at the last sync.</p>
      </div>
    </>
  );
}
