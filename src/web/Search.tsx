import { useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { Search as SearchIcon } from 'lucide-react';
import { KINDS, type Entity } from '../shared/model.ts';
import { KIND_ICONS } from './icons.tsx';

const LIMIT = 12;

function find(entities: Entity[], query: string): Entity[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [];
  return entities
    .flatMap((entity) => {
      const name = entity.name.toLowerCase();
      const rest = [KINDS[entity.kind].label, entity.group ?? '', ...entity.addresses, ...entity.ports, ...Object.values(entity.attributes)].join('\n').toLowerCase();
      if (!words.every((w) => name.includes(w) || rest.includes(w))) return [];
      return [{ entity, score: name.startsWith(words[0]!) ? 0 : words.every((w) => name.includes(w)) ? 1 : 2 }];
    })
    .sort((a, b) => a.score - b.score || a.entity.name.localeCompare(b.entity.name, undefined, { numeric: true }))
    .map((m) => m.entity);
}

export function useSearchKey(input: RefObject<HTMLInputElement | null>) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const typing = event.target instanceof HTMLElement && event.target.matches('input, textarea, select');
      if ((event.key === '/' && !typing) || (event.key === 'k' && (event.metaKey || event.ctrlKey))) {
        event.preventDefault();
        input.current?.select();
      }
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  }, [input]);
}

export function Search({ entities, onSelect }: { entities: Entity[]; onSelect(id: string): void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [open, setOpen] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const matches = useMemo(() => find(entities, query), [entities, query]);
  const listed = matches.slice(0, LIMIT);

  useSearchKey(input);

  const choose = (entity: Entity | undefined) => {
    if (!entity) return;
    onSelect(entity.id);
    setQuery('');
    setOpen(false);
    input.current?.blur();
  };

  const expanded = open && query.trim() !== '';
  return (
    <div className="search" onBlur={(e) => !e.currentTarget.contains(e.relatedTarget) && setOpen(false)}>
      <SearchIcon size={15} aria-hidden />
      <input
        ref={input}
        type="search"
        role="combobox"
        aria-label="Search by name, address or port"
        aria-expanded={expanded}
        aria-controls="search-results"
        aria-activedescendant={expanded && listed[active] ? `result-${active}` : undefined}
        placeholder="Name, address or port"
        value={query}
        onFocus={() => setOpen(true)}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
          setOpen(true);
        }}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') setActive((i) => Math.min(i + 1, listed.length - 1));
          else if (e.key === 'ArrowUp') setActive((i) => Math.max(i - 1, 0));
          else if (e.key === 'Enter') choose(listed[active]);
          else if (e.key === 'Escape') {
            setQuery('');
            input.current?.blur();
          } else return;
          e.preventDefault();
        }}
      />
      {query === '' && <kbd className="kbd" aria-hidden="true">/</kbd>}
      {expanded && (
        <div className="results">
          <ul id="search-results" role="listbox" aria-label="Search results">
            {listed.map((entity, i) => {
              const Icon = KIND_ICONS[entity.kind];
              return (
                <li key={entity.id} id={`result-${i}`} role="option" aria-selected={i === active} onPointerMove={() => setActive(i)} onPointerDown={(e) => {
                  e.preventDefault();
                  choose(entity);
                }}>
                  <Icon size={16} strokeWidth={1.75} aria-hidden />
                  <span><strong>{entity.name}</strong><small>{[KINDS[entity.kind].label, entity.group, entity.addresses[0]].filter(Boolean).join(' · ')}</small></span>
                </li>
              );
            })}
          </ul>
          {matches.length === 0 && <p>Nothing matches “{query.trim()}”.</p>}
          {matches.length > LIMIT && <p>{matches.length - LIMIT} more. Keep typing to narrow it down.</p>}
        </div>
      )}
    </div>
  );
}
