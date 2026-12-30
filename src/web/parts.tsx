import { useState, type ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import type { Severity } from '../shared/access.ts';

export type AccessView = 'identity' | 'resource';

export const mapHash = (id?: string) => `#map${id ? `/${encodeURIComponent(id)}` : ''}`;
export const accessHash = (view: AccessView, id?: string) => `#access/${view}${id ? `/${encodeURIComponent(id)}` : ''}`;
export const monitorHash = (id?: string) => `#monitor${id ? `/${encodeURIComponent(id)}` : ''}`;
export const advisorHash = () => '#advisor';

export function Section({ title, note, tone, children }: { title: ReactNode; note?: string; tone?: string; children: ReactNode }) {
  return (
    <section className={tone}>
      <h2><span>{title}</span>{note && <small>{note}</small>}</h2>
      {children}
    </section>
  );
}

export const Fact = ({ name, children }: { name: string; children: ReactNode }) => (<><dt>{name}</dt><dd>{children}</dd></>);

interface RowProps { href: string; Icon: LucideIcon; name: string; note: string; current?: boolean; children?: ReactNode }

export function Row({ href, Icon, name, note, current, children }: RowProps) {
  return (
    <li>
      <a href={href} aria-current={current || undefined}>
        <Icon size={16} strokeWidth={1.75} aria-hidden />
        <span><strong>{name}</strong><small>{note}</small></span>
        {children}
      </a>
    </li>
  );
}

export const TONES: Record<Severity, string> = { high: 'down', medium: 'at-risk', low: 'low' };
const SEVERITY_WORDS: Record<Severity, string> = { high: 'High', medium: 'Medium', low: 'Low' };

export const SeverityTag = ({ severity }: { severity: Severity }) => (
  <span className={`tag ${TONES[severity]}`}>{SEVERITY_WORDS[severity]}<span className="visually-hidden"> risk. </span></span>
);

export function useFirst<T>(items: T[], first: number, step = 100): [T[], ReactNode] {
  const [limit, setLimit] = useState(first);
  const left = items.length - limit;
  if (left <= 0) return [items, null];
  return [items.slice(0, limit), <button type="button" className="text-button" onClick={() => setLimit(limit + step)}>{left > step ? `Show ${step} of ${left} more` : `Show ${left} more`}</button>];
}
