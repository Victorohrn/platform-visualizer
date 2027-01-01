import { messageOf } from '../../../src/server/connectors/contract.ts';
import { redactText } from '../../../src/server/monitoring/redact.ts';

export type LogFields = Record<string, string | number | boolean | undefined>;
export type Log = (level: 'info' | 'warn' | 'error', type: string, fields?: LogFields) => void;

export function scrub(text: string): string {
  return redactText(text.replace(/pvlic1\.[\w.-]*/g, '[LICENSE_TOKEN]')).replace(
    /[^\s@<>"'(),:;]+@[^\s@<>"'(),:;]+/g,
    '[EMAIL]',
  );
}

/** `fetch` reports the real reason only in `cause`. */
export function errorText(error: unknown): string {
  const cause = error instanceof Error && error.cause ? `: ${messageOf(error.cause)}` : '';
  return scrub(`${messageOf(error)}${cause}`).slice(0, 500);
}

export function createLog(write: (line: string) => void = (line) => process.stdout.write(`${line}\n`)): Log {
  return (level, type, fields = {}) => {
    const clean = Object.entries(fields).map(([key, value]) => [key, typeof value === 'string' ? scrub(value) : value]);
    write(JSON.stringify({ time: new Date().toISOString(), level, type, ...Object.fromEntries(clean) }));
  };
}
