import { parse, YAMLParseError } from 'yaml';

/** The parsers quote the text around a mistake, and that text can be a password. These only say where it is. */

export function parseJson<T>(what: string, source: string): T {
  try {
    return JSON.parse(source) as T;
  } catch {
    throw new Error(`${what} is not valid JSON`);
  }
}

export function parseYaml<T>(what: string, source: string): T {
  try {
    return parse(source) as T;
  } catch (error) {
    const position = error instanceof YAMLParseError ? error.linePos?.[0] : undefined;
    throw new Error(`${what} is not valid YAML${position ? ` (line ${position.line}, column ${position.col})` : ''}`);
  }
}
