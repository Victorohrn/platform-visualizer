import { wildcardMatches } from '../shared/wildcard.ts';

export function globMatches(pattern: string, value: string): boolean {
  return wildcardMatches(pattern, value, { caseInsensitive: true, matchQuestionMark: true });
}
