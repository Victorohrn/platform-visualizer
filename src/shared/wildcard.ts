/**
 * Linear-space, polynomial-time O(n * m) wildcard matcher supporting `*` and `?`.
 * Avoids NFA regular-expression backtracking (ReDoS) on adversarial patterns.
 */
export function wildcardMatches(
  pattern: string,
  value: string,
  options: { caseInsensitive?: boolean; matchQuestionMark?: boolean } = {},
): boolean {
  const caseInsensitive = options.caseInsensitive ?? true;
  const matchQuestionMark = options.matchQuestionMark ?? true;
  const p = caseInsensitive ? pattern.toLowerCase() : pattern;
  const s = caseInsensitive ? value.toLowerCase() : value;

  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (si < s.length) {
    if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi += 1;
    } else if (pi < p.length && (p[pi] === s[si] || (matchQuestionMark && p[pi] === '?'))) {
      pi += 1;
      si += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      si = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === '*') {
    pi += 1;
  }

  return pi === p.length;
}
