import { timingSafeEqual } from 'node:crypto';
import type { ReadHeader } from './events.ts';

export interface SignedRequest {
  header: ReadHeader;
  rawBody: Uint8Array;
  secret: string;
  nowSeconds: number;
  toleranceSeconds: number;
}

export function isFresh(timestamp: string, { nowSeconds, toleranceSeconds }: SignedRequest): boolean {
  return /^\d{1,12}$/.test(timestamp) && Math.abs(nowSeconds - Number(timestamp)) <= toleranceSeconds;
}

/** Compares every pair, so the time taken does not tell which secret or signature matched. */
export function matchesAny(expected: Buffer[], provided: Buffer[]): boolean {
  let matched = false;
  for (const left of expected) {
    for (const right of provided) {
      const same = left.length === right.length && timingSafeEqual(left, right);
      matched = same || matched;
    }
  }
  return matched;
}
