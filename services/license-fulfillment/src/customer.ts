import { z } from 'zod';
import type { PaddleConfig } from './config.ts';
import type { CustomerRef } from './events.ts';

const MAX_ORG_LENGTH = 200;
const TIMEOUT_MS = 10_000;

const customerResponse = z.object({ data: z.object({ email: z.string(), name: z.string().nullish() }) });
const businessResponse = z.object({ data: z.object({ name: z.string().nullish() }) });

/** One plain address, so that a value from a checkout form cannot add recipients. */
const isEmailAddress = (value: string) => value.length <= 254 && /^[^\s\p{Cc}@<>()[\]\\,;:"]+@[^\s\p{Cc}@<>()[\]\\,;:"]+$/u.test(value);

/** Also drops bidirectional overrides and line separators, which reorder or break the text of the email. */
const cleanName = (value: string) =>
  value
    .replace(/[\p{Cc}\u2028\u2029\u202a-\u202e\u2066-\u2069]+/gu, ' ')
    .trim()
    .slice(0, MAX_ORG_LENGTH)
    .replace(/[\ud800-\udbff]$/, '')
    .trim();

export async function resolveCustomer(
  customer: CustomerRef,
  paddle: PaddleConfig | undefined,
): Promise<{ email: string; org: string }> {
  const { email, name } = customer.kind === 'inline' ? customer : await fetchPaddleCustomer(customer, paddle);
  const address = email?.trim() ?? '';
  if (!isEmailAddress(address)) throw new Error('The order has no usable customer email address.');
  return { email: address, org: cleanName(name ?? '') || address.slice(0, MAX_ORG_LENGTH) };
}

async function fetchPaddleCustomer(
  { customerId, businessId }: Extract<CustomerRef, { kind: 'paddle' }>,
  paddle: PaddleConfig | undefined,
): Promise<{ email: string; name?: string }> {
  if (!paddle) throw new Error('Paddle is no longer configured.');
  const path = `/customers/${encodeURIComponent(customerId)}`;
  const { data: customer } = customerResponse.parse(await get(paddle, path, 'customer'));
  const business = businessId
    ? businessResponse.parse(await get(paddle, `${path}/businesses/${encodeURIComponent(businessId)}`, 'business')).data
    : undefined;
  const name = [business?.name, customer.name].find((value) => value?.trim());
  return { email: customer.email, name: name ?? undefined };
}

async function get(paddle: PaddleConfig, path: string, what: string): Promise<unknown> {
  const response = await fetch(`${paddle.apiUrl}${path}`, {
    headers: { authorization: `Bearer ${paddle.apiKey}`, accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error(`The Paddle API answered ${response.status} for the ${what}.`);
  }
  return response.json();
}
