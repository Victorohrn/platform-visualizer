import { createHmac } from 'node:crypto';
import { z } from 'zod';
import { id, timestamp, type BillingEvent, type ParsedWebhook, type ReadHeader, type SubscriptionStatus } from './events.ts';
import { isFresh, matchesAny, type SignedRequest } from './signature.ts';

const MIN_DECODED_KEY_BYTES = 16;

const text = z.string().nullish();

const orderEnvelope = z.object({
  timestamp,
  data: z.object({
    id,
    status: text,
    billing_reason: text,
    product_id: text,
    subscription_id: text,
    billing_name: text,
    subscription: z.object({ status: text, current_period_end: timestamp.nullish() }).nullish(),
    customer: z.object({ email: text, name: text, billing_name: text }).nullish(),
  }),
});

const disputeEnvelope = z.object({ data: z.object({ order_id: id }) });

const subscriptionEnvelope = z.object({ timestamp, data: z.object({ id }) });

/**
 * Polar keyed the HMAC with the whole secret string until 2026-09-08, and with the base64-decoded
 * part after `whsec_` since. The secret does not say which one applies.
 */
function candidateKeys(secret: string): Buffer[] {
  const decoded = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  return [Buffer.from(secret, 'utf8'), ...(decoded.length >= MIN_DECODED_KEY_BYTES ? [decoded] : [])];
}

export function verifyPolar(request: SignedRequest): boolean {
  const eventId = request.header('webhook-id');
  const sentAt = request.header('webhook-timestamp');
  const signatures = request.header('webhook-signature');
  if (!eventId || !sentAt || !signatures || !isFresh(sentAt, request)) return false;
  const expected = candidateKeys(request.secret).map((key) =>
    createHmac('sha256', key).update(`${eventId}.${sentAt}.`).update(request.rawBody).digest(),
  );
  const provided = signatures
    .split(' ')
    .filter((entry) => entry.startsWith('v1,'))
    .map((entry) => Buffer.from(entry.slice(3), 'base64'));
  return matchesAny(expected, provided);
}

export function parsePolar(body: unknown, header: ReadHeader): ParsedWebhook {
  return { eventId: id.parse(header('webhook-id')), event: toEvent(body) };
}

function toEvent(body: unknown): BillingEvent {
  const { type } = z.object({ type: z.string() }).parse(body);
  switch (type) {
    case 'order.paid': {
      const { data, timestamp: occurredAt } = orderEnvelope.parse(body);
      if (data.status === 'refunded') return { kind: 'order_refunded', orderId: data.id };
      if (data.billing_reason === 'subscription_meter_cycle' || data.subscription?.status === 'trialing') return { kind: 'ignored', type };
      const name = [data.billing_name, data.customer?.billing_name, data.customer?.name].find((value) => value?.trim());
      return {
        kind: 'order_paid',
        orderId: data.id,
        productIds: data.product_id ? [data.product_id] : [],
        subscriptionId: data.subscription_id ?? undefined,
        planChange:
          data.billing_reason === 'subscription_update'
            ? { endsAt: data.subscription?.current_period_end ?? undefined }
            : undefined,
        customer: { kind: 'inline', email: data.customer?.email ?? undefined, name: name ?? undefined },
        occurredAt,
      };
    }
    case 'order.refunded': {
      const { data } = orderEnvelope.parse(body);
      return data.status === 'refunded' ? { kind: 'order_refunded', orderId: data.id } : { kind: 'ignored', type };
    }
    case 'dispute.created':
      return { kind: 'order_refunded', orderId: disputeEnvelope.parse(body).data.order_id };
    case 'subscription.canceled':
      return toStatus(body, 'cancelling');
    case 'subscription.uncanceled':
      return toStatus(body, 'active');
    case 'subscription.revoked':
      return toStatus(body, 'ended');
    default:
      return { kind: 'ignored', type };
  }
}

function toStatus(body: unknown, status: SubscriptionStatus): BillingEvent {
  const { data, timestamp: occurredAt } = subscriptionEnvelope.parse(body);
  return { kind: 'subscription_status', subscriptionId: data.id, status, occurredAt };
}
