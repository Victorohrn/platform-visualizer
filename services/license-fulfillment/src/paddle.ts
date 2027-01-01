import { createHmac } from 'node:crypto';
import { z } from 'zod';
import { id, timestamp, type BillingEvent, type ParsedWebhook } from './events.ts';
import { isFresh, matchesAny, type SignedRequest } from './signature.ts';

const billingPeriod = z.object({ ends_at: timestamp }).nullish();

const transactionEnvelope = z.object({
  occurred_at: timestamp,
  data: z.object({
    id,
    origin: z.string().nullish(),
    customer_id: z.string().nullish(),
    business_id: z.string().nullish(),
    subscription_id: z.string().nullish(),
    billing_period: billingPeriod,
    details: z.object({ totals: z.object({ total: z.string() }) }).nullish(),
    items: z.array(
      z.object({
        price: z.object({ id, trial_period: z.unknown().optional() }),
        quantity: z.number().optional(),
        proration: z.object({ billing_period: billingPeriod }).nullish(),
      }),
    ),
  }),
});

const adjustmentEnvelope = z.object({
  data: z.object({ action: z.string(), type: z.string().nullish(), status: z.string(), transaction_id: id }),
});

const subscriptionEnvelope = z.object({
  occurred_at: timestamp,
  data: z.object({
    id,
    status: z.string().nullish(),
    scheduled_change: z.object({ action: z.string() }).nullish(),
  }),
});

export function verifyPaddle(request: SignedRequest): boolean {
  const fields = (request.header('paddle-signature') ?? '').split(';').map((field) => field.trim().split('='));
  const sentAt = fields.find(([key]) => key === 'ts')?.[1];
  if (!sentAt || !isFresh(sentAt, request)) return false;
  const expected = createHmac('sha256', request.secret).update(`${sentAt}:`).update(request.rawBody).digest();
  const provided = fields.filter(([key]) => key === 'h1').map(([, value]) => Buffer.from(value ?? '', 'hex'));
  return matchesAny([expected], provided);
}

export function parsePaddle(body: unknown): ParsedWebhook {
  const { event_id: eventId, event_type: type } = z.object({ event_id: id, event_type: z.string() }).parse(body);
  return { eventId, event: toEvent(type, body) };
}

function toEvent(type: string, body: unknown): BillingEvent {
  switch (type) {
    case 'transaction.completed': {
      const { data, occurred_at: occurredAt } = transactionEnvelope.parse(body);
      // A card change is a zero-value transaction, not a purchase.
      if (data.origin === 'subscription_payment_method_change') return { kind: 'ignored', type };
      const isTrial = data.details?.totals.total === '0' && data.items.some((item) => item.price.trial_period);
      if (isTrial) return { kind: 'ignored', type };
      // A plan change lists the old price with a negative quantity, as a credit.
      const bought = data.items.filter((item) => (item.quantity ?? 1) > 0);
      const periods = [data.billing_period, ...bought.map((item) => item.proration?.billing_period)];
      return {
        kind: 'order_paid',
        orderId: data.id,
        productIds: bought.map((item) => item.price.id),
        subscriptionId: data.subscription_id ?? undefined,
        planChange: data.origin === 'subscription_update' ? { endsAt: periods.find(Boolean)?.ends_at } : undefined,
        customer: data.customer_id
          ? { kind: 'paddle', customerId: data.customer_id, businessId: data.business_id ?? undefined }
          : { kind: 'inline' },
        occurredAt,
      };
    }
    case 'adjustment.created':
    case 'adjustment.updated': {
      const { data } = adjustmentEnvelope.parse(body);
      const fullRefund = data.action === 'refund' && data.type === 'full' && data.status === 'approved';
      const chargeback = data.action === 'chargeback' && data.status !== 'rejected' && data.status !== 'reversed';
      return fullRefund || chargeback
        ? { kind: 'order_refunded', orderId: data.transaction_id }
        : { kind: 'ignored', type };
    }
    case 'subscription.canceled':
    case 'subscription.updated': {
      const { data, occurred_at: occurredAt } = subscriptionEnvelope.parse(body);
      const ended = type === 'subscription.canceled' || data.status === 'canceled';
      const cancelling = data.scheduled_change?.action === 'cancel';
      return {
        kind: 'subscription_status',
        subscriptionId: data.id,
        status: ended ? 'ended' : cancelling ? 'cancelling' : 'active',
        occurredAt,
      };
    }
    default:
      return { kind: 'ignored', type };
  }
}
