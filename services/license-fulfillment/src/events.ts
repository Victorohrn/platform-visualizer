import { z } from 'zod';

export const PROVIDERS = ['polar', 'paddle'] as const;
export type Provider = (typeof PROVIDERS)[number];

export type SubscriptionStatus = 'active' | 'cancelling' | 'ended';

export type CustomerRef =
  | { kind: 'inline'; email?: string; name?: string }
  | { kind: 'paddle'; customerId: string; businessId?: string };

export type BillingEvent =
  | {
      kind: 'order_paid';
      orderId: string;
      productIds: string[];
      subscriptionId?: string;
      /** Set when the order changes a running subscription. It pays only for the rest of the period, which ends then. */
      planChange?: { endsAt?: string };
      customer: CustomerRef;
      occurredAt: string;
    }
  | { kind: 'order_refunded'; orderId: string }
  | { kind: 'subscription_status'; subscriptionId: string; status: SubscriptionStatus; occurredAt: string }
  | { kind: 'ignored'; type: string };

export interface ParsedWebhook {
  eventId: string;
  event: BillingEvent;
}

export type ReadHeader = (name: string) => string | undefined;

export const id = z.string().min(1).max(256);

export const timestamp = z
  .string()
  .refine((value) => Number.isFinite(Date.parse(value)), 'must be a timestamp')
  .transform((value) => new Date(value).toISOString());
