import { createHmac } from 'node:crypto';

export interface SignedWebhook {
  body: string;
  headers: Record<string, string>;
}

export function signPolarWebhook(event: unknown, secret: string, eventId: string): SignedWebhook {
  const body = JSON.stringify(event);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const key = secret.startsWith('whsec_')
    ? Buffer.from(secret.slice('whsec_'.length), 'base64')
    : Buffer.from(secret, 'utf8');
  const signature = createHmac('sha256', key).update(`${eventId}.${timestamp}.${body}`).digest('base64');
  return {
    body,
    headers: {
      'content-type': 'application/json',
      'webhook-id': eventId,
      'webhook-timestamp': timestamp,
      'webhook-signature': `v1,${signature}`,
    },
  };
}

export function signPaddleWebhook(event: unknown, secret: string): SignedWebhook {
  const body = JSON.stringify(event);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = createHmac('sha256', secret).update(`${timestamp}:${body}`).digest('hex');
  return {
    body,
    headers: { 'content-type': 'application/json', 'paddle-signature': `ts=${timestamp};h1=${signature}` },
  };
}

export function polarOrderPaid(order: { id: string; productId: string; email: string; org: string }) {
  return {
    type: 'order.paid',
    timestamp: new Date().toISOString(),
    api_version: '2026-04',
    data: {
      id: order.id,
      status: 'paid',
      billing_reason: 'purchase',
      product_id: order.productId,
      subscription_id: null,
      customer_id: 'smoke-customer',
      billing_name: order.org,
      refunded_amount: 0,
      customer: { email: order.email, name: null, billing_name: order.org },
      metadata: {},
    },
  };
}

export function paddleTransactionCompleted(order: { id: string; priceId: string; customerId: string; eventId: string }) {
  return {
    event_id: order.eventId,
    event_type: 'transaction.completed',
    occurred_at: new Date().toISOString(),
    notification_id: `ntf_${order.eventId}`,
    data: {
      id: order.id,
      status: 'completed',
      origin: 'web',
      customer_id: order.customerId,
      business_id: null,
      subscription_id: null,
      items: [{ price: { id: order.priceId }, quantity: 1 }],
      billing_period: null,
      custom_data: null,
    },
  };
}
