import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { loadEeModule, verifyLicenseToken } from '../../../src/server/license.ts';
import { MAX_ATTEMPTS } from '../src/worker.ts';
import {
  PADDLE_API_KEY,
  PLANS,
  POLAR_SECRET,
  RESEND_API_KEY,
  TEAM,
  keyFrom,
  paddleAdjustment,
  paddleCompleted,
  paddleSubscription,
  polarPaid,
  polarDisputed,
  polarRefunded,
  polarSubscription,
  publicKey,
  startService,
  startUpstream,
  type Service,
} from './harness.ts';

const DAY_MS = 86_400_000;
const eeModule = await loadEeModule();

const sentKeys = (service: Service) => service.upstream.emails.map(({ body }) => keyFrom(body.text));
const verify = (token: string, now: number) => verifyLicenseToken(token, { publicKey, eeModule, now: new Date(now) });

/** Runs the worker through its own backoff until `done`, without waiting for real time. */
async function runUntil(service: Service, done: () => boolean) {
  for (let step = 0; step < 2 * MAX_ATTEMPTS && !done(); step += 1) {
    await service.worker.idle();
    service.clock.advance(3_600_000);
  }
  assert.ok(done(), 'the order did not reach the expected state');
}

describe('a paid order', () => {
  test('gets one email with a key that the product accepts until it expires', async (t) => {
    const service = await startService(t);
    assert.equal((await service.polar(polarPaid())).status, 200);
    await service.worker.idle();

    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'delivered');
    const [token = ''] = sentKeys(service);
    const start = service.clock.ms;
    const active = verify(token, start + 1000);
    assert.equal(active.state, 'active');
    assert.equal(active.tier, 'team');
    assert.equal(active.org, 'Acme Corp');
    assert.deepEqual(active.features, TEAM.features);
    assert.equal(active.expiresAt, new Date(start + 31 * DAY_MS).toISOString());
    assert.equal(verify(token, start + 32 * DAY_MS).state, 'grace');
    assert.equal(verify(token, start + 46 * DAY_MS).state, 'expired');
  });

  test('is fulfilled once when its event arrives many times, at once or under another event id', async (t) => {
    const service = await startService(t);
    const event = polarPaid();
    const responses = await Promise.all(Array.from({ length: 8 }, () => service.polar(event, 'evt-same')));
    assert.ok(responses.every((response) => response.status === 200));
    await service.worker.idle();
    await service.polar(event, 'evt-same');
    await service.polar(event, 'evt-other');
    await service.worker.idle();
    assert.equal(service.upstream.emails.length, 1);
    assert.equal(service.ledger.orders().length, 1);
    assert.equal(service.logs.filter((line) => line.includes('"outcome":"duplicate"')).length, 8);
  });

  test('paddle: looks up the customer, and a replayed notification changes nothing', async (t) => {
    const service = await startService(t);
    const event = paddleCompleted({ business_id: 'biz_1' });
    await service.paddle(event);
    await service.worker.idle();
    await service.paddle({ ...event, notification_id: 'ntf_replay' });
    await service.worker.idle();

    assert.deepEqual(service.upstream.paddlePaths, ['/customers/ctm_1', '/customers/ctm_1/businesses/biz_1']);
    assert.equal(service.upstream.paddleAuthorization, `Bearer ${PADDLE_API_KEY}`);
    assert.equal(service.upstream.emails.length, 1);
    assert.deepEqual(service.upstream.emails[0]?.body.to, ['buyer@acme.test']);
    assert.equal(verify(sentKeys(service)[0]!, service.clock.ms).org, 'Acme GmbH');
  });

  test('uses the customer name, then the email address, when there is no company', async (t) => {
    const service = await startService(t);
    await service.polar(polarPaid({ id: 'a', billing_name: ' ', customer: { email: 'a@acme.test', name: `Jane\u0000\n\u202e${'x'.repeat(300)}` } }));
    await service.polar(polarPaid({ id: 'b', billing_name: null, customer: { email: 'b@acme.test' } }));
    service.upstream.customer.name = null;
    await service.paddle(paddleCompleted());
    await service.worker.idle();
    const orgs = sentKeys(service).map((token) => verify(token, service.clock.ms).org ?? '');
    assert.match(orgs[0]!, /^Jane x+$/);
    assert.equal(orgs[0]!.length, 200);
    assert.deepEqual(orgs.slice(1), ['b@acme.test', 'buyer@acme.test']);
  });

  test('with several products gets one license for the best plan', async (t) => {
    const service = await startService(t);
    const items = ['pri_year', 'pri_unknown', 'pri_enterprise', 'pri_team'].map((id) => ({ price: { id }, quantity: 1 }));
    await service.paddle(paddleCompleted({ id: 'txn_tier', items }));
    await service.paddle(paddleCompleted({ id: 'txn_length', items: items.filter(({ price }) => price.id !== 'pri_enterprise') }));
    await service.worker.idle();
    const [byTier, byLength, ...rest] = sentKeys(service).map((token) => verify(token, service.clock.ms));
    assert.equal(rest.length, 0);
    assert.equal(byTier?.tier, 'enterprise');
    assert.equal(byTier?.maxWorkspaces, 5);
    assert.deepEqual([byLength?.tier, byLength?.daysRemaining], ['team', 366]);
  });

  test('is not created by a card change or by metered usage', async (t) => {
    const service = await startService(t);
    await service.paddle(paddleCompleted({ origin: 'subscription_payment_method_change', subscription_id: 'sub_1' }));
    await service.polar(polarPaid({ billing_reason: 'subscription_meter_cycle', subscription_id: 'sub-1' }));
    assert.equal(service.ledger.orders().length, 0);
  });
});

describe('subscriptions', () => {
  test('paddle: a renewal gets a full new license, and a plan change runs to the end of the paid period', async (t) => {
    const service = await startService(t);
    const buy = async (id: string, data: Record<string, unknown>) => {
      await service.paddle(paddleCompleted({ id, subscription_id: 'sub_1', ...data }));
      await service.worker.idle();
      return verify(sentKeys(service).at(-1)!, service.clock.ms);
    };
    const daysAhead = (days: number) => new Date(service.clock.ms + days * DAY_MS).toISOString();
    const first = await buy('txn_first', {});
    service.clock.advance(10 * DAY_MS);

    const upgrade = await buy('txn_upgrade', {
      origin: 'subscription_update',
      billing_period: { starts_at: daysAhead(0), ends_at: daysAhead(20) },
      items: [{ price: { id: 'pri_enterprise' }, quantity: 1 }],
    });
    assert.equal(upgrade.tier, 'enterprise');
    assert.equal(upgrade.daysRemaining, 20);

    const downgrade = await buy('txn_downgrade', {
      origin: 'subscription_update',
      billing_period: { starts_at: daysAhead(0), ends_at: daysAhead(20) },
      items: [{ price: { id: 'pri_enterprise' }, quantity: -1 }, { price: { id: 'pri_team' }, quantity: 1 }],
    });
    assert.equal(downgrade.tier, 'team', 'a credited price must not decide the plan');

    service.clock.advance(20 * DAY_MS);
    const renewal = await buy('txn_renewal', {
      origin: 'subscription_recurring',
      billing_period: { starts_at: daysAhead(0), ends_at: daysAhead(30) },
    });
    assert.equal(renewal.daysRemaining, 31);
    assert.equal(new Set([first, upgrade, downgrade, renewal].map(({ licenseId }) => licenseId)).size, 4);
  });

  test('a plan change takes the period from its items, and waits when nothing says when it ends', async (t) => {
    const service = await startService(t);
    const change = { origin: 'subscription_update', subscription_id: 'sub_1', billing_period: null };
    const proration = { rate: '0.06', billing_period: { ends_at: new Date(service.clock.ms + 2 * DAY_MS).toISOString() } };
    await service.paddle(paddleCompleted({ id: 'txn_item', ...change, items: [{ price: { id: 'pri_team' }, quantity: 1, proration }] }));
    await service.worker.idle();
    assert.equal(verify(sentKeys(service)[0]!, service.clock.ms).daysRemaining, 2);

    await service.paddle(paddleCompleted({ id: 'txn_unknown', ...change }));
    await service.polar(polarPaid({ id: 'unknown', billing_reason: 'subscription_update', subscription: { status: 'active' } }));
    await service.worker.idle();
    assert.equal(sentKeys(service).length, 1);
    for (const order of [service.ledger.order('paddle', 'txn_unknown'), service.ledger.order('polar', 'unknown')]) {
      assert.equal(order?.status, 'pending');
      assert.match(order?.lastError ?? '', /did not say when/);
    }
  });

  test('polar: a plan change runs to the end of the paid period, and not at all once that is over', async (t) => {
    const service = await startService(t);
    const change = (id: string, endsInDays: number) =>
      service.polar(
        polarPaid({
          id,
          subscription_id: 'sub-1',
          billing_reason: 'subscription_update',
          subscription: { status: 'active', current_period_end: new Date(service.clock.ms + endsInDays * DAY_MS).toISOString() },
        }),
      );
    await change('on-time', 5);
    await service.worker.idle();
    assert.equal(verify(sentKeys(service)[0]!, service.clock.ms).daysRemaining, 5);

    await change('too-late', -1);
    await service.worker.idle();
    assert.equal(sentKeys(service).length, 1);
    assert.match(service.ledger.order('polar', 'too-late')?.lastError ?? '', /billing period .* has ended/);
  });

  test('a free trial gets no license, and a free order does', async (t) => {
    const service = await startService(t);
    const trial = { interval: 'day', frequency: 14 };
    const free = { details: { totals: { total: '0' } } };
    await service.paddle(
      paddleCompleted({ id: 'txn_trial', items: [{ price: { id: 'pri_team', trial_period: trial }, quantity: 1 }], ...free }),
    );
    await service.polar(polarPaid({ id: 'trial', subscription: { status: 'trialing' } }));
    await service.worker.idle();
    assert.equal(sentKeys(service).length, 0);

    await service.paddle(paddleCompleted({ id: 'txn_discounted', ...free }));
    await service.worker.idle();
    assert.equal(sentKeys(service).length, 1);
  });

  test('keep the status of the newest event, in whatever order they arrive', async (t) => {
    const service = await startService(t);
    await service.polar(polarSubscription('subscription.canceled', 1));
    assert.equal(service.ledger.subscriptionStatus('polar', 'sub-1'), 'cancelling');
    await service.polar(polarSubscription('subscription.revoked', 3));
    await service.polar(polarSubscription('subscription.uncanceled', 2));
    assert.equal(service.ledger.subscriptionStatus('polar', 'sub-1'), 'ended');

    await service.paddle(paddleSubscription('subscription.updated', { scheduled_change: { action: 'cancel' } }, 1));
    assert.equal(service.ledger.subscriptionStatus('paddle', 'sub_1'), 'cancelling');
    await service.paddle(paddleSubscription('subscription.updated', {}, 2));
    assert.equal(service.ledger.subscriptionStatus('paddle', 'sub_1'), 'active');
    await service.paddle(paddleSubscription('subscription.canceled', { status: 'canceled' }, 3));
    assert.equal(service.ledger.subscriptionStatus('paddle', 'sub_1'), 'ended');
    assert.equal(service.upstream.emails.length, 0);
  });
});

test('deleting the last order of a subscription deletes its status too', async (t) => {
  const service = await startService(t);
  await service.polar(polarPaid({ id: 'first', subscription_id: 'sub-1' }));
  await service.polar(polarPaid({ id: 'renewal', subscription_id: 'sub-1' }));
  await service.polar(polarSubscription('subscription.canceled', 1));
  await service.worker.idle();
  assert.equal(service.ledger.delete('polar', 'first'), true);
  assert.equal(service.ledger.subscriptionStatus('polar', 'sub-1'), 'cancelling');
  assert.equal(service.ledger.delete('polar', 'renewal'), true);
  assert.equal(service.ledger.subscriptionStatus('polar', 'sub-1'), undefined);
  assert.equal(service.ledger.delete('polar', 'renewal'), false);
});

describe('refunds', () => {
  test('before the paid event: the order is never fulfilled', async (t) => {
    const service = await startService(t);
    await service.polar(polarRefunded());
    await service.polar(polarPaid());
    await service.paddle(paddleAdjustment());
    await service.paddle(paddleCompleted());
    await service.worker.idle();
    assert.deepEqual(service.ledger.orders().map(({ status }) => status), ['refunded', 'refunded']);
    assert.equal(service.upstream.emails.length, 0);
  });

  test('before delivery: the key that was already issued is not sent', async (t) => {
    const service = await startService(t);
    service.upstream.emailStatus = 500;
    await service.polar(polarPaid());
    await service.worker.idle();
    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'issued');
    await service.polar(polarRefunded());
    service.upstream.emailStatus = 200;
    service.clock.advance(DAY_MS);
    await service.worker.idle();
    assert.equal(service.upstream.emails.length, 1);
    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'refunded');
  });

  test('during the customer lookup: nothing is issued', async (t) => {
    const service = await startService(t);
    service.upstream.onPaddleRequest = async () => {
      await service.paddle(paddleAdjustment());
    };
    await service.paddle(paddleCompleted());
    await service.worker.idle();
    assert.equal(service.ledger.order('paddle', 'txn_1')?.status, 'refunded');
    assert.equal(service.ledger.licenseFor({ provider: 'paddle', orderId: 'txn_1' }), undefined);
    assert.equal(service.upstream.emails.length, 0);
  });

  test('during or after delivery: the order is refunded and the operator is warned', async (t) => {
    const service = await startService(t);
    service.upstream.onEmail = async () => {
      await service.polar(polarRefunded());
    };
    await service.polar(polarPaid());
    await service.worker.idle();
    service.upstream.onEmail = async () => {};
    await service.polar(polarPaid({ id: 'order-2' }));
    await service.worker.idle();
    await service.polar(polarRefunded({ id: 'order-2' }));
    assert.deepEqual(service.ledger.orders().map(({ status }) => status), ['refunded', 'refunded']);
    const warnings = service.logs.filter((line) => line.includes('"refund_after_delivery"'));
    assert.equal(warnings.length, 2);
    assert.match(warnings[1]!, /cannot be revoked/);
  });

  test('a Polar chargeback before delivery stops the email', async (t) => {
    const service = await startService(t);
    service.upstream.emailStatus = 500;
    await service.polar(polarPaid());
    await service.worker.idle();
    assert.equal((await service.polar(polarDisputed())).status, 200);
    service.upstream.emailStatus = 200;
    service.clock.advance(DAY_MS);
    await service.worker.idle();
    assert.equal(service.upstream.emails.length, 1);
    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'refunded');
  });

  test('count only when the whole order is refunded', async (t) => {
    const service = await startService(t);
    await service.polar(polarRefunded({ status: 'partially_refunded' }));
    for (const data of [{ type: 'partial' }, { status: 'pending_approval' }, { action: 'credit' }, { action: 'chargeback', status: 'reversed' }]) {
      await service.paddle(paddleAdjustment(data));
    }
    assert.equal(service.ledger.orders().length, 0);
    await service.paddle(paddleAdjustment({ action: 'chargeback', type: 'partial' }));
    assert.equal(service.ledger.order('paddle', 'txn_1')?.status, 'refunded');
  });
});

describe('failures', () => {
  test('an unmapped product waits, and succeeds after a restart with the plan added', async (t) => {
    const first = await startService(t);
    assert.equal((await first.polar(polarPaid({ product_id: 'prod-new' }))).status, 200);
    await first.worker.idle();
    assert.match(first.ledger.order('polar', 'order-1')?.lastError ?? '', /no plan for product prod-new/);
    await first.stop();

    const plans = { ...PLANS, polar: { 'prod-new': TEAM } };
    const { directory, upstream, clock } = first;
    const second = await startService(t, { directory, upstream, clock, env: { FULFILLMENT_PLAN_MAP_JSON: JSON.stringify(plans) } });
    await second.worker.idle();
    assert.equal(second.ledger.order('polar', 'order-1')?.status, 'delivered');
    assert.equal(upstream.emails.length, 1);
  });

  test('retries back off to an hour, end as failed with an error in the log, and can be requeued', async (t) => {
    const service = await startService(t);
    service.upstream.paddleStatus = 404;
    await service.paddle(paddleCompleted());
    const order = () => service.ledger.order('paddle', 'txn_1')!;
    const waits: number[] = [];
    while (order().status === 'pending') {
      await service.worker.idle();
      waits.push((order().nextAttemptAt - service.clock.ms) / 1000);
      service.clock.ms = order().nextAttemptAt - 1;
      const { attempts } = order();
      await service.worker.idle();
      assert.equal(order().attempts, attempts);
      service.clock.advance(1);
    }
    assert.equal(waits.length, MAX_ATTEMPTS);
    assert.deepEqual(waits.slice(0, 11), [5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 3600]);
    assert.equal(waits.at(-1), 3600);
    assert.equal(order().status, 'failed');
    const failure = service.logs.map((line) => JSON.parse(line) as Record<string, unknown>).find(({ type }) => type === 'fulfillment_failed');
    assert.equal(failure?.level, 'error');
    assert.equal(failure?.orderId, 'txn_1');
    assert.match(String(failure?.error), /404/);

    service.upstream.paddleStatus = 200;
    assert.equal(service.ledger.retry('paddle', 'txn_1', service.clock.ms), 'pending');
    await service.worker.idle();
    assert.equal(order().status, 'delivered');
  });

  test('a missing or unsafe email address is retried, never sent to', async (t) => {
    const service = await startService(t);
    for (const [index, email] of [null, '', 'a@acme.test, b@evil.test', 'a@acme.test\r\nBcc: b@evil.test'].entries()) {
      await service.polar(polarPaid({ id: `order-${index}`, customer: { email } }));
    }
    await service.polar(polarPaid({ id: 'order-none', customer: null }));
    await service.worker.idle();
    assert.equal(service.upstream.emails.length, 0);
    for (const order of service.ledger.orders()) assert.match(order.lastError ?? '', /no usable customer email/);
  });

  test('a stop between issuing and sending resends the same key', async (t) => {
    const first = await startService(t);
    first.upstream.emailStatus = 503;
    await first.polar(polarPaid());
    await first.worker.idle();
    const stored = first.ledger.licenseFor({ provider: 'polar', orderId: 'order-1' })?.token;
    assert.ok(stored);
    await first.stop();

    first.upstream.emailStatus = 200;
    const second = await startService(t, { directory: first.directory, upstream: first.upstream, clock: first.clock });
    await runUntil(second, () => second.ledger.order('polar', 'order-1')?.status === 'delivered');
    const [failed, delivered, ...rest] = second.upstream.emails;
    assert.equal(rest.length, 0);
    assert.equal(keyFrom(delivered!.body.text), stored);
    assert.equal(delivered?.rawBody, failed?.rawBody);
    assert.equal(delivered?.headers['idempotency-key'], failed?.headers['idempotency-key']);
  });

  test('a manual retry during the last attempt is not undone by the failure of that attempt', async (t) => {
    const service = await startService(t);
    service.upstream.emailStatus = 503;
    await service.polar(polarPaid());
    await runUntil(service, () => service.ledger.order('polar', 'order-1')?.attempts === MAX_ATTEMPTS - 1);
    service.upstream.onEmail = async () => {
      service.ledger.retry('polar', 'order-1', service.clock.ms);
      service.upstream.onEmail = async () => {
        service.upstream.emailStatus = 200;
      };
    };
    service.clock.advance(DAY_MS);
    await service.worker.idle();
    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'delivered');
    assert.ok(!service.logs.some((line) => line.includes('"fulfillment_failed"')), 'no false alarm');
  });

  test('sending a delivered key again uses a new idempotency key', async (t) => {
    const service = await startService(t);
    await service.polar(polarPaid());
    await service.worker.idle();
    assert.equal(service.ledger.retry('polar', 'order-1', service.clock.ms), 'issued');
    await service.worker.idle();
    const [first, second] = service.upstream.emails;
    assert.equal(keyFrom(second!.body.text), keyFrom(first!.body.text));
    assert.notEqual(second?.headers['idempotency-key'], first?.headers['idempotency-key']);
  });
});

test('logs and answers hold no secret, key, address, or name', async (t) => {
  const upstream = await startUpstream(t);
  const service = await startService(t, { upstream });
  upstream.emailStatus = 500;
  const answers = [await service.polar(polarPaid()), await service.paddle(paddleCompleted())];
  await service.worker.idle();
  upstream.emailStatus = 200;
  service.clock.advance(DAY_MS);
  await service.worker.idle();
  answers.push(await service.polar(polarRefunded()), await service.polar('broken'));
  const output = [...service.logs, ...(await Promise.all(answers.map((answer) => answer.text())))].join('\n');
  assert.match(output, /license_delivered/);
  assert.match(output, /fulfillment_retry/);
  const tokens = service.upstream.emails.map(({ body }) => keyFrom(body.text));
  for (const secret of [...tokens, 'pvlic1.', 'PRIVATE KEY', POLAR_SECRET, PADDLE_API_KEY, RESEND_API_KEY, 'jane.buyer', 'buyer@', 'Jane', 'Acme']) {
    assert.ok(!output.includes(secret), secret.slice(0, 12));
  }
});
