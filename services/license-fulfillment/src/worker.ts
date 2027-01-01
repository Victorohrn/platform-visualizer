import { randomUUID } from 'node:crypto';
import { setImmediate } from 'node:timers/promises';
import { signLicensePayload } from '../../../src/server/license.ts';
import { LICENSE_TIERS, type LicensePayload } from '../../../src/shared/license.ts';
import type { Config, Plan, PlanMap } from './config.ts';
import { resolveCustomer } from './customer.ts';
import { renderEmail, type SendEmail } from './email.ts';
import type { Ledger, Order } from './ledger.ts';
import { errorText, type Log } from './log.ts';

const DAY_MS = 86_400_000;
const POLL_MS = 5_000;
/** With the capped backoff this is about 21 hours. */
export const MAX_ATTEMPTS = 30;

export interface Worker {
  wake(): void;
  /** Resolves when the work that is due now is done. */
  idle(): Promise<void>;
  stop(): Promise<void>;
}

export function choosePlan(plans: PlanMap, productIds: string[]): Plan {
  const mapped = productIds.flatMap((productId) => plans.get(productId) ?? []);
  const [best] = mapped.sort(
    (a, b) => LICENSE_TIERS.indexOf(b.tier) - LICENSE_TIERS.indexOf(a.tier) || b.durationDays - a.durationDays,
  );
  if (!best) throw new Error(`FULFILLMENT_PLAN_MAP_JSON has no plan for product ${productIds.join(', ') || '(none)'}.`);
  return best;
}

export function createWorker(options: {
  config: Config;
  ledger: Ledger;
  send: SendEmail;
  log: Log;
  now?: () => Date;
}): Worker {
  const { config, ledger, send, log, now = () => new Date() } = options;
  let running: Promise<void> | undefined;
  let stopped = false;

  async function issue(order: Order): Promise<void> {
    const { provider, paid } = order;
    if (!paid) throw new Error('The order has no payment data.');
    const settings = config[provider];
    if (!settings) throw new Error(`The provider ${provider} is no longer configured.`);
    const plan = choosePlan(settings.plans, paid.productIds);
    const { email, org } = await resolveCustomer(paid.customer, config.paddle);
    const issuedAt = now();
    const planEndsAt = new Date(issuedAt.getTime() + plan.durationDays * DAY_MS).toISOString();
    const expiresAt = paid.planChange ? paid.planChange.endsAt : planEndsAt;
    // A key cannot be taken back, so a full-length one must not go out for part of a period.
    if (!expiresAt) throw new Error('The provider did not say when the period of this plan change ends.');
    if (Date.parse(expiresAt) <= issuedAt.getTime()) {
      throw new Error('The billing period this plan change paid for has ended. Its renewal is a separate order.');
    }
    const payload: LicensePayload = {
      licenseId: `lic_${randomUUID()}`,
      org,
      tier: plan.tier,
      features: plan.features,
      maxWorkspaces: plan.maxWorkspaces,
      issuedAt: issuedAt.toISOString(),
      expiresAt,
      graceDays: plan.graceDays,
    };
    const token = signLicensePayload(payload, config.signingKey);
    if (ledger.issue(order, { payload, token, email }, issuedAt.getTime())) {
      log('info', 'license_issued', { ...reference(order), licenseId: payload.licenseId, tier: payload.tier });
    }
  }

  async function deliver(order: Order): Promise<void> {
    const license = ledger.licenseFor(order);
    if (!license) throw new Error('The issued order has no stored license.');
    await send(renderEmail(license, config.email, order.resends));
    const fields = { ...reference(order), licenseId: license.payload.licenseId };
    if (ledger.markDelivered(order, now()) === 'refunded') warnDeliveredRefund(log, fields);
    else log('info', 'license_delivered', fields);
  }

  async function process(order: Order): Promise<void> {
    try {
      if (order.status === 'pending') await issue(order);
      else await deliver(order);
    } catch (error) {
      const final = order.attempts >= MAX_ATTEMPTS;
      const reason = errorText(error);
      if (!ledger.recordFailure(order, reason, final)) return;
      const fields = { ...reference(order), step: order.status, attempts: order.attempts, error: reason };
      if (final) log('error', 'fulfillment_failed', fields);
      else log('warn', 'fulfillment_retry', { ...fields, nextAttemptAt: new Date(order.nextAttemptAt).toISOString() });
    }
  }

  async function drain(): Promise<void> {
    // Lets the webhook that woke the worker get its answer first.
    await setImmediate();
    while (!stopped) {
      const order = ledger.claimDue(now().getTime());
      if (!order) return;
      await process(order);
    }
  }

  function wake(): void {
    if (running || stopped) return;
    running = drain()
      .catch((error: unknown) => log('error', 'worker_error', { error: errorText(error) }))
      .finally(() => {
        running = undefined;
      });
  }

  const timer = setInterval(wake, POLL_MS);

  return {
    wake,
    idle: async () => {
      wake();
      await running;
    },
    stop: async () => {
      stopped = true;
      clearInterval(timer);
      await running;
    },
  };
}

const reference = (order: Order) => ({ provider: order.provider, orderId: order.orderId });

export function warnDeliveredRefund(log: Log, fields: { provider: string; orderId: string }): void {
  log('warn', 'refund_after_delivery', {
    ...fields,
    note: 'An offline key cannot be revoked. It works until it expires.',
  });
}
