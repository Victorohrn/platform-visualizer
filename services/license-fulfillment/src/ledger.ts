import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync, type SQLOutputValue } from 'node:sqlite';
import type { LicensePayload } from '../../../src/shared/license.ts';
import type { BillingEvent, Provider } from './events.ts';

const FIRST_RETRY_MS = 5_000;
const MAX_RETRY_MS = 3_600_000;

export const ORDER_STATUSES = ['pending', 'issued', 'delivered', 'refunded', 'failed'] as const;
export type OrderStatus = (typeof ORDER_STATUSES)[number];

export interface Order {
  provider: Provider;
  orderId: string;
  status: OrderStatus;
  /** Missing when only the refund of the order has arrived. */
  paid?: Extract<BillingEvent, { kind: 'order_paid' }>;
  attempts: number;
  nextAttemptAt: number;
  lastError?: string;
  resends: number;
  createdAt: string;
  deliveredAt?: string;
}

export interface License {
  payload: LicensePayload;
  token: string;
  email: string;
}

export type ApplyOutcome = 'duplicate' | 'applied' | 'refunded_after_delivery';

const toOrder = (row: Record<string, SQLOutputValue>): Order => ({
  provider: row.provider as Provider,
  orderId: String(row.order_id),
  status: row.status as OrderStatus,
  paid: row.paid ? (JSON.parse(String(row.paid)) as Order['paid']) : undefined,
  attempts: Number(row.attempts),
  nextAttemptAt: Number(row.next_attempt_at),
  lastError: row.last_error ? String(row.last_error) : undefined,
  resends: Number(row.resends),
  createdAt: String(row.created_at),
  deliveredAt: row.delivered_at ? String(row.delivered_at) : undefined,
});

export const ledgerFile = (directory: string): string => join(directory, 'fulfillment.db');

export class Ledger {
  private readonly db: DatabaseSync;

  constructor(directory: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    try {
      chmodSync(directory, 0o700);
    } catch {
      // The directory may be a mount point that another user owns.
    }
    const file = ledgerFile(directory);
    // SQLite gives -wal and -shm the mode of the main file, so that file has to be private first.
    closeSync(openSync(file, 'a', 0o600));
    for (const path of [file, `${file}-wal`, `${file}-shm`]) {
      if (existsSync(path)) chmodSync(path, 0o600);
    }
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS webhook_events (
        provider TEXT NOT NULL,
        event_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        received_at TEXT NOT NULL,
        PRIMARY KEY (provider, event_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS orders (
        provider TEXT NOT NULL,
        order_id TEXT NOT NULL,
        status TEXT NOT NULL,
        paid TEXT,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        resends INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        delivered_at TEXT,
        PRIMARY KEY (provider, order_id)
      ) STRICT;
      CREATE INDEX IF NOT EXISTS orders_due ON orders (status, next_attempt_at);
      CREATE TABLE IF NOT EXISTS licenses (
        license_id TEXT PRIMARY KEY,
        provider TEXT NOT NULL,
        order_id TEXT NOT NULL,
        subscription_id TEXT,
        email TEXT NOT NULL,
        payload TEXT NOT NULL,
        token TEXT NOT NULL,
        UNIQUE (provider, order_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS subscriptions (
        provider TEXT NOT NULL,
        subscription_id TEXT NOT NULL,
        status TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        PRIMARY KEY (provider, subscription_id)
      ) STRICT;
    `);
  }

  close(): void {
    this.db.close();
  }

  ping(): void {
    this.db.prepare('SELECT 1 FROM orders LIMIT 1').get();
  }

  /** Records the event and its effect together, so a redelivery can be dropped by its id alone. */
  apply(provider: Provider, eventId: string, event: Exclude<BillingEvent, { kind: 'ignored' }>, now: Date): ApplyOutcome {
    return this.transaction(() => {
      const inserted = this.db
        .prepare('INSERT INTO webhook_events VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING')
        .run(provider, eventId, event.kind, now.toISOString());
      if (inserted.changes === 0) return 'duplicate';
      switch (event.kind) {
        case 'order_paid':
          // An existing row is the same order under another event, or its refund that arrived first.
          this.db
            .prepare(
              `INSERT INTO orders (provider, order_id, status, paid, next_attempt_at, created_at)
               VALUES (?, ?, 'pending', ?, ?, ?) ON CONFLICT DO NOTHING`,
            )
            .run(provider, event.orderId, JSON.stringify(event), now.getTime(), now.toISOString());
          return 'applied';
        case 'order_refunded': {
          const row = this.db
            .prepare(
              `INSERT INTO orders (provider, order_id, status, created_at) VALUES (?, ?, 'refunded', ?)
               ON CONFLICT DO UPDATE SET status = 'refunded' RETURNING delivered_at`,
            )
            .get(provider, event.orderId, now.toISOString());
          return row?.delivered_at ? 'refunded_after_delivery' : 'applied';
        }
        case 'subscription_status':
          this.db
            .prepare(
              `INSERT INTO subscriptions VALUES (?, ?, ?, ?)
               ON CONFLICT DO UPDATE SET status = excluded.status, occurred_at = excluded.occurred_at
               WHERE excluded.occurred_at > subscriptions.occurred_at`,
            )
            .run(provider, event.subscriptionId, event.status, event.occurredAt);
          return 'applied';
        default: {
          const _exhaustive: never = event;
          return _exhaustive;
        }
      }
    });
  }

  /**
   * Takes the next due order and schedules its retry before any work starts. A crash or a failed
   * write during that work then leads to a delayed retry, not to a loop that sends email.
   */
  claimDue(nowMs: number): Order | undefined {
    const row = this.db
      .prepare(
        `UPDATE orders SET attempts = attempts + 1,
           next_attempt_at = :now + min(${MAX_RETRY_MS}, ${FIRST_RETRY_MS} * (1 << min(attempts, 20)))
         WHERE rowid = (
           SELECT rowid FROM orders WHERE status IN ('pending', 'issued') AND next_attempt_at <= :now
           ORDER BY next_attempt_at, rowid LIMIT 1
         ) RETURNING *`,
      )
      .get({ now: nowMs });
    return row && toOrder(row);
  }

  /** Nothing has been emailed for a pending order, so a restart with new settings can try at once. */
  requeuePending(nowMs: number): void {
    this.db.prepare(`UPDATE orders SET next_attempt_at = ? WHERE status = 'pending'`).run(nowMs);
  }

  /** False when a refund arrived while the customer was being looked up. */
  issue(order: Order, { payload, token, email }: License, nowMs: number): boolean {
    return this.transaction(() => {
      const moved = this.db
        .prepare(
          `UPDATE orders SET status = 'issued', attempts = 0, next_attempt_at = ?, last_error = NULL
           WHERE provider = ? AND order_id = ? AND status = 'pending'`,
        )
        .run(nowMs, order.provider, order.orderId);
      if (moved.changes === 0) return false;
      this.db
        .prepare('INSERT INTO licenses VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(
          payload.licenseId,
          order.provider,
          order.orderId,
          order.paid?.subscriptionId ?? null,
          email,
          JSON.stringify(payload),
          token,
        );
      return true;
    });
  }

  /** Returns the status after the write, which is `refunded` when a refund arrived during the send. */
  markDelivered(order: Order, now: Date): OrderStatus {
    const row = this.db
      .prepare(
        `UPDATE orders SET delivered_at = ?, last_error = NULL,
           status = CASE status WHEN 'issued' THEN 'delivered' ELSE status END
         WHERE provider = ? AND order_id = ? RETURNING status`,
      )
      .get(now.toISOString(), order.provider, order.orderId);
    return row?.status as OrderStatus;
  }

  /** Returns false, and changes nothing, when `retry` or a refund changed the order during the attempt. */
  recordFailure(order: Order, error: string, final: boolean): boolean {
    const { changes } = this.db
      .prepare('UPDATE orders SET last_error = ?, status = ? WHERE provider = ? AND order_id = ? AND status = ? AND attempts = ?')
      .run(error, final ? 'failed' : order.status, order.provider, order.orderId, order.status, order.attempts);
    return changes > 0;
  }

  /** Returns undefined when there is no such order, or it was refunded. */
  retry(provider: string, orderId: string, nowMs: number): OrderStatus | undefined {
    const row = this.db
      .prepare(
        `UPDATE orders SET attempts = 0, next_attempt_at = ?, last_error = NULL,
           resends = resends + (status = 'delivered'),
           status = CASE WHEN EXISTS (
             SELECT 1 FROM licenses WHERE licenses.provider = orders.provider AND licenses.order_id = orders.order_id
           ) THEN 'issued' ELSE 'pending' END
         WHERE provider = ? AND order_id = ? AND status <> 'refunded' RETURNING status`,
      )
      .get(nowMs, provider, orderId);
    return row?.status as OrderStatus | undefined;
  }

  /** Keeps the ids of received webhooks, so that a repeat does not bring the order back. */
  delete(provider: string, orderId: string): boolean {
    const deleted = this.transaction(() => {
      this.db.prepare('DELETE FROM licenses WHERE provider = ? AND order_id = ?').run(provider, orderId);
      const row = this.db
        .prepare(`DELETE FROM orders WHERE provider = ? AND order_id = ? RETURNING paid ->> '$.subscriptionId' AS subscription_id`)
        .get(provider, orderId);
      if (!row) return false;
      this.db
        .prepare(
          `DELETE FROM subscriptions WHERE provider = :provider AND subscription_id = :id
           AND NOT EXISTS (SELECT 1 FROM orders WHERE provider = :provider AND paid ->> '$.subscriptionId' = :id)`,
        )
        .run({ provider, id: row.subscription_id ?? null });
      return true;
    });
    // The write-ahead log still holds the deleted data until it is copied back and cut to zero.
    const checkpoint = this.db.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();
    if (checkpoint?.busy) throw new Error('The order is deleted, but its data is still in the database files, which are in use. Restart the service to clear them.');
    return deleted;
  }

  order(provider: string, orderId: string): Order | undefined {
    const row = this.db.prepare('SELECT * FROM orders WHERE provider = ? AND order_id = ?').get(provider, orderId);
    return row && toOrder(row);
  }

  orders(status?: string): Order[] {
    return this.db
      .prepare('SELECT * FROM orders WHERE ?1 IS NULL OR status = ?1 ORDER BY rowid')
      .all(status ?? null)
      .map(toOrder);
  }

  licenseFor({ provider, orderId }: Pick<Order, 'provider' | 'orderId'>): License | undefined {
    const row = this.db.prepare('SELECT * FROM licenses WHERE provider = ? AND order_id = ?').get(provider, orderId);
    return (
      row && {
        payload: JSON.parse(String(row.payload)) as LicensePayload,
        token: String(row.token),
        email: String(row.email),
      }
    );
  }

  orderOfLicense(licenseId: string): Order | undefined {
    const row = this.db
      .prepare('SELECT orders.* FROM orders JOIN licenses USING (provider, order_id) WHERE license_id = ?')
      .get(licenseId);
    return row && toOrder(row);
  }

  subscriptionStatus(provider: Provider, subscriptionId: string): string | undefined {
    const row = this.db
      .prepare('SELECT status FROM subscriptions WHERE provider = ? AND subscription_id = ?')
      .get(provider, subscriptionId);
    return row && String(row.status);
  }

  private transaction<T>(run: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = run();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      if (this.db.isTransaction) this.db.exec('ROLLBACK');
      throw error;
    }
  }
}
