import { createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import { createServer as createTcpServer, type AddressInfo, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { serve } from '@hono/node-server';
import { createApp } from '../src/app.ts';
import { loadConfig, type Env } from '../src/config.ts';
import { createEmailSender } from '../src/email.ts';
import { Ledger } from '../src/ledger.ts';
import { createLog } from '../src/log.ts';
import { createWorker } from '../src/worker.ts';

const keys = generateKeyPairSync('ed25519');
export const publicKey = keys.publicKey;
export const privatePem = keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

export const POLAR_SECRET = 'polar_whs_0123456789abcdefghijklmnop';
export const PADDLE_SECRET = 'pdl_ntfset_0123456789abcdefghijklmn';
export const PADDLE_API_KEY = 'pdl_sdbx_apikey_0123456789abcdef';
export const RESEND_API_KEY = 're_0123456789abcdefghij';

export const TEAM = { tier: 'team', features: ['compliance_export', 'drift_alerts'], durationDays: 31, graceDays: 14 };
export const TEAM_YEAR = { ...TEAM, durationDays: 366 };
export const ENTERPRISE = { ...TEAM, tier: 'enterprise', maxWorkspaces: 5 };
export const PLANS = {
  polar: { 'prod-team': TEAM, 'prod-year': TEAM_YEAR, 'prod-enterprise': ENTERPRISE },
  paddle: { pri_team: TEAM, pri_year: TEAM_YEAR, pri_enterprise: ENTERPRISE },
};

export const baseEnv = (directory: string): Env => ({
  DATA_DIR: directory,
  PV_LICENSE_PRIVATE_KEY: privatePem,
  FULFILLMENT_ALLOW_UNTRUSTED_KEY: 'true',
  FULFILLMENT_PLAN_MAP_JSON: JSON.stringify(PLANS),
  POLAR_WEBHOOK_SECRET: POLAR_SECRET,
  PADDLE_WEBHOOK_SECRET: PADDLE_SECRET,
  PADDLE_API_KEY,
  EMAIL_PROVIDER: 'resend',
  RESEND_API_KEY,
  EMAIL_FROM: 'Platform Visualizer <licenses@example.com>',
  EMAIL_REPLY_TO: 'support@example.com',
  SUPPORT_URL: 'mailto:support@example.com',
  DOCS_URL: 'https://example.com/docs/license/',
});

export function tempDirectory(t: TestContext): string {
  const directory = mkdtempSync(join(tmpdir(), 'pv-fulfillment-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

async function listen(server: Server | ReturnType<typeof createTcpServer>): Promise<number> {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return (server.address() as AddressInfo).port;
}

export interface SentEmail {
  from: string;
  to: string[];
  subject: string;
  html: string;
  text: string;
  reply_to?: string;
}

/** Stands in for the Paddle API and for Resend. */
export async function startUpstream(t: TestContext) {
  const upstream = {
    url: '',
    emails: [] as { headers: IncomingHttpHeaders; rawBody: string; body: SentEmail }[],
    paddlePaths: [] as string[],
    paddleAuthorization: '',
    emailStatus: 200,
    emailRedirect: undefined as string | undefined,
    paddleStatus: 200,
    customer: { email: 'buyer@acme.test', name: 'Jane Buyer' as string | null },
    business: { name: 'Acme GmbH' as string | null },
    onPaddleRequest: async () => {},
    onEmail: async () => {},
  };
  const server = createServer(async (request, response) => {
    let rawBody = '';
    for await (const chunk of request) rawBody += String(chunk);
    const reply = (status: number, body: unknown) => {
      response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    };
    if (upstream.emailRedirect) {
      response.writeHead(307, { location: upstream.emailRedirect }).end();
      return;
    }
    if (request.url === '/emails') {
      upstream.emails.push({ headers: request.headers, rawBody, body: JSON.parse(rawBody) as SentEmail });
      await upstream.onEmail();
      return reply(upstream.emailStatus, { id: 'email-1' });
    }
    upstream.paddlePaths.push(request.url ?? '');
    upstream.paddleAuthorization = request.headers.authorization ?? '';
    await upstream.onPaddleRequest();
    return reply(upstream.paddleStatus, { data: request.url?.includes('/businesses/') ? upstream.business : upstream.customer });
  });
  upstream.url = `http://127.0.0.1:${await listen(server)}`;
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return upstream;
}

/** A mail server that keeps what it receives. `accept` decides the answer to each message. */
export async function startSmtpSink(t: TestContext, accept: () => string | undefined = () => '250 queued') {
  const messages: { recipients: string[]; data: string }[] = [];
  const sockets = new Set<Socket>();
  const server = createTcpServer((socket) => {
    sockets.add(socket);
    let buffer = '';
    let inData = false;
    let recipients: string[] = [];
    socket.on('error', () => {});
    socket.write('220 sink\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      for (;;) {
        const end = buffer.indexOf(inData ? '\r\n.\r\n' : '\r\n');
        if (end < 0) return;
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + (inData ? 5 : 2));
        if (inData) {
          inData = false;
          messages.push({ recipients, data: line });
          recipients = [];
          const answer = accept();
          if (answer) socket.write(`${answer}\r\n`);
        } else if (/^DATA/i.test(line)) {
          inData = true;
          socket.write('354 go\r\n');
        } else {
          if (/^RCPT TO/i.test(line)) recipients.push(line);
          socket.write(/^QUIT/i.test(line) ? '221 bye\r\n' : /^STARTTLS/i.test(line) ? '502 no\r\n' : '250 ok\r\n');
        }
      }
    });
  });
  const port = await listen(server);
  t.after(() => {
    server.close();
    for (const socket of sockets) socket.destroy();
  });
  return { url: `smtp://127.0.0.1:${port}`, messages };
}

export type Upstream = Awaited<ReturnType<typeof startUpstream>>;

export class Clock {
  ms = Date.parse('2027-01-10T12:00:00.000Z');
  now = () => new Date(this.ms);
  advance(ms: number) {
    this.ms += ms;
  }
}

export interface ServiceOptions {
  directory?: string;
  upstream?: Upstream;
  clock?: Clock;
  env?: Env;
}

export async function startService(t: TestContext, options: ServiceOptions = {}) {
  const directory = options.directory ?? tempDirectory(t);
  const upstream = options.upstream ?? (await startUpstream(t));
  const clock = options.clock ?? new Clock();
  const logs: string[] = [];
  const log = createLog((line) => logs.push(line));
  const config = loadConfig({ ...baseEnv(directory), PADDLE_API_URL: upstream.url, ...options.env });
  if (config.email.transport.provider === 'resend') config.email.transport.url = `${upstream.url}/emails`;
  const ledger = new Ledger(config.dataDirectory);
  ledger.requeuePending(clock.ms);
  const worker = createWorker({ config, ledger, send: createEmailSender(config.email), log, now: clock.now });
  const app = createApp({ config, ledger, log, onAccepted: worker.wake, now: clock.now });
  const server = serve({ fetch: app.fetch, hostname: '127.0.0.1', port: 0 }) as Server;
  await once(server, 'listening');
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  let open = true;
  const stop = async () => {
    if (!open) return;
    open = false;
    server.close();
    server.closeAllConnections();
    await worker.stop();
    ledger.close();
  };
  t.after(stop);

  const post = (provider: string, request: { body: string; headers: Record<string, string> }) =>
    fetch(`${url}/webhooks/${provider}`, { method: 'POST', ...request });

  return {
    directory,
    upstream,
    clock,
    logs,
    ledger,
    worker,
    url,
    stop,
    post,
    polar: (event: unknown, eventId?: string) => post('polar', signPolar(event, { clock, eventId })),
    paddle: (event: unknown) => post('paddle', signPaddle(event, { clock })),
    logTypes: () => logs.map((line) => (JSON.parse(line) as { type: string }).type),
  };
}

export type Service = Awaited<ReturnType<typeof startService>>;

interface PolarSigning {
  clock?: Clock;
  eventId?: string;
  key?: string | Buffer;
  offsetSeconds?: number;
}

const unixSeconds = (clock?: Clock) => Math.floor((clock?.ms ?? Date.now()) / 1000);

export function signPolar(event: unknown, options: PolarSigning = {}) {
  const body = typeof event === 'string' ? event : JSON.stringify(event);
  const id = options.eventId ?? `evt-${randomUUID()}`;
  const timestamp = unixSeconds(options.clock) + (options.offsetSeconds ?? 0);
  const signature = createHmac('sha256', options.key ?? POLAR_SECRET).update(`${id}.${timestamp}.${body}`).digest('base64');
  return {
    body,
    headers: {
      'content-type': 'application/json',
      'webhook-id': id,
      'webhook-timestamp': String(timestamp),
      'webhook-signature': `v1,${signature}`,
    } as Record<string, string>,
  };
}

export function signPaddle(event: unknown, options: { clock?: Clock; key?: string; offsetSeconds?: number } = {}) {
  const body = typeof event === 'string' ? event : JSON.stringify(event);
  const timestamp = unixSeconds(options.clock) + (options.offsetSeconds ?? 0);
  const signature = createHmac('sha256', options.key ?? PADDLE_SECRET).update(`${timestamp}:${body}`).digest('hex');
  return {
    body,
    headers: { 'content-type': 'application/json', 'paddle-signature': `ts=${timestamp};h1=${signature}` } as Record<string, string>,
  };
}

const at = (minute: number) => new Date(Date.parse('2027-01-10T12:00:00.000Z') + minute * 60_000).toISOString();

export const polarPaid = (data: Record<string, unknown> = {}) => ({
  type: 'order.paid',
  timestamp: at(0),
  api_version: '2026-04',
  data: {
    id: 'order-1',
    status: 'paid',
    billing_reason: 'purchase',
    product_id: 'prod-team',
    subscription_id: null,
    billing_name: 'Acme Corp',
    customer_id: 'cus-1',
    customer: { email: 'jane.buyer@acme.test', name: 'Jane Buyer', billing_name: null },
    ...data,
  },
});

export const polarRefunded = (data: Record<string, unknown> = {}) => ({
  ...polarPaid({ status: 'refunded', ...data }),
  type: 'order.refunded',
});

export const polarDisputed = () => ({
  type: 'dispute.created',
  timestamp: at(1),
  data: { id: 'dispute-1', status: 'needs_response', order_id: 'order-1' },
});

export const polarSubscription = (type: string, minute: number) => ({ type, timestamp: at(minute), data: { id: 'sub-1' } });

const paddleEvent = (type: string, data: Record<string, unknown>, minute = 0) => ({
  event_id: `evt_${randomUUID()}`,
  event_type: type,
  occurred_at: at(minute),
  notification_id: `ntf_${randomUUID()}`,
  data,
});

export const paddleCompleted = (data: Record<string, unknown> = {}) =>
  paddleEvent('transaction.completed', {
    id: 'txn_1',
    status: 'completed',
    origin: 'web',
    customer_id: 'ctm_1',
    business_id: null,
    subscription_id: null,
    items: [{ price: { id: 'pri_team' }, quantity: 1 }],
    ...data,
  });

export const paddleAdjustment = (data: Record<string, unknown> = {}) =>
  paddleEvent('adjustment.updated', { action: 'refund', type: 'full', status: 'approved', transaction_id: 'txn_1', ...data });

export const paddleSubscription = (type: string, data: Record<string, unknown>, minute: number) =>
  paddleEvent(type, { id: 'sub_1', status: 'active', scheduled_change: null, ...data }, minute);

/** The key as the customer would copy it out of the email. */
export const keyFrom = (text: string): string => /^pvlic1\.\S+$/m.exec(text)?.[0] ?? '';
