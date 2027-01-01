import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import type { HttpBindings } from '@hono/node-server';
import { getConnInfo } from '@hono/node-server/conninfo';
import { Hono, type Context } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import { ZodError } from 'zod';
import type { Config } from './config.ts';
import { PROVIDERS, type ParsedWebhook, type Provider, type ReadHeader } from './events.ts';
import type { Ledger } from './ledger.ts';
import { errorText, type Log } from './log.ts';
import { parsePaddle, verifyPaddle } from './paddle.ts';
import { parsePolar, verifyPolar } from './polar.ts';
import type { SignedRequest } from './signature.ts';
import { warnDeliveredRefund } from './worker.ts';

const MAX_BODY_BYTES = 256 * 1024;
const MAX_TRACKED_CLIENTS = 10_000;
const MINUTE_MS = 60_000;

interface AppEnv {
  Bindings: HttpBindings;
  Variables: { requestId: string };
}

interface ProviderAdapter {
  verify: (request: SignedRequest) => boolean;
  parse: (body: unknown, header: ReadHeader) => ParsedWebhook;
}

const ADAPTERS: Record<Provider, ProviderAdapter> = {
  polar: { verify: verifyPolar, parse: parsePolar },
  paddle: { verify: verifyPaddle, parse: parsePaddle },
};

/** Counts a request. Returns the seconds to wait, or 0 when the client is within the limit. */
function createRateLimiter(perMinute: number, now: () => Date): (client: string) => number {
  const windows = new Map<string, { startedAt: number; count: number }>();
  return (client) => {
    const nowMs = now().getTime();
    let window = windows.get(client);
    if (!window || nowMs - window.startedAt >= MINUTE_MS) {
      windows.delete(client);
      const oldest = windows.size >= MAX_TRACKED_CLIENTS ? windows.keys().next().value : undefined;
      if (oldest !== undefined) windows.delete(oldest);
      window = { startedAt: nowMs, count: 0 };
      windows.set(client, window);
    }
    window.count += 1;
    return window.count > perMinute ? Math.ceil((window.startedAt + MINUTE_MS - nowMs) / 1000) : 0;
  };
}

/** Names the fields that are wrong. The values can hold customer data. */
const parseProblem = (error: unknown) =>
  error instanceof ZodError
    ? error.issues.map((issue) => `${issue.path.join('.')}: ${issue.message}`).join('; ')
    : 'The body is not valid JSON.';

const fail = (c: Context<AppEnv>, status: ContentfulStatusCode, error: string) =>
  c.json({ error, requestId: c.get('requestId') }, status);

export function createApp(options: {
  config: Config;
  ledger: Ledger;
  log: Log;
  onAccepted: () => void;
  now?: () => Date;
}): Hono<AppEnv> {
  const { config, ledger, log, onAccepted, now = () => new Date() } = options;
  const app = new Hono<AppEnv>();
  const retryAfterRejection = createRateLimiter(config.rateLimitPerMinute, now);

  const clientAddress = (c: Context<AppEnv>) => {
    const forwarded = config.trustProxy ? c.req.header('x-forwarded-for')?.split(',').at(-1)?.trim() : undefined;
    return forwarded && isIP(forwarded) ? forwarded : (getConnInfo(c).remote.address ?? 'unknown');
  };

  app.use(async (c, next) => {
    c.set('requestId', randomUUID());
    await next();
  });

  app.get('/healthz', (c) => {
    try {
      ledger.ping();
      return c.json({ ok: true });
    } catch (error) {
      log('error', 'health_check_failed', { error: errorText(error) });
      return c.json({ ok: false }, 503);
    }
  });

  for (const provider of PROVIDERS) {
    const settings = config[provider];
    if (!settings) continue;
    const { verify, parse } = ADAPTERS[provider];

    app.post(
      `/webhooks/${provider}`,
      bodyLimit({ maxSize: MAX_BODY_BYTES, onError: (c) => fail(c as Context<AppEnv>, 413, 'Payload too large') }),
      async (c) => {
        const requestId = c.get('requestId');
        const header: ReadHeader = (name) => c.req.header(name);
        const rawBody = new Uint8Array(await c.req.arrayBuffer());
        const verified = verify({
          header,
          rawBody,
          secret: settings.webhookSecret,
          nowSeconds: Math.floor(now().getTime() / 1000),
          toleranceSeconds: config.toleranceSeconds,
        });
        if (!verified) {
          // Only here, because a provider sends renewals in bursts, and Polar switches off an endpoint that keeps failing.
          const seconds = retryAfterRejection(clientAddress(c));
          if (seconds > 0) {
            c.header('retry-after', String(seconds));
            return fail(c, 429, 'Too many requests');
          }
          log('warn', 'signature_rejected', { provider, requestId });
          return fail(c, 401, 'Unauthorized');
        }

        let webhook: ParsedWebhook;
        try {
          webhook = parse(JSON.parse(new TextDecoder().decode(rawBody)), header);
        } catch (error) {
          log('error', 'webhook_unparseable', { provider, requestId, error: parseProblem(error) });
          return fail(c, 422, 'Unprocessable event');
        }

        const { eventId, event } = webhook;
        if (event.kind === 'ignored') {
          log('info', 'webhook_ignored', { provider, eventId, eventType: event.type });
          return c.json({ ok: true });
        }
        const outcome = ledger.apply(provider, eventId, event, now());
        const orderId = 'orderId' in event ? event.orderId : undefined;
        log('info', 'webhook_accepted', { provider, eventId, kind: event.kind, orderId, outcome });
        if (outcome === 'refunded_after_delivery' && orderId) warnDeliveredRefund(log, { provider, orderId });
        onAccepted();
        return c.json({ ok: true });
      },
    );
  }

  app.notFound((c) => fail(c, 404, 'Not found'));
  app.onError((error, c) => {
    log('error', 'request_failed', { requestId: c.get('requestId'), error: errorText(error) });
    return fail(c, 500, 'Internal error');
  });

  return app;
}
