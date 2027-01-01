/**
 * Checks a running launch stack from the outside.
 *
 *   node deploy/production-launch/smoke-test.ts --domain platformvisualizer.dev
 *
 * Add --polar-product <id> --email <you@example.com> to place one signed test order.
 * It issues a real license to that address. POLAR_WEBHOOK_SECRET must be in the environment.
 */
import { randomUUID } from 'node:crypto';
import { request } from 'node:https';
import { parseArgs } from 'node:util';
import { polarOrderPaid, signPolarWebhook } from './webhooks.ts';

const { values } = parseArgs({
  options: {
    domain: { type: 'string' },
    'https-port': { type: 'string', default: '443' },
    'polar-product': { type: 'string' },
    email: { type: 'string' },
    'allow-drafts': { type: 'boolean', default: false },
  },
  strict: true,
});

const domain = values.domain;
if (!domain) {
  console.error('Usage: node smoke-test.ts --domain <domain> [--https-port <n>] [--polar-product <id> --email <address>] [--allow-drafts]');
  process.exit(2);
}
if (Boolean(values['polar-product']) !== Boolean(values.email)) {
  console.error('--polar-product and --email go together.');
  process.exit(2);
}

const isLocal = domain === 'localhost';
const port = Number(values['https-port']);

interface Reply {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: string;
}

function call(
  host: string,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: string; firstChunk?: boolean } = {},
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: isLocal ? '127.0.0.1' : host,
        servername: host,
        port,
        path,
        method: options.method ?? 'GET',
        headers: { host, ...options.headers },
        // Caddy signs localhost with its own CA. Every other domain must have a trusted certificate.
        rejectUnauthorized: !isLocal,
        timeout: 15_000,
      },
      (res) => {
        let body = '';
        const finish = () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body });
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          body += chunk;
          if (options.firstChunk) {
            finish();
            req.destroy();
          }
        });
        res.on('end', finish);
        res.on('error', reject);
      },
    );
    req.on('timeout', () => req.destroy(new Error(`${host}${path} did not answer in 15 s`)));
    req.on('error', reject);
    req.end(options.body);
  });
}

let failures = 0;
async function check(name: string, run: () => Promise<string | undefined>) {
  try {
    const detail = await run();
    console.log(`PASS  ${name}${detail ? ` (${detail})` : ''}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL  ${name}: ${error instanceof Error ? error.message : String(error)}`);
  }
}
function expect(condition: boolean, message: string) {
  if (!condition) throw new Error(message);
}

const demo = `demo.${domain}`;
const api = `api.${domain}`;

await check('site answers over TLS with a strict CSP', async () => {
  const res = await call(domain, '/');
  expect(res.status === 200, `status ${res.status}`);
  const csp = String(res.headers['content-security-policy'] ?? '');
  expect(csp.includes("default-src 'none'") && !csp.includes('unsafe-inline'), `CSP is "${csp}"`);
  expect(res.body.includes(`https://${demo}`), `no link to https://${demo}`);
  return undefined;
});

await check('unknown site page returns 404', async () => {
  const res = await call(domain, '/no-such-page/');
  expect(res.status === 404, `status ${res.status}`);
  return undefined;
});

await check('demo serves sample data read-only', async () => {
  const license = await call(demo, '/api/license');
  expect(license.status === 200 && JSON.parse(license.body).demoMode === true, 'demoMode is not true');
  const topology = JSON.parse((await call(demo, '/api/topology')).body) as { entities: unknown[] };
  expect(topology.entities.length >= 25, `only ${topology.entities.length} entities`);
  const write = await call(demo, '/api/sync', { method: 'POST' });
  expect(write.status === 403 && JSON.parse(write.body).code === 'demo_read_only', `write returned ${write.status}`);
  return `${topology.entities.length} entities`;
});

await check('demo event stream passes through the proxy unbuffered', async () => {
  const res = await call(demo, '/api/events', { firstChunk: true });
  expect(res.status === 200 && res.body.includes('event: change'), `status ${res.status}`);
  return undefined;
});

await check('fulfillment is healthy and exposes nothing else', async () => {
  const health = await call(api, '/healthz');
  expect(health.status === 200 && JSON.parse(health.body).ok === true, `health ${health.status}`);
  const root = await call(api, '/');
  expect(root.status === 404, `/ returned ${root.status}`);
  return undefined;
});

await check('unsigned webhooks are rejected', async () => {
  const statuses = await Promise.all(
    ['polar', 'paddle'].map(async (provider) => {
      const res = await call(api, `/webhooks/${provider}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      });
      return [provider, res.status] as const;
    }),
  );
  const summary = statuses.map(([provider, status]) => `${provider} ${status}`).join(', ');
  // 401 is a configured provider, 404 one that is switched off.
  expect(statuses.every(([, status]) => status === 401 || status === 404), summary);
  expect(statuses.some(([, status]) => status === 401), `no provider is configured: ${summary}`);
  return summary;
});

if (!values['allow-drafts']) {
  await check('checkout is open', async () => {
    const res = await call(domain, '/pricing/');
    expect(res.status === 200, `/pricing/ returned ${res.status}`);
    expect(!res.body.includes('data-checkout-soon'), 'a checkout URL is missing, rebuild the site after setting it');
    return undefined;
  });
  await check('legal and pricing pages are filled in', async () => {
    const drafts: string[] = [];
    for (const page of ['/pricing/', '/legal/terms/', '/legal/privacy/', '/legal/commercial-license/']) {
      const res = await call(domain, page);
      expect(res.status === 200, `${page} returned ${res.status}`);
      if (res.body.includes('[TODO:')) drafts.push(page);
    }
    expect(drafts.length === 0, `[TODO] markers remain in ${drafts.join(', ')}`);
    return undefined;
  });
}

if (values['polar-product'] && values.email) {
  const productId = values['polar-product'];
  const email = values.email;
  await check('a signed Polar order is accepted once', async () => {
    const secret = process.env.POLAR_WEBHOOK_SECRET;
    expect(Boolean(secret), 'POLAR_WEBHOOK_SECRET is not set');
    const orderId = `smoke-${randomUUID()}`;
    const event = polarOrderPaid({ id: orderId, productId, email, org: 'Smoke Test' });
    for (const attempt of ['first', 'duplicate']) {
      const signed = signPolarWebhook(event, secret!, `evt-${orderId}`);
      const res = await call(api, '/webhooks/polar', { method: 'POST', ...signed });
      expect(res.status === 200, `${attempt} delivery returned ${res.status}`);
    }
    return `order ${orderId}, now check that one email arrived`;
  });
}

console.log(failures === 0 ? '\nAll checks passed.' : `\n${failures} check(s) failed.`);
process.exit(failures === 0 ? 0 : 1);
