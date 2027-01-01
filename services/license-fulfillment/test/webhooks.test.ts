import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  PADDLE_SECRET,
  paddleCompleted,
  polarPaid,
  signPaddle,
  signPolar,
  startService,
  type Clock,
} from './harness.ts';

const WHSEC_BYTES = Buffer.from('0123456789abcdef01234567');
const WHSEC = `whsec_${WHSEC_BYTES.toString('base64')}`;

describe('signatures', () => {
  const sign = {
    polar: (clock: Clock, offsetSeconds = 0) => signPolar(polarPaid(), { clock, offsetSeconds }),
    paddle: (clock: Clock, offsetSeconds = 0) => signPaddle(paddleCompleted(), { clock, offsetSeconds }),
  };

  for (const provider of ['polar', 'paddle'] as const) {
    test(`${provider}: accepts a valid signature within the tolerance`, async (t) => {
      const service = await startService(t);
      for (const offset of [0, -299, 299]) {
        const response = await service.post(provider, sign[provider](service.clock, offset));
        assert.equal(response.status, 200);
      }
      assert.equal(service.ledger.orders().length, 1);
    });

    test(`${provider}: rejects everything else with the same answer and stores nothing`, async (t) => {
      const service = await startService(t);
      const valid = sign[provider](service.clock);
      const signatureHeader = provider === 'polar' ? 'webhook-signature' : 'paddle-signature';
      const without = (name: string) =>
        Object.fromEntries(Object.entries(valid.headers).filter(([header]) => header !== name));
      const requests = {
        tampered: { ...valid, body: valid.body.replace('_team', '_year').replace('-team', '-year') },
        'wrong secret':
          provider === 'polar'
            ? signPolar(polarPaid(), { clock: service.clock, key: 'another-secret-of-some-length' })
            : signPaddle(paddleCompleted(), { clock: service.clock, key: 'another-secret-of-some-length' }),
        stale: sign[provider](service.clock, -301),
        future: sign[provider](service.clock, 301),
        'no signature': { ...valid, headers: without(signatureHeader) },
        'empty signature': { ...valid, headers: { ...valid.headers, [signatureHeader]: '' } },
        garbage: { ...valid, headers: { ...valid.headers, [signatureHeader]: 'ts=NaN;h1=zz;v1,%%%' } },
      };
      const answers = new Set<string>();
      for (const [name, request] of Object.entries(requests)) {
        const response = await service.post(provider, request);
        assert.equal(response.status, 401, name);
        const { requestId, ...body } = (await response.json()) as { requestId: string };
        assert.match(requestId, /^[0-9a-f-]{36}$/);
        answers.add(JSON.stringify(body));
      }
      assert.deepEqual([...answers], ['{"error":"Unauthorized"}']);
      await service.worker.idle();
      assert.equal(service.ledger.orders().length, 0);
      assert.equal(service.upstream.emails.length, 0);
    });
  }

  test('polar: needs the event id and the timestamp that were signed', async (t) => {
    const service = await startService(t);
    const valid = signPolar(polarPaid(), { clock: service.clock });
    for (const header of ['webhook-id', 'webhook-timestamp']) {
      const changed = { ...valid.headers, [header]: header === 'webhook-id' ? 'evt-other' : String(Number(valid.headers[header]) + 1) };
      const { [header]: _removed, ...missing } = valid.headers;
      assert.equal((await service.post('polar', { ...valid, headers: changed })).status, 401);
      assert.equal((await service.post('polar', { ...valid, headers: missing })).status, 401);
    }
  });

  test('polar: accepts the old and the new key derivation of a whsec_ secret', async (t) => {
    const service = await startService(t, { env: { POLAR_WEBHOOK_SECRET: WHSEC } });
    for (const key of [WHSEC, WHSEC_BYTES]) {
      assert.equal((await service.post('polar', signPolar(polarPaid(), { clock: service.clock, key }))).status, 200);
    }
    const stripped = WHSEC.slice('whsec_'.length);
    const wrong = signPolar(polarPaid(), { clock: service.clock, key: stripped });
    assert.equal((await service.post('polar', wrong)).status, 401);
  });

  test('polar: one valid signature in the list is enough', async (t) => {
    const service = await startService(t);
    const valid = signPolar(polarPaid(), { clock: service.clock });
    const list = `v1a,AAAA v1,${Buffer.alloc(32).toString('base64')} ${valid.headers['webhook-signature']}`;
    const response = await service.post('polar', { ...valid, headers: { ...valid.headers, 'webhook-signature': list } });
    assert.equal(response.status, 200);
  });

  test('paddle: one valid h1 is enough during a rotation', async (t) => {
    const service = await startService(t);
    const valid = signPaddle(paddleCompleted(), { clock: service.clock, key: PADDLE_SECRET });
    const [ts, h1] = valid.headers['paddle-signature']!.split(';');
    for (const header of [`${ts};h1=${'0'.repeat(64)};${h1}`, `${ts};${h1};h1=${'0'.repeat(64)}`]) {
      const response = await service.post('paddle', { ...valid, headers: { ...valid.headers, 'paddle-signature': header } });
      assert.equal(response.status, 200);
    }
  });
});

describe('answers', () => {
  test('a provider without a secret and every other route are 404', async (t) => {
    const service = await startService(t, { env: { PADDLE_WEBHOOK_SECRET: '', PADDLE_API_KEY: ' ' } });
    assert.equal((await service.paddle(paddleCompleted())).status, 404);
    for (const path of ['/', '/webhooks', '/licenses', '/webhooks/polar']) {
      assert.equal((await fetch(`${service.url}${path}`)).status, 404, path);
    }
  });

  test('a signed event that cannot be read is 422, and an irrelevant one is 200', async (t) => {
    const service = await startService(t);
    const unreadable = [
      service.polar('not json'),
      service.polar({ type: 'order.paid', timestamp: 'yesterday', data: { id: 'order-1' } }),
      service.polar({ type: 'order.paid', timestamp: '2027-01-10T12:00:00Z', data: { product_id: 'secret-value' } }),
      service.paddle({ ...paddleCompleted(), data: { id: 'txn_1' } }),
      service.paddle({ event_type: 'transaction.completed' }),
    ];
    for (const response of await Promise.all(unreadable)) assert.equal(response.status, 422);
    assert.equal(service.logTypes().filter((type) => type === 'webhook_unparseable').length, 5);
    assert.ok(!service.logs.join('').includes('secret-value'));

    assert.equal((await service.polar({ type: 'checkout.created' })).status, 200);
    assert.equal((await service.paddle({ event_id: 'evt_x', event_type: 'product.updated' })).status, 200);
    assert.equal(service.ledger.orders().length, 0);
  });

  test('a body over 256 KB is 413, with or without a declared length', async (t) => {
    const service = await startService(t);
    const big = signPolar({ ...polarPaid(), padding: 'x'.repeat(256 * 1024) }, { clock: service.clock });
    assert.equal((await service.post('polar', big)).status, 413);
    const chunked = await fetch(`${service.url}/webhooks/polar`, {
      method: 'POST',
      headers: big.headers,
      body: new Blob([big.body]).stream(),
      duplex: 'half',
    } as RequestInit);
    assert.equal(chunked.status, 413);
    assert.equal(service.ledger.orders().length, 0);
  });

  test('the rate limit counts rejected requests per client and resets after a minute', async (t) => {
    const service = await startService(t, { env: { RATE_LIMIT_PER_MINUTE: '2', TRUST_PROXY: 'true' } });
    const send = (forwarded: string) => {
      const signed = signPolar(polarPaid(), { clock: service.clock });
      return service.post('polar', { body: `${signed.body} `, headers: { ...signed.headers, 'x-forwarded-for': forwarded } });
    };
    // Only the last entry comes from the trusted proxy. The first one is whatever the client sent.
    assert.equal((await send('198.51.100.1, 203.0.113.7')).status, 401);
    assert.equal((await send('198.51.100.2, 203.0.113.7')).status, 401);
    service.clock.advance(15_000);
    const limited = await send('198.51.100.3, 203.0.113.7');
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('retry-after'), '45');
    const valid = signPolar(polarPaid(), { clock: service.clock });
    valid.headers['x-forwarded-for'] = '203.0.113.7';
    assert.equal((await service.post('polar', valid)).status, 200, 'a valid signature always passes');
    assert.equal((await send('203.0.113.8')).status, 401);
    service.clock.advance(45_000);
    assert.equal((await send('203.0.113.7')).status, 401);
  });

  test('a burst of valid webhooks is not limited', async (t) => {
    const service = await startService(t, { env: { RATE_LIMIT_PER_MINUTE: '1' } });
    for (let order = 1; order <= 5; order += 1) assert.equal((await service.polar(polarPaid({ id: `order-${order}` }))).status, 200);
  });

  test('X-Forwarded-For is ignored unless the proxy is trusted', async (t) => {
    const service = await startService(t, { env: { RATE_LIMIT_PER_MINUTE: '1' } });
    const statuses = [];
    for (const address of ['203.0.113.1', '203.0.113.2']) {
      const signed = signPolar(polarPaid(), { clock: service.clock });
      statuses.push((await service.post('polar', { body: `${signed.body} `, headers: { ...signed.headers, 'x-forwarded-for': address } })).status);
    }
    assert.deepEqual(statuses, [401, 429]);
  });

  test('a database error is 500 without detail, and the health check turns 503', async (t) => {
    const service = await startService(t);
    const health = await fetch(`${service.url}/healthz`);
    assert.deepEqual([health.status, await health.json()], [200, { ok: true }]);

    service.ledger.close();
    const response = await service.polar(polarPaid());
    assert.equal(response.status, 500);
    assert.deepEqual(Object.keys((await response.json()) as object), ['error', 'requestId']);
    assert.equal((await fetch(`${service.url}/healthz`)).status, 503);
    service.ledger.close = () => {};
  });
});
