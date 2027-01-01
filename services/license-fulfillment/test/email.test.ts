import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { createLog } from '../src/log.ts';
import { RESEND_API_KEY, keyFrom, polarPaid, startService, startSmtpSink, startUpstream } from './harness.ts';

const SCRIPT = '<script>alert("x")</script> & Co';

const quotedPrintable = (text: string) =>
  Buffer.from(
    text.replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/g, (_match, hex: string) => String.fromCharCode(Number.parseInt(hex, 16))),
    'latin1',
  ).toString('utf8');

describe('email', () => {
  test('resend: sends the documented request', async (t) => {
    const service = await startService(t);
    await service.polar(polarPaid({ billing_name: SCRIPT }));
    await service.worker.idle();
    const license = service.ledger.licenseFor({ provider: 'polar', orderId: 'order-1' })!;
    const [{ headers, body } = assert.fail('no email')] = service.upstream.emails;
    assert.equal(headers.authorization, `Bearer ${RESEND_API_KEY}`);
    assert.equal(headers['idempotency-key'], license.payload.licenseId);
    assert.deepEqual(Object.keys(body).sort(), ['from', 'html', 'reply_to', 'subject', 'text', 'to']);
    assert.equal(body.from, 'Platform Visualizer <licenses@example.com>');
    assert.deepEqual(body.to, ['jane.buyer@acme.test']);
    assert.equal(body.reply_to, 'support@example.com');
    assert.equal(body.subject, 'Your Platform Visualizer Team license key');

    for (const part of ['2027-02-10', '14 days', 'PV_LICENSE_FILE', 'every renewal sends a new key', 'https://example.com/docs/license/', 'mailto:support@example.com', license.token]) {
      assert.ok(body.text.includes(part), part);
      assert.ok(body.html.includes(part), part);
    }
    assert.ok(body.text.includes(SCRIPT));
    assert.ok(!body.html.includes('<script>'));
    assert.ok(body.html.includes('&#60;script&#62;alert(&#34;x&#34;)&#60;/script&#62; &#38; Co'));
  });

  test('resend: does not follow a redirect with the API key', async (t) => {
    const other = await startUpstream(t);
    const service = await startService(t);
    service.upstream.emailRedirect = `${other.url}/emails`;
    await service.polar(polarPaid());
    await service.worker.idle();
    assert.match(service.ledger.order('polar', 'order-1')?.lastError ?? '', /redirect/);
    assert.equal(other.emails.length, 0);
  });

  test('smtp: delivers one message and keeps the Message-ID on a retry', async (t) => {
    const answers = ['550 5.1.1 <jane.buyer@acme.test> user unknown', '250 queued'];
    const sink = await startSmtpSink(t, () => answers.shift());
    const service = await startService(t, { env: { EMAIL_PROVIDER: 'smtp', SMTP_URL: sink.url } });
    await service.polar(polarPaid({ billing_name: 'Ünïcode GmbH' }));
    await service.worker.idle();
    const refused = service.ledger.order('polar', 'order-1');
    assert.match(refused?.lastError ?? '', /user unknown/);
    assert.ok(!refused?.lastError?.includes('jane.buyer'));
    service.clock.advance(3_600_000);
    await service.worker.idle();

    assert.equal(service.ledger.order('polar', 'order-1')?.status, 'delivered');
    const license = service.ledger.licenseFor({ provider: 'polar', orderId: 'order-1' })!;
    assert.equal(sink.messages.length, 2);
    for (const { recipients, data } of sink.messages) {
      assert.deepEqual(recipients, ['RCPT TO:<jane.buyer@acme.test>']);
      assert.match(data, new RegExp(`^Message-ID: <${license.payload.licenseId}@example\\.com>\r$`, 'm'));
      assert.match(data, /^Reply-To: support@example\.com\r$/m);
    }
    assert.equal(keyFrom(quotedPrintable(sink.messages[1]!.data).replaceAll('\r', '')), license.token);
  });

  test('smtp: refuses a remote server that offers no STARTTLS', async (t) => {
    const sink = await startSmtpSink(t);
    // 0.0.0.0 reaches the sink, but is not one of the loopback names that may skip TLS.
    const service = await startService(t, {
      env: { EMAIL_PROVIDER: 'smtp', SMTP_URL: sink.url.replace('127.0.0.1', '0.0.0.0') },
    });
    await service.polar(polarPaid());
    await service.worker.idle();
    assert.match(service.ledger.order('polar', 'order-1')?.lastError ?? '', /STARTTLS/);
    assert.equal(sink.messages.length, 0);
  });

  test('file: writes one private file per license', async (t) => {
    const service = await startService(t, { env: { EMAIL_PROVIDER: 'file', RESEND_API_KEY: '' } });
    await service.polar(polarPaid());
    await service.worker.idle();
    const license = service.ledger.licenseFor({ provider: 'polar', orderId: 'order-1' })!;
    const outbox = join(service.directory, 'outbox');
    assert.deepEqual(readdirSync(outbox), [`${license.payload.licenseId}.eml`]);
    const file = join(outbox, `${license.payload.licenseId}.eml`);
    const content = readFileSync(file, 'utf8');
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.match(content, /^To: jane\.buyer@acme\.test$/m);
    assert.equal(keyFrom(content), license.token);
  });
});

test('the log removes keys and addresses from every field', () => {
  const lines: string[] = [];
  createLog((line) => lines.push(line))('info', 'x', { note: '550 <jane@acme.test> refused pvlic1.abc-_def.ghi with Bearer abcdefghijkl' });
  assert.equal(
    (JSON.parse(lines[0]!) as { note: string }).note,
    '550 <[EMAIL]> refused [LICENSE_TOKEN] with Bearer [REDACTED]',
  );
});
