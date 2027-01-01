import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { loadConfig, type Env } from '../src/config.ts';
import { Ledger, ledgerFile } from '../src/ledger.ts';
import { PLANS, POLAR_SECRET, TEAM, baseEnv, privatePem, tempDirectory } from './harness.ts';

const base = baseEnv('/nonexistent');
const planMap = (plan: object) => JSON.stringify({ ...PLANS, polar: { 'prod-team': { ...TEAM, ...plan } } });
const pem = (type: 'rsa' | 'ed25519') => {
  const { privateKey } = type === 'rsa' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ed25519');
  return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
};

const refusals: [name: string, env: Env, message: RegExp][] = [
  ['a key that released images reject', { FULFILLMENT_ALLOW_UNTRUSTED_KEY: '' }, /^PV_LICENSE_PRIVATE_KEY does not match the public key/],
  ['a missing key', { PV_LICENSE_PRIVATE_KEY: ' ' }, /^PV_LICENSE_PRIVATE_KEY or PV_LICENSE_PRIVATE_KEY_FILE is required/],
  ['an unreadable key', { PV_LICENSE_PRIVATE_KEY: 'sekrit' }, /^PV_LICENSE_PRIVATE_KEY is not/],
  ['another key type', { PV_LICENSE_PRIVATE_KEY: pem('rsa') }, /^PV_LICENSE_PRIVATE_KEY must be an Ed25519/],
  ['a key given twice', { PV_LICENSE_PRIVATE_KEY_FILE: '/tmp/key' }, /^Set PV_LICENSE_PRIVATE_KEY or PV_LICENSE_PRIVATE_KEY_FILE, not both/],
  ['a missing secret file', { POLAR_WEBHOOK_SECRET: '', POLAR_WEBHOOK_SECRET_FILE: '/nonexistent/x' }, /^POLAR_WEBHOOK_SECRET_FILE cannot be read/],
  ['no provider', { POLAR_WEBHOOK_SECRET: '', PADDLE_WEBHOOK_SECRET: '' }, /^Configure at least one provider/],
  ['a guessable webhook secret', { POLAR_WEBHOOK_SECRET: 'sekrit' }, /^POLAR_WEBHOOK_SECRET must have at least 16/],
  ['Paddle without an API key', { PADDLE_API_KEY: '' }, /^PADDLE_API_KEY or PADDLE_API_KEY_FILE is required/],
  ['Paddle over http', { PADDLE_API_URL: 'http://127.evil.test' }, /^PADDLE_API_URL must use https/],
  ['plans that are not JSON', { FULFILLMENT_PLAN_MAP_JSON: '{sekrit' }, /^FULFILLMENT_PLAN_MAP_JSON is not valid JSON/],
  ['a provider without plans', { FULFILLMENT_PLAN_MAP_JSON: JSON.stringify({ paddle: PLANS.paddle }) }, /has no plan for polar/],
  ['a community plan', { FULFILLMENT_PLAN_MAP_JSON: planMap({ tier: 'community' }) }, /invalid at "polar\.prod-team\.tier"/],
  ['an unknown feature', { FULFILLMENT_PLAN_MAP_JSON: planMap({ features: ['sekrit'] }) }, /invalid at "polar\.prod-team\.features\.0"/],
  ['a grace period over the limit', { FULFILLMENT_PLAN_MAP_JSON: planMap({ graceDays: 91 }) }, /invalid at "polar\.prod-team\.graceDays"/],
  ['a misspelled plan field', { FULFILLMENT_PLAN_MAP_JSON: planMap({ days: 3 }) }, /invalid at "polar\.prod-team"/],
  ['no email provider', { EMAIL_PROVIDER: '' }, /^EMAIL_PROVIDER is required/],
  ['an unknown email provider', { EMAIL_PROVIDER: 'sekrit' }, /^EMAIL_PROVIDER must be resend, smtp, or file/],
  ['Resend without a key', { RESEND_API_KEY: '' }, /^RESEND_API_KEY or RESEND_API_KEY_FILE is required/],
  ['a sender that is not an address', { EMAIL_FROM: 'sekrit' }, /^EMAIL_FROM must be/],
  ['a sender with a line break', { EMAIL_FROM: 'A\nBcc: b@c.test <a@b.test>' }, /^EMAIL_FROM must be/],
  ['a support link that is not https or mailto', { SUPPORT_URL: 'javascript:sekrit' }, /^SUPPORT_URL must be a URL/],
  ['SMTP without a URL', { EMAIL_PROVIDER: 'smtp' }, /^SMTP_URL or SMTP_URL_FILE is required/],
  ['a port out of range', { PORT: '70000' }, /^PORT must be a whole number/],
  ['a flag that is not a boolean', { TRUST_PROXY: 'yes' }, /^TRUST_PROXY must be true or false/],
];

for (const [name, env, message] of refusals) {
  test(`refuses ${name}`, () => {
    assert.throws(
      () => loadConfig({ ...base, ...env }),
      (error: Error) => {
        assert.match(error.message, message);
        assert.doesNotMatch(error.message, /sekrit/);
        return true;
      },
    );
  });
}

test('reads secrets from files and keys with literal \\n', (t) => {
  const file = join(tempDirectory(t), 'secret');
  writeFileSync(file, `${POLAR_SECRET}\n`);
  const config = loadConfig({
    ...base,
    PV_LICENSE_PRIVATE_KEY: privatePem.replaceAll('\n', '\\n'),
    POLAR_WEBHOOK_SECRET: '',
    POLAR_WEBHOOK_SECRET_FILE: file,
  });
  assert.equal(config.polar?.webhookSecret, POLAR_SECRET);
  assert.equal(config.signingKeyTrusted, false);
});

test('smtp requires TLS except for loopback or when told otherwise', () => {
  const transport = (SMTP_URL: string, env: Env = {}) =>
    loadConfig({ ...base, EMAIL_PROVIDER: 'smtp', SMTP_URL, ...env }).email.transport;
  const remote = { provider: 'smtp', host: 'mail.test', port: 587, secure: false, requireTls: true };
  assert.deepEqual(transport('smtp://us%40er:p%2Fw@mail.test'), { ...remote, auth: { user: 'us@er', pass: 'p/w' } });
  assert.deepEqual(transport('smtps://mail.test'), { ...remote, port: 465, secure: true, requireTls: false, auth: undefined });
  for (const config of [transport('smtp://127.0.0.1:1025'), transport('smtp://mail.test', { SMTP_ALLOW_INSECURE: 'true' })]) {
    assert.ok('requireTls' in config && !config.requireTls);
  }
});

test('the ledger directory and every file in it are private', (t) => {
  const directory = join(tempDirectory(t), 'data');
  const ledger = new Ledger(directory);
  t.after(() => ledger.close());
  assert.equal(statSync(directory).mode & 0o777, 0o700);
  for (const suffix of ['', '-wal', '-shm']) {
    assert.equal(statSync(`${ledgerFile(directory)}${suffix}`).mode & 0o777, 0o600, suffix);
  }
});
