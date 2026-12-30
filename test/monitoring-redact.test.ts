import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isSensitiveKey,
  redactRecord,
  redactText,
  sha256Hex,
  truncateUtf8,
} from '../src/server/monitoring/redact.ts';

test('redactText strips env, YAML, and underscore-prefixed secret assignments while preserving keys', () => {
  assert.equal(redactText('DB_PASSWORD=hunter2'), 'DB_PASSWORD=[REDACTED]');
  assert.equal(redactText('_DB_PASSWORD=hunter2'), '_DB_PASSWORD=[REDACTED]');
  assert.equal(redactText('POSTGRES_PASSWORD: hunter2'), 'POSTGRES_PASSWORD: [REDACTED]');
  assert.equal(redactText('SECRET_KEY=abc123'), 'SECRET_KEY=[REDACTED]');
  assert.equal(
    redactText('AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'),
    'AWS_SECRET_ACCESS_KEY=[REDACTED]',
  );
  assert.equal(redactText('export API_TOKEN="top-secret value"'), 'export API_TOKEN=[REDACTED]');
  assert.equal(redactText('spring.datasource.password=myPass!123'), 'spring.datasource.password=[REDACTED]');
  assert.equal(redactText('SESSION_KEY=sess_999'), 'SESSION_KEY=[REDACTED]');
  assert.equal(redactText('SIGNING_KEY: sign-abc'), 'SIGNING_KEY: [REDACTED]');
  assert.equal(redactText('DB_PWD=pw123 APP_AUTH=xyz789'), 'DB_PWD=[REDACTED] APP_AUTH=[REDACTED]');
});

test('redactText strips JSON secret fields while preserving valid JSON syntax', () => {
  const input = JSON.stringify({
    password: 'hunter2',
    apiKey: 'sk-123',
    token: 'tok-abc',
    secret: 'shh',
    authorization: 'Bearer some-secret',
    clientSecret: 'cs-999',
    namespace: 'prod',
    authMode: 'proxy',
    author: 'alice',
  });
  const redacted = redactText(input);
  const parsed = JSON.parse(redacted) as Record<string, string>;
  assert.equal(parsed.password, '[REDACTED]');
  assert.equal(parsed.apiKey, '[REDACTED]');
  assert.equal(parsed.token, '[REDACTED]');
  assert.equal(parsed.secret, '[REDACTED]');
  assert.equal(parsed.authorization, '[REDACTED]');
  assert.equal(parsed.clientSecret, '[REDACTED]');
  assert.equal(parsed.namespace, 'prod');
  assert.equal(parsed.authMode, 'proxy');
  assert.equal(parsed.author, 'alice');
});

test('redactText strips HTTP Authorization headers, bare JWTs, AWS keys, and vendor tokens', () => {
  assert.equal(redactText('Authorization: Basic dXNlcjpwYXNz'), 'Authorization: Basic [REDACTED]');
  assert.equal(redactText('authorization: bearer my-secret-token-12345'), 'authorization: bearer [REDACTED]');
  assert.equal(redactText('header Bearer eyJhbGciOiJIUzI1NiJ9.payload'), 'header Bearer [REDACTED]');

  const jwt =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  assert.equal(redactText(`token is ${jwt} done`), 'token is [REDACTED_JWT] done');

  assert.equal(redactText('key AKIAIOSFODNN7EXAMPLE leaked'), 'key [REDACTED_AWS_KEY] leaked');
  assert.equal(redactText('temp ASIA1234567890ABCDEF here'), 'temp [REDACTED_AWS_KEY] here');

  assert.equal(redactText('ghp_1234567890abcdefghij1234567890'), '[REDACTED_TOKEN]');
  assert.equal(redactText('github_pat_1234567890abcdefghij_12345'), '[REDACTED_TOKEN]');
  assert.equal(redactText('sk-proj-abcdefghijklmnopqrstuvwxyz1234'), '[REDACTED_TOKEN]');
  assert.equal(redactText('sk-ant-api03-abcdefghijklmnopqrstuvwxyz'), '[REDACTED_TOKEN]');
  assert.equal(redactText('xoxb-1234567890-abcdefghij'), '[REDACTED_TOKEN]');
});

test('redactText strips URL credentials including empty-username and @-in-password forms', () => {
  assert.equal(redactText('redis://:s3cret@cache'), 'redis://[REDACTED]@cache');
  assert.equal(redactText('postgres://admin:p@ss@db:5432/app'), 'postgres://[REDACTED]@db:5432/app');
  assert.equal(
    redactText('Connecting to amqp://user:pa:ss@mq.internal:5672/vhost?tag=a@b'),
    'Connecting to amqp://[REDACTED]@mq.internal:5672/vhost?tag=a@b',
  );
  assert.equal(redactText('https://example.com/healthz'), 'https://example.com/healthz');
});

test('redactText strips full and truncated PEM private key blocks', () => {
  const fullPem = [
    'log start',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M',
    '-----END RSA PRIVATE KEY-----',
    'log end',
  ].join('\n');
  assert.equal(redactText(fullPem), 'log start\n[REDACTED_PRIVATE_KEY]\nlog end');

  const truncatedPem = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=';
  assert.equal(redactText(truncatedPem), '[REDACTED_PRIVATE_KEY]');
});

test('redactRecord recursively sanitizes sensitive keys, nested values, and circular objects', () => {
  assert.equal(isSensitiveKey('clientSecret'), true);
  assert.equal(isSensitiveKey('_API_KEY'), true);
  assert.equal(isSensitiveKey('authMode'), false);
  assert.equal(isSensitiveKey('author'), false);

  const obj: Record<string, unknown> = {
    password: 'secret',
    nested: {
      cookie: 'sid=123',
      url: 'redis://:s3cret@cache',
      safe: 'ok',
    },
    items: ['DB_PASSWORD=hunter2', { token: 'abc' }],
    authMode: 'proxy',
  };
  obj.self = obj;

  const cleaned = redactRecord(obj) as Record<string, unknown>;
  assert.equal(cleaned.password, '[REDACTED]');
  assert.deepEqual(cleaned.nested, {
    cookie: '[REDACTED]',
    url: 'redis://[REDACTED]@cache',
    safe: 'ok',
  });
  assert.deepEqual(cleaned.items, ['DB_PASSWORD=[REDACTED]', { token: '[REDACTED]' }]);
  assert.equal(cleaned.authMode, 'proxy');
  assert.equal(cleaned.self, '[Circular]');
});

test('truncateUtf8 respects byte limits without splitting multi-byte UTF-8 characters', () => {
  assert.deepEqual(truncateUtf8('hello', 10), { text: 'hello', truncated: false });
  assert.deepEqual(truncateUtf8('hello', 0), { text: '', truncated: true });

  // Each emoji is 4 UTF-8 bytes; 6 bytes fits only 1 emoji cleanly.
  const emojis = '🚀🔥✅';
  const cut = truncateUtf8(emojis, 6);
  assert.equal(cut.truncated, true);
  assert.equal(cut.text, '🚀');
  assert.ok(!cut.text.includes('\uFFFD'));
  assert.ok(Buffer.byteLength(cut.text, 'utf8') <= 6);
});

test('sha256Hex returns deterministic SHA-256 hex digests', () => {
  assert.equal(
    sha256Hex('hello'),
    '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
  );
});

test('redactText redacts numeric, boolean, null, and unquoted JSON sensitive values while keeping valid JSON', () => {
  const input = JSON.stringify({
    password: 12345,
    pin: 9999,
    secret: true,
    token: null,
    apiKey: 998877,
    replicas: 3,
    enabled: true,
  });
  const redacted = redactText(input);
  const parsed = JSON.parse(redacted) as Record<string, unknown>;
  assert.equal(parsed.password, '[REDACTED]');
  assert.equal(parsed.pin, '[REDACTED]');
  assert.equal(parsed.secret, '[REDACTED]');
  assert.equal(parsed.token, '[REDACTED]');
  assert.equal(parsed.apiKey, '[REDACTED]');
  assert.equal(parsed.replicas, 3);
  assert.equal(parsed.enabled, true);

  assert.equal(redactText('{"password": hunter2}'), '{"password": "[REDACTED]"}');
});

test('redactText redacts multiword passwords, passphrases, and space-separated env assignments', () => {
  assert.equal(redactText('password=my secret pass'), 'password=[REDACTED]');
  assert.equal(redactText('password="my secret pass"'), 'password=[REDACTED]');
  assert.equal(redactText('password=my secret pass; host=db.internal'), 'password=[REDACTED]; host=db.internal');
  assert.equal(redactText('password=my secret pass, user=app'), 'password=[REDACTED], user=app');
  assert.equal(redactText('password=my secret pass\nnext=ok'), 'password=[REDACTED]\nnext=ok');
  assert.equal(redactText('passphrase: my secret phrase'), 'passphrase: [REDACTED]');
  assert.equal(redactText('passphrase=mysecret'), 'passphrase=[REDACTED]');
  assert.equal(redactText('PGPASSWORD hunter2'), 'PGPASSWORD [REDACTED]');
  assert.equal(redactText('The environment variable OPENAI_API_KEY is not set'), 'The environment variable OPENAI_API_KEY is not set');
});

test('redactText redacts Cookie, Set-Cookie, URL query secrets, CLI flags, Slack webhooks, and Sentry DSNs', () => {
  assert.equal(
    redactText('Cookie: session=abc; csrf=xyz; auth_token=123'),
    'Cookie: session=[REDACTED]; csrf=[REDACTED]; auth_token=[REDACTED]',
  );
  assert.equal(
    redactText('Set-Cookie: sid=secret123; Path=/; HttpOnly; Secure'),
    'Set-Cookie: sid=[REDACTED]; Path=/; HttpOnly; Secure',
  );
  assert.equal(
    redactText('GET https://api.example.com/v1?user=app&password=secret&token=xyz&api_key=123&sig=abc'),
    'GET https://api.example.com/v1?user=app&password=[REDACTED]&token=[REDACTED]&api_key=[REDACTED]&sig=[REDACTED]',
  );
  assert.equal(redactText('mysql -u root -pSuperSecret prod_db'), 'mysql -u root -p[REDACTED] prod_db');
  assert.equal(redactText('mysql -u root -p SuperSecret prod_db'), 'mysql -u root -p [REDACTED] prod_db');
  assert.equal(redactText('tool --password=SuperSecret --host=db'), 'tool --password=[REDACTED] --host=db');
  assert.equal(redactText('tool --password SuperSecret --host=db'), 'tool --password [REDACTED] --host=db');
  assert.equal(redactText('tool --token=abc --api-key=xyz'), 'tool --token=[REDACTED] --api-key=[REDACTED]');
  assert.equal(
    redactText(`POST https://hooks.slack.com/services/${['T00000000', 'B00000000', 'XXXXXXXXXXXXXXXXXXXXXXXX'].join('/')}`),
    'POST https://hooks.slack.com/services/[REDACTED]',
  );
  assert.equal(
    redactText('Sentry DSN https://deadbeef1234@o123.ingest.sentry.io/456'),
    'Sentry DSN https://[REDACTED]@o123.ingest.sentry.io/456',
  );

  // Redaction is idempotent across repeated invocations.
  const combined =
    'Cookie: session=abc; csrf=xyz\nDB_PASSWORD=hunter2\nhttps://deadbeef@o123.ingest.sentry.io/456?token=abc';
  const once = redactText(combined);
  assert.equal(redactText(once), once);
});

test('redactRecord replaces entire sensitive-key values and structured env { name, value } entries', () => {
  for (const key of [
    'passphrase',
    'pin',
    'userPin',
    'dsn',
    'sentryDsn',
    'webhook',
    'cookie',
    'set-cookie',
    'private',
    'cert',
    'tlsCert',
    'key_id',
    'secret_key',
    'access_key',
  ]) {
    assert.equal(isSensitiveKey(key), true, `expected ${key} to be sensitive`);
  }
  assert.equal(isSensitiveKey('alpine'), false);
  assert.equal(isSensitiveKey('certain'), false);

  const cleaned = redactRecord({
    credentials: { user: 'root', pass: 'hunter2' },
    cookies: ['a=1', 'b=2'],
    pin: 9999,
    secret: true,
    token: null,
    env: [
      { name: 'DB_PASSWORD', value: 1234 },
      { name: 'SENTRY_DSN', value: 'https://deadbeef@o123.ingest.sentry.io/1' },
      { name: 'APP_ENV', value: 'production' },
    ],
  }) as Record<string, unknown>;

  assert.equal(cleaned.credentials, '[REDACTED]');
  assert.equal(cleaned.cookies, '[REDACTED]');
  assert.equal(cleaned.pin, '[REDACTED]');
  assert.equal(cleaned.secret, '[REDACTED]');
  assert.equal(cleaned.token, '[REDACTED]');
  assert.deepEqual(cleaned.env, [
    { name: 'DB_PASSWORD', value: '[REDACTED]' },
    { name: 'SENTRY_DSN', value: '[REDACTED]' },
    { name: 'APP_ENV', value: 'production' },
  ]);
});
