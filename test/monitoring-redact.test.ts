import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  isSensitiveKey,
  MAX_REDACT_INPUT_CHARS,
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

test('redactText redacts serialized JSON env pairs (normal, reversed, escaped, typed values) without altering non-sensitive pairs', () => {
  const normal = 'event payload {"name":"DB_PASSWORD","value":"topsecret-db-pw"} end';
  assert.equal(redactText(normal), 'event payload {"name":"DB_PASSWORD","value":"[REDACTED]"} end');

  const reversed = '{"value":"topsecret-db-pw","name":"DB_PASSWORD"}';
  assert.deepEqual(JSON.parse(redactText(reversed)), { value: '[REDACTED]', name: 'DB_PASSWORD' });

  const withExtra = '{"id":1,"value":"s3cr3t","source":"inline","name":"API_TOKEN","extra":true}';
  assert.deepEqual(JSON.parse(redactText(withExtra)), {
    id: 1,
    value: '[REDACTED]',
    source: 'inline',
    name: 'API_TOKEN',
    extra: true,
  });

  const typed = JSON.stringify([
    { name: 'USER_PIN', value: 9876 },
    { name: 'SECRET_ENABLED', value: true },
    { name: 'AUTH_TOKEN', value: null },
    { name: 'APP_ENV', value: 'production' },
  ]);
  assert.deepEqual(JSON.parse(redactText(typed)), [
    { name: 'USER_PIN', value: '[REDACTED]' },
    { name: 'SECRET_ENABLED', value: '[REDACTED]' },
    { name: 'AUTH_TOKEN', value: '[REDACTED]' },
    { name: 'APP_ENV', value: 'production' },
  ]);

  // Neighboring objects must never cross-match name from one object with value from another.
  const adjacent = '[{"name":"DB_PASSWORD"},{"name":"APP_ENV","value":"production"}]';
  assert.equal(redactText(adjacent), adjacent);

  // Backslash-escaped JSON env pairs in both key orders (including inside an outer JSON string).
  const escapedForward = '{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"topsecret\\"}';
  assert.equal(redactText(escapedForward), '{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"[REDACTED]\\"}');

  const escapedReversed = '{\\"value\\":\\"topsecret\\",\\"name\\":\\"DB_PASSWORD\\"}';
  assert.equal(redactText(escapedReversed), '{\\"value\\":\\"[REDACTED]\\",\\"name\\":\\"DB_PASSWORD\\"}');

  const escapedNumeric = '{\\"name\\":\\"USER_PIN\\",\\"value\\":4321}';
  assert.equal(redactText(escapedNumeric), '{\\"name\\":\\"USER_PIN\\",\\"value\\":\\"[REDACTED]\\"}');

  const escapedSafe = '{\\"name\\":\\"APP_ENV\\",\\"value\\":\\"production\\"}';
  assert.equal(redactText(escapedSafe), escapedSafe);

  const outerJsonWithEscaped = JSON.stringify({
    msg: 'env=[{"name":"DB_PASSWORD","value":"nested-secret"},{"name":"APP_ENV","value":"production"}]',
  });
  const redactedOuter = redactText(outerJsonWithEscaped);
  const parsedOuter = JSON.parse(redactedOuter) as { msg: string };
  assert.equal(
    parsedOuter.msg,
    'env=[{"name":"DB_PASSWORD","value":"[REDACTED]"},{"name":"APP_ENV","value":"production"}]',
  );

  // Idempotency across serialized env pairs
  for (const sample of [normal, reversed, withExtra, typed, escapedForward, escapedReversed, escapedNumeric, outerJsonWithEscaped]) {
    const once = redactText(sample);
    assert.equal(redactText(once), once, `expected idempotency for: ${sample}`);
  }
});

test('redactText redacts Fable P1 patterns (redis-cli, curl, *_PASS, GitLab/Stripe tokens, Azure AccountKey) idempotently', () => {
  // redis-cli -a / --pass
  assert.equal(redactText('redis-cli -h cache -a supersecret ping'), 'redis-cli -h cache -a [REDACTED] ping');
  assert.equal(redactText('redis-cli -asupersecret ping'), 'redis-cli -a[REDACTED] ping');
  assert.equal(redactText('redis-cli -a "my secret pw" ping'), 'redis-cli -a [REDACTED] ping');
  assert.equal(redactText("redis-cli -a 'my secret pw' ping"), 'redis-cli -a [REDACTED] ping');
  assert.equal(redactText('redis-cli --pass supersecret ping'), 'redis-cli --pass [REDACTED] ping');
  assert.equal(redactText('redis-cli --pass=supersecret ping'), 'redis-cli --pass=[REDACTED] ping');

  // curl -u / --user
  assert.equal(redactText('curl -sS -u user:pass https://api.example.com'), 'curl -sS -u [REDACTED] https://api.example.com');
  assert.equal(redactText('curl -uuser:pass https://api.example.com'), 'curl -u[REDACTED] https://api.example.com');
  assert.equal(redactText('curl -u "user:my secret" https://api.example.com'), 'curl -u [REDACTED] https://api.example.com');
  assert.equal(redactText('curl --user admin:secret https://api.example.com'), 'curl --user [REDACTED] https://api.example.com');
  assert.equal(redactText('curl --user=admin:secret https://api.example.com'), 'curl --user=[REDACTED] https://api.example.com');
  assert.equal(redactText("curl --user 'admin:my secret' https://api.example.com"), 'curl --user [REDACTED] https://api.example.com');

  // *_PASS keys (without false positives on words like bypass / passed)
  assert.equal(redactText('DB_PASS: "supersecret"'), 'DB_PASS: [REDACTED]');
  assert.equal(redactText("REDIS_PASS='abc'"), 'REDIS_PASS=[REDACTED]');
  assert.equal(redactText('DB_PASS=abc'), 'DB_PASS=[REDACTED]');
  assert.equal(redactText('bypass=true passed=3'), 'bypass=true passed=3');
  assert.equal(isSensitiveKey('DB_PASS'), true);
  assert.equal(isSensitiveKey('bypass'), false);
  assert.equal(isSensitiveKey('passed'), false);

  // GitLab & Stripe vendor tokens
  assert.equal(redactText('gitlab glpat-1234567890abcdef_xyz done'), 'gitlab [REDACTED_TOKEN] done');
  assert.equal(redactText('runner glrt-1234567890abcdef-123 done'), 'runner [REDACTED_TOKEN] done');
  assert.equal(redactText('deploy gldt-1234567890abcdef1234 done'), 'deploy [REDACTED_TOKEN] done');
  assert.equal(redactText('stripe sk_live_1234567890abcdef1234 done'), 'stripe [REDACTED_TOKEN] done');
  assert.equal(redactText('stripe sk_test_1234567890abcdef1234 done'), 'stripe [REDACTED_TOKEN] done');
  assert.equal(redactText('stripe rk_live_1234567890abcdef1234 done'), 'stripe [REDACTED_TOKEN] done');
  assert.equal(redactText('stripe rk_test_1234567890abcdef1234 done'), 'stripe [REDACTED_TOKEN] done');

  // Azure storage AccountKey with base64 == padding
  const azureConn =
    'DefaultEndpointsProtocol=https;AccountName=foo;AccountKey=AbCd1234==;EndpointSuffix=core.windows.net';
  const redactedAzure = redactText(azureConn);
  assert.equal(
    redactedAzure,
    'DefaultEndpointsProtocol=https;AccountName=foo;AccountKey=[REDACTED];EndpointSuffix=core.windows.net',
  );
  assert.ok(!redactedAzure.includes('=='));

  const quotedAzure = `AZURE_CONN="${azureConn}"`;
  assert.equal(
    redactText(quotedAzure),
    'AZURE_CONN="DefaultEndpointsProtocol=https;AccountName=foo;AccountKey=[REDACTED];EndpointSuffix=core.windows.net"',
  );

  // Idempotency across all new Fable P1 patterns
  const samples = [
    'redis-cli -h cache -a supersecret ping',
    'redis-cli -asupersecret ping',
    'redis-cli -a "my secret pw" ping',
    'redis-cli --pass=supersecret ping',
    'curl -u user:pass https://api.example.com',
    'curl -uuser:pass https://api.example.com',
    'curl --user admin:secret https://api.example.com',
    'curl --user=admin:secret https://api.example.com',
    'DB_PASS: "supersecret"',
    "REDIS_PASS='abc'",
    'DB_PASS=abc',
    'glpat-1234567890abcdef_xyz',
    'sk_live_1234567890abcdef1234',
    azureConn,
    quotedAzure,
  ];
  for (const sample of samples) {
    const once = redactText(sample);
    assert.equal(redactText(once), once, `expected idempotency for: ${sample}`);
  }
});

test('redactText is linear-time (no ReDoS) on 64KB+ pathological Fable P1-4 vectors and bounds oversized input', () => {
  const vectors: { name: string; input: string; verify: (out: string) => void }[] = [
    {
      name: 'password=x + 64KB spaces',
      input: 'password=x' + ' '.repeat(65_536),
      verify: (out) => {
        assert.ok(out.startsWith('password=[REDACTED] '));
        assert.ok(!out.includes('password=x'));
      },
    },
    {
      name: 'password=x + 65500 spaces (below cap)',
      input: 'password=x' + ' '.repeat(65_500),
      verify: (out) => {
        assert.equal(out, 'password=[REDACTED]' + ' '.repeat(65_500));
      },
    },
    {
      name: '8x (password=x + 16KB spaces)',
      input: ('password=x' + ' '.repeat(16_384) + '\n').repeat(8),
      verify: (out) => {
        assert.ok(out.startsWith('password=[REDACTED]'));
        assert.ok(!out.includes('password=x'));
      },
    },
    {
      name: 'a. repeated 32768 times',
      input: 'a.'.repeat(32_768),
      verify: (out) => {
        assert.equal(out.length, 65_536);
      },
    },
    {
      name: 'mysql -p + 64KB spaces',
      input: 'mysql -p ' + ' '.repeat(65_536),
      verify: (out) => {
        assert.ok(out.startsWith('mysql -p '));
      },
    },
    {
      name: 'redis-cli -a + 64KB spaces',
      input: 'redis-cli -a ' + ' '.repeat(65_536),
      verify: (out) => {
        assert.ok(out.startsWith('redis-cli -a '));
      },
    },
    {
      name: 'curl -u + 64KB spaces',
      input: 'curl -u ' + ' '.repeat(65_536),
      verify: (out) => {
        assert.ok(out.startsWith('curl -u '));
      },
    },
    {
      name: 'https://a + 64KB b',
      input: 'https://a' + 'b'.repeat(65_536),
      verify: (out) => {
        assert.ok(out.startsWith('https://a'));
      },
    },
  ];

  for (const vec of vectors) {
    const start = performance.now();
    const out = redactText(vec.input);
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 200, `expected ${vec.name} to finish in <200ms, took ${elapsedMs.toFixed(2)}ms`);
    vec.verify(out);
  }

  // Oversized 200KB input is bounded cleanly without running regexes over 200KB or leaking truncated secrets.
  const hugeSecret = 'X'.repeat(200_000);
  const startHuge = performance.now();
  const boundedOut = redactText(`{"name":"DB_PASSWORD","value":"${hugeSecret}"}`);
  const elapsedHuge = performance.now() - startHuge;
  assert.ok(elapsedHuge < 200, `expected 200KB bounded redactText to finish in <200ms, took ${elapsedHuge.toFixed(2)}ms`);
  assert.ok(!boundedOut.includes('XXXX'), 'truncated oversized secret must not survive');
  assert.ok(boundedOut.includes('[REDACTED]'));
  assert.ok(boundedOut.endsWith('...[TRUNCATED_FOR_REDACTION]'));
});

test('redactText redacts oversized (>8KB) and truncated serialized JSON env pairs (Astra P1-8)', () => {
  const secret12k = 'S'.repeat(12_000);

  // Oversized complete JSON env pair (forward and reversed key order)
  const forward = `{"name":"DB_PASSWORD","value":"${secret12k}"}`;
  const redactedForward = redactText(forward);
  assert.equal(redactedForward, '{"name":"DB_PASSWORD","value":"[REDACTED]"}');
  assert.ok(!redactedForward.includes('SSSS'));

  const reversed = `{"value":"${secret12k}","name":"DB_PASSWORD"}`;
  const redactedReversed = redactText(reversed);
  assert.equal(redactedReversed, '{"value":"[REDACTED]","name":"DB_PASSWORD"}');
  assert.ok(!redactedReversed.includes('SSSS'));

  // Truncated JSON env pair without closing quote or brace
  const truncatedUnclosed = '{"name":"DB_PASSWORD","value":"secret-without-closing-brace-xyz';
  const redactedTruncated = redactText(truncatedUnclosed);
  assert.equal(redactedTruncated, '{"name":"DB_PASSWORD","value":"[REDACTED]"');
  assert.ok(!redactedTruncated.includes('secret-without-closing-brace-xyz'));

  // Truncated JSON env pair with newline after unclosed secret preserves subsequent line
  const truncatedMultiline = '{"name":"DB_PASSWORD","value":"unclosed-secret-abc\nnext=ok';
  const redactedMultiline = redactText(truncatedMultiline);
  assert.equal(redactedMultiline, '{"name":"DB_PASSWORD","value":"[REDACTED]"\nnext=ok');
  assert.ok(!redactedMultiline.includes('unclosed-secret-abc'));

  // Truncated escaped JSON env pair without closing quote/brace
  const truncatedEscaped = '{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"escaped-unclosed-secret-999';
  const redactedEscaped = redactText(truncatedEscaped);
  assert.equal(redactedEscaped, '{\\"name\\":\\"DB_PASSWORD\\",\\"value\\":\\"[REDACTED]\\"');
  assert.ok(!redactedEscaped.includes('escaped-unclosed-secret-999'));

  // Non-sensitive oversized JSON env pair is preserved
  const nonSensitive = `{"name":"APP_ENV","value":"${'a'.repeat(12_000)}"}`;
  assert.equal(redactText(nonSensitive), nonSensitive);
});

test('Round 6 / Fable P2-1: Set-Cookie regex is bounded on repeated headers without quadratic backtracking', () => {
  assert.equal(
    redactText('Set-Cookie: sid=secret123; HttpOnly'),
    'Set-Cookie: sid=[REDACTED]; HttpOnly',
  );
  assert.equal(
    redactText('Set-Cookie: sid=[REDACTED]; HttpOnly'),
    'Set-Cookie: sid=[REDACTED]; HttpOnly',
  );

  // Warm up once, then verify 5,000 repeated Set-Cookie headers (~60KB) stay well under 50ms.
  redactText('Set-Cookie: warmup=1; HttpOnly');
  const repeated = 'Set-Cookie: '.repeat(5000);
  const start = performance.now();
  const out = redactText(repeated);
  const elapsedMs = performance.now() - start;
  assert.ok(elapsedMs < 50, `expected 5000x Set-Cookie to finish in <50ms, took ${elapsedMs.toFixed(2)}ms`);
  assert.ok(out.startsWith('Set-Cookie:'));
});

test('Carbon Round 21 P1-1: redacts nested backslash-escaped JSON secret fields across layers while preserving non-secrets and valid JSON', () => {
  // Vector 1: single-layer nested JSON.stringify
  const nested = JSON.stringify({
    msg:
      'oauth failed: ' +
      JSON.stringify({
        client_secret: 'cs-live-987654321',
        password: 'my "quoted" \\ password',
        apiKey: 'ak-secret-111222',
        refresh_token: 'rt-secret-333444',
        pin: 9876,
        secretFlag: true,
        authToken: null,
        status: 'keep-me',
        authMode: 'proxy',
        author: 'alice',
      }),
  });
  const redacted = redactText(nested);
  assert.ok(redacted.includes('\\"client_secret\\":\\"[REDACTED]\\"'));
  assert.ok(!redacted.includes('cs-live-987654321'));
  assert.ok(!redacted.includes('quoted'));
  assert.ok(!redacted.includes('ak-secret-111222'));
  assert.ok(!redacted.includes('rt-secret-333444'));
  assert.ok(!redacted.includes('9876'));

  const outerParsed = JSON.parse(redacted) as { msg: string };
  assert.ok(outerParsed.msg.startsWith('oauth failed: '));
  const innerParsed = JSON.parse(outerParsed.msg.slice('oauth failed: '.length)) as Record<string, unknown>;
  assert.deepEqual(innerParsed, {
    client_secret: '[REDACTED]',
    password: '[REDACTED]',
    apiKey: '[REDACTED]',
    refresh_token: '[REDACTED]',
    pin: '[REDACTED]',
    secretFlag: '[REDACTED]',
    authToken: '[REDACTED]',
    status: 'keep-me',
    authMode: 'proxy',
    author: 'alice',
  });
  assert.equal(redactText(redacted), redacted, 'nested escaped JSON redaction must be idempotent');

  // Double-nested JSON.stringify (layer 2) and pretty-printed escaped JSON
  const doubleNested = JSON.stringify({
    outer: JSON.stringify({
      inner: JSON.stringify({
        client_secret: 'deep-secret-xyz',
        pin: 4321,
        service: 'keep-deep',
      }),
    }),
  });
  const redactedDouble = redactText(doubleNested);
  assert.ok(!redactedDouble.includes('deep-secret-xyz'));
  assert.ok(!redactedDouble.includes('4321'));
  const d0 = JSON.parse(redactedDouble) as { outer: string };
  const d1 = JSON.parse(d0.outer) as { inner: string };
  const d2 = JSON.parse(d1.inner) as Record<string, unknown>;
  assert.deepEqual(d2, {
    client_secret: '[REDACTED]',
    pin: '[REDACTED]',
    service: 'keep-deep',
  });
  assert.equal(redactText(redactedDouble), redactedDouble);

  const prettyNested = JSON.stringify({
    msg: JSON.stringify({ client_secret: 'pretty-secret', pin: 2468, service: 'ok' }, null, 2),
  });
  const redactedPretty = redactText(prettyNested);
  const prettyInner = JSON.parse((JSON.parse(redactedPretty) as { msg: string }).msg) as Record<string, unknown>;
  assert.deepEqual(prettyInner, {
    client_secret: '[REDACTED]',
    pin: '[REDACTED]',
    service: 'ok',
  });
  assert.equal(redactText(redactedPretty), redactedPretty);

  // Truncated escaped JSON ending in trailing backslash inside valid outer JSON
  const truncatedInnerWrapped = JSON.stringify({
    msg: '{"client_secret":"top-secret-12345\\',
  });
  const redactedWrapped = redactText(truncatedInnerWrapped);
  assert.ok(!redactedWrapped.includes('top-secret-12345'));
  assert.equal((JSON.parse(redactedWrapped) as { msg: string }).msg, '{"client_secret":"[REDACTED]"');
  assert.equal(redactText(redactedWrapped), redactedWrapped);
});

test('Carbon Round 21 P1-2: redacts quoted secrets truncated right after a trailing backslash at cap and 4096-char boundary', () => {
  const truncSuffixLen = '...[TRUNCATED_FOR_REDACTION]'.length;
  const cutLen = MAX_REDACT_INPUT_CHARS - truncSuffixLen;

  // Truncation landing right after '\' at MAX_REDACT_INPUT_CHARS - suffix.length (unescaped JSON)
  const prefix = '{"client_secret":"top-secret-12345';
  const padLen = cutLen - prefix.length - 1;
  const overCapJson = `${prefix}${'a'.repeat(padLen)}\\${'x'.repeat(64)}"}`;
  assert.ok(overCapJson.length > MAX_REDACT_INPUT_CHARS);
  assert.equal(overCapJson.charAt(cutLen - 1), '\\');
  const redactedOverCap = redactText(overCapJson);
  assert.ok(!redactedOverCap.includes('top-secret-12345'));
  assert.equal(redactedOverCap, '{"client_secret":"[REDACTED]"...[TRUNCATED_FOR_REDACTION]');

  // Truncation landing right after '\' at MAX_REDACT_INPUT_CHARS - suffix.length (escaped JSON)
  const escPrefix = '{"msg":"{\\"client_secret\\":\\"top-secret-esc-99';
  const escPadLen = cutLen - escPrefix.length - 1;
  const overCapEscaped = `${escPrefix}${'b'.repeat(escPadLen)}\\${'y'.repeat(64)}\\"}"}`;
  assert.ok(overCapEscaped.length > MAX_REDACT_INPUT_CHARS);
  assert.equal(overCapEscaped.charAt(cutLen - 1), '\\');
  const redactedOverCapEscaped = redactText(overCapEscaped);
  assert.ok(!redactedOverCapEscaped.includes('top-secret-esc-99'));
  assert.equal(
    redactedOverCapEscaped,
    '{"msg":"{\\"client_secret\\":\\"[REDACTED]\\"...[TRUNCATED_FOR_REDACTION]',
  );

  // 4096-char field truncation landing right after '\'
  const fieldPrefix = '{"client_secret":"top-secret-12345';
  const truncated4096 = `${fieldPrefix}${'z'.repeat(4096 - fieldPrefix.length - 1)}\\`;
  assert.equal(truncated4096.length, 4096);
  const redacted4096 = redactText(truncated4096);
  assert.ok(!redacted4096.includes('top-secret-12345'));
  assert.equal(redacted4096, '{"client_secret":"[REDACTED]"');

  // Short truncated JSON ending directly in '\'
  const shortTruncated = '{"client_secret":"top-secret-12345\\';
  assert.equal(redactText(shortTruncated), '{"client_secret":"[REDACTED]"');
});

test('Carbon Round 21 P1-3: redacts multiline shell/env, CLI, space-env, and Azure quoted secrets with trailing backslash', () => {
  const envDouble = 'API_SECRET="super-secret-line1\\\nline2"';
  const redactedEnvDouble = redactText(envDouble);
  assert.ok(!redactedEnvDouble.includes('super-secret-line1'));
  assert.equal(redactedEnvDouble, 'API_SECRET=[REDACTED]\nline2"');

  const envSingle = "API_SECRET='super-secret-line1\\\nline2'";
  const redactedEnvSingle = redactText(envSingle);
  assert.ok(!redactedEnvSingle.includes('super-secret-line1'));
  assert.equal(redactedEnvSingle, "API_SECRET=[REDACTED]\nline2'");

  const cliSpaceDouble = 'CLI --token "secret-cli-val\\\nnext"';
  const redactedCliSpace = redactText(cliSpaceDouble);
  assert.ok(!redactedCliSpace.includes('secret-cli-val'));
  assert.equal(redactedCliSpace, 'CLI --token [REDACTED]\nnext"');

  const cliEqSingle = "CLI --token='secret-cli-single\\\nnext'";
  const redactedCliEq = redactText(cliEqSingle);
  assert.ok(!redactedCliEq.includes('secret-cli-single'));
  assert.equal(redactedCliEq, "CLI --token=[REDACTED]\nnext'");

  const spaceEnvDouble = 'API_SECRET "secret-space-val\\\nnext"';
  const redactedSpaceEnv = redactText(spaceEnvDouble);
  assert.ok(!redactedSpaceEnv.includes('secret-space-val'));
  assert.equal(redactedSpaceEnv, 'API_SECRET [REDACTED]\nnext"');

  const azureDouble = 'AccountKey="secret-azure-key\\';
  const redactedAzure = redactText(azureDouble);
  assert.ok(!redactedAzure.includes('secret-azure-key'));
  assert.equal(redactedAzure, 'AccountKey=[REDACTED]');

  const azureSingle = "SharedAccessKey='secret-sas-key\\\n";
  const redactedSas = redactText(azureSingle);
  assert.ok(!redactedSas.includes('secret-sas-key'));
  assert.equal(redactedSas, 'SharedAccessKey=[REDACTED]\n');
});

test('Carbon Round 21 P1-4: linear-time ReDoS check on 64KB adversarial escaped-quote and trailing-backslash inputs', () => {
  // Warm up JIT/regex caches
  redactText('{"msg":"{\\"client_secret\\":\\"warmup\\"}"} API_SECRET="w\\"');

  const adversarialVectors: { name: string; input: string }[] = [
    { name: '10000x escaped quotes', input: '\\"'.repeat(10_000) },
    { name: '30000x escaped quotes', input: '\\"'.repeat(30_000) },
    { name: '30000x backslashes', input: '\\'.repeat(30_000) },
    { name: 'SPACE_ENV quoted escaped quotes + failed lookahead', input: `API_SECRET "${'\\"'.repeat(10_000)}"=x` },
    { name: 'SPACE_ENV quoted backslashes + failed lookahead', input: `API_SECRET "${'\\'.repeat(30_000)}"=x` },
    { name: 'JSON_KV unclosed escaped quotes', input: `{"client_secret":"${'\\"'.repeat(10_000)}` },
    { name: 'JSON_KV unclosed backslashes', input: `{"client_secret":"${'\\'.repeat(30_000)}` },
    { name: 'Escaped JSON nested escaped quotes', input: `{"msg":"{\\"password\\":\\"${'\\\\\\"'.repeat(10_000)}` },
    { name: 'Repeated escaped sensitive keys + spaces', input: `${'\\"password\\"'.repeat(3_000)}${' '.repeat(20_000)}` },
  ];

  for (const vec of adversarialVectors) {
    // The fastest of three ignores pauses of a busy machine. A quadratic pattern needs 125ms or more every time.
    let elapsedMs = Infinity;
    for (let run = 0; run < 3; run++) {
      const start = performance.now();
      const out = redactText(vec.input);
      elapsedMs = Math.min(elapsedMs, performance.now() - start);
      assert.ok(typeof out === 'string');
    }
    assert.ok(elapsedMs < 100, `expected ${vec.name} to finish in <100ms, took ${elapsedMs.toFixed(2)}ms`);
  }
});
