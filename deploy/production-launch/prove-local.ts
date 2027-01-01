/**
 * Proves the paid path on this machine without any account or network access:
 * signed webhook -> fulfillment service -> email -> license key -> real server.
 *
 *   node deploy/production-launch/prove-local.ts
 *
 * The server only accepts keys that match its embedded public key. So this copies the repository to a
 * temporary directory and swaps in a throwaway key there, which is also step 2 of docs/launch-phase1.md.
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createSocket, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { paddleTransactionCompleted, polarOrderPaid, signPaddleWebhook, signPolarWebhook, type SignedWebhook } from './webhooks.ts';

const repo = resolve(import.meta.dirname, '../..');
const work = mkdtempSync(join(tmpdir(), 'pv-prove-'));
const copy = join(work, 'repo');
const outbox = join(work, 'outbox');
const children: ChildProcess[] = [];

const POLAR_SECRET = 'polar-local-proof-secret';
const PADDLE_SECRET = 'pdl_ntfset_local_proof_secret';
const POLAR_PRODUCT = '11111111-2222-4333-8444-555555555555';
const PADDLE_PRICE = 'pri_01localproof';
const plan = { tier: 'team', features: ['compliance_export', 'drift_alerts'], durationDays: 31, graceDays: 14 };

function expect(condition: boolean, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function run(args: string[], cwd: string) {
  const result = spawnSync(process.execPath, args, { cwd, encoding: 'utf8', timeout: 30_000 });
  return { ok: result.status === 0, stdout: result.stdout, stderr: result.stderr };
}

async function freePort(): Promise<number> {
  const socket = createSocket();
  await new Promise<void>((done) => socket.listen(0, '127.0.0.1', done));
  const { port } = socket.address() as AddressInfo;
  await new Promise((done) => socket.close(done));
  return port;
}

async function start(name: string, cwd: string, entry: string, env: Record<string, string>): Promise<string> {
  const port = await freePort();
  const child = spawn(process.execPath, [entry], {
    cwd,
    env: { PATH: process.env.PATH, HOST: '127.0.0.1', PORT: String(port), ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(child);
  let log = '';
  child.stdout.on('data', (chunk) => (log += chunk));
  child.stderr.on('data', (chunk) => (log += chunk));
  const base = `http://127.0.0.1:${port}`;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    expect(child.exitCode === null, `${name} exited with ${child.exitCode}:\n${log}`);
    const healthy = await fetch(`${base}/healthz`, { signal: AbortSignal.timeout(1000) }).then(
      (res) => res.ok,
      () => false,
    );
    if (healthy) return base;
    await sleep(100);
  }
  throw new Error(`${name} did not become healthy:\n${log}`);
}

function copyRepository() {
  const listed = spawnSync('git', ['ls-files', '-co', '--exclude-standard', '-z', 'src', 'ee', 'scripts', 'services', 'package.json'], {
    cwd: repo,
    encoding: 'utf8',
  });
  expect(listed.status === 0, `git ls-files failed: ${listed.stderr}`);
  for (const file of listed.stdout.split('\0').filter(Boolean)) {
    mkdirSync(dirname(join(copy, file)), { recursive: true });
    cpSync(join(repo, file), join(copy, file));
  }
  for (const modules of ['node_modules', 'services/license-fulfillment/node_modules']) {
    symlinkSync(join(repo, modules), join(copy, modules));
  }
}

function swapEmbeddedKey() {
  const privateKey = join(work, 'license-private.pem');
  const publicKey = join(work, 'license-public.pem');
  const keygen = run(['scripts/sign-license.ts', 'keygen', '--out-private', privateKey, '--out-public', publicKey], copy);
  expect(keygen.ok, `keygen failed: ${keygen.stderr}`);
  const file = join(copy, 'src/server/license.ts');
  const source = readFileSync(file, 'utf8');
  const swapped = source.replace(
    /-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/,
    readFileSync(publicKey, 'utf8').trim(),
  );
  expect(swapped !== source, 'The embedded public key was not found in src/server/license.ts.');
  writeFileSync(file, swapped);
  return privateKey;
}

async function deliver(base: string, provider: string, webhook: SignedWebhook) {
  const res = await fetch(`${base}/webhooks/${provider}`, { method: 'POST', ...webhook });
  expect(res.status === 200, `${provider} webhook returned ${res.status}: ${await res.text()}`);
}

async function readEmails(count: number): Promise<string[]> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const files = readdirSync(outbox, { withFileTypes: true }).filter((entry) => entry.isFile());
    if (files.length >= count) {
      // Give a wrong duplicate time to show up before counting.
      await sleep(1500);
      return readdirSync(outbox).map((file) => readFileSync(join(outbox, file), 'utf8'));
    }
    await sleep(100);
  }
  throw new Error(`Expected ${count} emails in ${outbox}.`);
}

async function proveServerAccepts(label: string, env: Record<string, string>) {
  const base = await start(`server (${label})`, copy, 'src/server/main.ts', {
    DATA_DIR: join(work, `server-${label}`),
    ...env,
  });
  const license = (await (await fetch(`${base}/api/license`)).json()) as Record<string, unknown>;
  expect(license.state === 'active', `license state is ${String(license.state)}: ${String(license.reason)}`);
  const json = await fetch(`${base}/api/ee/compliance-export`);
  expect(json.status === 200, `compliance export returned ${json.status}`);
  const bundle = (await json.json()) as { schemaVersion: string };
  const html = await fetch(`${base}/api/ee/compliance-export?format=html&framework=nis2`);
  expect(html.status === 200, `HTML export returned ${html.status}`);
  console.log(
    `PASS  ${label}: GET /api/license -> state=${String(license.state)} tier=${String(license.tier)} org=${String(license.org)} expires=${String(license.expiresAt)}`,
  );
  console.log(`PASS  ${label}: GET /api/ee/compliance-export -> 200 ${bundle.schemaVersion}, HTML ${(await html.text()).length} bytes`);
}

const paddleApi = createServer((req, res) => {
  const known = req.url === '/customers/ctm_local' && req.headers.authorization === 'Bearer paddle-local-key';
  res.writeHead(known ? 200 : 404, { 'content-type': 'application/json' });
  res.end(JSON.stringify(known ? { data: { email: 'paddle@customer.example', name: 'Paddle Customer AB' } } : {}));
});

try {
  copyRepository();
  const privateKey = swapEmbeddedKey();
  console.log('PASS  generated a throwaway Ed25519 keypair and embedded its public half in a copy of the repository');

  mkdirSync(outbox);
  await new Promise<void>((done) => paddleApi.listen(0, '127.0.0.1', done));
  const service = await start('fulfillment service', join(copy, 'services/license-fulfillment'), 'src/main.ts', {
    DATA_DIR: join(work, 'fulfillment'),
    PV_LICENSE_PRIVATE_KEY_FILE: privateKey,
    FULFILLMENT_PLAN_MAP_JSON: JSON.stringify({ polar: { [POLAR_PRODUCT]: plan }, paddle: { [PADDLE_PRICE]: plan } }),
    POLAR_WEBHOOK_SECRET: POLAR_SECRET,
    PADDLE_WEBHOOK_SECRET: PADDLE_SECRET,
    PADDLE_API_KEY: 'paddle-local-key',
    PADDLE_API_URL: `http://127.0.0.1:${(paddleApi.address() as AddressInfo).port}`,
    EMAIL_PROVIDER: 'file',
    EMAIL_FILE_DIR: outbox,
    EMAIL_FROM: 'Platform Visualizer <licenses@example.com>',
    SUPPORT_URL: 'mailto:support@example.com',
    DOCS_URL: 'https://example.com/docs/license/',
  });

  const polar = polarOrderPaid({ id: 'ord_local', productId: POLAR_PRODUCT, email: 'polar@customer.example', org: 'Polar Customer AB' });
  const paddle = paddleTransactionCompleted({ id: 'txn_local', priceId: PADDLE_PRICE, customerId: 'ctm_local', eventId: 'evt_local' });
  for (let delivery = 0; delivery < 2; delivery += 1) {
    await deliver(service, 'polar', signPolarWebhook(polar, POLAR_SECRET, 'evt-polar-local'));
    await deliver(service, 'paddle', signPaddleWebhook(paddle, PADDLE_SECRET));
  }
  const forged = await fetch(`${service}/webhooks/polar`, {
    method: 'POST',
    ...signPolarWebhook(polar, 'wrong-secret', 'evt-forged'),
  });
  expect(forged.status === 401, `a forged webhook returned ${forged.status}`);

  const emails = await readEmails(2);
  expect(emails.length === 2, `expected 2 emails after 4 deliveries, got ${emails.length}`);
  console.log('PASS  4 signed deliveries (2 duplicates) -> 2 emails, forged signature -> 401');

  for (const [label, address] of [
    ['polar', 'polar@customer.example'],
    ['paddle', 'paddle@customer.example'],
  ] as const) {
    const email = emails.find((text) => text.includes(address));
    expect(Boolean(email), `no email to ${address}`);
    const token = email!.match(/pvlic1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/)?.[0];
    expect(Boolean(token), `no license key in the email to ${address}`);
    if (label === 'polar') {
      await proveServerAccepts('polar-key', { PV_LICENSE_KEY: token! });
    } else {
      const file = join(work, 'license.key');
      writeFileSync(file, `${token}\n`);
      await proveServerAccepts('paddle-file', { PV_LICENSE_FILE: file });
    }
    const control = run(['scripts/sign-license.ts', 'verify', '--token', token!], repo);
    expect(!control.ok && control.stdout.includes('"invalid"'), 'the unmodified server must reject a key signed by another private key');
  }
  console.log('PASS  control: the unmodified repository rejects both keys');
} catch (error) {
  console.error(`FAIL  ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
} finally {
  for (const child of children) child.kill('SIGKILL');
  paddleApi.close();
  rmSync(work, { recursive: true, force: true });
}
