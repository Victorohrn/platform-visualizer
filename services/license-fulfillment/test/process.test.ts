import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { test, type TestContext } from 'node:test';
import { promisify } from 'node:util';
import { verifyLicenseToken } from '../../../src/server/license.ts';
import type { Env } from '../src/config.ts';
import { baseEnv, keyFrom, polarPaid, publicKey, signPolar, startSmtpSink, tempDirectory } from './harness.ts';

const serviceRoot = resolve(import.meta.dirname, '..');
const run = promisify(execFile);

interface LogLine {
  type: string;
  port?: number;
  error?: string;
}

function startProcess(t: TestContext, env: Env) {
  const child = spawn(process.execPath, ['src/main.ts'], { cwd: serviceRoot, env: { PATH: process.env.PATH, ...env }, stdio: ['ignore', 'pipe', 'inherit'] });
  t.after(() => child.kill('SIGKILL'));
  const lines: LogLine[] = [];
  const waiting = new Map<string, (line: LogLine) => void>();
  createInterface({ input: child.stdout }).on('line', (text) => {
    const line = JSON.parse(text) as LogLine;
    lines.push(line);
    waiting.get(line.type)?.(line);
  });
  const logged = (type: string) =>
    new Promise<LogLine>((done) => {
      const found = lines.find((line) => line.type === type);
      if (found) done(found);
      else waiting.set(type, done);
    });
  return { child, logged };
}

test('a process killed while it sends resends the same key after a restart', { timeout: 30_000 }, async (t) => {
  let answer: string | undefined;
  let received = () => {};
  const sink = await startSmtpSink(t, () => {
    received();
    return answer;
  });
  const directory = tempDirectory(t);
  const env = { ...baseEnv(directory), EMAIL_PROVIDER: 'smtp', SMTP_URL: sink.url, PORT: '0' };
  const cli = (...args: string[]) => run(process.execPath, ['src/cli.ts', ...args], { cwd: serviceRoot, env: { DATA_DIR: directory } });

  const first = startProcess(t, env);
  const { port } = await first.logged('started');
  const firstMessage = new Promise<void>((done) => {
    received = done;
  });
  const response = await fetch(`http://127.0.0.1:${port}/webhooks/polar`, { method: 'POST', ...signPolar(polarPaid()) });
  assert.equal(response.status, 200);
  await firstMessage;
  first.child.kill('SIGKILL');
  await once(first.child, 'exit');

  const listed = JSON.parse((await cli('list', '--status', 'issued')).stdout) as Record<string, string>;
  assert.equal(listed.email, 'j***@acme.test');
  const shown = JSON.parse((await cli('show', listed.licenseId!)).stdout) as Record<string, string>;
  assert.equal(shown.email, 'jane.buyer@acme.test');
  assert.equal(verifyLicenseToken(shown.token!, { publicKey }).state, 'active');

  answer = '250 queued';
  const second = startProcess(t, env);
  await second.logged('started');
  assert.match((await cli('retry', 'polar', 'order-1')).stdout, /is issued/);
  await second.logged('license_delivered');
  assert.equal(sink.messages.length, 2);
  const keys = sink.messages.map(({ data }) => data.replace(/=\r\n/g, '').replaceAll('=3D', '=').replaceAll('\r', '')).map(keyFrom);
  assert.deepEqual(keys, [shown.token, shown.token]);

  await assert.rejects(cli('retry', 'polar', 'order-x'), /no such order/);
  const stored = () => readdirSync(directory).map((file) => readFileSync(join(directory, file), 'latin1')).join('');
  assert.ok(stored().includes('jane.buyer@acme.test') && stored().includes(shown.token!));
  assert.match((await cli('delete', 'polar', 'order-1')).stdout, /is deleted/);
  assert.ok(!stored().includes('jane.buyer') && !stored().includes(shown.token!), 'the files still hold the deleted data');
  second.child.kill('SIGTERM');
  assert.deepEqual(await once(second.child, 'exit'), [0, null]);
  assert.equal((await cli('list')).stdout, '');
  await assert.rejects(cli('show', listed.licenseId!), /no license/);
  await assert.rejects(cli('delete', 'polar', 'order-1'), /no such order/);
  await assert.rejects(run(process.execPath, ['src/cli.ts', 'list'], { cwd: serviceRoot, env: { DATA_DIR: join(directory, 'x') } }), /There is no ledger/);
});

test('the process refuses a key that released images reject, and says so in the log', { timeout: 30_000 }, async (t) => {
  const service = startProcess(t, { ...baseEnv(tempDirectory(t)), FULFILLMENT_ALLOW_UNTRUSTED_KEY: '' });
  const [[code], { error }] = await Promise.all([once(service.child, 'exit'), service.logged('config_invalid')]);
  assert.equal(code, 1);
  assert.match(error ?? '', /^PV_LICENSE_PRIVATE_KEY does not match the public key embedded/);
});

test('the image uses the same pinned base as the product image', () => {
  const base = (file: string) => new Set(readFileSync(resolve(serviceRoot, file), 'utf8').match(/^FROM \S+/gm));
  assert.deepEqual(base('Dockerfile'), base('../../Dockerfile'));
});
