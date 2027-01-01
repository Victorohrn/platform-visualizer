// Shared by snapshot, capture and check: starting the product, and driving a headless Chromium over CDP.
// Needs nothing but Node 24 and a Chromium binary.
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

export const SITE = resolve(import.meta.dirname, '..');
export const REPO = resolve(SITE, '..');

export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

export async function waitFor(test, label, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    try {
      const value = await test();
      if (value) return value;
    } catch (error) {
      last = error;
    }
    await sleep(80);
  }
  throw new Error(`Timed out after ${timeoutMs} ms waiting for ${label}${last ? `: ${last.message}` : ''}`);
}

export function freePort() {
  return new Promise((done, fail) => {
    const server = createServer();
    server.on('error', fail);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });
}

const cleanups = [];
export const onExit = (cleanup) => cleanups.push(cleanup);
async function cleanUp() {
  while (cleanups.length > 0) await cleanups.pop()();
}
/** Runs a script, and stops everything it started, whether it works or not. */
export async function run(main) {
  for (const signal of ['SIGINT', 'SIGTERM'])
    process.once(signal, () => void cleanUp().finally(() => process.exit(130)));
  try {
    await main();
  } catch (error) {
    console.error(error);
    process.exitCode = 1;
  } finally {
    await cleanUp();
  }
  process.exit();
}

export function temporaryDirectory(name) {
  const path = mkdtempSync(join(tmpdir(), `${name}-`));
  onExit(() => rmSync(path, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  return path;
}

function start(command, args, options) {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], ...options });
  let log = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk) => (log = (log + chunk).slice(-8_000)));
  const ended = new Promise((done) => child.once('exit', done));
  onExit(async () => {
    child.kill('SIGTERM');
    await Promise.race([ended, sleep(3_000).then(() => child.kill('SIGKILL'))]);
  });
  return { child, log: () => log };
}

/** Boots the real server of the product from `root` and returns its address. */
export async function startProduct(root, env) {
  const port = await freePort();
  const inherited = Object.fromEntries(
    Object.entries(process.env).filter(([name]) => !/^(PV_|AUTH_|PLATFORM_|AI_|TLS_)/.test(name)),
  );
  const { child, log } = start('node', ['src/server/main.ts'], {
    cwd: root,
    env: { ...inherited, NODE_ENV: 'production', HOST: '127.0.0.1', PORT: String(port), ...env },
  });
  const url = `http://127.0.0.1:${port}`;
  await waitFor(async () => {
    if (child.exitCode !== null) throw new Error(`the server stopped: ${log()}`);
    return (await fetch(`${url}/healthz`)).ok;
  }, 'the product to start');
  return url;
}

function chromiumBinary() {
  if (process.env.CHROMIUM) return process.env.CHROMIUM;
  const cache = join(homedir(), '.cache', 'ms-playwright');
  const found = (existsSync(cache) ? readdirSync(cache) : [])
    .filter((name) => name.startsWith('chromium-'))
    .sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))
    .flatMap((name) => ['chrome-linux64/chrome', 'chrome-linux/chrome'].map((binary) => join(cache, name, binary)))
    .find(existsSync);
  if (found) return found;
  for (const name of ['chromium', 'google-chrome', 'google-chrome-stable']) {
    try {
      return execFileSync('which', [name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    } catch {
      // Try the next one.
    }
  }
  throw new Error('No Chromium found. Run "pnpm dlx playwright install chromium" or set CHROMIUM=/path/to/chrome.');
}

class Connection {
  #next = 1;
  #pending = new Map();
  #listeners = new Set();
  constructor(socket) {
    this.socket = socket;
    socket.addEventListener('message', ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) {
        const waiting = this.#pending.get(message.id);
        this.#pending.delete(message.id);
        if (message.error) waiting?.fail(new Error(`${waiting.method}: ${message.error.message}`));
        else waiting?.done(message.result);
      } else for (const listener of this.#listeners) listener(message);
    });
  }
  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((done, fail) => {
      socket.addEventListener('open', done, { once: true });
      socket.addEventListener('error', () => fail(new Error('Could not connect to Chromium')), { once: true });
    });
    return new Connection(socket);
  }
  on(listener) {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }
  send(method, params = {}, sessionId) {
    const id = this.#next++;
    return new Promise((done, fail) => {
      this.#pending.set(id, { done, fail, method });
      this.socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }
}

/** One tab. Collects everything that goes wrong in `problems` and every request in `requests`. */
class Page {
  problems = [];
  requests = [];
  #loading = new Set();
  constructor(connection, sessionId, contextId) {
    Object.assign(this, { connection, sessionId, contextId });
    this.stop = connection.on(({ method, params, sessionId: from }) => {
      if (from === sessionId) this.#heard(method, params);
    });
  }
  #heard(method, params) {
    switch (method) {
      case 'Network.requestWillBeSent':
        if (params.request.url.startsWith('data:')) return;
        this.requests.push({ id: params.requestId, url: params.request.url, type: params.type });
        // An event stream never ends.
        if (params.type !== 'EventSource') this.#loading.add(params.requestId);
        return;
      case 'Network.responseReceived': {
        const request = this.requests.findLast((r) => r.id === params.requestId);
        if (request) request.status = params.response.status;
        return;
      }
      case 'Network.loadingFinished': {
        this.#loading.delete(params.requestId);
        const request = this.requests.findLast((r) => r.id === params.requestId);
        if (request) request.bytes = params.encodedDataLength;
        return;
      }
      case 'Network.loadingFailed':
        this.#loading.delete(params.requestId);
        if (!params.canceled)
          this.problems.push(
            `request failed: ${this.requests.findLast((r) => r.id === params.requestId)?.url} ${params.errorText}`,
          );
        return;
      case 'Runtime.exceptionThrown':
        this.problems.push(
          `page error: ${params.exceptionDetails.exception?.description ?? params.exceptionDetails.text}`,
        );
        return;
      case 'Runtime.consoleAPICalled':
        if (['error', 'warning', 'assert'].includes(params.type))
          this.problems.push(`console.${params.type}: ${params.args.map((a) => a.value ?? a.description).join(' ')}`);
        return;
      case 'Log.entryAdded':
        if (['error', 'warning'].includes(params.entry.level))
          this.problems.push(`console ${params.entry.level}: ${params.entry.text} ${params.entry.url ?? ''}`);
    }
  }
  send(method, params) {
    return this.connection.send(method, params, this.sessionId);
  }
  async view({ width, height = 900, scale = 1, mobile = false, scheme = 'light', reducedMotion = true }) {
    await this.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: scale, mobile });
    await this.send('Emulation.setTouchEmulationEnabled', { enabled: mobile });
    await this.send('Emulation.setEmulatedMedia', {
      features: [
        { name: 'prefers-color-scheme', value: scheme },
        { name: 'prefers-reduced-motion', value: reducedMotion ? 'reduce' : 'no-preference' },
      ],
    });
  }
  async open(url) {
    const before = this.requests.length;
    const { errorText } = await this.send('Page.navigate', { url });
    if (errorText) throw new Error(`${url}: ${errorText}`);
    await waitFor(() => this.evaluate('document.readyState === "complete"'), `${url} to load`);
    await this.settle();
    return this.requests.slice(before).find((r) => r.type === 'Document')?.status;
  }
  async settle() {
    await waitFor(() => this.#loading.size === 0, 'the network to be quiet', 5_000).catch(() => undefined);
    await this.evaluate(
      'document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(true)))))',
    );
  }
  async evaluate(expression) {
    const { result, exceptionDetails } = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    });
    if (exceptionDetails) throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
    return result.value;
  }
  async key(key, code = key) {
    const virtual = { ArrowRight: 39, ArrowLeft: 37, ArrowUp: 38, ArrowDown: 40, Tab: 9, Enter: 13, ' ': 32 }[key];
    for (const type of ['keyDown', 'keyUp'])
      await this.send('Input.dispatchKeyEvent', { type, key, code, windowsVirtualKeyCode: virtual });
  }
  async screenshot({ full = false, clip } = {}) {
    const { data } = await this.send('Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: full,
      ...(clip ? { clip: { scale: 1, ...clip } } : {}),
    });
    return Buffer.from(data, 'base64');
  }
  async close() {
    this.stop();
    await this.connection.send('Target.disposeBrowserContext', { browserContextId: this.contextId });
  }
}

export async function startBrowser() {
  const profile = temporaryDirectory('pv-site-chromium');
  const port = await freePort();
  const { child, log } = start(chromiumBinary(), [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--hide-scrollbars',
    '--no-first-run',
    '--disable-background-networking',
    '--remote-debugging-address=127.0.0.1',
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`,
    'about:blank',
  ]);
  const { webSocketDebuggerUrl } = await waitFor(async () => {
    if (child.exitCode !== null) throw new Error(log());
    return (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
  }, 'Chromium to start');
  const connection = await Connection.open(webSocketDebuggerUrl);
  return {
    /** Every page gets its own context, so nothing is shared through storage or cache. */
    async page({ scripts = true } = {}) {
      const { browserContextId } = await connection.send('Target.createBrowserContext');
      const { targetId } = await connection.send('Target.createTarget', { url: 'about:blank', browserContextId });
      const { sessionId } = await connection.send('Target.attachToTarget', { targetId, flatten: true });
      const page = new Page(connection, sessionId, browserContextId);
      for (const domain of ['Page', 'Runtime', 'Network', 'Log']) await page.send(`${domain}.enable`);
      if (!scripts) await page.send('Emulation.setScriptExecutionDisabled', { value: true });
      return page;
    },
  };
}
