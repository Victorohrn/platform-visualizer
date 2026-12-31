#!/usr/bin/env node
/**
 * Isolated verification harness for Platform Visualizer.
 * Zero external dependencies: uses Node 24 built-in fetch, WebSocket, and node:sqlite
 * plus a local Chromium binary speaking Chrome DevTools Protocol (CDP).
 */
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, '../../../..');

function stateDirOf(runId) {
  if (!/^[A-Za-z0-9._-]+$/.test(runId)) {
    throw new Error(`Invalid --run-id "${runId}". Use only [A-Za-z0-9._-].`);
  }
  return join(tmpdir(), `pv-verify-${runId}`);
}

function stateFileOf(runId) {
  return join(stateDirOf(runId), 'state.json');
}

function loadState(runId) {
  const file = stateFileOf(runId);
  if (!existsSync(file)) {
    throw new Error(`No verification instance found for --run-id ${runId} (${file} missing). Run launch first.`);
  }
  return JSON.parse(readFileSync(file, 'utf8'));
}

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 0) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { positional, flags };
}

function findFreePort() {
  return new Promise((res, rej) => {
    const srv = createServer();
    srv.unref();
    srv.on('error', rej);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => res(port));
    });
  });
}

function findChromiumBinary() {
  if (process.env.PV_VERIFY_CHROME && existsSync(process.env.PV_VERIFY_CHROME)) {
    return process.env.PV_VERIFY_CHROME;
  }
  const pwCache = join(homedir(), '.cache', 'ms-playwright');
  if (existsSync(pwCache)) {
    const entries = readdirSync(pwCache).sort().reverse();
    for (const dir of entries) {
      if (!dir.startsWith('chromium-')) continue;
      for (const rel of ['chrome-linux64/chrome', 'chrome-linux/chrome']) {
        const candidate = join(pwCache, dir, rel);
        if (existsSync(candidate)) return candidate;
      }
    }
    for (const dir of entries) {
      if (!dir.startsWith('chromium_headless_shell-')) continue;
      for (const rel of ['chrome-headless-shell-linux64/chrome-headless-shell', 'chrome-linux/headless_shell']) {
        const candidate = join(pwCache, dir, rel);
        if (existsSync(candidate)) return candidate;
      }
    }
  }
  for (const bin of ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable']) {
    try {
      const found = execFileSync('which', [bin], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      if (found) return found;
    } catch {
      // keep trying
    }
  }
  throw new Error(
    'No Chromium binary found. Install Playwright Chromium or set PV_VERIFY_CHROME=/path/to/chrome.',
  );
}

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function gitShortSha() {
  try {
    return execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return 'unknown';
  }
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try {
      const result = await fn();
      if (result) return result;
    } catch (err) {
      lastErr = err;
    }
    await sleep(150);
  }
  throw new Error(
    `Timed out waiting for ${label} after ${timeoutMs}ms${lastErr ? `: ${lastErr.message}` : ''}`,
  );
}

async function apiFetch(state, method, path, body) {
  const headers = {
    'X-Requested-With': 'platform-visualizer',
    ...(state.authHeaders ?? {}),
  };
  let payload;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const resp = await fetch(`${state.baseUrl}${path}`, { method, headers, body: payload });
  const text = await resp.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: resp.status, ok: resp.ok, text, json };
}

class CdpClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener('message', (event) => {
      const msg = JSON.parse(typeof event.data === 'string' ? event.data : Buffer.from(event.data).toString('utf8'));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve: res, reject: rej } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) rej(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
        else res(msg.result);
      }
    });
    ws.addEventListener('close', () => {
      for (const { reject: rej } of this.pending.values()) {
        rej(new Error('CDP WebSocket closed'));
      }
      this.pending.clear();
    });
  }

  static async connect(cdpHttpUrl) {
    const resp = await fetch(`${cdpHttpUrl}/json/list`);
    if (!resp.ok) throw new Error(`CDP /json/list failed: HTTP ${resp.status}`);
    const targets = await resp.json();
    let page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
    if (!page) {
      const created = await fetch(`${cdpHttpUrl}/json/new?about:blank`, { method: 'PUT' });
      page = await created.json();
    }
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      ws.addEventListener('open', res, { once: true });
      ws.addEventListener('error', (e) => rej(new Error(`CDP WS error: ${e.message ?? 'failed'}`)), { once: true });
    });
    const client = new CdpClient(ws);
    await client.send('Page.enable');
    await client.send('Runtime.enable');
    await client.send('DOM.enable');
    await client.send('Accessibility.enable');
    return client;
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((res, rej) => {
      this.pending.set(id, { resolve: res, reject: rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async eval(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        res.exceptionDetails.exception?.description || res.exceptionDetails.text || 'Page evaluation failed',
      );
    }
    return res.result?.value;
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

const FIND_ELEMENT_HELPER = `
function pvAccessibleName(el) {
  const ariaLabel = el.getAttribute('aria-label');
  if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();
  const labelledBy = el.getAttribute('aria-labelledby');
  if (labelledBy) {
    const text = labelledBy.split(/\\s+/).map((id) => document.getElementById(id)?.textContent?.trim() ?? '').filter(Boolean).join(' ');
    if (text) return text;
  }
  if (el.id) {
    const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
    if (lbl && lbl.textContent?.trim()) return lbl.textContent.trim();
  }
  const wrappingLabel = el.closest('label');
  if (wrappingLabel && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA')) {
    const text = wrappingLabel.textContent?.trim();
    if (text) return text;
  }
  const title = el.getAttribute('title');
  if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
    const ph = el.getAttribute('placeholder');
    if (ph && ph.trim()) return ph.trim();
  }
  const txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
  if (txt) return txt;
  return title ? title.trim() : '';
}
function pvImplicitRole(el) {
  const explicit = el.getAttribute('role');
  if (explicit) return explicit.trim().toLowerCase();
  const tag = el.tagName.toLowerCase();
  if (tag === 'a' && el.hasAttribute('href')) return 'link';
  if (tag === 'button') return 'button';
  if (tag === 'select') return 'combobox';
  if (tag === 'textarea') return 'textbox';
  if (tag === 'dialog') return 'dialog';
  if (tag === 'nav') return 'navigation';
  if (tag === 'main') return 'main';
  if (tag === 'aside') return 'complementary';
  if (tag === 'ul' || tag === 'ol') return 'list';
  if (tag === 'li') return 'listitem';
  if (tag === 'h1' || tag === 'h2' || tag === 'h3' || tag === 'h4' || tag === 'h5' || tag === 'h6') return 'heading';
  if (tag === 'input') {
    const type = (el.getAttribute('type') || 'text').toLowerCase();
    if (type === 'checkbox') return 'checkbox';
    if (type === 'radio') return 'radio';
    if (type === 'search') return 'searchbox';
    if (type === 'submit' || type === 'button' || type === 'reset') return 'button';
    return 'textbox';
  }
  return '';
}
function pvIsVisible(el) {
  const style = getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden') return false;
  if (el.closest('[hidden]')) return false;
  const dialog = el.closest('dialog');
  if (dialog && !dialog.open) return false;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}
function pvFind({ role, name, selector, exact }) {
  if (selector) {
    const el = document.querySelector(selector);
    if (!el || !pvIsVisible(el)) return null;
    return el;
  }
  const wantRole = role ? role.toLowerCase() : '';
  const wantName = name !== undefined ? name.trim().toLowerCase() : undefined;
  const all = [...document.querySelectorAll('*')].filter(pvIsVisible);
  // Prefer elements inside an open modal dialog if one exists
  const openDialog = document.querySelector('dialog[open]');
  const pools = openDialog ? [all.filter((el) => openDialog.contains(el)), all] : [all];
  for (const pool of pools) {
    const matches = pool.filter((el) => {
      if (wantRole && pvImplicitRole(el) !== wantRole) return false;
      if (wantName !== undefined) {
        const acc = pvAccessibleName(el).toLowerCase();
        if (exact ? acc !== wantName : acc !== wantName && !acc.includes(wantName)) return false;
      }
      return true;
    });
    if (matches.length > 0) {
      // Exact accessible name match wins over substring match
      const exactMatch = wantName !== undefined
        ? matches.find((el) => pvAccessibleName(el).toLowerCase() === wantName)
        : undefined;
      return exactMatch || matches[0];
    }
  }
  return null;
}
`;

function formatAxTree(nodes) {
  const byId = new Map(nodes.map((n) => [n.nodeId, n]));
  const root = nodes.find((n) => !n.parentId) || nodes[0];
  if (!root) return '';
  const lines = [];
  const skipRoles = new Set(['none', 'generic', 'InlineTextBox', 'LineBreak']);
  const walk = (nodeId, depth) => {
    const node = byId.get(nodeId);
    if (!node || node.ignored) {
      for (const childId of node?.childIds ?? []) walk(childId, depth);
      return;
    }
    const role = node.role?.value ?? '';
    const name = node.name?.value ?? '';
    const props = [];
    for (const p of node.properties ?? []) {
      const k = p.name;
      const v = p.value?.value;
      if (['checked', 'pressed', 'selected', 'expanded', 'disabled', 'current', 'level'].includes(k) && v !== false && v !== undefined && v !== '') {
        props.push(`${k}=${v}`);
      }
    }
    let nextDepth = depth;
    if (!skipRoles.has(role) && !(role === 'StaticText' && !name.trim())) {
      const indent = '  '.repeat(depth);
      const label = name.trim() ? ` ${JSON.stringify(name.trim().slice(0, 140))}` : '';
      const suffix = props.length > 0 ? ` [${props.join(' ')}]` : '';
      lines.push(`${indent}- ${role}${label}${suffix}`);
      nextDepth = depth + 1;
    }
    for (const childId of node.childIds ?? []) walk(childId, nextDepth);
  };
  walk(root.nodeId, 0);
  return lines.join('\n') + '\n';
}

async function cmdLaunch(flags) {
  const runId = String(flags['run-id'] || `run-${Date.now()}`);
  const stateDir = stateDirOf(runId);
  const stateFile = stateFileOf(runId);
  if (existsSync(stateFile)) {
    const existing = loadState(runId);
    if (pidAlive(existing.serverPid) || pidAlive(existing.chromePid)) {
      throw new Error(`Instance ${runId} is already running. Run cleanup --run-id ${runId} or use a new --run-id.`);
    }
  }

  // Ensure built web assets exist so node src/server/main.ts serves both API and UI
  const distIndex = join(REPO_ROOT, 'dist', 'index.html');
  if (!existsSync(distIndex) || flags.rebuild) {
    execFileSync('pnpm', ['build'], { cwd: REPO_ROOT, stdio: 'inherit' });
  }

  const dataDir = join(stateDir, 'data');
  const chromeProfile = join(stateDir, 'chrome-profile');
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  mkdirSync(chromeProfile, { recursive: true, mode: 0o700 });

  const port = flags.port ? Number(flags.port) : await findFreePort();
  const cdpPort = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const cdpUrl = `http://127.0.0.1:${cdpPort}`;

  const env = {
    ...process.env,
    NODE_ENV: 'production',
    HOST: '127.0.0.1',
    PORT: String(port),
    DATA_DIR: dataDir,
  };
  let authHeaders = {};
  if (flags.enterprise) {
    const encKey = randomBytes(32).toString('hex');
    const hmacKey = randomBytes(32).toString('hex');
    const proxySecret = randomBytes(32).toString('hex');
    Object.assign(env, {
      PV_ENTERPRISE_MODE: 'true',
      AUTH_MODE: 'proxy',
      PV_ENCRYPTION_KEY: encKey,
      AUDIT_HMAC_KEY: hmacKey,
      AUTH_PROXY_HEADER: 'X-Auth-Request-User',
      AUTH_PROXY_ROLE_HEADER: 'X-Auth-Request-Groups',
      AUTH_PROXY_SHARED_SECRET: proxySecret,
      AUTH_PROXY_ROLE_MAP: 'pv-admins=admin,pv-approvers=approver,pv-operators=operator,pv-auditors=auditor,pv-viewers=viewer',
    });
    authHeaders = {
      'X-Auth-Request-User': String(flags.actor || 'verify-admin'),
      'X-Auth-Request-Groups': String(flags.groups || 'pv-admins'),
      'X-Auth-Proxy-Secret': proxySecret,
    };
  }

  const serverLog = join(stateDir, 'server.log');
  const chromeLog = join(stateDir, 'chrome.log');
  const serverOut = readFileSync('/dev/null');
  void serverOut;

  const { openSync } = await import('node:fs');
  const srvFd = openSync(serverLog, 'a');
  const serverProc = spawn('node', ['src/server/main.ts'], {
    cwd: REPO_ROOT,
    env,
    detached: true,
    stdio: ['ignore', srvFd, srvFd],
  });
  serverProc.unref();

  const chromeBin = findChromiumBinary();
  const chrFd = openSync(chromeLog, 'a');
  const chromeProc = spawn(
    chromeBin,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--window-size=1440,900',
      `--remote-debugging-port=${cdpPort}`,
      '--remote-debugging-address=127.0.0.1',
      `--user-data-dir=${chromeProfile}`,
      'about:blank',
    ],
    {
      cwd: stateDir,
      detached: true,
      stdio: ['ignore', chrFd, chrFd],
    },
  );
  chromeProc.unref();

  const state = {
    runId,
    baseUrl,
    port,
    cdpUrl,
    cdpPort,
    dataDir,
    stateDir,
    serverPid: serverProc.pid,
    chromePid: chromeProc.pid,
    chromeBin,
    serverLog,
    chromeLog,
    enterprise: Boolean(flags.enterprise),
    authHeaders,
    gitSha: gitShortSha(),
    startedAt: new Date().toISOString(),
  };
  writeFileSync(stateFile, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  chmodSync(stateFile, 0o600);

  try {
    // 1. Wait until server responds to /healthz AND /api/connectors returns HTTP 200
    await waitFor(async () => {
      if (!pidAlive(state.serverPid)) {
        const logs = existsSync(serverLog) ? readFileSync(serverLog, 'utf8') : '';
        throw new Error(`Server exited prematurely:\n${logs}`);
      }
      const h = await fetch(`${baseUrl}/healthz`);
      if (!h.ok) return false;
      const c = await apiFetch(state, 'GET', '/api/connectors');
      return c.ok;
    }, 15_000, 'server readiness (/healthz + /api/connectors)');

    // 2. Wait until CDP responds
    await waitFor(async () => {
      if (!pidAlive(state.chromePid)) {
        const logs = existsSync(chromeLog) ? readFileSync(chromeLog, 'utf8') : '';
        throw new Error(`Chromium exited prematurely:\n${logs}`);
      }
      const r = await fetch(`${cdpUrl}/json/version`);
      return r.ok;
    }, 15_000, 'Chromium CDP readiness');

    // 3. Seed realistic company inventory if requested
    if (flags.seed) {
      const yamlPath = join(REPO_ROOT, 'examples', 'company.yaml');
      const content = readFileSync(yamlPath, 'utf8');
      const created = await apiFetch(state, 'POST', '/api/connectors', {
        type: 'inventory',
        name: 'Example company',
        enabled: true,
        intervalMinutes: 60,
        config: { content },
      });
      if (!created.ok) {
        throw new Error(`Failed to seed Example company connector: HTTP ${created.status} ${created.text}`);
      }
      state.seedConnectorId = created.json?.id;
      writeFileSync(stateFile, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });

      await waitFor(async () => {
        const [topo, acc] = await Promise.all([
          apiFetch(state, 'GET', '/api/topology'),
          apiFetch(state, 'GET', '/api/access'),
        ]);
        return (
          topo.ok &&
          acc.ok &&
          (topo.json?.entities?.length ?? 0) >= 25 &&
          (acc.json?.identities?.length ?? 0) >= 10
        );
      }, 15_000, 'seeded topology and access data');
    }

    // Configure enterprise headers in Chromium if enterprise mode is active
    if (state.enterprise && Object.keys(state.authHeaders).length > 0) {
      const cdp = await CdpClient.connect(cdpUrl);
      try {
        await cdp.send('Network.enable');
        await cdp.send('Network.setExtraHTTPHeaders', { headers: state.authHeaders });
      } finally {
        cdp.close();
      }
    }

    console.log(JSON.stringify({ ok: true, ...state, authHeaders: state.enterprise ? '[REDACTED]' : {} }, null, 2));
  } catch (err) {
    await cmdCleanup({ 'run-id': runId }).catch(() => {});
    throw err;
  }
}

async function cmdDoctor(flags) {
  const runId = String(flags['run-id'] || '');
  if (!runId) throw new Error('doctor requires --run-id <id>');
  const state = loadState(runId);
  const checks = {};

  checks.serverPidAlive = pidAlive(state.serverPid);
  checks.chromePidAlive = pidAlive(state.chromePid);
  checks.disposableDataDir = state.dataDir.startsWith(tmpdir()) && !state.dataDir.startsWith(REPO_ROOT);
  checks.dbFileExists = existsSync(join(state.dataDir, 'platform-visualizer.db'));
  checks.gitShaMatches = state.gitSha === gitShortSha();

  try {
    const h = await fetch(`${state.baseUrl}/healthz`);
    checks.healthzOk = h.ok && (await h.json()).ok === true;
  } catch {
    checks.healthzOk = false;
  }

  try {
    const [topo, acc, conns] = await Promise.all([
      apiFetch(state, 'GET', '/api/topology'),
      apiFetch(state, 'GET', '/api/access'),
      apiFetch(state, 'GET', '/api/connectors'),
    ]);
    checks.apiReady = topo.ok && acc.ok && conns.ok;
    checks.entityCount = topo.json?.entities?.length ?? 0;
    checks.connectorCount = Array.isArray(conns.json) ? conns.json.length : 0;
    checks.identityCount = acc.json?.identities?.length ?? 0;
  } catch {
    checks.apiReady = false;
  }

  try {
    const v = await fetch(`${state.cdpUrl}/json/version`);
    checks.cdpReady = v.ok;
  } catch {
    checks.cdpReady = false;
  }

  const healthy = Boolean(
    checks.serverPidAlive &&
      checks.chromePidAlive &&
      checks.disposableDataDir &&
      checks.dbFileExists &&
      checks.healthzOk &&
      checks.apiReady &&
      checks.cdpReady,
  );
  console.log(
    JSON.stringify(
      {
        healthy,
        runId: state.runId,
        baseUrl: state.baseUrl,
        dataDir: state.dataDir,
        gitSha: state.gitSha,
        enterprise: state.enterprise,
        seedConnectorId: state.seedConnectorId ?? null,
        checks,
      },
      null,
      2,
    ),
  );
  if (!healthy) process.exit(1);
}

async function cmdBrowser(positional, flags) {
  const runId = String(flags['run-id'] || '');
  if (!runId) throw new Error('browser requires --run-id <id>');
  const action = positional[0];
  if (!action) throw new Error('browser requires an action: goto, click, fill, select, press, wait, snapshot, screenshot, eval');
  const state = loadState(runId);
  const cdp = await CdpClient.connect(state.cdpUrl);
  try {
    if (state.enterprise && Object.keys(state.authHeaders).length > 0) {
      await cdp.send('Network.enable');
      await cdp.send('Network.setExtraHTTPHeaders', { headers: state.authHeaders });
    }
    const timeoutMs = Number(flags.timeout || 10_000);

    if (action === 'goto') {
      const target = positional[1] || String(flags.url || '#map');
      const fullUrl = target.startsWith('http://') || target.startsWith('https://')
        ? target
        : target.startsWith('#')
          ? `${state.baseUrl}/${target}`
          : `${state.baseUrl}${target.startsWith('/') ? '' : '/'}${target}`;
      const current = await cdp.eval('location.href');
      if (current && current.split('#')[0] === fullUrl.split('#')[0] && fullUrl.includes('#')) {
        await cdp.eval(`location.hash = ${JSON.stringify(fullUrl.slice(fullUrl.indexOf('#')))}`);
      } else {
        await cdp.send('Page.navigate', { url: fullUrl });
      }
      await waitFor(
        () => cdp.eval('document.readyState === "complete" && Boolean(document.querySelector(".app, main"))'),
        timeoutMs,
        `page load at ${fullUrl}`,
      );
      await sleep(300);
      const href = await cdp.eval('location.href');
      console.log(JSON.stringify({ ok: true, action: 'goto', href }));
      return;
    }

    if (action === 'wait') {
      const text = flags.text !== undefined ? String(flags.text) : undefined;
      const role = flags.role !== undefined ? String(flags.role) : undefined;
      const name = flags.name !== undefined ? String(flags.name) : undefined;
      const selector = flags.selector !== undefined ? String(flags.selector) : undefined;
      await waitFor(async () => {
        if (text !== undefined) {
          return cdp.eval(`(document.body?.innerText || '').includes(${JSON.stringify(text)})`);
        }
        return cdp.eval(`(() => { ${FIND_ELEMENT_HELPER} return Boolean(pvFind(${JSON.stringify({ role, name, selector, exact: Boolean(flags.exact) })})); })()`);
      }, timeoutMs, text ? `text "${text}"` : `${role || selector} ${name || ''}`);
      console.log(JSON.stringify({ ok: true, action: 'wait' }));
      return;
    }

    if (action === 'click') {
      const query = {
        role: flags.role ? String(flags.role) : undefined,
        name: flags.name !== undefined ? String(flags.name) : undefined,
        selector: flags.selector ? String(flags.selector) : undefined,
        exact: Boolean(flags.exact),
      };
      const point = await waitFor(
        () =>
          cdp.eval(`(() => {
            ${FIND_ELEMENT_HELPER}
            const el = pvFind(${JSON.stringify(query)});
            if (!el) return null;
            el.scrollIntoView({ block: 'center', inline: 'center' });
            const r = el.getBoundingClientRect();
            return { x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName.toLowerCase(), label: pvAccessibleName(el) };
          })()`),
        timeoutMs,
        `clickable ${JSON.stringify(query)}`,
      );
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: point.x, y: point.y });
      await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: point.x, y: point.y, button: 'left', clickCount: 1 });
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: point.x, y: point.y, button: 'left', clickCount: 1 });
      await sleep(250);
      console.log(JSON.stringify({ ok: true, action: 'click', target: point }));
      return;
    }

    if (action === 'fill') {
      const query = {
        role: flags.role ? String(flags.role) : undefined,
        name: flags.name !== undefined ? String(flags.name) : undefined,
        selector: flags.selector ? String(flags.selector) : undefined,
        exact: Boolean(flags.exact),
      };
      const value = flags['value-file']
        ? readFileSync(resolve(REPO_ROOT, String(flags['value-file'])), 'utf8')
        : String(flags.value ?? '');
      const done = await waitFor(
        () =>
          cdp.eval(`(() => {
            ${FIND_ELEMENT_HELPER}
            const el = pvFind(${JSON.stringify(query)});
            if (!el) return null;
            el.scrollIntoView({ block: 'center', inline: 'center' });
            el.focus();
            const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            if (setter) setter.call(el, ${JSON.stringify(value)});
            else el.value = ${JSON.stringify(value)};
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return { tag: el.tagName.toLowerCase(), label: pvAccessibleName(el), length: el.value.length };
          })()`),
        timeoutMs,
        `fillable ${JSON.stringify(query)}`,
      );
      await sleep(200);
      console.log(JSON.stringify({ ok: true, action: 'fill', target: done }));
      return;
    }

    if (action === 'select') {
      const query = {
        role: flags.role ? String(flags.role) : 'combobox',
        name: flags.name !== undefined ? String(flags.name) : undefined,
        selector: flags.selector ? String(flags.selector) : undefined,
        exact: Boolean(flags.exact),
      };
      const value = String(flags.value ?? '');
      const done = await waitFor(
        () =>
          cdp.eval(`(() => {
            ${FIND_ELEMENT_HELPER}
            const el = pvFind(${JSON.stringify(query)});
            if (!el || el.tagName !== 'SELECT') return null;
            const opt = [...el.options].find((o) => o.value === ${JSON.stringify(value)} || o.textContent.trim() === ${JSON.stringify(value)});
            if (!opt) throw new Error('Option not found: ' + ${JSON.stringify(value)});
            el.value = opt.value;
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return { value: el.value, label: opt.textContent.trim() };
          })()`),
        timeoutMs,
        `select ${JSON.stringify(query)}`,
      );
      await sleep(200);
      console.log(JSON.stringify({ ok: true, action: 'select', target: done }));
      return;
    }

    if (action === 'press') {
      const key = String(flags.key || positional[1] || '');
      if (!key) throw new Error('press requires --key <key>');
      const keyMap = {
        Enter: { code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' },
        Escape: { code: 'Escape', windowsVirtualKeyCode: 27 },
        Tab: { code: 'Tab', windowsVirtualKeyCode: 9 },
        ArrowDown: { code: 'ArrowDown', windowsVirtualKeyCode: 40 },
        ArrowUp: { code: 'ArrowUp', windowsVirtualKeyCode: 38 },
        ArrowLeft: { code: 'ArrowLeft', windowsVirtualKeyCode: 37 },
        ArrowRight: { code: 'ArrowRight', windowsVirtualKeyCode: 39 },
        '/': { code: 'Slash', windowsVirtualKeyCode: 191, text: '/' },
      };
      const meta = keyMap[key] || { text: key.length === 1 ? key : undefined };
      await cdp.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, ...meta });
      if (meta.text) {
        await cdp.send('Input.dispatchKeyEvent', { type: 'char', key, text: meta.text });
      }
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code: meta.code, windowsVirtualKeyCode: meta.windowsVirtualKeyCode });
      await sleep(200);
      console.log(JSON.stringify({ ok: true, action: 'press', key }));
      return;
    }

    if (action === 'snapshot') {
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      const formatted = formatAxTree(nodes);
      if (flags.path) {
        const outPath = resolve(String(flags.path));
        mkdirSync(dirname(outPath), { recursive: true });
        writeFileSync(outPath, formatted, 'utf8');
        console.log(JSON.stringify({ ok: true, action: 'snapshot', path: outPath, lines: formatted.split('\n').length }));
      } else {
        process.stdout.write(formatted);
      }
      return;
    }

    if (action === 'screenshot') {
      const outPath = resolve(String(flags.path || ''));
      if (!flags.path) throw new Error('screenshot requires --path <file.png>');
      mkdirSync(dirname(outPath), { recursive: true });
      const { data } = await cdp.send('Page.captureScreenshot', {
        format: 'png',
        captureBeyondViewport: Boolean(flags['full-page']),
      });
      const buf = Buffer.from(data, 'base64');
      writeFileSync(outPath, buf);
      console.log(JSON.stringify({ ok: true, action: 'screenshot', path: outPath, bytes: buf.length }));
      return;
    }

    if (action === 'eval') {
      const expr = String(flags.expr || positional[1] || '');
      if (!expr) throw new Error('eval requires --expr <js>');
      const value = await cdp.eval(expr);
      console.log(JSON.stringify({ ok: true, value }, null, 2));
      return;
    }

    throw new Error(`Unknown browser action: ${action}`);
  } finally {
    cdp.close();
  }
}

async function cmdApi(positional, flags) {
  const runId = String(flags['run-id'] || '');
  if (!runId) throw new Error('api requires --run-id <id>');
  const [method = 'GET', path] = positional;
  if (!path) throw new Error('api requires <METHOD> <path>');
  const state = loadState(runId);
  const body = flags['body-file']
    ? readFileSync(resolve(REPO_ROOT, String(flags['body-file'])), 'utf8')
    : flags.body !== undefined
      ? String(flags.body)
      : undefined;
  const res = await apiFetch(state, method.toUpperCase(), path, body);
  console.log(JSON.stringify({ status: res.status, ok: res.ok, body: res.json ?? res.text }, null, 2));
  if (!res.ok && !flags['allow-error']) process.exit(1);
}

async function cmdDb(positional, flags) {
  const runId = String(flags['run-id'] || '');
  if (!runId) throw new Error('db requires --run-id <id>');
  const sql = positional.join(' ').trim();
  if (!sql) throw new Error('db requires a read-only SQL query');
  const state = loadState(runId);
  const dbPath = join(state.dataDir, 'platform-visualizer.db');
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = db.prepare(sql).all();
    console.log(JSON.stringify({ dbPath, count: rows.length, rows }, null, 2));
  } finally {
    db.close();
  }
}

async function killPid(pid) {
  if (!pidAlive(pid)) return false;
  try {
    process.kill(pid, 'SIGTERM');
  } catch {
    return false;
  }
  const deadline = Date.now() + 4000;
  while (Date.now() < deadline && pidAlive(pid)) {
    await sleep(100);
  }
  if (pidAlive(pid)) {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // already gone
    }
  }
  return true;
}

async function cmdCleanup(flags) {
  const runId = String(flags['run-id'] || '');
  if (!runId) throw new Error('cleanup requires --run-id <id>');
  const stateDir = stateDirOf(runId);
  const stateFile = stateFileOf(runId);
  let serverKilled = false;
  let chromeKilled = false;
  if (existsSync(stateFile)) {
    const state = JSON.parse(readFileSync(stateFile, 'utf8'));
    chromeKilled = await killPid(state.chromePid);
    serverKilled = await killPid(state.serverPid);
  }
  if (existsSync(stateDir)) {
    rmSync(stateDir, { recursive: true, force: true });
  }
  console.log(JSON.stringify({ ok: true, runId, serverKilled, chromeKilled, removedStateDir: stateDir }));
}

async function main() {
  const [, , command, ...rest] = process.argv;
  const { positional, flags } = parseArgs(rest);
  switch (command) {
    case 'launch':
      await cmdLaunch(flags);
      break;
    case 'doctor':
      await cmdDoctor(flags);
      break;
    case 'browser':
      await cmdBrowser(positional, flags);
      break;
    case 'api':
      await cmdApi(positional, flags);
      break;
    case 'db':
      await cmdDb(positional, flags);
      break;
    case 'cleanup':
      await cmdCleanup(flags);
      break;
    default:
      console.error(
        'Usage: control-pv.mjs <launch|doctor|browser|api|db|cleanup> --run-id <id> [options]',
      );
      process.exit(2);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
