// Takes the screenshots in src/shots and the social image in public/og.png from the real, built product.
//
// The evidence pack and drift alerts need a license that the server accepts. So this runs a temporary copy of the
// repository that trusts a key pair made on the spot. The key, the token and the copy are deleted when it ends.
// Needs "pnpm build" in the repository root first. Pass names to take only some, such as: node scripts/capture.mjs access
import { execFile, execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { WINDOWS } from '../build/shots.ts';
import { REPO, run, SITE, sleep, startBrowser, startProduct, temporaryDirectory, waitFor } from './lib.mjs';

const SHOTS = join(SITE, 'src/shots');
const RAW = process.env.RAW_DIR;
const ORGANIZATION = 'Example company';

/** The picture for links to the site: the failure view of the product under the headline of the first page. */
async function socialImage(browser, failure) {
  const inline = (path, type) => `data:${type};base64,${readFileSync(path).toString('base64')}`;
  const font = inline(
    join(SITE, 'node_modules/@fontsource/barlow-semi-condensed/files/barlow-semi-condensed-latin-600-normal.woff2'),
    'font/woff2',
  );
  const page = await browser.page();
  await page.view({ width: 1200, height: 630 });
  const { frameTree } = await page.send('Page.getFrameTree');
  await page.send('Page.setDocumentContent', {
    frameId: frameTree.frame.id,
    html: `<!doctype html><style>
    @font-face { font-family: Headline; src: url(${font}); }
    body { margin: 0; width: 1200px; height: 630px; overflow: hidden; background: #070b12; color: #f0f5ff; font: 600 76px/1 Headline; letter-spacing: -0.02em; }
    header { display: flex; align-items: center; gap: 14px; padding: 36px 28px 16px; font-size: 30px; letter-spacing: 0; }
    h1 { margin: 0; padding: 0 28px; font: inherit; }
    img.shot { position: absolute; left: 0; top: 196px; width: 1200px; height: 434px; object-fit: none; object-position: 0 0; }
    </style><header><img src="${inline(join(REPO, 'assets/icon.svg'), 'image/svg+xml')}" width="44" height="44">Platform Visualizer</header>
    <h1>What goes down if this server fails?</h1><img class="shot" src="${inline(failure, 'image/png')}">`,
  });
  await page.settle();
  await page.evaluate('Promise.all([...document.images].map((i) => i.decode()))');
  const png = `${failure}.og.png`;
  writeFileSync(png, await page.screenshot());
  await page.close();
  mkdirSync(join(SITE, 'public'), { recursive: true });
  await magick(
    png,
    '-strip',
    '-colors',
    '256',
    '-define',
    'png:compression-level=9',
    `PNG8:${join(SITE, 'public/og.png')}`,
  );
}

const magick = (...args) => promisify(execFile)('magick', args);

function licensedCopy() {
  if (!existsSync(join(REPO, 'dist/index.html'))) throw new Error('Run "pnpm build" in the repository root first.');
  const copy = temporaryDirectory('pv-site-licensed');
  for (const name of ['package.json', 'src', 'ee', 'examples', 'scripts', 'dist'])
    cpSync(join(REPO, name), join(copy, name), { recursive: true });
  symlinkSync(join(REPO, 'node_modules'), join(copy, 'node_modules'));

  const [secret, open] = [join(copy, 'private.pem'), join(copy, 'public.pem')];
  const cli = (...args) =>
    execFileSync('node', ['scripts/sign-license.ts', ...args], {
      cwd: copy,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  cli('keygen', '--out-private', secret, '--out-public', open);
  const source = join(copy, 'src/server/license.ts');
  const before = readFileSync(source, 'utf8');
  const after = before.replace(
    /-----BEGIN PUBLIC KEY-----[^`]*-----END PUBLIC KEY-----/,
    readFileSync(open, 'utf8').trim(),
  );
  if (after === before) throw new Error('Could not find the embedded license key in src/server/license.ts.');
  writeFileSync(source, after);
  const token = cli(
    'sign',
    '--private-key',
    secret,
    '--org',
    ORGANIZATION,
    '--tier',
    'team',
    '--features',
    'compliance_export,drift_alerts',
    '--days',
    '365',
  );
  return { copy, token };
}

async function exampleCompany() {
  const { copy, token } = licensedCopy();
  const url = await startProduct(copy, {
    PV_LICENSE_KEY: token,
    DATA_DIR: join(copy, 'data'),
    AUDIT_HMAC_KEY: 'only-for-screenshots-'.repeat(3),
  });
  const api = async (method, path, body) => {
    const response = await fetch(`${url}${path}`, {
      method,
      headers: { 'X-Requested-With': 'platform-visualizer', 'Content-Type': 'application/json' },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`${method} ${path} answered ${response.status}: ${text.slice(0, 300)}`);
    return text;
  };
  await api('POST', '/api/connectors', {
    type: 'inventory',
    name: ORGANIZATION,
    enabled: true,
    intervalMinutes: 60,
    config: { content: readFileSync(join(REPO, 'examples/company.yaml'), 'utf8') },
  });
  const ids = await waitFor(async () => {
    const { entities } = JSON.parse(await api('GET', '/api/topology'));
    return entities.length > 25 && new Map(entities.map((e) => [e.name, e.id]));
  }, 'the first sync');

  // Made-up addresses. Nothing is sent: saving a channel does not test it, and the first sync only records the baseline.
  const channels = [
    {
      name: 'Platform on-call',
      type: 'slack',
      webhookUrl: 'https://hooks.slack.com/services/T000/B000/example',
      rules: ['new_internet_exposure', 'new_spof', 'entity_status_regression'],
      cooldownMinutes: 60,
    },
    {
      name: 'Security review',
      type: 'teams',
      webhookUrl: 'https://example.webhook.office.com/webhookb2/example',
      rules: ['new_internet_exposure', 'new_excessive_access'],
      cooldownMinutes: 240,
    },
    {
      name: 'SIEM',
      type: 'webhook',
      webhookUrl: 'https://siem.example.com/hooks/platform-visualizer',
      signingSecret: 'only-for-screenshots',
      rules: ['new_internet_exposure', 'new_spof', 'new_excessive_access', 'entity_status_regression'],
      cooldownMinutes: 1,
    },
  ];
  for (const channel of channels) await api('POST', '/api/ee/drift-alerts/channels', { enabled: true, ...channel });
  return { url, api, ids };
}

/** Clicks the element that reads exactly `text`, once the page shows it. */
const click = (page, text, selector = 'button, a') =>
  waitFor(
    () =>
      page.evaluate(`(() => {
  const found = [...document.querySelectorAll(${JSON.stringify(selector)})].find((e) => e.textContent.trim() === ${JSON.stringify(text)});
  found?.click();
  return Boolean(found);
})()`),
    `"${text}" to click`,
  );
const shown = (page, selector) =>
  waitFor(() => page.evaluate(`document.querySelector(${JSON.stringify(selector)}) !== null`), selector);
const showCard = (selector, above) => `(() => {
  const card = document.querySelector(${JSON.stringify(selector)});
  card.scrollIntoView({ block: 'start' });
  let pane = card.parentElement;
  while (pane && pane.scrollHeight <= pane.clientHeight) pane = pane.parentElement;
  (pane ?? document.scrollingElement).scrollTop -= ${above};
})()`;

/** Each leaves the page ready for the picture. */
const SCENES = {
  map: async (page, { url }) => {
    await page.open(`${url}/#map`);
    await shown(page, '.react-flow__node .card');
  },
  failure: async (page, { url, ids }) => {
    await page.open(`${url}/#map/${encodeURIComponent(ids.get('app-01'))}`);
    await click(page, 'If this fails');
    await page.settle();
    // Scrolling over the map zooms in on the part that is affected.
    await page.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: 20, y: 130, deltaX: 0, deltaY: -190 });
    await sleep(400);
  },
  access: async (page, { url }) => {
    await page.open(`${url}/#access/identity`);
    await shown(page, '.entries a, .entries strong');
  },
  evidence: async (page, { api }) => {
    const html = await api('GET', '/api/ee/compliance-export?format=html&framework=nis2');
    const { frameTree } = await page.send('Page.getFrameTree');
    await page.send('Page.setDocumentContent', { frameId: frameTree.frame.id, html });
    await page.settle();
    // The report repeats its whole policy in a <meta>, where browsers ignore frame-ancestors and say so.
    page.problems = page.problems.filter((p) => !p.includes("'frame-ancestors' is ignored"));
  },
  drift: async (page, { url }) => {
    await page.open(`${url}/#monitor/settings`);
    await shown(page, '.drift-channel-list li');
    await page.evaluate(showCard('.drift-alerts-card', 20));
  },
};

await run(async () => {
  mkdirSync(SHOTS, { recursive: true });
  if (RAW) mkdirSync(RAW, { recursive: true });
  const wanted = process.argv.slice(2);
  const company = await exampleCompany();
  const browser = await startBrowser();
  const work = temporaryDirectory('pv-site-shots');

  const take = async (name, scheme, size) => {
    const page = await browser.page();
    await page.view({ ...WINDOWS[name][size], scale: 2, scheme });
    await SCENES[name](page, company);
    await page.settle();
    const png = join(RAW ?? work, `${name}-${size}-${scheme}.png`);
    writeFileSync(png, await page.screenshot());
    if (page.problems.length > 0) throw new Error(`${name}: ${page.problems.join('\n')}`);
    await page.close();
    await magick(
      png,
      '-strip',
      '-quality',
      '82',
      '-define',
      'webp:method=6',
      join(SHOTS, `${name}-${size}-${scheme}.webp`),
    );
    if (name === 'failure' && size === 'wide' && scheme === 'dark') {
      const part = `${png}.part.png`;
      await magick(png, '-crop', '2000x724+36+434', '+repage', '-resize', '1200x', part);
      await socialImage(browser, part);
    }
  };
  const names = Object.keys(SCENES).filter((name) => wanted.length === 0 || wanted.includes(name));
  await Promise.all(
    ['light', 'dark'].map(async (scheme) => {
      for (const name of names.filter((n) => WINDOWS[n].schemes.includes(scheme))) {
        await Promise.all([take(name, scheme, 'wide'), take(name, scheme, 'narrow')]);
        console.log(`Took ${name}, ${scheme}.`);
      }
    }),
  );
});
