// Checks the built site in a real browser, served with the headers of the Caddyfile.
//   node scripts/check.mjs             builds it twice, with and without settings, and checks both
//   node scripts/check.mjs --url URL   checks a running container. Give it the same VITE_* settings as the image.
import { execFile } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isDeepStrictEqual, promisify } from 'node:util';
import { indexLinks, simulateFailure, trace } from '../../src/shared/analysis.ts';
import { readConfig, REPOSITORY } from '../build/config.ts';
import { fileOf, PAGES } from '../build/pages.ts';
import { isDraft } from '../build/seller.ts';
import { onExit, REPO, run, SITE, startBrowser, temporaryDirectory, waitFor } from './lib.mjs';
import { serve } from './serve.mjs';

const execute = promisify(execFile);
const given =
  process.argv.indexOf('--url') > 0 ? process.argv[process.argv.indexOf('--url') + 1].replace(/\/$/, '') : undefined;
const WIDTHS = [1440, 390];
const SCHEMES = ['light', 'dark'];

const failures = [];
const passed = new Map();
function expect(group, condition, message) {
  if (condition) passed.set(group, (passed.get(group) ?? 0) + 1);
  else failures.push(`${group}: ${typeof message === 'function' ? message() : message}`);
}
const equal = (group, actual, expected, what) =>
  expect(
    group,
    isDeepStrictEqual(actual, expected),
    () => `${what}\n    got      ${JSON.stringify(actual)}\n    expected ${JSON.stringify(expected)}`,
  );

async function inParallel(tasks, limit = 6) {
  const queue = [...tasks];
  await Promise.all(
    Array.from({ length: limit }, async () => {
      while (queue.length > 0) await queue.shift()();
    }),
  );
}

const CONFIGURED = {
  VITE_SITE_URL: 'https://site.example',
  VITE_DEMO_URL: 'https://demo.site.example',
  VITE_CHECKOUT_TEAM_MONTHLY_URL: 'https://pay.example/monthly?plan=team&every=month',
  VITE_CHECKOUT_TEAM_ANNUAL_URL: 'https://pay.example/annual',
  VITE_ENTERPRISE_CONTACT_URL: 'mailto:sales@site.example',
  VITE_SUPPORT_URL: 'mailto:help@site.example',
};
const UNSET = Object.fromEntries(Object.keys(CONFIGURED).map((name) => [name, '']));

async function build(env) {
  const directory = temporaryDirectory('pv-site-build');
  await execute(
    'node',
    [
      join(SITE, 'node_modules/vite/bin/vite.js'),
      'build',
      '--outDir',
      directory,
      '--emptyOutDir',
      '--logLevel',
      'warn',
    ],
    { cwd: SITE, env: { ...process.env, ...env } },
  );
  return directory;
}

function settings() {
  const refused = (env, why) => {
    let message;
    try {
      readConfig(env);
    } catch (error) {
      message = error.message;
    }
    expect('settings', message, `${why} should have been refused`);
  };
  refused({ VITE_DEMO_URL: 'http://demo.example' }, 'http:');
  refused({ VITE_DEMO_URL: 'javascript:alert(1)' }, 'javascript:');
  refused({ VITE_DEMO_URL: 'demo.example' }, 'a name without a scheme');
  refused({ VITE_DEMO_URL: 'mailto:demo@example.com' }, 'mailto: for the demo');
  refused({ VITE_CHECKOUT_TEAM_ANNUAL_URL: 'http://pay.example' }, 'http: for checkout');
  refused({ VITE_CHECKOUT_TEAM_ANNUAL_URL: 'https://pay.example' }, 'checkout without private support');
  refused(
    {
      VITE_CHECKOUT_TEAM_ANNUAL_URL: 'https://pay.example',
      VITE_ENTERPRISE_CONTACT_URL: 'mailto:sales@example.com',
      VITE_SUPPORT_URL: `${REPOSITORY}/issues/new`,
    },
    'checkout with public support',
  );
  refused({ VITE_SUPPORT_URL: 'mailto:nobody' }, 'mailto: without an address');
  refused({ VITE_SITE_URL: 'https://site.example/path' }, 'a site address with a path');
  equal(
    'settings',
    readConfig({ ...UNSET, VITE_DEMO_URL: 'http://localhost:4680' }).demoUrl,
    'http://localhost:4680',
    'http: on localhost',
  );
  equal('settings', readConfig(UNSET), readConfig({}), 'empty counts as unset');
  equal('settings', readConfig({}).demoUrl, 'https://demo.platformvisualizer.dev', 'the default demo');
}

/** Runs in the page. Every visible piece of text against the colour behind it. */
const CONTRAST = `(() => {
  const canvas = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
  const rgba = (color) => { canvas.clearRect(0, 0, 1, 1); canvas.fillStyle = color; canvas.fillRect(0, 0, 1, 1); return [...canvas.getImageData(0, 0, 1, 1).data]; };
  const luminance = ([r, g, b]) => { const [x, y, z] = [r, g, b].map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * x + 0.7152 * y + 0.0722 * z; };
  const behind = (element) => { for (let e = element; e; e = e.parentElement) { const [r, g, b, a] = rgba(getComputedStyle(e).backgroundColor); if (a === 255) return [r, g, b]; if (a > 0) return undefined; } };
  const pairs = new Map();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const element = walker.currentNode.parentElement;
    if (!walker.currentNode.data.trim() || element.closest('.visually-hidden, .skip, noscript, script, style') || !element.checkVisibility({ opacityProperty: true })) continue;
    const [text, back] = [rgba(getComputedStyle(element).color), behind(element)];
    if (!back) { pairs.set('unknown background: ' + element.className, 0); continue; }
    const [a, b] = [luminance(text), luminance(back)].sort((x, y) => y - x);
    const key = text.slice(0, 3) + ' on ' + back;
    if (!pairs.has(key)) pairs.set(key, { ratio: (a + 0.05) / (b + 0.05), sample: walker.currentNode.data.trim().slice(0, 40) });
  }
  return [...pairs].map(([colours, { ratio, sample }]) => ({ colours, ratio, sample }));
})()`;

let lowest = { ratio: 99 };
async function lookAt(browser, url, config, page, width, scheme) {
  const where = `${page.path} ${width}px ${scheme}`;
  const tab = await browser.page();
  await tab.view({ width, height: 900, mobile: width < 700, scheme });
  const status = await tab.open(`${url}${page.path}`);
  expect('status', status === 200, `${where} answered ${status}`);
  // Brings the lazy pictures in.
  await tab.evaluate(
    `(async () => { for (let y = 0; y < document.documentElement.scrollHeight; y += 700) { scrollTo(0, y); await new Promise(requestAnimationFrame); } scrollTo(0, 0); })()`,
  );
  await tab.settle();
  await tab.evaluate(
    'Promise.all([...document.images].filter((i) => i.checkVisibility()).map((i) => i.decode().catch(() => undefined)))',
  );

  const seen = await tab.evaluate(`({
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    wide: [...document.querySelectorAll('main *')].filter((e) => e.checkVisibility() && !e.closest('pre, .table-box, svg, .visually-hidden') && (e.getBoundingClientRect().right > innerWidth + 1 || e.getBoundingClientRect().left < -1)).map((e) => e.className || e.tagName).slice(0, 5),
    images: [...document.images].filter((i) => i.checkVisibility() && (!i.naturalWidth || !i.getAttribute('width') || !i.hasAttribute('alt'))).map((i) => i.src),
    h1: document.querySelectorAll('h1').length,
    levels: [...document.querySelectorAll('h1, h2, h3, h4')].filter((h) => h.checkVisibility()).map((h) => Number(h.tagName[1])),
    small: [...document.querySelectorAll('button, .button, .node, .questions label, .top nav a')].filter((e) => e.checkVisibility() && e.getBoundingClientRect().height < 42).map((e) => e.textContent.trim()),
    dark: getComputedStyle(document.documentElement).colorScheme,
    cta: document.querySelector('header .button')?.getAttribute('href'),
    cookies: document.cookie,
  })`);
  equal('no errors', tab.problems, [], where);
  const origin = new URL(url).origin;
  equal(
    'own requests only',
    tab.requests.filter((r) => new URL(r.url).origin !== origin).map((r) => r.url),
    [],
    where,
  );
  equal(
    'no failed requests',
    tab.requests.filter((r) => r.status >= 400).map((r) => `${r.status} ${r.url}`),
    [],
    where,
  );
  expect(
    'no overflow',
    seen.overflow <= 0 && seen.wide.length === 0,
    `${where} is ${seen.overflow}px too wide: ${seen.wide}`,
  );
  equal('images', seen.images, [], `${where} has images that are broken, or lack a size or alt`);
  expect(
    'headings',
    seen.h1 === 1 && seen.levels.every((level, i) => i === 0 || level <= seen.levels[i - 1] + 1),
    `${where} has headings ${seen.levels}`,
  );
  equal('touch targets', seen.small, [], `${where} has controls lower than 42px`);
  equal('theme', seen.dark, scheme, where);
  equal('links to the demo', seen.cta, config.demoUrl, where);
  equal('no cookies', seen.cookies, '', where);
  // The evidence report has one look, so its light picture belongs to both themes.
  const hiddenTheme = scheme === 'light' ? 'dark' : 'light';
  equal(
    'one theme of pictures',
    tab.requests.filter((r) => r.url.includes(`-${hiddenTheme}-`) && !r.url.includes('/evidence-')).map((r) => r.url),
    [],
    where,
  );
  for (const pair of await tab.evaluate(CONTRAST)) {
    expect(
      'contrast',
      pair.ratio >= 4.5,
      `${where} "${pair.sample}" has ${pair.ratio?.toFixed(2)}:1 (${pair.colours})`,
    );
    if (pair.ratio < lowest.ratio) lowest = { ...pair, where };
  }
  await tab.close();
}

const slug = (heading) =>
  heading
    .trim()
    .toLowerCase()
    .replace(/[`*]/g, '')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');

async function links(url, config) {
  const html = new Map(
    await Promise.all(PAGES.map(async (page) => [page.path, await (await fetch(`${url}${page.path}`)).text()])),
  );
  const ids = new Map(
    [...html].map(([path, text]) => [path, new Set(Array.from(text.matchAll(/\sid="([^"]+)"/g), (m) => m[1]))]),
  );
  const allowed = new Set([
    'https://polar.sh/legal/checkout-buyer-terms',
    'https://polar.sh/legal/privacy',
    config.demoUrl,
    config.contactUrl,
    config.supportUrl,
    config.teamAnnualUrl,
    config.teamMonthlyUrl,
    'http://127.0.0.1:4680',
    `${REPOSITORY}/security/advisories/new`,
    REPOSITORY,
  ]);
  const resources = new Set();
  for (const [path, text] of html) {
    expect(
      'no inline code',
      !/\sstyle="|<style|<script(?![^>]*\ssrc=)|\son\w+="/.test(text),
      `${path} has an inline script or style`,
    );
    expect(
      'wording',
      !/—|seamless|effortless|unlock|supercharge|trusted by/i.test(text),
      `${path} holds a banned word or an em dash`,
    );
    expect(
      'no version',
      !/(?<![\d.])\d+\.\d+\.\d+(?!\.?\d)/.test(text.replace(/<[^>]+>/g, ' ')),
      `${path} names a version, which goes out of date`,
    );
    expect('placeholders', !/\{\{|undefined|%VITE_/.test(text), `${path} has something that was not filled in`);
    for (const [, tag, name, raw] of text.matchAll(
      /<(a|link|script|img|source)\b[^>]*?\s(href|src|srcset)="([^"]*)"/g,
    )) {
      const value = raw.replaceAll('&amp;', '&');
      if (tag !== 'a') {
        if (!value.startsWith(config.siteUrl)) resources.add(value);
        continue;
      }
      if (allowed.has(value)) expect('links', true);
      else if (value.startsWith(`${REPOSITORY}/blob/main/`)) {
        const [file, anchor] = value.slice(`${REPOSITORY}/blob/main/`.length).split('#');
        const there = existsSync(join(REPO, file));
        expect('links', there, `${path} links to ${file}, which is not in the repository`);
        if (there && anchor)
          expect(
            'links',
            readFileSync(join(REPO, file), 'utf8')
              .split('\n')
              .some((line) => line.startsWith('#') && slug(line.replace(/^#+/, '')) === anchor),
            `${path} links to ${file}#${anchor}, which has no such heading`,
          );
      } else if (/^[/#]/.test(value)) {
        const [target, anchor] = value.split('#');
        const page = target || path;
        expect('links', html.has(page), `${path} links to ${value}, which is not a page`);
        if (anchor)
          expect('links', ids.get(page)?.has(anchor), `${path} links to ${value}, but there is no such anchor`);
      } else expect('links', false, `${path} links to "${value}" (${name}), which nobody configured`);
    }
  }
  for (const resource of resources) {
    const response = await fetch(new URL(resource, url));
    expect('files', response.ok, `${resource} answered ${response.status}`);
    if (resource.startsWith('/assets/'))
      equal('cache', response.headers.get('cache-control'), 'public, max-age=31536000, immutable', resource);
  }

  for (const page of PAGES) {
    const text = html.get(page.path);
    const hidden = page.hidden || (page.path.startsWith('/legal/') && text.includes('[TODO:'));
    equal(
      'search engines',
      text.includes('<meta name="robots" content="noindex">'),
      Boolean(hidden),
      `noindex on ${page.path}`,
    );
    if (!hidden)
      expect(
        'search engines',
        text.includes(`<link rel="canonical" href="${config.siteUrl}${page.path}">`),
        `${page.path} has no canonical address`,
      );
    expect(
      'search engines',
      text.includes(`<meta property="og:image" content="${config.siteUrl}/og.png">`),
      `${page.path} has no social image`,
    );
  }
  equal(
    'search engines',
    new Set(PAGES.map((p) => p.description)).size,
    PAGES.length,
    'every page has its own description',
  );
  const draft = (page) => isDraft(readFileSync(join(SITE, fileOf(page)), 'utf8'));
  const sitemap = await (await fetch(`${url}/sitemap.xml`)).text();
  equal(
    'search engines',
    Array.from(sitemap.matchAll(/<loc>([^<]*)<\/loc>/g), (m) => m[1]),
    PAGES.filter((page) => !page.hidden && !(page.path.startsWith('/legal/') && draft(page))).map(
      ({ path }) => config.siteUrl + path,
    ),
    'the sitemap',
  );
  expect(
    'search engines',
    (await (await fetch(`${url}/robots.txt`)).text()).includes(`Sitemap: ${config.siteUrl}/sitemap.xml`),
    'robots.txt does not name the sitemap',
  );
  const png = Buffer.from(await (await fetch(`${url}/og.png`)).arrayBuffer());
  equal('search engines', [png.readUInt32BE(16), png.readUInt32BE(20)], [1200, 630], 'the size of the social image');

  for (const page of PAGES.filter(({ path }) => path.startsWith('/legal/')))
    equal(
      'legal',
      html.get(page.path).includes('Template, not legal advice, not in force'),
      draft(page),
      `${page.path} says that it is a template as long as something is missing`,
    );

  for (const path of ['/', '/pricing/']) {
    const text = html.get(path);
    const checkout = Object.fromEntries(
      Array.from(text.matchAll(/href="([^"]*)" data-checkout="(\w+)"/g), ([, href, every]) => [
        every,
        href.replaceAll('&amp;', '&'),
      ]),
    );
    equal(
      'checkout',
      [checkout.annual, checkout.monthly],
      [config.teamAnnualUrl, config.teamMonthlyUrl],
      `${path} leads to checkout`,
    );
    equal(
      'checkout',
      text.includes('data-checkout-soon'),
      !config.teamAnnualUrl || !config.teamMonthlyUrl,
      `${path} says that checkout opens soon`,
    );
    for (const price of ['$0', '$399', '$3,990', '$798', '$1,500'])
      expect('checkout', text.includes(price), `${path} does not say ${price}`);
  }
  equal('checkout', 12 * 399 - 3990, 2 * 399, 'paying yearly saves two months');

  const missing = await fetch(`${url}/nothing/here`);
  equal(
    'not found',
    [missing.status, (await missing.text()).includes('Nothing depends on this page')],
    [404, true],
    'a page that does not exist',
  );
  const health = await fetch(`${url}/healthz`);
  equal('headers', [health.status, await health.text()], [200, 'ok'], '/healthz');
  const first = await fetch(url);
  const gone = await fetch(`${url}/assets/gone.js`);
  for (const [what, response] of [
    ['the first page', first],
    ['a 404', missing],
    ['a missing asset', gone],
  ]) {
    for (const [name, part] of [
      ['content-security-policy', "frame-ancestors 'none'"],
      ['x-content-type-options', 'nosniff'],
      ['referrer-policy', 'strict-origin'],
      ['permissions-policy', /camera=\(\)/],
      ['cache-control', 'no-cache'],
      ['content-encoding', /gzip|zstd|br/],
    ]) {
      expect(
        'headers',
        (response.headers.get(name) ?? '').search(part) >= 0,
        `${what} has ${name}: ${response.headers.get(name)}`,
      );
    }
    expect('headers', !response.headers.has('server'), `${what} names its server`);
  }
  expect(
    'headers',
    !/unsafe|data:|\*/.test(first.headers.get('content-security-policy')),
    'the policy allows too much',
  );
}

async function proof(browser, url) {
  const { entities, links } = JSON.parse(readFileSync(join(SITE, 'src/proof/company.json'), 'utf8'));
  const index = indexLinks(links);
  const alreadyDown = new Set(entities.filter((e) => e.status === 'down').map((e) => e.id));
  equal(
    'the claim on the first page',
    simulateFailure(index, 'app-01', alreadyDown).get('dns-shop'),
    'down',
    'app-01 takes the shop down',
  );

  const tab = await browser.page();
  await tab.view({ width: 1440 });
  await tab.open(`${url}/`);
  const read = () =>
    tab.evaluate(`({
    tones: Object.fromEntries([...document.querySelectorAll('[data-node]')].map((n) => [n.dataset.node, n.dataset.tone])),
    words: [...document.querySelectorAll('[data-node]')].map((n) => n.querySelector('.node-state').textContent),
    groups: [...document.querySelectorAll('.group')].map((g) => [g.querySelector('h3').firstChild.data.trim(), g.querySelectorAll('li').length]),
    headline: document.querySelector('[data-headline]').textContent,
  })`);
  const pick = (question, id) =>
    tab.evaluate(
      `document.querySelector('[name=question][value=${question}]').click(); document.querySelector('[name=entity][value="${id}"]').click()`,
    );

  const before = await read();
  equal('the map', before.headline, 'If app-01 fails, 6 go down and 2 are at risk.', 'the first answer');
  for (const { id, name } of entities) {
    await pick('fails', id);
    const shown = await read();
    const impact = simulateFailure(index, id, alreadyDown);
    const want = Object.fromEntries(
      entities.map((e) => [
        e.id,
        e.id === id ? 'failed' : ({ down: 'down', at_risk: 'at-risk' }[impact.get(e.id)] ?? 'plain'),
      ]),
    );
    equal('the map', shown.tones, want, `if ${name} fails`);
    const count = (state) => [...impact.values()].filter((s) => s === state).length;
    equal(
      'the map',
      Object.fromEntries(shown.groups),
      Object.fromEntries(
        [
          ['Goes down', count('down')],
          ['At risk', count('at_risk')],
        ]
          .filter(([, n]) => n > 0)
          .concat(impact.size === 0 ? [['No known effect', 0]] : []),
      ),
      `the lists if ${name} fails`,
    );

    await pick('needs', id);
    const needed = await read();
    const [below, above] = [trace(index, id, 'dependencies'), trace(index, id, 'dependents')];
    equal(
      'the map',
      needed.tones,
      Object.fromEntries(
        entities.map((e) => [
          e.id,
          e.id === id ? 'selected' : below.has(e.id) ? 'needs' : above.has(e.id) ? 'needed-by' : 'plain',
        ]),
      ),
      `what ${name} needs`,
    );
  }
  await pick('access', 'orders-db');
  const access = await read();
  expect(
    'the map',
    access.headline.includes('can reach orders-db') && access.groups.length > 0,
    `access says ${access.headline}`,
  );

  // Real keys, from the keyboard.
  await pick('fails', 'app-01');
  await tab.evaluate(`document.querySelector('[name=entity]:checked').focus()`);
  await tab.key('ArrowDown');
  const moved = await tab.evaluate(
    `({ id: document.activeElement.value, ring: getComputedStyle(document.activeElement.parentElement).outlineStyle, headline: document.querySelector('[data-headline]').textContent })`,
  );
  expect(
    'keyboard',
    moved.id !== 'app-01' && moved.ring === 'solid' && !moved.headline.includes('app-01'),
    `after an arrow key: ${JSON.stringify(moved)}`,
  );
  await tab.key('Tab');
  const left = await tab.evaluate(`document.activeElement.name ?? document.activeElement.tagName`);
  expect('keyboard', left !== 'entity', 'Tab stays inside the map');
  const tree = await tab.send('Accessibility.getFullAXTree');
  const radios = tree.nodes.filter((n) => n.role?.value === 'radio').map((n) => n.name?.value);
  expect(
    'screen readers',
    radios.length === entities.length + 3 && radios.every(Boolean) && radios.some((name) => /Goes down$/.test(name)),
    `names: ${radios}`,
  );
  expect(
    'screen readers',
    await tab.evaluate(`document.querySelector('[data-headline]').getAttribute('aria-live') === 'polite'`),
    'the answer is not announced',
  );
  equal('no errors', tab.problems, [], 'while using the map');
  await tab.close();

  // On a small screen the question bar stays in view. It must not cover what the keyboard reaches.
  const small = await browser.page();
  await small.view({ width: 360, mobile: true });
  await small.open(`${url}/`);
  equal(
    'keyboard',
    await small.evaluate(`(async () => {
      document.documentElement.style.scrollBehavior = 'auto';
      const covered = [];
      for (const input of [...document.querySelectorAll('[name=entity]')].reverse()) {
        input.focus();
        await new Promise(requestAnimationFrame);
        if (input.getBoundingClientRect().top < document.querySelector('.proof-bar').getBoundingClientRect().bottom) covered.push(input.value);
      }
      return covered;
    })()`),
    [],
    'the question bar covers the focus at 360px',
  );
  await small.close();

  // The header is one row, or two on a phone.
  for (const [width, most] of [[360, 110], [701, 70], [768, 70]]) {
    const sized = await browser.page();
    await sized.view({ width, mobile: width < 700 });
    await sized.open(`${url}/`);
    const height = await sized.evaluate(`document.querySelector('.top').offsetHeight`);
    expect('header', height <= most, `${height}px tall at ${width}px`);
    await sized.close();
  }

  // The lines must meet the boxes, and no label may be cut off.
  for (const width of [1920, 1440, 1280, 1024, 390, 360]) {
    const sized = await browser.page();
    await sized.view({ width, mobile: width < 700 });
    await sized.open(`${url}/`);
    const shape = await sized.evaluate(`(() => {
      const cut = new Set();
      for (const question of document.querySelectorAll('[name=question]')) for (const node of [question, ...document.querySelectorAll('[name=entity]')]) {
        node.click();
        for (const e of document.querySelectorAll('.node-name, .node-kind, .node-state')) if (e.clientWidth && e.scrollWidth > e.clientWidth) cut.add(e.textContent);
      }
      const svg = document.querySelector('.links');
      const off = svg.checkVisibility() ? [...svg.querySelectorAll('path')].map((path) => {
        const [from, to] = [path.getPointAtLength(0), path.getPointAtLength(path.getTotalLength())].map((p) => p.matrixTransform(path.getScreenCTM()));
        const near = (point, side) => Math.min(...[...document.querySelectorAll('[data-node]')].map((n) => { const r = n.getBoundingClientRect(); return Math.hypot(r[side] - point.x, r.top + r.height / 2 - point.y); }));
        return Math.max(near(from, 'right'), near(to, 'left'));
      }) : [0];
      return { cut: [...cut], off: Math.max(...off), overflow: document.documentElement.scrollWidth - innerWidth };
    })()`);
    equal('labels fit', shape.cut, [], `at ${width}px`);
    expect(
      'lines meet boxes',
      shape.off < 1.5,
      `at ${width}px a line ends ${shape.off.toFixed(1)}px away from its box`,
    );
    expect('no overflow', shape.overflow <= 0, `the map at ${width}px`);
    await sized.close();
  }
}

async function theme(browser, url) {
  const tab = await browser.page();
  await tab.view({ width: 1440, scheme: 'light' });
  await tab.open(`${url}/`);
  const now = () =>
    tab.evaluate(
      `({ stored: localStorage.getItem('theme'), scheme: getComputedStyle(document.documentElement).colorScheme, paper: getComputedStyle(document.body).backgroundColor, label: document.querySelector('[data-theme-toggle]').textContent.trim() })`,
    );
  const press = () => tab.evaluate(`document.querySelector('[data-theme-toggle]').click()`);
  equal(
    'theme',
    await now(),
    { stored: null, scheme: 'light', paper: 'rgb(229, 237, 248)', label: 'Switch to dark theme' },
    'follows the system',
  );
  await press();
  const dark = { stored: 'dark', scheme: 'dark', paper: 'rgb(7, 11, 18)', label: 'Switch to light theme' };
  equal('theme', await now(), dark, 'after the switch');
  await tab.open(`${url}/pricing/`);
  equal('theme', await now(), dark, 'on the next page');
  await press();
  await tab.view({ width: 1440, scheme: 'dark' });
  await tab.open(`${url}/docs/`);
  equal('theme', (await now()).scheme, 'light', 'light is kept on a dark system');
  equal('no errors', tab.problems, [], 'while switching the theme');
  await tab.close();
}

async function withoutScripts(browser, url) {
  const tab = await browser.page({ scripts: false });
  await tab.view({ width: 1440 });
  for (const page of PAGES) {
    await tab.send('Page.navigate', { url: `${url}${page.path}` });
    // While the page is still arriving, its root can be replaced between the two calls.
    const outerHTML = await waitFor(async () => {
      const { root } = await tab.send('DOM.getDocument', { depth: 0 });
      const { outerHTML: html } = await tab.send('DOM.getOuterHTML', { nodeId: root.nodeId });
      return html.includes('</footer>') && html;
    }, `${page.path} without JavaScript`);
    expect(
      'without JavaScript',
      /<h1/.test(outerHTML) && /data-theme-toggle=""/.test(outerHTML) && / hidden=""/.test(outerHTML),
      `${page.path} does not show its text, or shows a switch that does nothing`,
    );
    if (page.path === '/')
      expect(
        'without JavaScript',
        outerHTML.includes('6 go down') &&
          outerHTML.includes('still has app-02') &&
          (outerHTML.match(/<fieldset[^>]* disabled=""/g) ?? []).length === 2,
        'the map lacks its first answer',
      );
  }
  await tab.close();
}

async function weight(browser, url) {
  const tab = await browser.page();
  await tab.view({ width: 1440 });
  await tab.open(`${url}/`);
  const sum = (test) => tab.requests.filter(test).reduce((total, r) => total + (r.bytes ?? 0), 0);
  const kb = (bytes) => `${(bytes / 1024).toFixed(1)} KB`;
  const result = `JavaScript ${kb(sum((r) => r.type === 'Script'))}, CSS ${kb(sum((r) => r.type === 'Stylesheet'))}, HTML ${kb(sum((r) => r.type === 'Document'))}, fonts ${kb(sum((r) => r.type === 'Font'))}, pictures ${kb(sum((r) => r.type === 'Image'))}, in ${tab.requests.length} requests`;
  await tab.close();
  return result;
}

await run(async () => {
  settings();
  const sites = given ? [{ url: given, config: readConfig(process.env) }] : [];
  // One after the other: Vite refuses to build a project twice at the same time.
  for (const env of given ? [] : [CONFIGURED, UNSET]) {
    const server = await serve(await build(env));
    onExit(server.close);
    sites.push({ url: server.url, config: readConfig(env) });
  }
  const [{ url, config }] = sites;
  const browser = await startBrowser();
  const current =
    !given && existsSync(join(REPO, 'node_modules'))
      ? execute('node', [join(SITE, 'scripts/snapshot.ts'), '--check']).then(
          () => expect('snapshot', true),
          (error) => expect('snapshot', false, error.stderr),
        )
      : undefined;

  await Promise.all([
    current,
    ...sites.map((site) => links(site.url, site.config)),
    inParallel([
      () => proof(browser, url),
      () => theme(browser, url),
      () => withoutScripts(browser, url),
      ...PAGES.flatMap((page) =>
        WIDTHS.flatMap((width) => SCHEMES.map((scheme) => () => lookAt(browser, url, config, page, width, scheme))),
      ),
    ]),
  ]);
  const size = await weight(browser, url);

  // Nothing secret, and nothing that only the screenshots needed.
  const shots = readdirSync(join(SITE, 'src/shots'));
  expect(
    'screenshots',
    shots.every((name) => name.endsWith('.webp')),
    `src/shots holds ${shots}`,
  );
  expect(
    'pages',
    PAGES.every((page) => existsSync(join(SITE, fileOf(page)))),
    'a page has no file',
  );

  for (const [group, count] of passed) console.log(`ok  ${group} (${count})`);
  console.log(`\nLowest contrast: ${lowest.ratio.toFixed(2)}:1, "${lowest.sample}" on ${lowest.where}`);
  console.log(`First page, as sent: ${size}`);
  if (failures.length > 0)
    throw new Error(`${failures.length} checks failed:\n- ${failures.slice(0, 40).join('\n- ')}`);
  console.log(`All ${[...passed.values()].reduce((a, b) => a + b, 0)} checks passed.`);
});
