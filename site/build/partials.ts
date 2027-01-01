import { escape } from '../src/proof/html.ts';
import { renderProof } from '../src/proof/render.ts';
import { REPOSITORY, type SiteConfig } from './config.ts';
import { icon, KIND_ICONS, sprite } from './icons.ts';
import type { Page } from './pages.ts';
import { WINDOWS, type Scheme, type Shot } from './shots.ts';

const fonts = [
  'barlow/files/barlow-latin-400-normal',
  'barlow-semi-condensed/files/barlow-semi-condensed-latin-600-normal',
];

export function layout(page: Page, hidden: boolean, main: string, config: SiteConfig): string {
  const url = `${config.siteUrl}${page.path}`;
  const [title, description] = [escape(page.title), escape(page.description)];
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description}">
${hidden ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${escape(url)}">`}
<meta property="og:type" content="website">
<meta property="og:site_name" content="Platform Visualizer">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description}">
<meta property="og:url" content="${escape(url)}">
<meta property="og:image" content="${escape(config.siteUrl)}/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="The map of Platform Visualizer with a failed virtual machine in red, the six things that go down with it, and the two that are at risk.">
<meta name="twitter:card" content="summary_large_image">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#e5edf8" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#070b12" media="(prefers-color-scheme: dark)">
<!--from-repository-->
${fonts.map((font) => `<link rel="preload" as="font" type="font/woff2" href="/node_modules/@fontsource/${font}.woff2" crossorigin>`).join('\n')}
<link rel="stylesheet" href="/src/styles.css">
<script type="module" src="/src/theme.ts"></script>
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
${header(page, config)}
<main id="main">
${main}
</main>
${footer(config)}
</body>
</html>
`;
}

function header(page: Page, config: SiteConfig): string {
  const link = (path: string, name: string) =>
    `<a href="${path}"${page.path === path ? ' aria-current="page"' : page.path.startsWith(path) ? ' aria-current="true"' : ''}>${name}</a>`;
  return `<header class="top">
<div class="wrap top-row">
<a class="brand" href="/"><img src="/icon.svg" width="30" height="30" alt="">Platform Visualizer</a>
<nav aria-label="Main">${link('/pricing/', 'Pricing')}${link('/docs/', 'Docs')}${link('/security/', 'Security')}<a href="${REPOSITORY}">GitHub</a></nav>
<button class="theme" type="button" hidden data-theme-toggle><span class="only-light">${icon('moon', 20)}</span><span class="only-dark">${icon('sun', 20)}</span><span class="visually-hidden">Switch to the other theme</span></button>
<a class="button primary" href="${escape(config.demoUrl)}">Try the live demo</a>
</div>
</header>`;
}

function footer(config: SiteConfig): string {
  return `<footer class="bottom">
<div class="wrap bottom-row">
<div class="bottom-about">
<p class="brand"><img src="/icon.svg" width="30" height="30" alt="" loading="lazy">Platform Visualizer</p>
<p>The core is open source under MIT. The <code>ee/</code> directory has a commercial license.</p>
<p>This website sets no cookies and loads nothing from other domains.</p>
</div>
<nav aria-label="Product"><h2>Product</h2><ul>
<li><a href="${escape(config.demoUrl)}">Live demo</a></li>
<li><a href="/docs/">Quickstart</a></li>
<li><a href="/docs/license/">Install a license</a></li>
<li><a href="/pricing/">Pricing</a></li>
</ul></nav>
<nav aria-label="Project"><h2>Project</h2><ul>
<li><a href="${REPOSITORY}">Source code</a></li>
<li><a href="/security/">Security and privacy</a></li>
<li><a href="/security/#report">Report a vulnerability</a></li>
<li><a href="${escape(config.supportUrl)}">Support</a></li>
</ul></nav>
<nav aria-label="Legal"><h2>Legal</h2><ul>
<li><a href="/legal/terms/">Terms</a></li>
<li><a href="/legal/privacy/">Privacy</a></li>
<li><a href="/legal/commercial-license/">Commercial license</a></li>
</ul></nav>
</div>
</footer>`;
}

function shot(name: Shot, alt: string): string {
  const { wide, narrow, schemes } = WINDOWS[name];
  const picture = (scheme: Scheme) => `<picture${schemes.length > 1 ? ` class="only-${scheme}"` : ''}>
<source media="(max-width: 700px)" srcset="/src/shots/${name}-narrow-${scheme}.webp" width="${narrow.width * 2}" height="${narrow.height * 2}">
<img src="/src/shots/${name}-wide-${scheme}.webp" width="${wide.width * 2}" height="${wide.height * 2}" alt="${escape(alt)}" loading="lazy" decoding="async">
</picture>`;
  return schemes.map(picture).join('\n');
}

/** A price without a way to pay is said in words. It is never a button that leads nowhere. */
function teamCheckout({ teamAnnualUrl, teamMonthlyUrl, contactUrl }: SiteConfig): string {
  const annual =
    teamAnnualUrl &&
    `<a class="button primary" href="${escape(teamAnnualUrl)}" data-checkout="annual">Buy Team, yearly</a>`;
  const monthly =
    teamMonthlyUrl &&
    `<a class="button${teamAnnualUrl ? '' : ' primary'}" href="${escape(teamMonthlyUrl)}" data-checkout="monthly">Buy Team, monthly</a>`;
  const missing =
    !annual && !monthly ? 'Checkout' : !annual ? 'Yearly checkout' : !monthly ? 'Monthly checkout' : undefined;
  return `<div class="actions">${annual ?? ''}${monthly ?? ''}</div>${
    missing
      ? `<p class="soon" data-checkout-soon><strong>${missing} opens soon.</strong> Until then, <a href="/docs/">run Community for free</a> or <a href="${escape(contactUrl)}">ask about Team</a>.</p>`
      : ''
  }`;
}

const template =
  '<p class="notice"><strong>Template, not legal advice, not in force.</strong> A lawyer and the seller must complete and approve this page. Every <code>[TODO: …]</code> marks something that is still missing.</p>';

/** A page that still needs somebody with legal authority. */
export const isDraft = (source: string) => source.includes('[TODO:');

/** Fills in {{name}} and {{name "argument" "argument"}}. */
export function fill(html: string, config: SiteConfig): string {
  const values: Record<string, (...args: string[]) => string> = {
    repo: () => REPOSITORY,
    file: (path) => `${REPOSITORY}/blob/main/${path}`,
    demoUrl: () => escape(config.demoUrl),
    contactUrl: () => escape(config.contactUrl),
    supportUrl: () => escape(config.supportUrl),
    mainActions: () =>
      `<div class="actions"><a class="button primary" href="${escape(config.demoUrl)}">Try the live demo</a><a class="button" href="/docs/">Self-host Community (MIT)</a></div>`,
    teamCheckout: () => teamCheckout(config),
    shot: (name, alt) => shot(name as Shot, alt!),
    proof: () => sprite(Object.values(KIND_ICONS)) + renderProof((kind) => `icon-${KIND_ICONS[kind]}`),
    template: () => (isDraft(html) ? template : ''),
  };
  return html.replace(/\{\{(\w+)((?:\s+"[^"]*")*)\}\}/g, (_, name: string, args: string) => {
    const value = values[name];
    if (!value) throw new Error(`Nothing to fill in for {{${name}}}`);
    return value(...Array.from(args.matchAll(/"([^"]*)"/g), (m) => m[1]!));
  });
}
