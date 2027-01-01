import { readFileSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import type { Plugin } from 'vite';
import type { SiteConfig } from './config.ts';
import { fileOf, PAGES, type Page } from './pages.ts';
import { fill, layout } from './partials.ts';
import { isDraft } from './seller.ts';

const SITE = resolve(import.meta.dirname, '..');

/** Used as they are, from the repository, so the site and the product cannot drift apart. */
const FROM_REPOSITORY = {
  'icon.svg': ['assets/icon.svg', 'image/svg+xml'],
  'theme-init.js': ['public/theme-init.js', 'text/javascript'],
} as const;
const readFromRepository = (path: string) => readFileSync(resolve(SITE, '..', path), 'utf8');

const isHidden = (page: Page, source: string) =>
  page.hidden === true || (page.path.startsWith('/legal/') && isDraft(source));

export function site(config: SiteConfig): Plugin[] {
  return [
    {
      name: 'site:pages',
      transformIndexHtml: {
        order: 'pre',
        handler(source, { filename }) {
          const page = PAGES.find((p) => fileOf(p) === relative(SITE, filename));
          if (!page) throw new Error(`${filename} is not in build/pages.ts`);
          return layout(page, isHidden(page, source), fill(source, config), config);
        },
      },
      generateBundle() {
        for (const [fileName, [path]] of Object.entries(FROM_REPOSITORY))
          this.emitFile({ type: 'asset', fileName, source: readFromRepository(path) });
        const indexed = PAGES.filter((page) => !isHidden(page, readFileSync(resolve(SITE, fileOf(page)), 'utf8')));
        this.emitFile({
          type: 'asset',
          fileName: 'sitemap.xml',
          source: `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${indexed.map(({ path }) => `<url><loc>${config.siteUrl}${path}</loc></url>`).join('\n')}\n</urlset>\n`,
        });
        this.emitFile({
          type: 'asset',
          fileName: 'robots.txt',
          source: `User-agent: *\nAllow: /\n\nSitemap: ${config.siteUrl}/sitemap.xml\n`,
        });
      },
      configureServer(server) {
        server.middlewares.use((request, response, next) => {
          const found = Object.entries(FROM_REPOSITORY).find(([name]) => request.url === `/${name}`);
          if (!found) return next();
          const [, [path, type]] = found;
          response.setHeader('Content-Type', type);
          response.end(readFromRepository(path));
        });
      },
    },
    {
      // After Vite has looked for files to bundle, because it must leave these two alone.
      name: 'site:from-repository',
      transformIndexHtml: {
        order: 'post',
        handler: (html) =>
          html.replace(
            '<!--from-repository-->',
            '<link rel="icon" type="image/svg+xml" href="/icon.svg">\n<script src="/theme-init.js"></script>',
          ),
      },
    },
  ];
}
