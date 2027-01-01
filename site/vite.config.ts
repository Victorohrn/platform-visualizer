import { resolve } from 'node:path';
import { defineConfig, loadEnv } from 'vite';
import { readConfig } from './build/config.ts';
import { fileOf, PAGES } from './build/pages.ts';
import { site } from './build/plugin.ts';

export default defineConfig(({ mode }) => ({
  appType: 'mpa',
  plugins: site(readConfig(loadEnv(mode, import.meta.dirname, 'VITE_'))),
  build: {
    target: 'es2024',
    // The first ones that know light-dark(). For older ones Vite would rewrite it in a way that ignores color-scheme on a section.
    cssTarget: ['chrome123', 'firefox120', 'safari17.5'],
    // The policy of the site allows no data: URLs, and no script inside a page.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    rolldownOptions: { input: PAGES.map((page) => resolve(import.meta.dirname, fileOf(page))) },
  },
  server: { host: '127.0.0.1', port: 4700, fs: { allow: ['..'] } },
}));
