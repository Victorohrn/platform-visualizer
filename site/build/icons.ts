import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { Kind } from '../../src/shared/model.ts';

const require = createRequire(import.meta.url);

/** The same icon for the same kind as KIND_ICONS in the product (src/web/icons.tsx). */
export const KIND_ICONS: Record<Kind, string> = {
  dns_record: 'link-2',
  load_balancer: 'split',
  ingress: 'log-in',
  tunnel: 'waypoints',
  service: 'boxes',
  app: 'app-window',
  workload: 'layers',
  container: 'container',
  function: 'brackets',
  database: 'database',
  storage: 'folder-archive',
  resource: 'package',
  process: 'terminal',
  cluster: 'cpu',
  hypervisor: 'hard-drive',
  vm: 'server',
  server: 'server',
  device: 'monitor-smartphone',
  firewall: 'shield-check',
  router: 'router',
  switch: 'ethernet-port',
  access_point: 'radio',
  vpn: 'shield-check',
  subnet: 'network',
  vpc: 'cloud',
  network: 'network',
  external: 'globe',
  internet: 'globe',
};

const drawing = (name: string) =>
  /<svg[^>]*>([\s\S]*)<\/svg>/
    .exec(readFileSync(require.resolve(`lucide-static/icons/${name}.svg`), 'utf8'))![1]!
    .replace(/\s*\n\s*/g, '');

export const icon = (name: string, size = 18) =>
  `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${drawing(name)}</svg>`;

export const sprite = (names: Iterable<string>) =>
  `<svg class="sprite" width="0" height="0" aria-hidden="true">${[...new Set(names)].map((name) => `<symbol id="icon-${name}" viewBox="0 0 24 24">${drawing(name)}</symbol>`).join('')}</svg>`;
