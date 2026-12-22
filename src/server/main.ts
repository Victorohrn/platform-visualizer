import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { serve } from '@hono/node-server';
import { createApp } from './app.ts';
import { loadConnectors } from './connectors/index.ts';
import { Platform } from './platform.ts';
import { Store } from './store.ts';

const root = resolve(import.meta.dirname, '../..');
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 4680);
const password = process.env.PLATFORM_PASSWORD || undefined;
const dataDirectory = resolve(process.env.DATA_DIR || join(root, 'data'));
const webRoot = join(root, 'dist');

if (!password && !['127.0.0.1', '::1', 'localhost'].includes(host)) {
  console.error(`HOST=${host} makes Platform Visualizer reachable from other machines. Set PLATFORM_PASSWORD first.`);
  process.exit(1);
}

const store = new Store(dataDirectory);
const platform = new Platform(store, await loadConnectors(dataDirectory));
const app = createApp(platform, { password, webRoot: existsSync(webRoot) ? webRoot : undefined });

const server = serve({ fetch: app.fetch, hostname: host, port }, () => {
  platform.start();
  console.log(`Platform Visualizer is running at http://${host.includes(':') ? `[${host}]` : host}:${port}`);
});
server.on('error', (error: NodeJS.ErrnoException) => {
  console.error(error.code === 'EADDRINUSE' ? `Port ${port} is in use. Set PORT to another one.` : error);
  process.exit(1);
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, async () => {
    server.close();
    await platform.stop();
    store.close();
    process.exit(0);
  });
}
