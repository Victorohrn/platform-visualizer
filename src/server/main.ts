import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { serve } from '@hono/node-server';
import { createApp } from './app.ts';
import { assertStartupRemediationAuthPolicy, parseAuthConfig, type AuthConfig } from './auth.ts';
import { loadConnectors } from './connectors/index.ts';
import { Platform } from './platform.ts';
import { Store } from './store.ts';

const root = resolve(import.meta.dirname, '../..');
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 4680);
const dataDirectory = resolve(process.env.DATA_DIR || join(root, 'data'));
const webRoot = join(root, 'dist');

let auth: AuthConfig;
try {
  auth = parseAuthConfig(process.env, host);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}

const store = new Store(dataDirectory);
try {
  assertStartupRemediationAuthPolicy(auth, store.getMonitoringConfig().remediationEnabled, process.env);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  store.close();
  process.exit(1);
}
const platform = new Platform(store, await loadConnectors(dataDirectory), { auth });
const app = createApp(platform, { auth, webRoot: existsSync(webRoot) ? webRoot : undefined });

const server = serve({ fetch: app.fetch, hostname: host, port }, () => {
  platform.start();
  console.log(`Platform Visualizer is running at http://${host.includes(':') ? `[${host}]` : host}:${port}`);
});
server.on('error', (error: NodeJS.ErrnoException) => {
  console.error(error.code === 'EADDRINUSE' ? `Port ${port} is in use. Set PORT to another one.` : error);
  process.exit(1);
});

const SHUTDOWN_TIMEOUT_MS = 12_000;

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, async () => {
    const forceExit = setTimeout(() => {
      console.error(`Shutdown timed out after ${SHUTDOWN_TIMEOUT_MS / 1000}s; forcing exit.`);
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    forceExit.unref();
    server.close();
    await platform.stop();
    store.close();
    clearTimeout(forceExit);
    process.exit(0);
  });
}
