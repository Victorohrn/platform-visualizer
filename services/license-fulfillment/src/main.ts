import type { Server } from 'node:http';
import { serve } from '@hono/node-server';
import { messageOf } from '../../../src/server/connectors/contract.ts';
import { createApp } from './app.ts';
import { loadConfig, type Config } from './config.ts';
import { createEmailSender } from './email.ts';
import { PROVIDERS } from './events.ts';
import { Ledger } from './ledger.ts';
import { createLog, errorText } from './log.ts';
import { createWorker } from './worker.ts';

const REQUEST_TIMEOUT_MS = 10_000;

process.umask(0o077);
const log = createLog();

process.on('uncaughtException', (error) => {
  log('error', 'crashed', { error: errorText(error) });
  process.exit(1);
});

let config: Config;
try {
  config = loadConfig(process.env);
} catch (error) {
  // Not through `log`: redaction takes the word after PV_LICENSE_PRIVATE_KEY for its value.
  console.log(JSON.stringify({ time: new Date().toISOString(), level: 'error', type: 'config_invalid', error: messageOf(error) }));
  process.exit(1);
}
if (!config.signingKeyTrusted) {
  log('warn', 'untrusted_signing_key', {
    note: 'Released Platform Visualizer images reject every license from this process. Use it for tests only.',
  });
}

const ledger = new Ledger(config.dataDirectory);
ledger.requeuePending(Date.now());
const worker = createWorker({ config, ledger, send: createEmailSender(config.email), log });
const app = createApp({ config, ledger, log, onAccepted: worker.wake });

const server = serve({ fetch: app.fetch, hostname: config.host, port: config.port }, ({ port }) => {
  log('info', 'started', {
    host: config.host,
    port,
    providers: PROVIDERS.filter((provider) => config[provider]).join(','),
    email: config.email.transport.provider,
  });
  worker.wake();
}) as Server;
server.requestTimeout = REQUEST_TIMEOUT_MS;
server.headersTimeout = REQUEST_TIMEOUT_MS;

async function shutdown() {
  server.close();
  await worker.stop();
  ledger.close();
  log('info', 'stopped');
  process.exit(0);
}
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
