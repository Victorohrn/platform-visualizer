import { existsSync, readFileSync } from 'node:fs';
import type * as http from 'node:http';
import * as https from 'node:https';
import { join, resolve } from 'node:path';
import { serve } from '@hono/node-server';
import { createApp } from './app.ts';
import { assertStartupRemediationAuthPolicy, parseAuthConfig, type AuthConfig } from './auth.ts';
import { loadConnectors } from './connectors/index.ts';
import { assertStartupCryptoPolicy, assertStartupDemoPolicy, isDemoMode, isEnterpriseMode } from './crypto.ts';
import { seedDemoState } from './demo.ts';
import { LicenseManager, loadEeModule } from './license.ts';
import { Platform } from './platform.ts';
import { Store } from './store.ts';

process.umask(0o077);

const root = resolve(import.meta.dirname, '../..');
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 4680);
const dataDirectory = resolve(process.env.DATA_DIR || join(root, 'data'));
const webRoot = join(root, 'dist');

let auth: AuthConfig;
let demoMode = false;
try {
  assertStartupDemoPolicy(process.env);
  demoMode = isDemoMode(process.env);
  auth = parseAuthConfig(process.env, host);
  assertStartupCryptoPolicy(process.env);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}

const tlsCertFile = process.env.TLS_CERT_FILE?.trim();
const tlsKeyFile = process.env.TLS_KEY_FILE?.trim();
const tlsCaFile = process.env.TLS_CA_FILE?.trim();
const tlsRequireClientCert = process.env.TLS_REQUIRE_CLIENT_CERT?.trim().toLowerCase() === 'true';

if (Boolean(tlsCertFile) !== Boolean(tlsKeyFile)) {
  console.error('TLS_CERT_FILE and TLS_KEY_FILE must both be set to enable native HTTPS.');
  process.exit(1);
}
if ((tlsCaFile || tlsRequireClientCert) && !tlsCertFile) {
  console.error('TLS_CA_FILE and TLS_REQUIRE_CLIENT_CERT require TLS_CERT_FILE and TLS_KEY_FILE.');
  process.exit(1);
}
if (tlsRequireClientCert && !tlsCaFile) {
  console.error('TLS_REQUIRE_CLIENT_CERT=true requires TLS_CA_FILE to verify client certificates.');
  process.exit(1);
}

const tlsOptions: https.ServerOptions | undefined =
  tlsCertFile && tlsKeyFile
    ? {
        cert: readFileSync(tlsCertFile),
        key: readFileSync(tlsKeyFile),
        minVersion: 'TLSv1.2',
        ...(tlsCaFile ? { ca: readFileSync(tlsCaFile) } : {}),
        ...(tlsRequireClientCert ? { requestCert: true, rejectUnauthorized: true } : {}),
      }
    : undefined;

const store = new Store(demoMode ? ':memory:' : dataDirectory);
try {
  assertStartupRemediationAuthPolicy(auth, store.getMonitoringConfig().remediationEnabled, process.env);
  const integrity = store.auditIntegrityStatus();
  if (!integrity.valid || !integrity.denialsValid) {
    console.error(
      JSON.stringify({
        type: 'security_alert',
        alert: 'startup_audit_chain_integrity_failure',
        ...integrity,
      }),
    );
    if (isEnterpriseMode() || process.env.AUDIT_FAIL_CLOSED_ON_TAMPER?.trim().toLowerCase() === 'true') {
      throw new Error(
        `Audit log integrity check failed at startup (brokenAtId=${integrity.brokenAtId ?? 'denials'}). Refusing to start.`,
      );
    }
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  store.close();
  process.exit(1);
}

const platform = new Platform(store, await loadConnectors(dataDirectory), { auth, demoMode });
const eeModule = await loadEeModule();
const license = new LicenseManager({ env: process.env, eeModule, demoMode });
const initialLicense = license.status();
if (initialLicense.state !== 'community') {
  console.log(
    JSON.stringify({
      type: 'license_status',
      edition: initialLicense.edition,
      tier: initialLicense.tier,
      state: initialLicense.state,
      eeModuleLoaded: initialLicense.eeModuleLoaded,
      ...(initialLicense.org ? { org: initialLicense.org } : {}),
      ...(initialLicense.expiresAt ? { expiresAt: initialLicense.expiresAt } : {}),
      ...(initialLicense.reason ? { reason: initialLicense.reason } : {}),
    }),
  );
}
const app = createApp(platform, { auth, license, demoMode, webRoot: existsSync(webRoot) ? webRoot : undefined });

if (demoMode) {
  const seeded = seedDemoState(store, platform);
  console.log(
    JSON.stringify({
      type: 'demo_mode',
      readOnly: true,
      storage: 'memory',
      ...seeded,
    }),
  );
} else {
  try {
    const reconciled = platform.reconcileSecretsForPolicy();
    if (
      reconciled.connectorsEncrypted > 0 ||
      reconciled.pushTokensHashed > 0 ||
      reconciled.advisorEncrypted ||
      reconciled.eeSecretsReencrypted > 0 ||
      reconciled.eeSecretsEncryptedPlaintext > 0
    ) {
      console.log(
        JSON.stringify({
          type: 'security_preflight',
          event: 'secrets_reconciled',
          ...reconciled,
        }),
      );
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    store.close();
    process.exit(1);
  }
}

const scheme = tlsOptions ? 'https' : 'http';
const server = serve(
  {
    fetch: app.fetch,
    hostname: host,
    port,
    ...(tlsOptions
      ? {
          createServer: https.createServer,
          serverOptions: tlsOptions,
        }
      : {}),
  },
  () => {
    platform.start();
    console.log(`Platform Visualizer is running at ${scheme}://${host.includes(':') ? `[${host}]` : host}:${port}`);
  },
) as http.Server;

server.headersTimeout = 15_000;
server.requestTimeout = 60_000;
server.keepAliveTimeout = 5_000;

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
