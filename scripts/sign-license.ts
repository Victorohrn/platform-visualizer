#!/usr/bin/env node
/**
 * Operator / Vendor Offline License Signing CLI for Platform Visualizer.
 *
 * SECURITY WARNING:
 *   This tool is for offline vendor/operator license issuance and verification ONLY.
 *   Never commit Ed25519 private keys to Git, and never ship private keys or this
 *   script in container images.
 *
 * Usage:
 *   node scripts/sign-license.ts keygen [--out-private private.pem] [--out-public public.pem]
 *   node scripts/sign-license.ts sign --private-key private.pem --org "Acme Corp" --tier enterprise \
 *     --features compliance_export,drift_alerts,topology_history [--days 365] [--grace-days 14] \
 *     [--max-workspaces 10] [--license-id lic_...]
 *   node scripts/sign-license.ts verify --token "pvlic1...." [--public-key public.pem]
 */

import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import {
  DEFAULT_LICENSE_GRACE_DAYS,
  LICENSE_TIERS,
  type LicensePayload,
  type LicenseTier,
} from '../src/shared/license.ts';
import { loadEeModule, signLicensePayload, verifyLicenseToken } from '../src/server/license.ts';

function usage(): never {
  console.error(`Usage:
  node scripts/sign-license.ts keygen [--out-private <path>] [--out-public <path>]
  node scripts/sign-license.ts sign --private-key <path> --org <name> --tier <${LICENSE_TIERS.join('|')}> --features <csv> [--days <n> | --expires-at <iso>] [--grace-days <n>] [--max-workspaces <n>] [--license-id <id>]
  node scripts/sign-license.ts verify (--token <token> | --file <path>) [--public-key <path>]`);
  process.exit(1);
}

const [, , command, ...rest] = process.argv;

if (!command) {
  usage();
}

if (command === 'keygen') {
  const { values } = parseArgs({
    args: rest,
    options: {
      'out-private': { type: 'string' },
      'out-public': { type: 'string' },
    },
    strict: true,
  });

  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();

  if (values['out-private']) {
    writeFileSync(values['out-private'], privatePem, { encoding: 'utf8', mode: 0o600 });
    chmodSync(values['out-private'], 0o600);
    console.error(`Wrote Ed25519 private key (0600) to ${values['out-private']} — keep offline, never commit.`);
  } else {
    process.stdout.write(privatePem);
  }

  if (values['out-public']) {
    writeFileSync(values['out-public'], publicPem, { encoding: 'utf8', mode: 0o644 });
    console.error(`Wrote Ed25519 public key to ${values['out-public']}.`);
  } else {
    process.stdout.write(publicPem);
  }
  process.exit(0);
}

if (command === 'sign') {
  const { values } = parseArgs({
    args: rest,
    options: {
      'private-key': { type: 'string' },
      'private-key-env': { type: 'string' },
      org: { type: 'string' },
      tier: { type: 'string' },
      features: { type: 'string' },
      days: { type: 'string' },
      'expires-at': { type: 'string' },
      'issued-at': { type: 'string' },
      'grace-days': { type: 'string' },
      'max-workspaces': { type: 'string' },
      'license-id': { type: 'string' },
    },
    strict: true,
  });

  const privateKeyPem = values['private-key']
    ? readFileSync(values['private-key'], 'utf8')
    : values['private-key-env']
      ? process.env[values['private-key-env']]
      : undefined;

  if (!privateKeyPem) {
    console.error('Provide --private-key <path> or --private-key-env <ENV_VAR>.');
    process.exit(1);
  }
  if (!values.org?.trim()) {
    console.error('Missing required --org <name>.');
    process.exit(1);
  }
  if (!values.tier || !(LICENSE_TIERS as readonly string[]).includes(values.tier)) {
    console.error(`Invalid or missing --tier. Must be one of: ${LICENSE_TIERS.join(', ')}.`);
    process.exit(1);
  }

  const now = values['issued-at'] ? new Date(values['issued-at']) : new Date();
  if (Number.isNaN(now.getTime())) {
    console.error('Invalid --issued-at timestamp.');
    process.exit(1);
  }

  let expiresAt: string;
  if (values['expires-at']) {
    const parsed = new Date(values['expires-at']);
    if (Number.isNaN(parsed.getTime())) {
      console.error('Invalid --expires-at timestamp.');
      process.exit(1);
    }
    expiresAt = parsed.toISOString();
  } else {
    const days = values.days ? Number.parseInt(values.days, 10) : 365;
    if (!Number.isFinite(days) || days < 1) {
      console.error('--days must be a positive integer.');
      process.exit(1);
    }
    expiresAt = new Date(now.getTime() + days * 86_400_000).toISOString();
  }

  const features = (values.features ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);

  const graceDays =
    values['grace-days'] !== undefined
      ? Number.parseInt(values['grace-days'], 10)
      : DEFAULT_LICENSE_GRACE_DAYS;
  const maxWorkspaces =
    values['max-workspaces'] !== undefined ? Number.parseInt(values['max-workspaces'], 10) : undefined;

  const payload: LicensePayload = {
    licenseId: values['license-id']?.trim() || `lic_${randomUUID()}`,
    org: values.org.trim(),
    tier: values.tier as LicenseTier,
    features,
    issuedAt: now.toISOString(),
    expiresAt,
    graceDays,
    ...(maxWorkspaces !== undefined ? { maxWorkspaces } : {}),
  };

  const token = signLicensePayload(payload, privateKeyPem);
  process.stdout.write(`${token}\n`);
  process.exit(0);
}

if (command === 'verify') {
  const { values } = parseArgs({
    args: rest,
    options: {
      token: { type: 'string' },
      file: { type: 'string' },
      'public-key': { type: 'string' },
    },
    strict: true,
  });

  const token = values.file ? readFileSync(values.file, 'utf8').trim() : values.token?.trim();
  if (!token) {
    console.error('Provide --token <token> or --file <path>.');
    process.exit(1);
  }
  const publicKey = values['public-key'] ? readFileSync(values['public-key'], 'utf8') : undefined;
  const eeModule = await loadEeModule();
  const status = verifyLicenseToken(token, { publicKey, eeModule });
  process.stdout.write(`${JSON.stringify(status, null, 2)}\n`);
  process.exit(status.state === 'active' || status.state === 'grace' ? 0 : 1);
}

usage();
