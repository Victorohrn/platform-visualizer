// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { z } from 'zod';
import {
  decryptSecret,
  encryptSecret,
  isEncryptedSecret,
  isEnterpriseMode,
  isHashedPushToken,
  secretStoragePolicy,
  type EncryptionKeyRing,
} from '../src/server/crypto.ts';
import { assertSafeEgressUrl } from '../src/server/egress.ts';
import { driftEventSubjects, fingerprintSubject, scrubDriftSnapshot } from './drift-detect.ts';
import {
  DriftInputError,
  DriftNotFoundError,
  MIN_SIGNING_SECRET_LENGTH,
  driftChannelCreateSchema,
  driftChannelTypeSchema,
  driftChannelUpdateSchema,
  driftDeliveryStatusSchema,
  driftEventSchema,
  driftRuleTypeSchema,
  driftSnapshotSchema,
  type DriftChannelCreateInput,
  type DriftChannelSummary,
  type DriftChannelType,
  type DriftChannelUpdateInput,
  type DriftDelivery,
  type DriftDeliveryStatus,
  type DriftEvent,
  type DriftRuleType,
  type DriftSnapshot,
} from './drift-types.ts';

const MAX_DELIVERY_HISTORY = 200;
const MAX_PENDING_EVENTS_PER_CHANNEL = 50;
const MIN_ERASURE_IDENTIFIER_LENGTH = 4;
const MAX_ERASURE_LOG = 100;
const MASK = '•••';

const RESERVED_INTERNAL_ENV_PREFIXES = [
  'PV_ENCRYPTION_KEY',
  'PV_ENTERPRISE_MODE',
  'PV_LICENSE_',
  'PV_DEMO_',
  'PV_REQUIRE_',
  'PV_ALLOW_',
  'PV_DISALLOW_',
  'PV_ALLOWED_',
  'PV_REDACT_',
  'PV_TRUSTED_',
];

export type EnvRefValidator = (
  varName: string,
  context: { scope: 'drift_alert'; targetHost?: string },
  env: NodeJS.ProcessEnv,
) => void;

export interface DriftStoreOptions {
  db: DatabaseSync;
  encryptionKeys?: EncryptionKeyRing;
  env?: NodeJS.ProcessEnv;
  assertEnvRef?: EnvRefValidator;
}

export interface DriftChannelCredentials {
  id: string;
  name: string;
  type: DriftChannelType;
  enabled: boolean;
  rules: DriftRuleType[];
  cooldownMinutes: number;
  webhookUrl: string;
  signingSecret?: string;
}

type Row = Record<string, string | number | null>;

function defaultAssertAllowedDriftEnvRef(
  name: string,
  context: { scope: 'drift_alert'; targetHost?: string },
  env: NodeJS.ProcessEnv,
): void {
  if (RESERVED_INTERNAL_ENV_PREFIXES.some((prefix) => name === prefix || name.startsWith(prefix))) {
    throw new DriftInputError(
      `Environment variable ${name} is reserved for Platform Visualizer internals and cannot be referenced in ${context.scope} configuration.`,
    );
  }

  const enterprise = isEnterpriseMode(env);
  const rawAllowlist = env.PV_ALLOWED_ENV_REFS?.trim();
  if (rawAllowlist) {
    const rules = rawAllowlist
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean);
    let matched = false;
    for (const rule of rules) {
      const eq = rule.indexOf('=');
      if (eq === -1) {
        if (!enterprise && rule === name) {
          matched = true;
          break;
        }
        continue;
      }
      const varName = rule.slice(0, eq).trim();
      const binding = rule.slice(eq + 1).trim();
      if (varName !== name) continue;
      if (binding === 'drift_alert' || binding === 'drift') {
        matched = true;
        break;
      }
      if (
        binding.startsWith('host:') &&
        context.targetHost &&
        binding.slice(5).toLowerCase() === context.targetHost.toLowerCase()
      ) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      throw new DriftInputError(
        `Environment variable ${name} is not permitted for this ${context.scope} target by PV_ALLOWED_ENV_REFS.`,
      );
    }
    return;
  }

  if (enterprise) {
    throw new DriftInputError(
      `In PV_ENTERPRISE_MODE=true, env: references require an explicit target binding in PV_ALLOWED_ENV_REFS (for example ${name}=drift_alert or ${name}=host:hooks.slack.com).`,
    );
  }
}

export function isDriftEnvReference(value: string): boolean {
  return value.trim().startsWith('env:');
}

export function maskWebhookUrl(value: string): string {
  const trimmed = value.trim();
  if (trimmed.startsWith('env:')) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    return `${parsed.protocol}//${parsed.host}/${MASK}`;
  } catch {
    return MASK;
  }
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Masks every secret part of `rawUrl` in `text`. Set `hideHost` for an `env:` reference, because
 * the channel preview then shows only the variable name.
 */
export function maskUrlInText(text: string, rawUrl: string, hideHost: boolean): string {
  const replacements = new Map<string, string>();
  const add = (part: string, replacement = MASK): void => {
    for (const form of [part, safeDecode(part)]) {
      const key = form.toLowerCase();
      if (key && !replacements.has(key)) replacements.set(key, replacement);
    }
  };

  const maskedUrl = hideHost ? MASK : maskWebhookUrl(rawUrl);
  add(rawUrl, maskedUrl);
  if (URL.canParse(rawUrl)) {
    const url = new URL(rawUrl);
    add(url.href, maskedUrl);
    if (url.pathname !== '/') add(url.pathname, `/${MASK}`);
    add(url.search);
    add(url.hash);
    add(url.username);
    add(url.password);
    url.pathname.split('/').forEach((segment) => add(segment));
    for (const [name, value] of url.searchParams) {
      add(name);
      add(value);
    }
    if (hideHost) {
      add(url.host);
      add(url.hostname);
      add(url.hostname.replace(/^\[|\]$/g, ''));
    }
  }

  // A short part such as "v1" must match as a whole word, or it would eat unrelated text.
  const patterns = [...replacements.keys()]
    .sort((a, b) => b.length - a.length)
    .map((part) => {
      const escaped = part.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
      if (part.length >= 8) return escaped;
      const before = /^[a-z0-9]/.test(part) ? '(?<![a-z0-9])' : '';
      const after = /[a-z0-9]$/.test(part) ? '(?![a-z0-9])' : '';
      return `${before}${escaped}${after}`;
    });
  return text.replace(
    new RegExp(patterns.join('|'), 'gi'),
    (match) => replacements.get(match.toLowerCase()) ?? MASK,
  );
}

function parseStoredJson<T extends z.ZodType>(schema: T, json: string): z.output<T> | undefined {
  try {
    return schema.parse(JSON.parse(json));
  } catch {
    return undefined;
  }
}

/** Uses the same word boundaries as `Store.eraseIdentityData`. */
function createScrubber(identifier: string): (text: string) => string {
  const escaped = identifier.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(
    `(?<![A-Za-z0-9._%+-])${escaped}(?![A-Za-z0-9_%+-]|\\.[A-Za-z0-9_%+-])`,
    'gi',
  );
  return (text) =>
    text.trim().toLowerCase() === identifier.toLowerCase() ? '[ERASED]' : text.replace(pattern, '[ERASED]');
}

/** Applies the erasures that ran while a delivery was in flight to what the delivery writes back. */
export interface ErasureFilter {
  scrub(text: string): string;
  matchesFingerprint(fingerprint: string): boolean;
  matchesEvent(event: DriftEvent): boolean;
}

function tryExtractHostname(rawUrl: string): string | undefined {
  try {
    return new URL(rawUrl).hostname || undefined;
  } catch {
    return undefined;
  }
}

export class DriftStore {
  private readonly db: DatabaseSync;
  private readonly encryptionKeys?: EncryptionKeyRing;
  private readonly env: NodeJS.ProcessEnv;
  private readonly assertEnvRef: EnvRefValidator;
  private tablesInitialized = false;
  private epoch = 0;
  /** In memory only, because an in-flight delivery cannot outlive the process either. */
  private erasureLog: Array<{ epoch: number; needle: string }> = [];

  constructor(options: DriftStoreOptions) {
    this.db = options.db;
    this.encryptionKeys = options.encryptionKeys;
    this.env = options.env ?? process.env;
    this.assertEnvRef = options.assertEnvRef ?? defaultAssertAllowedDriftEnvRef;
  }

  private ensureTables(): void {
    if (this.tablesInitialized) return;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS ee_drift_channels (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        webhook_url TEXT NOT NULL,
        signing_secret TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        rules TEXT NOT NULL,
        cooldown_minutes INTEGER NOT NULL DEFAULT 60,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_delivery_at TEXT,
        last_delivery_status TEXT,
        webhook_preview TEXT
      );

      CREATE TABLE IF NOT EXISTS ee_drift_deliveries (
        id TEXT PRIMARY KEY,
        channel_id TEXT NOT NULL,
        channel_name TEXT NOT NULL,
        channel_type TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        test INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        http_status INTEGER,
        event_count INTEGER NOT NULL,
        rules TEXT NOT NULL,
        summary TEXT NOT NULL,
        error TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ee_drift_deliveries_ts
        ON ee_drift_deliveries (timestamp DESC);

      CREATE TABLE IF NOT EXISTS ee_drift_cooldowns (
        channel_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        last_sent_ms INTEGER NOT NULL,
        subject TEXT,
        PRIMARY KEY (channel_id, fingerprint)
      );

      CREATE TABLE IF NOT EXISTS ee_drift_pending_events (
        channel_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        event_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (channel_id, fingerprint)
      );

      CREATE TABLE IF NOT EXISTS ee_drift_baseline (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        snapshot_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    this.migrateWebhookPreview();
    this.migrateCooldownSubject();
    // The caller can still roll back the tables while its transaction is open.
    this.tablesInitialized = !this.db.isTransaction;
  }

  private migrateCooldownSubject(): void {
    const columns = this.db.prepare('PRAGMA table_info(ee_drift_cooldowns)').all() as Row[];
    if (!columns.some((column) => column.name === 'subject')) {
      this.db.exec('ALTER TABLE ee_drift_cooldowns ADD COLUMN subject TEXT');
    }
  }

  private migrateWebhookPreview(): void {
    const columns = this.db.prepare('PRAGMA table_info(ee_drift_channels)').all() as Row[];
    if (!columns.some((column) => column.name === 'webhook_preview')) {
      this.db.exec('ALTER TABLE ee_drift_channels ADD COLUMN webhook_preview TEXT');
    }
    const rows = this.db
      .prepare('SELECT id, webhook_url FROM ee_drift_channels WHERE webhook_preview IS NULL')
      .all() as Row[];
    for (const row of rows) {
      const id = String(row.id);
      let preview: string;
      try {
        preview = maskWebhookUrl(this.unprotectSecretField(id, 'webhookUrl', String(row.webhook_url)));
      } catch {
        console.warn(`[ee/drift] Cannot decrypt the webhook URL of channel ${id} to build its preview.`);
        continue;
      }
      this.db.prepare('UPDATE ee_drift_channels SET webhook_preview = ? WHERE id = ?').run(preview, id);
    }
  }

  /** A savepoint also works inside a transaction that `Store` already opened, where BEGIN fails. */
  private atomically<T>(savepoint: string, work: () => T): T {
    this.db.exec(`SAVEPOINT ${savepoint}`);
    try {
      const result = work();
      this.db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      return result;
    } catch (error) {
      this.db.exec(`ROLLBACK TO SAVEPOINT ${savepoint}`);
      this.db.exec(`RELEASE SAVEPOINT ${savepoint}`);
      throw error;
    }
  }

  validateEnvRef(rawRef: string, fieldName: string, targetHost?: string): string {
    const trimmed = rawRef.trim();
    if (!trimmed.startsWith('env:')) {
      throw new DriftInputError(`Expected env:PV_* reference for ${fieldName}.`);
    }
    const varName = trimmed.slice(4);
    if (!/^PV_[A-Z0-9_]+$/.test(varName)) {
      throw new DriftInputError(
        `Environment variable reference "${trimmed}" for drift channel field "${fieldName}" must match env:PV_[A-Z0-9_]+.`,
      );
    }
    const effectiveHost =
      targetHost ??
      (fieldName === 'webhookUrl' && this.env[varName]
        ? tryExtractHostname(this.env[varName]!)
        : undefined);
    try {
      this.assertEnvRef(
        varName,
        { scope: 'drift_alert', ...(effectiveHost ? { targetHost: effectiveHost } : {}) },
        this.env,
      );
    } catch (error) {
      if (error instanceof DriftInputError) throw error;
      throw new DriftInputError(error instanceof Error ? error.message : String(error));
    }
    return varName;
  }

  private protectSecretField(
    channelId: string,
    field: 'webhookUrl' | 'signingSecret',
    rawValue: string,
    targetHost?: string,
  ): string {
    const value = field === 'webhookUrl' ? rawValue.trim() : rawValue;
    if (isEncryptedSecret(value) || isHashedPushToken(value)) {
      throw new DriftInputError(
        `Drift channel field "${field}" cannot accept raw storage envelopes (enc:v1: / scrypt:v1:). Supply a plaintext value or env:PV_* reference.`,
      );
    }
    if (isDriftEnvReference(value)) {
      const varName = this.validateEnvRef(value, field, targetHost);
      if (field === 'webhookUrl') this.assertEnvWebhookUsable(varName);
      else this.assertEnvSigningSecretUsable(varName);
      return value.trim();
    }
    if (field === 'signingSecret' && value.trim().length < MIN_SIGNING_SECRET_LENGTH) {
      throw new DriftInputError(
        `The signing secret must have at least ${MIN_SIGNING_SECRET_LENGTH} characters.`,
      );
    }
    if (field === 'webhookUrl') {
      try {
        assertSafeEgressUrl(value, { env: this.env });
      } catch (error) {
        throw new DriftInputError(error instanceof Error ? error.message : String(error), 'EGRESS_BLOCKED');
      }
    }
    const policy = secretStoragePolicy(this.env);
    if (policy === 'managed_only') {
      throw new DriftInputError(
        `Inline secret for drift channel field "${field}" is rejected by PV_REQUIRE_MANAGED_SECRETS=true. Reference an env:PV_* variable instead.`,
      );
    }
    const aad = `ee_drift_channels:${channelId}:${field}`;
    if (this.encryptionKeys) {
      return encryptSecret(value, this.encryptionKeys.primary, aad);
    }
    if (policy === 'encrypted_required') {
      throw new DriftInputError(
        `Cannot store plaintext secret for drift channel field "${field}" without PV_ENCRYPTION_KEY. Configure PV_ENCRYPTION_KEY or use an env:PV_* reference.`,
      );
    }
    return value;
  }

  private assertEnvWebhookUsable(varName: string): void {
    const resolved = this.env[varName]?.trim();
    if (!resolved) {
      throw new DriftInputError(`Environment variable ${varName} for webhookUrl is not set or empty.`);
    }
    try {
      assertSafeEgressUrl(resolved, { env: this.env });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new DriftInputError(
        `Environment variable ${varName} for webhookUrl: ${maskUrlInText(message, resolved, true)}`,
        'EGRESS_BLOCKED',
      );
    }
  }

  private assertEnvSigningSecretUsable(varName: string): void {
    const resolved = this.env[varName]?.trim();
    if (!resolved) {
      throw new DriftInputError(`Environment variable ${varName} for signingSecret is not set or empty.`);
    }
    if (resolved.length < MIN_SIGNING_SECRET_LENGTH) {
      throw new DriftInputError(
        `Environment variable ${varName} for signingSecret must have at least ${MIN_SIGNING_SECRET_LENGTH} characters.`,
      );
    }
  }

  private unprotectSecretField(
    channelId: string,
    field: 'webhookUrl' | 'signingSecret',
    storedValue: string,
  ): string {
    if (isDriftEnvReference(storedValue) || !isEncryptedSecret(storedValue)) {
      return storedValue;
    }
    const aad = `ee_drift_channels:${channelId}:${field}`;
    return decryptSecret(storedValue, this.encryptionKeys, aad).plaintext;
  }

  private resolveTargetHostFromStoredWebhook(channelId: string, storedWebhook: string): string | undefined {
    const plain = this.unprotectSecretField(channelId, 'webhookUrl', storedWebhook);
    if (isDriftEnvReference(plain)) {
      const varName = plain.trim().slice(4);
      const envVal = this.env[varName]?.trim();
      return envVal ? tryExtractHostname(envVal) : undefined;
    }
    return tryExtractHostname(plain);
  }

  private rowToSummary(row: Row): DriftChannelSummary {
    const id = String(row.id);
    const type = driftChannelTypeSchema.parse(String(row.type));
    const rules = (JSON.parse(String(row.rules)) as unknown[]).map((r) => driftRuleTypeSchema.parse(r));
    const lastDeliveryAt = row.last_delivery_at !== null ? String(row.last_delivery_at) : undefined;
    const lastDeliveryStatus =
      row.last_delivery_status !== null
        ? driftDeliveryStatusSchema.parse(String(row.last_delivery_status))
        : undefined;

    return {
      id,
      name: String(row.name),
      type,
      enabled: Number(row.enabled) === 1,
      rules,
      cooldownMinutes: Number(row.cooldown_minutes),
      webhookPreview: row.webhook_preview !== null ? String(row.webhook_preview) : MASK,
      signingSecretConfigured: type === 'webhook' && Boolean(row.signing_secret),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      ...(lastDeliveryAt !== undefined ? { lastDeliveryAt } : {}),
      ...(lastDeliveryStatus !== undefined ? { lastDeliveryStatus } : {}),
    };
  }

  private rowToCredentials(row: Row): DriftChannelCredentials {
    const id = String(row.id);
    const webhookUrl = this.unprotectSecretField(id, 'webhookUrl', String(row.webhook_url));
    const type = driftChannelTypeSchema.parse(String(row.type));
    const signingSecret =
      type === 'webhook' && row.signing_secret
        ? this.unprotectSecretField(id, 'signingSecret', String(row.signing_secret))
        : undefined;
    const rules = (JSON.parse(String(row.rules)) as unknown[]).map((r) => driftRuleTypeSchema.parse(r));
    return {
      id,
      name: String(row.name),
      type,
      enabled: Number(row.enabled) === 1,
      rules,
      cooldownMinutes: Number(row.cooldown_minutes),
      webhookUrl,
      ...(signingSecret !== undefined ? { signingSecret } : {}),
    };
  }

  listChannels(): DriftChannelSummary[] {
    this.ensureTables();
    const rows = this.db
      .prepare('SELECT * FROM ee_drift_channels ORDER BY created_at ASC, id ASC')
      .all() as Row[];
    return rows.map((row) => this.rowToSummary(row));
  }

  getChannelSummary(id: string): DriftChannelSummary | undefined {
    this.ensureTables();
    const row = this.db.prepare('SELECT * FROM ee_drift_channels WHERE id = ?').get(id) as Row | undefined;
    return row ? this.rowToSummary(row) : undefined;
  }

  getChannelCredentials(id: string): DriftChannelCredentials | undefined {
    this.ensureTables();
    const row = this.db.prepare('SELECT * FROM ee_drift_channels WHERE id = ?').get(id) as Row | undefined;
    return row ? this.rowToCredentials(row) : undefined;
  }

  private assertSigningSecretAllowed(type: DriftChannelType, signingSecret: string | undefined): void {
    if (signingSecret && type !== 'webhook') {
      throw new DriftInputError(`A ${type} channel cannot have a signing secret. Only webhook channels sign.`);
    }
  }

  createChannel(input: DriftChannelCreateInput, nowIso = new Date().toISOString()): DriftChannelSummary {
    this.ensureTables();
    const parsed = driftChannelCreateSchema.parse(input);
    this.assertSigningSecretAllowed(parsed.type, parsed.signingSecret);
    const id = randomUUID();
    const storedWebhook = this.protectSecretField(id, 'webhookUrl', parsed.webhookUrl);
    const targetHost = this.resolveTargetHostFromStoredWebhook(id, storedWebhook);
    const storedSecret =
      parsed.signingSecret !== undefined && parsed.signingSecret.length > 0
        ? this.protectSecretField(id, 'signingSecret', parsed.signingSecret, targetHost)
        : null;

    this.db
      .prepare(
        `INSERT INTO ee_drift_channels (
          id, name, type, webhook_url, webhook_preview, signing_secret, enabled, rules, cooldown_minutes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        parsed.name,
        parsed.type,
        storedWebhook,
        maskWebhookUrl(parsed.webhookUrl),
        storedSecret,
        parsed.enabled ? 1 : 0,
        JSON.stringify(parsed.rules),
        parsed.cooldownMinutes,
        nowIso,
        nowIso,
      );

    return this.getChannelSummary(id)!;
  }

  updateChannel(
    id: string,
    input: DriftChannelUpdateInput,
    nowIso = new Date().toISOString(),
  ): DriftChannelSummary {
    this.ensureTables();
    const existing = this.db.prepare('SELECT * FROM ee_drift_channels WHERE id = ?').get(id) as
      | Row
      | undefined;
    if (!existing) {
      throw new DriftNotFoundError(`Drift alert channel "${id}" not found.`);
    }
    const parsed = driftChannelUpdateSchema.parse(input);

    const nextName = parsed.name ?? String(existing.name);
    const nextType = parsed.type ?? driftChannelTypeSchema.parse(String(existing.type));
    this.assertSigningSecretAllowed(nextType, parsed.signingSecret);
    const nextEnabled = parsed.enabled !== undefined ? (parsed.enabled ? 1 : 0) : Number(existing.enabled);
    const nextRules = parsed.rules !== undefined ? JSON.stringify(parsed.rules) : String(existing.rules);
    const nextCooldown = parsed.cooldownMinutes ?? Number(existing.cooldown_minutes);

    const nextWebhook =
      parsed.webhookUrl !== undefined
        ? this.protectSecretField(id, 'webhookUrl', parsed.webhookUrl)
        : String(existing.webhook_url);
    if (nextEnabled === 1 && parsed.webhookUrl === undefined && isDriftEnvReference(nextWebhook)) {
      this.protectSecretField(id, 'webhookUrl', nextWebhook);
    }
    const nextPreview =
      parsed.webhookUrl !== undefined ? maskWebhookUrl(parsed.webhookUrl) : existing.webhook_preview!;

    let nextSecret: string | null;
    if (nextType !== 'webhook' || parsed.signingSecret === '') {
      nextSecret = null;
    } else if (parsed.signingSecret === undefined) {
      nextSecret = existing.signing_secret !== null ? String(existing.signing_secret) : null;
      if (nextEnabled === 1 && nextSecret !== null && isDriftEnvReference(nextSecret)) {
        const targetHost = this.resolveTargetHostFromStoredWebhook(id, nextWebhook);
        this.protectSecretField(id, 'signingSecret', nextSecret, targetHost);
      }
    } else {
      const targetHost = this.resolveTargetHostFromStoredWebhook(id, nextWebhook);
      nextSecret = this.protectSecretField(id, 'signingSecret', parsed.signingSecret, targetHost);
    }

    this.atomically('ee_drift_update', () => {
      this.db
        .prepare(
          `UPDATE ee_drift_channels
           SET name = ?, type = ?, webhook_url = ?, webhook_preview = ?, signing_secret = ?, enabled = ?, rules = ?, cooldown_minutes = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          nextName,
          nextType,
          nextWebhook,
          nextPreview,
          nextSecret,
          nextEnabled,
          nextRules,
          nextCooldown,
          nowIso,
          id,
        );
      if (nextEnabled === 0) {
        this.db.prepare('DELETE FROM ee_drift_pending_events WHERE channel_id = ?').run(id);
      } else if (parsed.rules) {
        const rules = new Set(parsed.rules);
        const unsubscribed = this.listPendingEvents(id).filter((event) => !rules.has(event.rule));
        this.deletePendingEvents(id, unsubscribed.map((event) => event.fingerprint));
      }
    });

    return this.getChannelSummary(id)!;
  }

  deleteChannel(id: string): boolean {
    this.ensureTables();
    return this.atomically('ee_drift_delete', () => {
      const result = this.db.prepare('DELETE FROM ee_drift_channels WHERE id = ?').run(id);
      this.db.prepare('DELETE FROM ee_drift_cooldowns WHERE channel_id = ?').run(id);
      this.db.prepare('DELETE FROM ee_drift_pending_events WHERE channel_id = ?').run(id);
      return Number(result.changes) > 0;
    });
  }

  recordDelivery(delivery: DriftDelivery): void {
    this.ensureTables();
    this.atomically('ee_drift_record', () => {
      this.db
        .prepare(
          `INSERT INTO ee_drift_deliveries (
            id, channel_id, channel_name, channel_type, timestamp, test, status, http_status, event_count, rules, summary, error
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          delivery.id,
          delivery.channelId,
          delivery.channelName,
          delivery.channelType,
          delivery.timestamp,
          delivery.test ? 1 : 0,
          delivery.status,
          delivery.httpStatus ?? null,
          delivery.eventCount,
          JSON.stringify(delivery.rules),
          delivery.summary,
          delivery.error ?? null,
        );

      this.db
        .prepare(
          `UPDATE ee_drift_channels
           SET last_delivery_at = ?, last_delivery_status = ?
           WHERE id = ?`,
        )
        .run(delivery.timestamp, delivery.status, delivery.channelId);

      this.db
        .prepare(
          `DELETE FROM ee_drift_deliveries
           WHERE rowid NOT IN (
             SELECT rowid FROM ee_drift_deliveries
             ORDER BY timestamp DESC, rowid DESC
             LIMIT ?
           )`,
        )
        .run(MAX_DELIVERY_HISTORY);
    });
  }

  listDeliveries(limit = 50): DriftDelivery[] {
    this.ensureTables();
    const clampedLimit = Math.max(1, Math.min(MAX_DELIVERY_HISTORY, Math.floor(limit)));
    const rows = this.db
      .prepare(
        `SELECT * FROM ee_drift_deliveries
         ORDER BY timestamp DESC, rowid DESC
         LIMIT ?`,
      )
      .all(clampedLimit) as Row[];

    return rows.map((row): DriftDelivery => {
      const httpStatus = row.http_status !== null ? Number(row.http_status) : undefined;
      const error = row.error !== null ? String(row.error) : undefined;
      const rules = (JSON.parse(String(row.rules)) as unknown[]).map((r) => driftRuleTypeSchema.parse(r));
      const status: DriftDeliveryStatus = driftDeliveryStatusSchema.parse(String(row.status));
      return {
        id: String(row.id),
        channelId: String(row.channel_id),
        channelName: String(row.channel_name),
        channelType: driftChannelTypeSchema.parse(String(row.channel_type)),
        timestamp: String(row.timestamp),
        test: Number(row.test) === 1,
        status,
        ...(httpStatus !== undefined ? { httpStatus } : {}),
        eventCount: Number(row.event_count),
        rules,
        summary: String(row.summary),
        ...(error !== undefined ? { error } : {}),
      };
    });
  }

  getCooldownTimestamp(channelId: string, fingerprint: string): number | undefined {
    this.ensureTables();
    const row = this.db
      .prepare('SELECT last_sent_ms FROM ee_drift_cooldowns WHERE channel_id = ? AND fingerprint = ?')
      .get(channelId, fingerprint) as Row | undefined;
    if (!row || row.last_sent_ms === null) return undefined;
    return Number(row.last_sent_ms);
  }

  /**
   * Saves the new baseline and queues its events in one step. The next sync compares with this
   * baseline, so an event that is not queued here is lost if its delivery fails or the process stops.
   */
  commitDrift(
    snapshot: DriftSnapshot,
    queued: ReadonlyArray<{ channelId: string; events: readonly DriftEvent[] }>,
    nowIso: string,
  ): void {
    this.ensureTables();
    this.atomically('ee_drift_commit', () => {
      this.saveBaseline(snapshot, nowIso);
      const insert = this.db.prepare(
        `INSERT INTO ee_drift_pending_events (channel_id, fingerprint, event_json, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(channel_id, fingerprint) DO UPDATE
         SET event_json = excluded.event_json, created_at = excluded.created_at`,
      );
      for (const { channelId, events } of queued) {
        for (const event of events) {
          insert.run(channelId, event.fingerprint, JSON.stringify(event), nowIso);
        }
      }
    });
  }

  listPendingEvents(channelId: string): DriftEvent[] {
    this.ensureTables();
    const rows = this.db
      .prepare(
        `SELECT fingerprint, event_json FROM ee_drift_pending_events
         WHERE channel_id = ? ORDER BY created_at ASC, rowid ASC`,
      )
      .all(channelId) as Row[];
    return rows.flatMap((row) => {
      const event = parseStoredJson(driftEventSchema, String(row.event_json));
      if (event) return [event];
      console.warn(`[ee/drift] Deleted an unreadable pending event of channel ${channelId}.`);
      this.deletePendingEvents(channelId, [String(row.fingerprint)]);
      return [];
    });
  }

  private deletePendingEvents(channelId: string, fingerprints: readonly string[]): void {
    const remove = this.db.prepare(
      'DELETE FROM ee_drift_pending_events WHERE channel_id = ? AND fingerprint = ?',
    );
    for (const fingerprint of fingerprints) remove.run(channelId, fingerprint);
  }

  /** Starts cooldowns (unless skipped after erasure) and removes only the exact delivered event instances. */
  completePendingEvents(
    channelId: string,
    delivered: ReadonlyArray<{ fingerprint: string; eventId: string; subjects: readonly string[]; recordCooldown: boolean }>,
    sentAtMs: number,
  ): void {
    this.ensureTables();
    this.atomically('ee_drift_complete', () => {
      const startCooldown = this.db.prepare(
        `INSERT INTO ee_drift_cooldowns (channel_id, fingerprint, last_sent_ms, subject)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(channel_id, fingerprint) DO UPDATE
         SET last_sent_ms = excluded.last_sent_ms, subject = excluded.subject`,
      );
      const removeDelivered = this.db.prepare(
        `DELETE FROM ee_drift_pending_events
         WHERE channel_id = ? AND fingerprint = ? AND json_extract(event_json, '$.id') = ?`,
      );
      for (const item of delivered) {
        if (item.recordCooldown) {
          startCooldown.run(channelId, item.fingerprint, sentAtMs, item.subjects.join('\n'));
        }
        removeDelivered.run(channelId, item.fingerprint, item.eventId);
      }
    });
  }

  /** Keeps the newest events of a failing channel. Within one sync, high severity comes first. */
  trimPendingEvents(channelId: string): void {
    this.ensureTables();
    const { changes } = this.db
      .prepare(
        `DELETE FROM ee_drift_pending_events
         WHERE channel_id = ? AND rowid NOT IN (
           SELECT rowid FROM ee_drift_pending_events
           WHERE channel_id = ? ORDER BY created_at DESC, rowid ASC LIMIT ?
         )`,
      )
      .run(channelId, channelId, MAX_PENDING_EVENTS_PER_CHANNEL);
    if (Number(changes) > 0) {
      console.warn(
        `[ee/drift] Dropped ${changes} undelivered event(s) of channel ${channelId} over the limit of ${MAX_PENDING_EVENTS_PER_CHANNEL}.`,
      );
    }
  }

  getBaseline(): DriftSnapshot | undefined {
    this.ensureTables();
    const row = this.db
      .prepare('SELECT snapshot_json FROM ee_drift_baseline WHERE id = 1')
      .get() as Row | undefined;
    if (!row) return undefined;
    const snapshot = parseStoredJson(driftSnapshotSchema, String(row.snapshot_json));
    if (!snapshot) {
      console.warn('[ee/drift] Deleted an unreadable drift baseline. The next sync records a new one.');
      this.db.exec('DELETE FROM ee_drift_baseline WHERE id = 1');
    }
    return snapshot;
  }

  saveBaseline(snapshot: DriftSnapshot, updatedAtIso = new Date().toISOString()): void {
    this.ensureTables();
    this.db
      .prepare(
        `INSERT INTO ee_drift_baseline (id, snapshot_json, updated_at)
         VALUES (1, ?, ?)
         ON CONFLICT(id) DO UPDATE SET snapshot_json = excluded.snapshot_json, updated_at = excluded.updated_at`,
      )
      .run(JSON.stringify(snapshot), updatedAtIso);
  }

  /** Returns the number of rows that changed. */
  eraseIdentityData(identifier: string): number {
    const trimmed = identifier.trim();
    if (trimmed.length < MIN_ERASURE_IDENTIFIER_LENGTH) {
      throw new DriftInputError(
        `Erasure identifier must be at least ${MIN_ERASURE_IDENTIFIER_LENGTH} characters.`,
      );
    }
    this.ensureTables();
    const scrub = createScrubber(trimmed);
    const mentions = (text: string): boolean => scrub(text) !== text;

    const rowsErased = this.atomically('ee_drift_erase', () => {
      let rowsChanged = 0;

      const baseline = this.getBaseline();
      if (baseline) {
        const before = JSON.stringify(baseline);
        const after = JSON.stringify(scrubDriftSnapshot(baseline, scrub));
        if (after !== before) {
          this.db.prepare('UPDATE ee_drift_baseline SET snapshot_json = ? WHERE id = 1').run(after);
          rowsChanged += 1;
        }
      }

      const deliveries = this.db.prepare('SELECT id, summary FROM ee_drift_deliveries').all() as Row[];
      const updateDelivery = this.db.prepare('UPDATE ee_drift_deliveries SET summary = ? WHERE id = ?');
      for (const row of deliveries) {
        const summary = scrub(String(row.summary));
        if (summary === row.summary) continue;
        updateDelivery.run(summary, row.id!);
        rowsChanged += 1;
      }

      const cooldowns = this.db.prepare('SELECT rowid, fingerprint, subject FROM ee_drift_cooldowns').all() as Row[];
      const deleteCooldown = this.db.prepare('DELETE FROM ee_drift_cooldowns WHERE rowid = ?');
      for (const row of cooldowns) {
        const text =
          row.subject !== null && row.subject !== undefined
            ? String(row.subject)
            : fingerprintSubject(String(row.fingerprint));
        if (!mentions(text)) continue;
        deleteCooldown.run(row.rowid!);
        rowsChanged += 1;
      }

      const channels = this.db
        .prepare('SELECT DISTINCT channel_id FROM ee_drift_pending_events')
        .all() as Row[];
      for (const { channel_id: channelId } of channels) {
        const erased = this.listPendingEvents(String(channelId)).filter((event) =>
          driftEventSubjects(event).some(mentions),
        );
        this.deletePendingEvents(String(channelId), erased.map((event) => event.fingerprint));
        rowsChanged += erased.length;
      }

      return rowsChanged;
    });
    this.epoch += 1;
    this.erasureLog = [...this.erasureLog, { epoch: this.epoch, needle: trimmed }].slice(-MAX_ERASURE_LOG);
    return rowsErased;
  }

  /** Read it before an async delivery, and pass it to `erasuresSince` before you store the outcome. */
  erasureEpoch(): number {
    return this.epoch;
  }

  erasuresSince(startEpoch: number): ErasureFilter {
    const missed = this.erasureLog.filter((entry) => entry.epoch > startEpoch);
    if (missed.length < this.epoch - startEpoch) {
      // The log dropped some of these erasures, so anything could name an erased identity.
      return { scrub: () => '[ERASED]', matchesFingerprint: () => true, matchesEvent: () => true };
    }
    const scrubbers = missed.map((entry) => createScrubber(entry.needle));
    const scrub = (text: string): string => scrubbers.reduce((current, apply) => apply(current), text);
    return {
      scrub,
      matchesFingerprint: (fingerprint) => {
        const subject = fingerprintSubject(fingerprint);
        return scrub(subject) !== subject;
      },
      matchesEvent: (event) => driftEventSubjects(event).some((subject) => scrub(subject) !== subject),
    };
  }

  /** Returns the number of deleted rows. */
  pruneRetention(cutoffIso: string): number {
    const cutoffMs = Date.parse(cutoffIso);
    if (!Number.isFinite(cutoffMs)) {
      throw new DriftInputError('The retention cutoff must be a valid ISO 8601 date.');
    }
    this.ensureTables();
    return this.atomically('ee_drift_prune', () => {
      const cooldowns = this.db.prepare('DELETE FROM ee_drift_cooldowns WHERE last_sent_ms < ?').run(cutoffMs);
      const deliveries = this.db
        .prepare('DELETE FROM ee_drift_deliveries WHERE timestamp < ?')
        .run(new Date(cutoffMs).toISOString());
      const pending = this.db
        .prepare('DELETE FROM ee_drift_pending_events WHERE created_at < ?')
        .run(new Date(cutoffMs).toISOString());
      return Number(cooldowns.changes) + Number(deliveries.changes) + Number(pending.changes);
    });
  }

  rotateEncryptionKey(): { channelsUpdated: number } {
    this.ensureTables();
    const keys = this.encryptionKeys;
    if (!keys) {
      throw new Error('Cannot rotate drift encryption keys because PV_ENCRYPTION_KEY is not configured.');
    }
    let channelsUpdated = 0;
    this.atomically('ee_drift_rotate', () => {
      const rows = this.db
        .prepare('SELECT id, webhook_url, signing_secret FROM ee_drift_channels')
        .all() as Row[];
      const updateStmt = this.db.prepare(
        'UPDATE ee_drift_channels SET webhook_url = ?, signing_secret = ? WHERE id = ?',
      );

      for (const row of rows) {
        const id = String(row.id);
        let nextWebhook = String(row.webhook_url);
        let nextSecret: string | null = row.signing_secret !== null ? String(row.signing_secret) : null;
        let changed = false;

        if (nextWebhook && !isDriftEnvReference(nextWebhook)) {
          const aad = `ee_drift_channels:${id}:webhookUrl`;
          const { plaintext, needsReencrypt } = decryptSecret(nextWebhook, keys, aad);
          if (needsReencrypt || !isEncryptedSecret(nextWebhook)) {
            nextWebhook = encryptSecret(plaintext, keys.primary, aad);
            changed = true;
          }
        }

        if (nextSecret && !isDriftEnvReference(nextSecret)) {
          const aad = `ee_drift_channels:${id}:signingSecret`;
          const { plaintext, needsReencrypt } = decryptSecret(nextSecret, keys, aad);
          if (needsReencrypt || !isEncryptedSecret(nextSecret)) {
            nextSecret = encryptSecret(plaintext, keys.primary, aad);
            changed = true;
          }
        }

        if (changed) {
          updateStmt.run(nextWebhook, nextSecret, id);
          channelsUpdated += 1;
        }
      }
    });
    return { channelsUpdated };
  }

  reconcileSecretsForPolicy(): {
    channelsEncrypted: number;
    reencrypted: number;
    encryptedPlaintext: number;
  } {
    this.ensureTables();
    const policy = secretStoragePolicy(this.env);
    let channelsEncrypted = 0;
    let reencrypted = 0;
    let encryptedPlaintext = 0;

    this.atomically('ee_drift_reconcile', () => {
      const rows = this.db
        .prepare('SELECT id, webhook_url, signing_secret FROM ee_drift_channels')
        .all() as Row[];
      const updateStmt = this.db.prepare(
        'UPDATE ee_drift_channels SET webhook_url = ?, signing_secret = ? WHERE id = ?',
      );

      const reconcileField = (
        id: string,
        field: 'webhookUrl' | 'signingSecret',
        value: string,
      ): { value: string; kind: 'none' | 'reencrypted' | 'plaintext' } => {
        if (!value || isDriftEnvReference(value)) {
          return { value, kind: 'none' };
        }
        if (policy === 'managed_only') {
          throw new Error(
            `Drift channel "${id}" field "${field}" contains an inline secret, which violates PV_REQUIRE_MANAGED_SECRETS=true. Migrate it to an env:PV_* reference before starting.`,
          );
        }
        const aad = `ee_drift_channels:${id}:${field}`;
        if (isEncryptedSecret(value)) {
          const { plaintext, needsReencrypt } = decryptSecret(value, this.encryptionKeys, aad);
          if (needsReencrypt && this.encryptionKeys) {
            return { value: encryptSecret(plaintext, this.encryptionKeys.primary, aad), kind: 'reencrypted' };
          }
          return { value, kind: 'none' };
        }
        if (this.encryptionKeys) {
          return { value: encryptSecret(value, this.encryptionKeys.primary, aad), kind: 'plaintext' };
        }
        if (policy === 'encrypted_required') {
          throw new Error(
            `Drift channel "${id}" field "${field}" contains a legacy plaintext secret without PV_ENCRYPTION_KEY configured.`,
          );
        }
        return { value, kind: 'none' };
      };

      for (const row of rows) {
        const id = String(row.id);
        const webhookRes = reconcileField(id, 'webhookUrl', String(row.webhook_url));
        const secretRaw = row.signing_secret !== null ? String(row.signing_secret) : null;
        const secretRes =
          secretRaw !== null
            ? reconcileField(id, 'signingSecret', secretRaw)
            : { value: null, kind: 'none' as const };

        if (webhookRes.kind === 'reencrypted') reencrypted += 1;
        else if (webhookRes.kind === 'plaintext') encryptedPlaintext += 1;

        if (secretRes.kind === 'reencrypted') reencrypted += 1;
        else if (secretRes.kind === 'plaintext') encryptedPlaintext += 1;

        if (webhookRes.kind !== 'none' || secretRes.kind !== 'none') {
          updateStmt.run(webhookRes.value, secretRes.value, id);
          channelsEncrypted += 1;
        }
      }
    });
    return { channelsEncrypted, reencrypted, encryptedPlaintext };
  }
}
