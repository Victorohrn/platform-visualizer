// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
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
import {
  DriftInputError,
  DriftNotFoundError,
  driftChannelCreateSchema,
  driftChannelTypeSchema,
  driftChannelUpdateSchema,
  driftDeliveryStatusSchema,
  driftRuleTypeSchema,
  driftSnapshotSchema,
  type DriftChannelCreateInput,
  type DriftChannelSummary,
  type DriftChannelType,
  type DriftChannelUpdateInput,
  type DriftDelivery,
  type DriftDeliveryStatus,
  type DriftRuleType,
  type DriftSnapshot,
} from './drift-types.ts';

const MAX_DELIVERY_HISTORY = 200;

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
    return `${parsed.protocol}//${parsed.host}/•••`;
  } catch {
    return '•••';
  }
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
        last_delivery_status TEXT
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
        PRIMARY KEY (channel_id, fingerprint)
      );

      CREATE TABLE IF NOT EXISTS ee_drift_baseline (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        snapshot_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    this.tablesInitialized = true;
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
      this.validateEnvRef(value, field, targetHost);
      return value.trim();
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
    const storedWebhook = String(row.webhook_url);
    const unmaskedWebhook = this.unprotectSecretField(id, 'webhookUrl', storedWebhook);
    const rules = (JSON.parse(String(row.rules)) as unknown[]).map((r) => driftRuleTypeSchema.parse(r));
    const lastDeliveryAt = row.last_delivery_at !== null ? String(row.last_delivery_at) : undefined;
    const lastDeliveryStatus =
      row.last_delivery_status !== null
        ? driftDeliveryStatusSchema.parse(String(row.last_delivery_status))
        : undefined;

    return {
      id,
      name: String(row.name),
      type: driftChannelTypeSchema.parse(String(row.type)),
      enabled: Number(row.enabled) === 1,
      rules,
      cooldownMinutes: Number(row.cooldown_minutes),
      webhookPreview: maskWebhookUrl(unmaskedWebhook),
      signingSecretConfigured: Boolean(row.signing_secret && String(row.signing_secret).length > 0),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      ...(lastDeliveryAt !== undefined ? { lastDeliveryAt } : {}),
      ...(lastDeliveryStatus !== undefined ? { lastDeliveryStatus } : {}),
    };
  }

  private rowToCredentials(row: Row): DriftChannelCredentials {
    const id = String(row.id);
    const webhookUrl = this.unprotectSecretField(id, 'webhookUrl', String(row.webhook_url));
    const signingSecret =
      row.signing_secret !== null && String(row.signing_secret).length > 0
        ? this.unprotectSecretField(id, 'signingSecret', String(row.signing_secret))
        : undefined;
    const rules = (JSON.parse(String(row.rules)) as unknown[]).map((r) => driftRuleTypeSchema.parse(r));
    return {
      id,
      name: String(row.name),
      type: driftChannelTypeSchema.parse(String(row.type)),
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

  listEnabledChannelCredentials(): DriftChannelCredentials[] {
    this.ensureTables();
    const rows = this.db
      .prepare('SELECT * FROM ee_drift_channels WHERE enabled = 1 ORDER BY created_at ASC, id ASC')
      .all() as Row[];
    return rows.map((row) => this.rowToCredentials(row));
  }

  createChannel(input: DriftChannelCreateInput, nowIso = new Date().toISOString()): DriftChannelSummary {
    this.ensureTables();
    const parsed = driftChannelCreateSchema.parse(input);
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
          id, name, type, webhook_url, signing_secret, enabled, rules, cooldown_minutes, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        parsed.name,
        parsed.type,
        storedWebhook,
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
    const nextEnabled = parsed.enabled !== undefined ? (parsed.enabled ? 1 : 0) : Number(existing.enabled);
    const nextRules = parsed.rules !== undefined ? JSON.stringify(parsed.rules) : String(existing.rules);
    const nextCooldown = parsed.cooldownMinutes ?? Number(existing.cooldown_minutes);

    const nextWebhook =
      parsed.webhookUrl !== undefined
        ? this.protectSecretField(id, 'webhookUrl', parsed.webhookUrl)
        : String(existing.webhook_url);
    const targetHost = this.resolveTargetHostFromStoredWebhook(id, nextWebhook);

    let nextSecret: string | null;
    if (parsed.signingSecret === undefined) {
      nextSecret = existing.signing_secret !== null ? String(existing.signing_secret) : null;
    } else if (parsed.signingSecret === '') {
      nextSecret = null;
    } else {
      nextSecret = this.protectSecretField(id, 'signingSecret', parsed.signingSecret, targetHost);
    }

    this.db
      .prepare(
        `UPDATE ee_drift_channels
         SET name = ?, type = ?, webhook_url = ?, signing_secret = ?, enabled = ?, rules = ?, cooldown_minutes = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(nextName, nextType, nextWebhook, nextSecret, nextEnabled, nextRules, nextCooldown, nowIso, id);

    return this.getChannelSummary(id)!;
  }

  deleteChannel(id: string): boolean {
    this.ensureTables();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = this.db.prepare('DELETE FROM ee_drift_channels WHERE id = ?').run(id);
      this.db.prepare('DELETE FROM ee_drift_cooldowns WHERE channel_id = ?').run(id);
      this.db.exec('COMMIT');
      return Number(result.changes) > 0;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  recordDelivery(delivery: DriftDelivery): void {
    this.ensureTables();
    this.db.exec('BEGIN IMMEDIATE');
    try {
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

      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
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

  setCooldownTimestamps(channelId: string, fingerprints: readonly string[], sentAtMs: number): void {
    if (fingerprints.length === 0) return;
    this.ensureTables();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const stmt = this.db.prepare(
        `INSERT INTO ee_drift_cooldowns (channel_id, fingerprint, last_sent_ms)
         VALUES (?, ?, ?)
         ON CONFLICT(channel_id, fingerprint) DO UPDATE SET last_sent_ms = excluded.last_sent_ms`,
      );
      for (const fingerprint of fingerprints) {
        stmt.run(channelId, fingerprint, sentAtMs);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  getBaseline(): DriftSnapshot | undefined {
    this.ensureTables();
    const row = this.db
      .prepare('SELECT snapshot_json FROM ee_drift_baseline WHERE id = 1')
      .get() as Row | undefined;
    if (!row) return undefined;
    return driftSnapshotSchema.parse(JSON.parse(String(row.snapshot_json)));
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

  rotateEncryptionKey(): { channelsUpdated: number } {
    this.ensureTables();
    if (!this.encryptionKeys) {
      throw new Error('Cannot rotate drift encryption keys because PV_ENCRYPTION_KEY is not configured.');
    }
    let channelsUpdated = 0;
    this.db.exec('BEGIN IMMEDIATE');
    try {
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
          const { plaintext, needsReencrypt } = decryptSecret(nextWebhook, this.encryptionKeys, aad);
          if (needsReencrypt || !isEncryptedSecret(nextWebhook)) {
            nextWebhook = encryptSecret(plaintext, this.encryptionKeys.primary, aad);
            changed = true;
          }
        }

        if (nextSecret && !isDriftEnvReference(nextSecret)) {
          const aad = `ee_drift_channels:${id}:signingSecret`;
          const { plaintext, needsReencrypt } = decryptSecret(nextSecret, this.encryptionKeys, aad);
          if (needsReencrypt || !isEncryptedSecret(nextSecret)) {
            nextSecret = encryptSecret(plaintext, this.encryptionKeys.primary, aad);
            changed = true;
          }
        }

        if (changed) {
          updateStmt.run(nextWebhook, nextSecret, id);
          channelsUpdated += 1;
        }
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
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

    this.db.exec('BEGIN IMMEDIATE');
    try {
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
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { channelsEncrypted, reencrypted, encryptedPlaintext };
  }
}
