import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { advisorReportSchema, storedAdvisorConfigSchema, type AdvisorReport, type StoredAdvisorConfig } from '../shared/advisor.ts';
import type { EeSecretHooks } from '../shared/ee.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  auditEventSchema,
  entityChangeSchema,
  incidentSchema,
  isActiveIncidentStatus,
  monitoringConfigSchema,
  observedEntityStatesSchema,
  playbookSchema,
  remediationLedgerEntrySchema,
  type AuditEvent,
  type AuditOutcome,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type ObservedEntityState,
  type Playbook,
  type RemediationLedgerEntry,
} from '../shared/monitoring.ts';
import { snapshotSchema, type Config, type Snapshot } from './connectors/contract.ts';
import {
  decryptSecret,
  encryptSecret,
  isEncryptedSecret,
  isEnterpriseMode,
  isEnvReference,
  isHashedPushToken,
  loadAuditHmacKeys,
  loadEncryptionKeys,
  secretStoragePolicy,
  type AuditHmacKeyRing,
  type EncryptionKeyRing,
} from './crypto.ts';
import { isSensitiveKey, redactRecord, redactText } from './monitoring/redact.ts';
import { classify, normalizeAddress } from './net.ts';
import {
  EXCLUSIVE_KEYS,
  RESERVED_AUTHORITATIVE_KEY_PREFIXES,
  analyzeResolutionContext,
  type Source,
} from './resolve.ts';

export class IncidentConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IncidentConflictError';
  }
}

export class RetentionPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RetentionPolicyError';
  }
}

export const failureStreakEntrySchema = z.object({
  count: z.number().int().nonnegative(),
  lastObservationAt: z.string().optional(),
  failingSourceStamps: z.record(z.string(), z.string()).optional(),
  incidentOpened: z.boolean().optional(),
  lastStatus: z.string().optional(),
  firstDownAt: z.string().optional(),
});
export type FailureStreakEntry = z.infer<typeof failureStreakEntrySchema>;

export interface ReserveRemediationBudgetOptions {
  sinceIso: string;
  maxAttemptsPerEntity: number;
  maxMutationsPerHour: number;
  maxRows?: number;
  claimTarget?: {
    incidentId: string;
    reconciledBudgetKey: string;
  };
}

export type ReserveRemediationBudgetResult =
  | { ok: true }
  | { ok: false; reason: 'entity_limit' | 'global_limit'; count: number; limit: number }
  | { ok: false; reason: 'duplicate_operation_id'; operationId: string; existingOutcome: string }
  | {
      ok: false;
      reason: 'active_incident_conflict';
      conflictingIncidentId: string;
      conflictingStatus: string;
    };

export interface BeginRemediationExecutionParams {
  incident: Incident;
  expectedVersion: number;
  reconciledBudgetKey: string;
  ledgerEntries: readonly RemediationLedgerEntry[];
  budgetOptions: ReserveRemediationBudgetOptions;
}

export type BeginRemediationExecutionResult =
  | { ok: true; incident: Incident }
  | {
      ok: false;
      reason: 'active_incident_conflict';
      conflictingIncidentId: string;
      conflictingStatus: string;
    }
  | { ok: false; reason: 'duplicate_operation_id'; operationId: string; existingOutcome: string }
  | { ok: false; reason: 'entity_limit' | 'global_limit'; count: number; limit: number };

export type ClaimReconciledTargetResult =
  | { ok: true; incident: Incident }
  | { ok: false; conflictingIncidentId: string; conflictingStatus: string };

export interface CommitRemediationOutcomeItem {
  operationId: string;
  ledgerOutcome: RemediationLedgerEntry['outcome'];
  auditEvent?: AuditEvent;
  onlyIfLedgerExecuting?: boolean;
}

export interface CommitRemediationOutcomeParams extends CommitRemediationOutcomeItem {
  incident: Incident;
  expectedVersion: number;
  additionalOutcomes?: readonly CommitRemediationOutcomeItem[];
}

export interface CommitRemediationOutcomeResult {
  incident: Incident;
  auditRecorded: boolean;
}

const failureStreakEntriesSchema = z.record(z.string(), failureStreakEntrySchema);
const failureStreaksStorageSchema = z.record(
  z.string(),
  z.union([failureStreakEntrySchema, z.number().int().nonnegative()]),
);

const MAX_NON_EXECUTED_TERMINAL_INCIDENTS = 500;
const MAX_AUDIT_LOG_ROWS = 100_000;
const MAX_AUDIT_DENIAL_ROWS = 2_000;
const MAX_COALESCED_TARGETS = 50;
const DEFAULT_DENIAL_COALESCE_WINDOW_MS = 60_000;
const MAX_REMEDIATION_LEDGER_ROWS = 5_000;
const SCHEMA_VERSION = 9;

export interface StoreOptions {
  auditStdout?: (line: string) => void;
  encryptionKeys?: EncryptionKeyRing;
  auditHmacKey?: Buffer;
  auditHmacKeys?: AuditHmacKeyRing;
  secretKeysByType?: ReadonlyMap<string, ReadonlySet<string>>;
}

export interface AppendAuditEventOptions {
  denialCoalesceWindowMs?: number;
  maxDenialRows?: number;
}

export interface AuditChainVerification {
  valid: boolean;
  checked: number;
  brokenAtId?: string;
}

export interface AuditIntegrityStatus extends AuditChainVerification {
  keyed: boolean;
  anchor: string;
  denialsChecked: number;
  denialsValid: boolean;
  checkedAt: string;
}

export interface RetentionPruneOptions {
  auditDays?: number;
  advisorDays?: number;
  incidentDays?: number;
  changeDays?: number;
  now?: Date;
}

export interface RetentionPruneResult {
  auditDeleted: number;
  advisorReportsDeleted: number;
  incidentsDeleted: number;
  changesDeleted: number;
  eeRecordsDeleted: number;
}

export interface ErasureResult {
  snapshotsUpdated: number;
  advisorReportsUpdated: number;
  incidentsUpdated: number;
  entityChangesUpdated: number;
  entityStatesUpdated: number;
  connectorMetadataUpdated: number;
  eeRecordsUpdated: number;
  skippedActiveIncidents: number;
}

export interface SecretReconciliationResult {
  connectorsEncrypted: number;
  pushTokensHashed: number;
  advisorEncrypted: boolean;
  eeSecretsReencrypted: number;
  eeSecretsEncryptedPlaintext: number;
}

export type KeyRotationResult = {
  connectorsUpdated: number;
  advisorUpdated: boolean;
  eeSecretsUpdated: number;
};

export function hasProtectedRemediation(incident: Pick<Incident, 'plannedRemediations'>): 0 | 1 {
  return incident.plannedRemediations.some(
    (item) => item.status === 'executed' || item.status === 'executing' || item.status === 'uncertain',
  )
    ? 1
    : 0;
}

export interface StoredConnector {
  id: string;
  type: string;
  name: string;
  enabled: boolean;
  intervalMinutes: number;
  config: Config;
  lastAttemptAt?: string;
  lastSuccessAt?: string;
  lastError?: string;
  warnings: string[];
}

export type ConnectorSettings = Pick<StoredConnector, 'type' | 'name' | 'enabled' | 'intervalMinutes' | 'config'>;

type Row = Record<string, string | number | null>;

export class Store {
  private readonly db: DatabaseSync;
  private readonly dbFile: string;
  private readonly auditStdout?: (line: string) => void;
  private readonly encryptionKeys?: EncryptionKeyRing;
  private readonly auditHmacKeys?: AuditHmacKeyRing;
  private readonly secretKeysByType = new Map<string, ReadonlySet<string>>();
  private readonly eeSecretHooks: EeSecretHooks[] = [];
  private snapshotRev = 0;

  private get auditHmacKey(): Buffer | undefined {
    return this.auditHmacKeys?.primary;
  }

  constructor(dataDirectory: string, options: StoreOptions = {}) {
    this.auditStdout = options.auditStdout;
    this.encryptionKeys = options.encryptionKeys ?? loadEncryptionKeys();
    this.auditHmacKeys =
      options.auditHmacKeys ??
      (options.auditHmacKey ? { primary: options.auditHmacKey } : loadAuditHmacKeys());
    if (options.secretKeysByType) {
      for (const [type, keys] of options.secretKeysByType) {
        this.secretKeysByType.set(type, keys);
      }
    }
    const inMemory = dataDirectory === ':memory:';
    if (!inMemory) {
      mkdirSync(dataDirectory, { recursive: true, mode: 0o700 });
      try {
        chmodSync(dataDirectory, 0o700);
      } catch {
        // Directory may be a root-owned mountpoint (e.g. Kubernetes PVC).
      }
      this.dbFile = join(dataDirectory, 'platform-visualizer.db');
    } else {
      this.dbFile = ':memory:';
    }
    this.db = new DatabaseSync(this.dbFile);
    this.db.exec(`
      ${inMemory ? '' : 'PRAGMA journal_mode = WAL;'}
      PRAGMA secure_delete = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS connectors (
        position INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL,
        name TEXT NOT NULL,
        enabled INTEGER NOT NULL,
        interval_minutes INTEGER NOT NULL,
        config TEXT NOT NULL,
        last_attempt_at TEXT,
        last_success_at TEXT,
        last_error TEXT,
        warnings TEXT NOT NULL DEFAULT '[]',
        snapshot TEXT
      ) STRICT;
      CREATE TABLE IF NOT EXISTS advisor_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        config TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS advisor_reports (
        id TEXT PRIMARY KEY,
        generated_at TEXT NOT NULL,
        report TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS monitoring_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        config TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS playbooks (
        id TEXT PRIMARY KEY,
        playbook TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        entity_id TEXT NOT NULL,
        canonical_target_key TEXT,
        reconciled_budget_key TEXT,
        status TEXT NOT NULL,
        opened_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        has_protected_remediation INTEGER NOT NULL DEFAULT 0,
        incident TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_incidents_entity_status ON incidents (entity_id, status);
      CREATE INDEX IF NOT EXISTS idx_incidents_updated_at ON incidents (updated_at DESC);
      CREATE TABLE IF NOT EXISTS entity_states (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        states TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS entity_changes (
        id TEXT PRIMARY KEY,
        entity_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        change TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_entity_changes_timestamp ON entity_changes (timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_entity_changes_entity_timestamp ON entity_changes (entity_id, timestamp DESC);
      CREATE TABLE IF NOT EXISTS audit_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        auth_mode TEXT,
        client_ip TEXT,
        request_id TEXT,
        user_agent TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        outcome TEXT NOT NULL,
        detail TEXT NOT NULL,
        metadata TEXT,
        prev_hash TEXT,
        entry_hash TEXT
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log (timestamp DESC, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_log_outcome_ts ON audit_log (outcome, timestamp DESC, seq DESC);
      CREATE TABLE IF NOT EXISTS audit_denials (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        first_timestamp TEXT NOT NULL,
        actor TEXT NOT NULL,
        role TEXT NOT NULL,
        auth_mode TEXT,
        client_ip TEXT,
        request_id TEXT,
        user_agent TEXT,
        action TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        detail TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 1,
        metadata TEXT,
        entry_hash TEXT
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_audit_denials_actor_action_ts ON audit_denials (actor, action, timestamp DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_denials_timestamp ON audit_denials (timestamp DESC, seq DESC);
      CREATE TABLE IF NOT EXISTS remediation_ledger (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        canonical_target_key TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        incident_id TEXT NOT NULL,
        operation_id TEXT NOT NULL,
        action TEXT NOT NULL,
        outcome TEXT NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS idx_remediation_ledger_target_ts ON remediation_ledger (canonical_target_key, timestamp DESC, seq DESC);
      CREATE INDEX IF NOT EXISTS idx_remediation_ledger_ts ON remediation_ledger (timestamp DESC, seq DESC);
      CREATE TABLE IF NOT EXISTS failure_streaks (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        streaks TEXT NOT NULL,
        updated_at TEXT NOT NULL
      ) STRICT;
    `);
    const initialUserVersion = Number(
      (this.db.prepare('PRAGMA user_version').get() as Row | undefined)?.user_version ?? 0,
    );
    const wasEmptyBeforeMigration = !this.hasAnyPersistedRows();
    const deferV9Upgrade =
      initialUserVersion > 0 &&
      initialUserVersion < SCHEMA_VERSION &&
      Boolean(this.auditHmacKeys) &&
      !this.getAuditMetaValue('chain_checkpoint_hmac');
    this.migrateSchema(deferV9Upgrade);
    this.initializeOrMigrateAuditCheckpoint(initialUserVersion, wasEmptyBeforeMigration, deferV9Upgrade);
    this.hardenDbFiles();
  }

  private hasAnyPersistedRows(): boolean {
    const tables = [
      'connectors',
      'advisor_config',
      'advisor_reports',
      'monitoring_config',
      'playbooks',
      'incidents',
      'entity_states',
      'entity_changes',
      'audit_log',
      'audit_denials',
      'remediation_ledger',
      'failure_streaks',
    ];
    for (const table of tables) {
      const row = this.db.prepare(`SELECT 1 AS present FROM ${table} LIMIT 1`).get() as Row | undefined;
      if (row) return true;
    }
    try {
      const seqRow = this.db.prepare('SELECT 1 AS present FROM sqlite_sequence LIMIT 1').get() as Row | undefined;
      if (seqRow) return true;
    } catch {
      // sqlite_sequence does not exist on a fresh database before AUTOINCREMENT inserts.
    }
    return false;
  }

  private initializeOrMigrateAuditCheckpoint(
    initialUserVersion: number,
    wasEmptyBeforeMigration: boolean,
    deferV9Upgrade: boolean,
  ): void {
    if (!this.auditHmacKeys) return;
    const migrateFlagSet = process.env.PV_MIGRATE_AUDIT_CHECKPOINT?.trim().toLowerCase() === 'true';
    if (this.getAuditMetaValue('chain_checkpoint_hmac')) {
      if (migrateFlagSet) {
        console.error(
          JSON.stringify({
            type: 'security_alert',
            alert: 'audit_checkpoint_migration_flag_left_set',
            detail: 'PV_MIGRATE_AUDIT_CHECKPOINT=true is set on an already-initialized v9 database. Remove this one-time migration flag.',
          }),
        );
      }
      return;
    }

    // Brand-new database: establish the initial signed empty checkpoint and emit a deterministic
    // lifecycle event to stdout so external SIEM detects unexpected database re-initialization.
    if (initialUserVersion === 0 && wasEmptyBeforeMigration && this.getAuditChainAnchor() === 'genesis') {
      this.updateAuditCheckpointInTransaction();
      console.log(
        JSON.stringify({
          type: 'audit_lifecycle',
          event: 'audit_checkpoint_genesis_initialized',
          timestamp: new Date().toISOString(),
          anchor: 'genesis',
          schemaVersion: SCHEMA_VERSION,
        }),
      );
      return;
    }

    // Explicit, operator-authorized one-time migration from a legacy pre-v9 database (schema v1..v8)
    // that predates signed checkpoints. Gated behind PV_MIGRATE_AUDIT_CHECKPOINT=true so a local
    // DB-write attacker cannot launder a wipe or truncation by downgrading PRAGMA user_version.
    // The user_version bump to v9 and initial checkpoint are committed atomically ONLY if every
    // existing audit_log and audit_denials row verifies cryptographically, allowing safe retry if
    // the operator supplied the wrong historical key on the first attempt.
    if (deferV9Upgrade && migrateFlagSet) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        const rowsCheck = this.verifyAuditLogRowsOnly();
        const denialsCheck = this.verifyAuditDenialRowsOnly();
        if (!rowsCheck.valid || !denialsCheck.valid) {
          this.db.exec('ROLLBACK');
          console.error(
            JSON.stringify({
              type: 'security_alert',
              alert: 'audit_checkpoint_legacy_migration_failed',
              fromSchemaVersion: initialUserVersion,
              rowsValid: rowsCheck.valid,
              denialsValid: denialsCheck.valid,
              ...(rowsCheck.brokenAtId ? { brokenAtId: rowsCheck.brokenAtId } : {}),
            }),
          );
          return;
        }
        this.updateAuditCheckpointInTransaction();
        const migratedEvent = this.insertAuditLogInTransaction({
          id: `mig-${randomBytes(12).toString('hex')}`,
          timestamp: new Date().toISOString(),
          actor: 'system-migration',
          role: 'admin',
          authMode: 'system',
          action: 'admin.audit.checkpoint_migrated',
          targetType: 'audit_log',
          targetId: 'checkpoint',
          outcome: 'succeeded',
          detail: `Initialized signed v9 audit checkpoint from schema v${initialUserVersion} (${rowsCheck.checked} operational rows, ${denialsCheck.checked} denial rows verified)`,
          metadata: {
            fromSchemaVersion: initialUserVersion,
            verifiedAuditRows: rowsCheck.checked,
            verifiedDenialRows: denialsCheck.checked,
          },
        });
        this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
        this.db.exec('COMMIT');
        this.emitAuditStdout(migratedEvent);
        console.error(
          JSON.stringify({
            type: 'security_alert',
            alert: 'audit_checkpoint_legacy_migration_completed',
            fromSchemaVersion: initialUserVersion,
            verifiedAuditRows: rowsCheck.checked,
            verifiedDenialRows: denialsCheck.checked,
          }),
        );
      } catch (error) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Already rolled back.
        }
        throw error;
      }
    }
  }

  private hardenDbFiles(): void {
    if (this.dbFile === ':memory:') return;
    for (const candidate of [this.dbFile, `${this.dbFile}-wal`, `${this.dbFile}-shm`]) {
      if (existsSync(candidate)) {
        try {
          chmodSync(candidate, 0o600);
        } catch {
          // Best-effort hardening if file was concurrently checkpointed.
        }
      }
    }
  }

  registerSecretKeys(type: string, keys: ReadonlySet<string>): void {
    this.secretKeysByType.set(type, keys);
  }

  private isConnectorSecretField(type: string, key: string): boolean {
    const known = this.secretKeysByType.get(type);
    if (known) return known.has(key);
    return isSensitiveKey(key);
  }

  private protectConnectorConfig(id: string, type: string, config: Config): Config {
    const policy = secretStoragePolicy();
    const out: Config = {};
    for (const [key, value] of Object.entries(config)) {
      if (typeof value !== 'string' || value === '' || !this.isConnectorSecretField(type, key)) {
        out[key] = value;
        continue;
      }
      if (isEnvReference(value)) {
        out[key] = value;
        continue;
      }
      if (isEncryptedSecret(value)) {
        throw new Error(
          `Connector secret field "${key}" cannot accept raw encrypted storage envelopes (enc:v1:). Supply a plaintext secret or env:PV_* reference.`,
        );
      }
      if (policy === 'managed_only') {
        throw new Error(
          `Inline secret for connector field "${key}" is rejected by PV_REQUIRE_MANAGED_SECRETS=true. Reference an env:PV_* variable instead.`,
        );
      }
      if (isHashedPushToken(value)) {
        if (type === 'push' && key === 'token') {
          out[key] = value;
          continue;
        }
        throw new Error(
          `Connector secret field "${key}" cannot accept raw hashed push token envelopes (scrypt:v1:).`,
        );
      }
      if (this.encryptionKeys) {
        out[key] = encryptSecret(value, this.encryptionKeys.primary, `connectors:${id}:${key}`);
      } else if (policy === 'encrypted_required') {
        throw new Error(
          `Cannot store plaintext secret for connector field "${key}" without PV_ENCRYPTION_KEY. Configure PV_ENCRYPTION_KEY or use an env:PV_* reference.`,
        );
      } else {
        out[key] = value;
      }
    }
    return out;
  }

  private unprotectConnectorConfig(id: string, type: string, config: Config): Config {
    const out: Config = {};
    for (const [key, value] of Object.entries(config)) {
      if (typeof value === 'string' && this.isConnectorSecretField(type, key) && isEncryptedSecret(value)) {
        out[key] = decryptSecret(value, this.encryptionKeys, `connectors:${id}:${key}`).plaintext;
      } else {
        out[key] = value;
      }
    }
    return out;
  }

  private protectAdvisorConfig(config: StoredAdvisorConfig): StoredAdvisorConfig {
    const apiKey = config.apiKey;
    if (!apiKey || isEnvReference(apiKey)) {
      return config;
    }
    if (isEncryptedSecret(apiKey) || isHashedPushToken(apiKey)) {
      throw new Error(
        'AI API key cannot accept raw storage envelopes (enc:v1: / scrypt:v1:). Supply a plaintext API key or env:PV_* reference.',
      );
    }
    const policy = secretStoragePolicy();
    if (policy === 'managed_only') {
      throw new Error(
        'Inline AI API key is rejected by PV_REQUIRE_MANAGED_SECRETS=true. Use an env:PV_* or provider environment variable instead.',
      );
    }
    if (this.encryptionKeys) {
      return {
        ...config,
        apiKey: encryptSecret(apiKey, this.encryptionKeys.primary, 'advisor_config:1:apiKey'),
      };
    }
    if (policy === 'encrypted_required') {
      throw new Error(
        'Cannot store plaintext AI API key without PV_ENCRYPTION_KEY. Configure PV_ENCRYPTION_KEY or use an env:PV_* reference.',
      );
    }
    return config;
  }

  private unprotectAdvisorConfig(config: StoredAdvisorConfig): StoredAdvisorConfig {
    if (!config.apiKey || !isEncryptedSecret(config.apiKey)) return config;
    return {
      ...config,
      apiKey: decryptSecret(config.apiKey, this.encryptionKeys, 'advisor_config:1:apiKey').plaintext,
    };
  }

  eeDatabase(): DatabaseSync {
    return this.db;
  }

  eeEncryptionKeys(): EncryptionKeyRing | undefined {
    return this.encryptionKeys;
  }

  registerEeSecretHooks(hooks: EeSecretHooks): void {
    if (!this.eeSecretHooks.includes(hooks)) {
      this.eeSecretHooks.push(hooks);
    }
  }

  rotateEncryptionKey(): KeyRotationResult {
    if (!this.encryptionKeys) {
      throw new Error('Cannot rotate encryption keys because PV_ENCRYPTION_KEY is not configured.');
    }
    let connectorsUpdated = 0;
    let advisorUpdated = false;
    let eeSecretsUpdated = 0;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rows = this.db.prepare('SELECT id, type, config FROM connectors ORDER BY position').all() as Row[];
      const updateConn = this.db.prepare('UPDATE connectors SET config = ? WHERE id = ?');
      for (const row of rows) {
        const id = String(row.id);
        const type = String(row.type);
        const rawConfig = JSON.parse(String(row.config)) as Config;
        let changed = false;
        const next: Config = {};
        for (const [key, value] of Object.entries(rawConfig)) {
          if (typeof value !== 'string' || value === '' || !this.isConnectorSecretField(type, key)) {
            next[key] = value;
            continue;
          }
          if (isEnvReference(value) || isHashedPushToken(value)) {
            next[key] = value;
            continue;
          }
          const aad = `connectors:${id}:${key}`;
          const { plaintext, needsReencrypt } = decryptSecret(value, this.encryptionKeys, aad);
          if (needsReencrypt || !isEncryptedSecret(value)) {
            next[key] = encryptSecret(plaintext, this.encryptionKeys.primary, aad);
            changed = true;
          } else {
            next[key] = value;
          }
        }
        if (changed) {
          updateConn.run(JSON.stringify(next), id);
          connectorsUpdated += 1;
        }
      }

      const advisorRow = this.db.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as Row | undefined;
      if (advisorRow) {
        const stored = storedAdvisorConfigSchema.parse(JSON.parse(String(advisorRow.config)));
        if (stored.apiKey && !isEnvReference(stored.apiKey)) {
          const aad = 'advisor_config:1:apiKey';
          const { plaintext, needsReencrypt } = decryptSecret(stored.apiKey, this.encryptionKeys, aad);
          if (needsReencrypt || !isEncryptedSecret(stored.apiKey)) {
            const reencrypted: StoredAdvisorConfig = {
              ...stored,
              apiKey: encryptSecret(plaintext, this.encryptionKeys.primary, aad),
            };
            this.db
              .prepare('UPDATE advisor_config SET config = ?, updated_at = ? WHERE id = 1')
              .run(JSON.stringify(reencrypted), new Date().toISOString());
            advisorUpdated = true;
          }
        }
      }
      for (const hook of this.eeSecretHooks) eeSecretsUpdated += hook.rotateEncryptionKey();
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    this.hardenDbFiles();
    return { connectorsUpdated, advisorUpdated, eeSecretsUpdated };
  }

  reconcileSecretsForPolicy(hashPushTokenFn: (plaintext: string) => string): SecretReconciliationResult {
    const policy = secretStoragePolicy();
    let connectorsEncrypted = 0;
    let pushTokensHashed = 0;
    let advisorEncrypted = false;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rows = this.db.prepare('SELECT id, type, config FROM connectors ORDER BY position').all() as Row[];
      const updateConn = this.db.prepare('UPDATE connectors SET config = ? WHERE id = ?');
      for (const row of rows) {
        const id = String(row.id);
        const type = String(row.type);
        const rawConfig = JSON.parse(String(row.config)) as Config;
        let changed = false;
        const next: Config = {};

        for (const [key, value] of Object.entries(rawConfig)) {
          if (typeof value !== 'string' || value === '' || !this.isConnectorSecretField(type, key)) {
            next[key] = value;
            continue;
          }
          if (isEnvReference(value)) {
            next[key] = value;
            continue;
          }
          if (type === 'push' && key === 'token') {
            if (policy === 'managed_only') {
              throw new Error(
                `Connector "${id}" stores an inline push token, which violates PV_REQUIRE_MANAGED_SECRETS=true. Migrate it to an env:PV_* reference before starting.`,
              );
            }
            if (isHashedPushToken(value)) {
              next[key] = value;
              continue;
            }
            const plaintext = isEncryptedSecret(value)
              ? decryptSecret(value, this.encryptionKeys, `connectors:${id}:${key}`).plaintext
              : value;
            next[key] = hashPushTokenFn(plaintext);
            pushTokensHashed += 1;
            changed = true;
            continue;
          }
          if (policy === 'managed_only') {
            throw new Error(
              `Connector "${id}" field "${key}" contains an inline secret, which violates PV_REQUIRE_MANAGED_SECRETS=true. Migrate it to an env:PV_* reference before starting.`,
            );
          }
          const aad = `connectors:${id}:${key}`;
          if (isEncryptedSecret(value)) {
            const { plaintext, needsReencrypt } = decryptSecret(value, this.encryptionKeys, aad);
            if (needsReencrypt && this.encryptionKeys) {
              next[key] = encryptSecret(plaintext, this.encryptionKeys.primary, aad);
              connectorsEncrypted += 1;
              changed = true;
            } else {
              next[key] = value;
            }
          } else if (this.encryptionKeys) {
            next[key] = encryptSecret(value, this.encryptionKeys.primary, aad);
            connectorsEncrypted += 1;
            changed = true;
          } else if (policy === 'encrypted_required') {
            throw new Error(
              `Connector "${id}" field "${key}" contains a legacy plaintext secret without PV_ENCRYPTION_KEY configured.`,
            );
          } else {
            next[key] = value;
          }
        }
        if (changed) {
          updateConn.run(JSON.stringify(next), id);
        }
      }

      const advisorRow = this.db.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as Row | undefined;
      if (advisorRow) {
        const stored = storedAdvisorConfigSchema.parse(JSON.parse(String(advisorRow.config)));
        if (stored.apiKey && !isEnvReference(stored.apiKey)) {
          if (policy === 'managed_only') {
            throw new Error(
              'Advisor config contains an inline API key, which violates PV_REQUIRE_MANAGED_SECRETS=true. Migrate it to an env:PV_* reference before starting.',
            );
          }
          const aad = 'advisor_config:1:apiKey';
          if (isEncryptedSecret(stored.apiKey)) {
            const { plaintext, needsReencrypt } = decryptSecret(stored.apiKey, this.encryptionKeys, aad);
            if (needsReencrypt && this.encryptionKeys) {
              const updated: StoredAdvisorConfig = {
                ...stored,
                apiKey: encryptSecret(plaintext, this.encryptionKeys.primary, aad),
              };
              this.db
                .prepare('UPDATE advisor_config SET config = ?, updated_at = ? WHERE id = 1')
                .run(JSON.stringify(updated), new Date().toISOString());
              advisorEncrypted = true;
            }
          } else if (this.encryptionKeys) {
            const updated: StoredAdvisorConfig = {
              ...stored,
              apiKey: encryptSecret(stored.apiKey, this.encryptionKeys.primary, aad),
            };
            this.db
              .prepare('UPDATE advisor_config SET config = ?, updated_at = ? WHERE id = 1')
              .run(JSON.stringify(updated), new Date().toISOString());
            advisorEncrypted = true;
          } else if (policy === 'encrypted_required') {
            throw new Error(
              'Advisor config contains a legacy plaintext API key without PV_ENCRYPTION_KEY configured.',
            );
          }
        }
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    let eeSecretsReencrypted = 0;
    let eeSecretsEncryptedPlaintext = 0;
    for (const hook of this.eeSecretHooks) {
      const eeResult = hook.reconcileSecretsForPolicy();
      eeSecretsReencrypted += eeResult.reencrypted;
      eeSecretsEncryptedPlaintext += eeResult.encryptedPlaintext;
    }
    this.hardenDbFiles();
    return {
      connectorsEncrypted,
      pushTokensHashed,
      advisorEncrypted,
      eeSecretsReencrypted,
      eeSecretsEncryptedPlaintext,
    };
  }

  private migrateSchema(deferV9Upgrade = false): void {
    const versionRow = this.db.prepare('PRAGMA user_version').get() as Row | undefined;
    const currentVersion = Number(versionRow?.user_version ?? 0);
    const targetVersion = deferV9Upgrade ? Math.max(currentVersion, 8) : SCHEMA_VERSION;

    const columns = this.db.prepare('PRAGMA table_info(incidents)').all() as Row[];
    const colNames = new Set(columns.map((c) => String(c.name)));
    if (!colNames.has('version')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN version INTEGER NOT NULL DEFAULT 1;');
    }
    if (!colNames.has('canonical_target_key')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN canonical_target_key TEXT;');
    }
    if (!colNames.has('reconciled_budget_key')) {
      this.db.exec('ALTER TABLE incidents ADD COLUMN reconciled_budget_key TEXT;');
    }
    const MIGRATION_BATCH_SIZE = 100;
    if (!colNames.has('has_protected_remediation')) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        this.db.exec('ALTER TABLE incidents ADD COLUMN has_protected_remediation INTEGER NOT NULL DEFAULT 0;');
        const selectBatch = this.db.prepare(
          'SELECT rowid, id, incident FROM incidents WHERE rowid > ? ORDER BY rowid ASC LIMIT ?',
        );
        const updateProtected = this.db.prepare(
          'UPDATE incidents SET has_protected_remediation = 1 WHERE id = ?',
        );
        let lastRowId = 0;
        while (true) {
          const batch = selectBatch.all(lastRowId, MIGRATION_BATCH_SIZE) as Row[];
          for (const row of batch) {
            lastRowId = Number(row.rowid);
            const parsed = parseJsonRow(incidentSchema, row.incident, `incidents:migrate:${String(row.id)}`);
            if (parsed && hasProtectedRemediation(parsed) === 1) {
              updateProtected.run(String(row.id));
            }
          }
          if (batch.length < MIGRATION_BATCH_SIZE) break;
        }
        this.db.exec('COMMIT');
      } catch (error) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Already rolled back.
        }
        throw error;
      }
    }
    const auditColumns = this.db.prepare('PRAGMA table_info(audit_log)').all() as Row[];
    const auditColNames = new Set(auditColumns.map((c) => String(c.name)));
    if (!auditColNames.has('prev_hash')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;');
    }
    if (!auditColNames.has('entry_hash')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN entry_hash TEXT;');
    }
    if (!auditColNames.has('auth_mode')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN auth_mode TEXT;');
    }
    if (!auditColNames.has('client_ip')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN client_ip TEXT;');
    }
    if (!auditColNames.has('request_id')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN request_id TEXT;');
    }
    if (!auditColNames.has('user_agent')) {
      this.db.exec('ALTER TABLE audit_log ADD COLUMN user_agent TEXT;');
    }
    const denialColumns = this.db.prepare('PRAGMA table_info(audit_denials)').all() as Row[];
    const denialColNames = new Set(denialColumns.map((c) => String(c.name)));
    if (!denialColNames.has('auth_mode')) {
      this.db.exec('ALTER TABLE audit_denials ADD COLUMN auth_mode TEXT;');
    }
    if (!denialColNames.has('client_ip')) {
      this.db.exec('ALTER TABLE audit_denials ADD COLUMN client_ip TEXT;');
    }
    if (!denialColNames.has('request_id')) {
      this.db.exec('ALTER TABLE audit_denials ADD COLUMN request_id TEXT;');
    }
    if (!denialColNames.has('user_agent')) {
      this.db.exec('ALTER TABLE audit_denials ADD COLUMN user_agent TEXT;');
    }
    if (!denialColNames.has('entry_hash')) {
      this.db.exec('ALTER TABLE audit_denials ADD COLUMN entry_hash TEXT;');
    }
    this.db.exec(`INSERT OR IGNORE INTO audit_meta (key, value) VALUES ('chain_anchor', 'genesis');`);
    this.db.exec(
      `DELETE FROM remediation_ledger
       WHERE seq NOT IN (
         SELECT MAX(seq) FROM remediation_ledger GROUP BY operation_id
       );
       DROP INDEX IF EXISTS idx_remediation_ledger_op;
       CREATE UNIQUE INDEX IF NOT EXISTS idx_remediation_ledger_operation_id ON remediation_ledger (operation_id);
       CREATE INDEX IF NOT EXISTS idx_incidents_target_status ON incidents (canonical_target_key, status);
       CREATE INDEX IF NOT EXISTS idx_incidents_reconciled_budget_status ON incidents (reconciled_budget_key, status);
       CREATE INDEX IF NOT EXISTS idx_incidents_prune ON incidents (status, has_protected_remediation, updated_at DESC);
       CREATE INDEX IF NOT EXISTS idx_audit_log_outcome_ts ON audit_log (outcome, timestamp DESC, seq DESC);
       CREATE INDEX IF NOT EXISTS idx_audit_denials_actor_action_ts ON audit_denials (actor, action, timestamp DESC);
       CREATE INDEX IF NOT EXISTS idx_audit_denials_timestamp ON audit_denials (timestamp DESC, seq DESC);`,
    );

    if (currentVersion < 7) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        const selectBatch = this.db.prepare(
          'SELECT rowid, id, incident FROM incidents WHERE rowid > ? ORDER BY rowid ASC LIMIT ?',
        );
        const updateIncident = this.db.prepare('UPDATE incidents SET incident = ? WHERE id = ?');
        let lastRowId = 0;
        while (true) {
          const batch = selectBatch.all(lastRowId, MIGRATION_BATCH_SIZE) as Row[];
          for (const row of batch) {
            lastRowId = Number(row.rowid);
            const parsed = parseJsonRow(incidentSchema, row.incident, `incidents:migrate-v7:${String(row.id)}`);
            if (!parsed) continue;
            const scrubbed = redactIncidentTextFields(parsed);
            if (scrubbed !== parsed) {
              updateIncident.run(JSON.stringify(scrubbed), String(row.id));
            }
          }
          if (batch.length < MIGRATION_BATCH_SIZE) break;
        }
        this.db.exec(`PRAGMA user_version = ${targetVersion};`);
        this.db.exec('COMMIT');
      } catch (error) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Already rolled back.
        }
        throw error;
      }
    } else if (currentVersion !== targetVersion) {
      this.db.exec(`PRAGMA user_version = ${targetVersion};`);
    }
  }

  list(): StoredConnector[] {
    return (this.db.prepare('SELECT * FROM connectors ORDER BY position').all() as Row[]).map((row) =>
      this.connectorFromRow(row),
    );
  }

  get(id: string): StoredConnector | undefined {
    const row = this.db.prepare('SELECT * FROM connectors WHERE id = ?').get(id) as Row | undefined;
    return row && this.connectorFromRow(row);
  }

  private connectorFromRow(row: Row): StoredConnector {
    const base = fromRow(row);
    return {
      ...base,
      config: this.unprotectConnectorConfig(base.id, base.type, base.config),
    };
  }

  snapshotVersion(): number {
    return this.snapshotRev;
  }

  create(settings: ConnectorSettings): string {
    const id = randomBytes(16).toString('hex');
    const storedConfig = this.protectConnectorConfig(id, settings.type, settings.config);
    this.db
      .prepare('INSERT INTO connectors (id, type, name, enabled, interval_minutes, config) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, settings.type, settings.name, Number(settings.enabled), settings.intervalMinutes, JSON.stringify(storedConfig));
    this.snapshotRev += 1;
    this.hardenDbFiles();
    return id;
  }

  update(id: string, settings: Omit<ConnectorSettings, 'type'>) {
    const existing = this.db.prepare('SELECT type FROM connectors WHERE id = ?').get(id) as Row | undefined;
    const type = existing ? String(existing.type) : '';
    const storedConfig = this.protectConnectorConfig(id, type, settings.config);
    this.db
      .prepare('UPDATE connectors SET name = ?, enabled = ?, interval_minutes = ?, config = ? WHERE id = ?')
      .run(settings.name, Number(settings.enabled), settings.intervalMinutes, JSON.stringify(storedConfig), id);
    this.snapshotRev += 1;
    this.hardenDbFiles();
  }

  delete(id: string) {
    this.db.prepare('DELETE FROM connectors WHERE id = ?').run(id);
    this.snapshotRev += 1;
  }

  recordSuccess(id: string, snapshot: Snapshot, warnings: string[]) {
    const now = new Date().toISOString();
    const safeWarnings = warnings.map((item) => redactText(item));
    this.db
      .prepare('UPDATE connectors SET snapshot = ?, warnings = ?, last_attempt_at = ?, last_success_at = ?, last_error = NULL WHERE id = ?')
      .run(JSON.stringify(snapshot), JSON.stringify(safeWarnings), now, now, id);
    this.snapshotRev += 1;
  }

  recordFailure(id: string, error: string) {
    this.db
      .prepare('UPDATE connectors SET last_error = ?, last_attempt_at = ? WHERE id = ?')
      .run(redactText(error), new Date().toISOString(), id);
    this.snapshotRev += 1;
  }

  snapshots(): { connectorId: string; connectorType: string; snapshot: Snapshot; stale: boolean }[] {
    const rows = this.db
      .prepare('SELECT id, type, snapshot, last_error FROM connectors WHERE enabled = 1 AND snapshot IS NOT NULL ORDER BY position')
      .all() as Row[];
    return rows.map((row) => ({
      connectorId: String(row.id),
      connectorType: String(row.type),
      snapshot: JSON.parse(String(row.snapshot)) as Snapshot,
      stale: row.last_error !== null,
    }));
  }

  snapshot(id: string): Snapshot | undefined {
    const row = this.db
      .prepare('SELECT snapshot FROM connectors WHERE id = ? AND snapshot IS NOT NULL')
      .get(id) as Row | undefined;
    return row ? (JSON.parse(String(row.snapshot)) as Snapshot) : undefined;
  }

  snapshotSize(id: string): { entities: number; links: number } {
    const row = this.db
      .prepare("SELECT json_array_length(snapshot, '$.entities') AS entities, json_array_length(snapshot, '$.links') AS links FROM connectors WHERE id = ?")
      .get(id) as Row | undefined;
    return { entities: Number(row?.entities ?? 0), links: Number(row?.links ?? 0) };
  }

  getAdvisorConfig(): StoredAdvisorConfig | undefined {
    const row = this.db.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as Row | undefined;
    if (!row) return undefined;
    const parsed = storedAdvisorConfigSchema.parse(JSON.parse(String(row.config)));
    return this.unprotectAdvisorConfig(parsed);
  }

  saveAdvisorConfig(config: StoredAdvisorConfig): void {
    const protectedConfig = this.protectAdvisorConfig(config);
    this.db
      .prepare('INSERT INTO advisor_config (id, config, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at')
      .run(JSON.stringify(protectedConfig), new Date().toISOString());
    this.hardenDbFiles();
  }

  getLatestAdvisorReport(): AdvisorReport | undefined {
    const row = this.db.prepare('SELECT report FROM advisor_reports ORDER BY generated_at DESC, rowid DESC LIMIT 1').get() as Row | undefined;
    return row ? advisorReportSchema.parse(JSON.parse(String(row.report))) : undefined;
  }

  saveAdvisorReport(report: AdvisorReport): void {
    this.db
      .prepare('INSERT INTO advisor_reports (id, generated_at, report) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET generated_at = excluded.generated_at, report = excluded.report')
      .run(report.id, report.generatedAt, JSON.stringify(report));
  }

  clearAdvisorReports(): void {
    this.db.prepare('DELETE FROM advisor_reports').run();
  }

  getMonitoringConfig(): MonitoringConfig {
    const row = this.db.prepare('SELECT config FROM monitoring_config WHERE id = 1').get() as Row | undefined;
    if (!row) return { ...DEFAULT_MONITORING_CONFIG };
    return parseJsonRow(monitoringConfigSchema, row.config, 'monitoring_config') ?? { ...DEFAULT_MONITORING_CONFIG };
  }

  saveMonitoringConfig(config: MonitoringConfig): void {
    const validated = monitoringConfigSchema.parse(config);
    this.db
      .prepare('INSERT INTO monitoring_config (id, config, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at')
      .run(JSON.stringify(validated), new Date().toISOString());
  }

  listStoredPlaybooks(): Playbook[] {
    const rows = this.db.prepare('SELECT playbook FROM playbooks ORDER BY rowid').all() as Row[];
    return parseJsonRows(playbookSchema, rows, 'playbook', 'playbooks');
  }

  getStoredPlaybook(id: string): Playbook | undefined {
    const row = this.db.prepare('SELECT playbook FROM playbooks WHERE id = ?').get(id) as Row | undefined;
    return row ? parseJsonRow(playbookSchema, row.playbook, `playbooks:${id}`) : undefined;
  }

  createPlaybook(playbook: Playbook): void {
    const validated = playbookSchema.parse(playbook);
    this.db
      .prepare('INSERT INTO playbooks (id, playbook, updated_at) VALUES (?, ?, ?)')
      .run(validated.id, JSON.stringify(validated), validated.updatedAt ?? new Date().toISOString());
  }

  savePlaybook(playbook: Playbook): void {
    const validated = playbookSchema.parse(playbook);
    this.db
      .prepare('INSERT INTO playbooks (id, playbook, updated_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET playbook = excluded.playbook, updated_at = excluded.updated_at')
      .run(validated.id, JSON.stringify(validated), validated.updatedAt ?? new Date().toISOString());
  }

  deletePlaybook(id: string): boolean {
    const result = this.db.prepare('DELETE FROM playbooks WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  listIncidents(limit = 100): Incident[] {
    const rows = this.db
      .prepare('SELECT incident FROM incidents ORDER BY updated_at DESC, rowid DESC LIMIT ?')
      .all(limit) as Row[];
    return parseJsonRows(incidentSchema, rows, 'incident', 'incidents');
  }

  listActiveIncidents(): Incident[] {
    const rows = this.db
      .prepare("SELECT incident FROM incidents WHERE status NOT IN ('resolved', 'failed') ORDER BY updated_at DESC, rowid DESC")
      .all() as Row[];
    return parseJsonRows(incidentSchema, rows, 'incident', 'incidents:active');
  }

  getIncident(id: string): Incident | undefined {
    const row = this.db.prepare('SELECT incident FROM incidents WHERE id = ?').get(id) as Row | undefined;
    return row ? parseJsonRow(incidentSchema, row.incident, `incidents:${id}`) : undefined;
  }

  getActiveIncidentForEntity(entityId: string): Incident | undefined {
    const rows = this.db
      .prepare(
        "SELECT incident FROM incidents WHERE entity_id = ? AND status NOT IN ('resolved', 'failed') ORDER BY updated_at DESC, rowid DESC",
      )
      .all(entityId) as Row[];
    for (const row of rows) {
      const parsed = parseJsonRow(incidentSchema, row.incident, `incidents:entity:${entityId}`);
      if (parsed) return parsed;
    }
    return undefined;
  }

  getActiveIncidentByTargetKey(targetKey: string, aliasKey?: string): Incident | undefined {
    const rows = (
      aliasKey
        ? this.db
            .prepare(
              "SELECT incident FROM incidents WHERE (canonical_target_key = ? OR reconciled_budget_key = ? OR canonical_target_key = ? OR reconciled_budget_key = ?) AND status NOT IN ('resolved', 'failed') ORDER BY updated_at DESC, rowid DESC",
            )
            .all(targetKey, targetKey, aliasKey, aliasKey)
        : this.db
            .prepare(
              "SELECT incident FROM incidents WHERE (canonical_target_key = ? OR reconciled_budget_key = ?) AND status NOT IN ('resolved', 'failed') ORDER BY updated_at DESC, rowid DESC",
            )
            .all(targetKey, targetKey)
    ) as Row[];
    for (const row of rows) {
      const parsed = parseJsonRow(incidentSchema, row.incident, `incidents:target:${targetKey}`);
      if (parsed) return parsed;
    }
    return undefined;
  }

  getLatestIncidentForEntity(entityId: string): Incident | undefined {
    const rows = this.db
      .prepare('SELECT incident FROM incidents WHERE entity_id = ? ORDER BY opened_at DESC, updated_at DESC, rowid DESC')
      .all(entityId) as Row[];
    for (const row of rows) {
      const parsed = parseJsonRow(incidentSchema, row.incident, `incidents:latest:${entityId}`);
      if (parsed) return parsed;
    }
    return undefined;
  }

  createIncident(incident: Incident): Incident {
    const parsed = incidentSchema.parse(incident);
    try {
      this.db
        .prepare(
          'INSERT INTO incidents (id, entity_id, canonical_target_key, reconciled_budget_key, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          parsed.id,
          parsed.entityId,
          parsed.canonicalTargetKey ?? null,
          parsed.reconciledBudgetKey ?? null,
          parsed.status,
          parsed.openedAt,
          parsed.updatedAt,
          parsed.version,
          hasProtectedRemediation(parsed),
          JSON.stringify(parsed),
        );
    } catch (error) {
      if (isUniqueConstraintError(error)) {
        throw new IncidentConflictError(`Incident ${parsed.id} already exists.`);
      }
      throw error;
    }
    this.pruneTerminalIncidents();
    return parsed;
  }

  saveIncident(incident: Incident, expectedVersion?: number): Incident {
    const parsed = redactPlannedRemediationResults(incidentSchema.parse(incident));
    if (expectedVersion !== undefined) {
      const nextVersion = expectedVersion + 1;
      const updated: Incident = { ...parsed, version: nextVersion };
      const result = this.db
        .prepare(
          'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, status = ?, opened_at = ?, updated_at = ?, version = ?, has_protected_remediation = ?, incident = ? WHERE id = ? AND version = ?',
        )
        .run(
          updated.entityId,
          updated.canonicalTargetKey ?? null,
          updated.reconciledBudgetKey ?? null,
          updated.status,
          updated.openedAt,
          updated.updatedAt,
          nextVersion,
          hasProtectedRemediation(updated),
          JSON.stringify(updated),
          updated.id,
          expectedVersion,
        );
      if (Number(result.changes) === 0) {
        throw new IncidentConflictError(
          `Incident ${updated.id} was modified concurrently (expected version ${expectedVersion}).`,
        );
      }
      this.pruneTerminalIncidents();
      return updated;
    }

    this.db
      .prepare(
        'INSERT INTO incidents (id, entity_id, canonical_target_key, reconciled_budget_key, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, canonical_target_key = excluded.canonical_target_key, reconciled_budget_key = excluded.reconciled_budget_key, status = excluded.status, opened_at = excluded.opened_at, updated_at = excluded.updated_at, version = excluded.version, has_protected_remediation = excluded.has_protected_remediation, incident = excluded.incident',
      )
      .run(
        parsed.id,
        parsed.entityId,
        parsed.canonicalTargetKey ?? null,
        parsed.reconciledBudgetKey ?? null,
        parsed.status,
        parsed.openedAt,
        parsed.updatedAt,
        parsed.version,
        hasProtectedRemediation(parsed),
        JSON.stringify(parsed),
      );
    this.pruneTerminalIncidents();
    return parsed;
  }

  private pruneTerminalIncidents(): void {
    this.db
      .prepare(
        "DELETE FROM incidents WHERE id IN (SELECT id FROM incidents WHERE status IN ('resolved', 'failed') AND has_protected_remediation = 0 ORDER BY updated_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
      )
      .run(MAX_NON_EXECUTED_TERMINAL_INCIDENTS);
  }

  deleteIncident(id: string): boolean {
    const result = this.db.prepare('DELETE FROM incidents WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  getEntityStates(): Record<string, ObservedEntityState> | undefined {
    const row = this.db.prepare('SELECT states FROM entity_states WHERE id = 1').get() as Row | undefined;
    return row ? parseJsonRow(observedEntityStatesSchema, row.states, 'entity_states') : undefined;
  }

  saveEntityStates(states: Record<string, ObservedEntityState>): void {
    const validated = observedEntityStatesSchema.parse(states);
    this.db
      .prepare('INSERT INTO entity_states (id, states, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET states = excluded.states, updated_at = excluded.updated_at')
      .run(JSON.stringify(validated), new Date().toISOString());
  }

  getFailureStreaks(): Record<string, number> {
    const row = this.db.prepare('SELECT streaks FROM failure_streaks WHERE id = 1').get() as Row | undefined;
    if (!row) return {};
    const parsed = parseJsonRow(failureStreaksStorageSchema, row.streaks, 'failure_streaks');
    if (!parsed) return {};
    const out: Record<string, number> = {};
    for (const [key, entry] of Object.entries(parsed)) {
      out[key] = typeof entry === 'number' ? entry : entry.count;
    }
    return out;
  }

  saveFailureStreaks(streaks: Record<string, number>): void {
    const validated = failureStreaksStorageSchema.parse(streaks);
    this.db
      .prepare('INSERT INTO failure_streaks (id, streaks, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET streaks = excluded.streaks, updated_at = excluded.updated_at')
      .run(JSON.stringify(validated), new Date().toISOString());
  }

  getFailureStreakEntries(): Record<string, FailureStreakEntry> {
    const row = this.db.prepare('SELECT streaks FROM failure_streaks WHERE id = 1').get() as Row | undefined;
    if (!row) return {};
    const parsed = parseJsonRow(failureStreaksStorageSchema, row.streaks, 'failure_streaks');
    if (!parsed) return {};
    const out: Record<string, FailureStreakEntry> = {};
    for (const [key, entry] of Object.entries(parsed)) {
      out[key] = typeof entry === 'number' ? { count: entry } : entry;
    }
    return out;
  }

  saveFailureStreakEntries(streaks: Record<string, FailureStreakEntry>): void {
    const validated = failureStreakEntriesSchema.parse(streaks);
    this.db
      .prepare('INSERT INTO failure_streaks (id, streaks, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET streaks = excluded.streaks, updated_at = excluded.updated_at')
      .run(JSON.stringify(validated), new Date().toISOString());
  }

  commitTopologyObservation(
    states: Record<string, ObservedEntityState>,
    changes: readonly EntityChange[],
    streaks: Record<string, number> | Record<string, FailureStreakEntry>,
    maxChangeRows = 2000,
  ): void {
    const validatedStates = observedEntityStatesSchema.parse(states);
    const validatedStreaks = failureStreaksStorageSchema.parse(streaks);
    const validatedChanges = changes.map((change) => entityChangeSchema.parse(change));
    const now = new Date().toISOString();
    const insertChange = this.db.prepare(
      'INSERT INTO entity_changes (id, entity_id, timestamp, change) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, timestamp = excluded.timestamp, change = excluded.change',
    );

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare('INSERT INTO entity_states (id, states, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET states = excluded.states, updated_at = excluded.updated_at')
        .run(JSON.stringify(validatedStates), now);
      this.db
        .prepare('INSERT INTO failure_streaks (id, streaks, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET streaks = excluded.streaks, updated_at = excluded.updated_at')
        .run(JSON.stringify(validatedStreaks), now);
      for (const change of validatedChanges) {
        insertChange.run(change.id, change.entityId, change.timestamp, JSON.stringify(change));
      }
      if (validatedChanges.length > 0 && maxChangeRows >= 0) {
        this.db
          .prepare('DELETE FROM entity_changes WHERE id NOT IN (SELECT id FROM entity_changes ORDER BY timestamp DESC, rowid DESC LIMIT ?)')
          .run(maxChangeRows);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  commitDetectionAtomic(
    states: Record<string, ObservedEntityState>,
    changes: readonly EntityChange[],
    streaks: Record<string, FailureStreakEntry>,
    newIncidents: readonly Incident[],
    updatedIncidents: readonly Incident[],
    maxChangeRows = 2000,
  ): { created: Incident[]; updated: Incident[] } {
    const validatedStates = observedEntityStatesSchema.parse(states);
    const validatedStreaks = failureStreakEntriesSchema.parse(streaks);
    const validatedChanges = changes.map((change) => entityChangeSchema.parse(change));
    const validatedNew = newIncidents.map((inc) => incidentSchema.parse(inc));
    const validatedUpdated = updatedIncidents.map((inc) => incidentSchema.parse(inc));
    const now = new Date().toISOString();

    const insertChange = this.db.prepare(
      'INSERT INTO entity_changes (id, entity_id, timestamp, change) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, timestamp = excluded.timestamp, change = excluded.change',
    );
    const insertIncident = this.db.prepare(
      'INSERT INTO incidents (id, entity_id, canonical_target_key, reconciled_budget_key, status, opened_at, updated_at, version, has_protected_remediation, incident) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    const updateIncident = this.db.prepare(
      'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, status = ?, opened_at = ?, updated_at = ?, version = ?, has_protected_remediation = ?, incident = ? WHERE id = ? AND version = ?',
    );

    const created: Incident[] = [];
    const updated: Incident[] = [];

    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare('INSERT INTO entity_states (id, states, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET states = excluded.states, updated_at = excluded.updated_at')
        .run(JSON.stringify(validatedStates), now);
      this.db
        .prepare('INSERT INTO failure_streaks (id, streaks, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET streaks = excluded.streaks, updated_at = excluded.updated_at')
        .run(JSON.stringify(validatedStreaks), now);
      for (const change of validatedChanges) {
        insertChange.run(change.id, change.entityId, change.timestamp, JSON.stringify(change));
      }
      if (validatedChanges.length > 0 && maxChangeRows >= 0) {
        this.db
          .prepare('DELETE FROM entity_changes WHERE id NOT IN (SELECT id FROM entity_changes ORDER BY timestamp DESC, rowid DESC LIMIT ?)')
          .run(maxChangeRows);
      }
      for (const inc of validatedNew) {
        try {
          insertIncident.run(
            inc.id,
            inc.entityId,
            inc.canonicalTargetKey ?? null,
            inc.reconciledBudgetKey ?? null,
            inc.status,
            inc.openedAt,
            inc.updatedAt,
            inc.version,
            hasProtectedRemediation(inc),
            JSON.stringify(inc),
          );
        } catch (error) {
          if (isUniqueConstraintError(error)) {
            throw new IncidentConflictError(`Incident ${inc.id} already exists.`);
          }
          throw error;
        }
        created.push(inc);
      }
      for (const inc of validatedUpdated) {
        const expectedVersion = inc.version;
        const nextVersion = expectedVersion + 1;
        const nextInc: Incident = { ...inc, version: nextVersion };
        const result = updateIncident.run(
          nextInc.entityId,
          nextInc.canonicalTargetKey ?? null,
          nextInc.reconciledBudgetKey ?? null,
          nextInc.status,
          nextInc.openedAt,
          nextInc.updatedAt,
          nextVersion,
          hasProtectedRemediation(nextInc),
          JSON.stringify(nextInc),
          nextInc.id,
          expectedVersion,
        );
        if (Number(result.changes) === 0) {
          throw new IncidentConflictError(
            `Incident ${nextInc.id} was modified concurrently (expected version ${expectedVersion}).`,
          );
        }
        updated.push(nextInc);
      }
      if (created.length > 0 || updated.length > 0) {
        this.pruneTerminalIncidents();
      }
      this.db.exec('COMMIT');
      return { created, updated };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  recordEntityChanges(changes: readonly EntityChange[], maxRows = 2000): void {
    if (changes.length === 0) return;
    const insert = this.db.prepare(
      'INSERT INTO entity_changes (id, entity_id, timestamp, change) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, timestamp = excluded.timestamp, change = excluded.change',
    );
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const change of changes) {
        const validated = entityChangeSchema.parse(change);
        insert.run(validated.id, validated.entityId, validated.timestamp, JSON.stringify(validated));
      }
      if (maxRows >= 0) {
        this.db
          .prepare('DELETE FROM entity_changes WHERE id NOT IN (SELECT id FROM entity_changes ORDER BY timestamp DESC, rowid DESC LIMIT ?)')
          .run(maxRows);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  listEntityChanges(options?: { entityId?: string; limit?: number }): EntityChange[] {
    const limit = options?.limit ?? 100;
    const rows = options?.entityId
      ? (this.db
          .prepare('SELECT change FROM entity_changes WHERE entity_id = ? ORDER BY timestamp DESC, rowid DESC LIMIT ?')
          .all(options.entityId, limit) as Row[])
      : (this.db
          .prepare('SELECT change FROM entity_changes ORDER BY timestamp DESC, rowid DESC LIMIT ?')
          .all(limit) as Row[]);
    return parseJsonRows(entityChangeSchema, rows, 'change', 'entity_changes');
  }

  private emitAuditStdout(event: AuditEvent): void {
    const line = JSON.stringify({ type: 'audit_event', ...event });
    const auditLogFile = process.env.AUDIT_LOG_FILE?.trim();
    if (auditLogFile) {
      try {
        appendFileSync(auditLogFile, `${line}\n`, { encoding: 'utf8', mode: 0o600 });
      } catch (error) {
        console.error(`[audit] Failed to append to AUDIT_LOG_FILE: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    if (!isEnterpriseMode() && process.env.AUDIT_LOG_STDOUT?.trim().toLowerCase() === 'false') {
      return;
    }
    if (this.auditStdout) {
      this.auditStdout(line);
    } else {
      process.stdout.write(`${line}\n`);
    }
  }

  private getAuditMetaValue(key: string): string | undefined {
    const row = this.db.prepare('SELECT value FROM audit_meta WHERE key = ?').get(key) as Row | undefined;
    return typeof row?.value === 'string' && row.value.length > 0 ? row.value : undefined;
  }

  private setAuditMetaValue(key: string, value: string): void {
    this.db
      .prepare('INSERT INTO audit_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, value);
  }

  private getAuditChainAnchor(): string {
    return this.getAuditMetaValue('chain_anchor') ?? 'genesis';
  }

  private setAuditChainAnchor(anchor: string): void {
    this.setAuditMetaValue('chain_anchor', anchor);
  }

  private computeDenialsDigest(): { count: number; digest: string } {
    const rows = this.db.prepare('SELECT seq, entry_hash FROM audit_denials ORDER BY seq ASC').all() as Row[];
    const hasher = createHash('sha256');
    for (const row of rows) {
      hasher.update(`${String(row.seq)}:${row.entry_hash === null || row.entry_hash === undefined ? 'NULL' : String(row.entry_hash)}\n`);
    }
    return { count: rows.length, digest: hasher.digest('hex') };
  }

  private computeAuditCheckpointState(): {
    v: 1;
    anchor: string;
    auditCount: number;
    lastSeq: number;
    lastHash: string;
    denialCount: number;
    denialDigest: string;
  } {
    const stats = this.db
      .prepare('SELECT COUNT(*) AS count, COALESCE(MAX(seq), 0) AS last_seq FROM audit_log')
      .get() as Row | undefined;
    const tail = this.db.prepare('SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1').get() as Row | undefined;
    const denials = this.computeDenialsDigest();
    return {
      v: 1,
      anchor: this.getAuditChainAnchor(),
      auditCount: Number(stats?.count ?? 0),
      lastSeq: Number(stats?.last_seq ?? 0),
      lastHash: typeof tail?.entry_hash === 'string' ? tail.entry_hash : '',
      denialCount: denials.count,
      denialDigest: denials.digest,
    };
  }

  private signCheckpointPayload(payload: string, key: Buffer): string {
    return createHmac('sha256', key).update('pv-audit-checkpoint:v1:').update(payload).digest('hex');
  }

  private updateAuditCheckpointInTransaction(): void {
    const payload = JSON.stringify(this.computeAuditCheckpointState());
    this.setAuditMetaValue('chain_checkpoint', payload);
    if (this.auditHmacKeys) {
      this.setAuditMetaValue(
        'chain_checkpoint_hmac',
        this.signCheckpointPayload(payload, this.auditHmacKeys.primary),
      );
    }
  }

  private isPreWriteCheckpointIntact(): boolean {
    if (!this.auditHmacKeys) return true;
    const ck = this.verifyAuditCheckpointSignature();
    if (!ck.valid || !ck.parsed) return false;
    const live = this.computeAuditCheckpointState();
    return (
      ck.parsed.anchor === live.anchor &&
      ck.parsed.auditCount === live.auditCount &&
      ck.parsed.lastSeq === live.lastSeq &&
      ck.parsed.lastHash === live.lastHash &&
      ck.parsed.denialCount === live.denialCount &&
      ck.parsed.denialDigest === live.denialDigest
    );
  }

  private finalizeCheckpointAfterWrite(wasIntactBeforeWrite: boolean): void {
    if (wasIntactBeforeWrite) {
      this.updateAuditCheckpointInTransaction();
      return;
    }
    console.error(
      JSON.stringify({
        type: 'security_alert',
        alert: 'audit_checkpoint_tamper_detected_on_write',
      }),
    );
  }

  private verifyEntryHashAgainstRing(
    prevHash: string,
    event: Parameters<typeof computeAuditEntryHash>[1],
    actualHash: string,
  ): boolean {
    if (this.auditHmacKeys) {
      const primaryExpected = computeAuditEntryHash(prevHash, event, this.auditHmacKeys.primary);
      if (timingSafeHexEqual(primaryExpected, actualHash)) return true;
      if (this.auditHmacKeys.previous) {
        const previousExpected = computeAuditEntryHash(prevHash, event, this.auditHmacKeys.previous);
        if (timingSafeHexEqual(previousExpected, actualHash)) return true;
      }
      return false;
    }
    const expected = computeAuditEntryHash(prevHash, event);
    return timingSafeHexEqual(expected, actualHash);
  }

  private verifyAuditCheckpointSignature(): {
    valid: boolean;
    parsed?: {
      v: number;
      anchor: string;
      auditCount: number;
      lastSeq: number;
      lastHash: string;
      denialCount: number;
      denialDigest: string;
    };
  } {
    if (!this.auditHmacKeys) return { valid: true };
    const payload = this.getAuditMetaValue('chain_checkpoint');
    const mac = this.getAuditMetaValue('chain_checkpoint_hmac');
    if (!payload || !mac) {
      return { valid: false };
    }
    const primaryMac = this.signCheckpointPayload(payload, this.auditHmacKeys.primary);
    let macValid = timingSafeHexEqual(primaryMac, mac);
    if (!macValid && this.auditHmacKeys.previous) {
      const prevMac = this.signCheckpointPayload(payload, this.auditHmacKeys.previous);
      macValid = timingSafeHexEqual(prevMac, mac);
    }
    if (!macValid) return { valid: false };
    try {
      const parsed = JSON.parse(payload) as {
        v: number;
        anchor: string;
        auditCount: number;
        lastSeq: number;
        lastHash: string;
        denialCount: number;
        denialDigest: string;
      };
      if (parsed.v !== 1 || typeof parsed.anchor !== 'string' || typeof parsed.auditCount !== 'number') {
        return { valid: false };
      }
      return { valid: true, parsed };
    } catch {
      return { valid: false };
    }
  }

  private verifyOperationalPrefixForRemoval(maxSeqToDelete: number): { valid: boolean; newAnchor?: string } {
    const prefixRows = this.db
      .prepare(
        'SELECT seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash FROM audit_log WHERE seq <= ? ORDER BY seq ASC',
      )
      .all(maxSeqToDelete) as Row[];
    if (prefixRows.length === 0) return { valid: true };

    let expectedPrevHash = this.getAuditChainAnchor();
    for (const row of prefixRows) {
      const entryHash = row.entry_hash;
      const prevHash = row.prev_hash;
      if (
        entryHash === null ||
        entryHash === undefined ||
        String(entryHash).length === 0 ||
        prevHash === null ||
        prevHash === undefined
      ) {
        if (this.auditHmacKeys) return { valid: false };
        continue;
      }
      if (String(prevHash) !== expectedPrevHash) {
        return { valid: false };
      }
      let metadata: Record<string, unknown> | undefined;
      if (row.metadata !== null && row.metadata !== undefined) {
        try {
          metadata = parseOptionalMetadata(row.metadata);
          if (metadata === undefined) return { valid: false };
        } catch {
          return { valid: false };
        }
      }
      const hashValid = this.verifyEntryHashAgainstRing(
        expectedPrevHash,
        {
          id: String(row.id),
          timestamp: String(row.timestamp),
          actor: String(row.actor),
          role: String(row.role) as AuditEvent['role'],
          ...(typeof row.auth_mode === 'string' ? { authMode: row.auth_mode as AuditEvent['authMode'] } : {}),
          ...(typeof row.client_ip === 'string' ? { clientIp: row.client_ip } : {}),
          ...(typeof row.request_id === 'string' ? { requestId: row.request_id } : {}),
          ...(typeof row.user_agent === 'string' ? { userAgent: row.user_agent } : {}),
          action: String(row.action),
          targetType: String(row.target_type),
          targetId: String(row.target_id),
          outcome: String(row.outcome) as AuditOutcome,
          detail: String(row.detail),
          ...(metadata !== undefined ? { metadata } : {}),
        },
        String(entryHash),
      );
      if (!hashValid) return { valid: false };
      expectedPrevHash = String(entryHash);
    }

    const nextRow = this.db
      .prepare('SELECT prev_hash, entry_hash FROM audit_log WHERE seq > ? ORDER BY seq ASC LIMIT 1')
      .get(maxSeqToDelete) as Row | undefined;
    if (nextRow) {
      if (this.auditHmacKeys) {
        if (
          nextRow.entry_hash === null ||
          nextRow.entry_hash === undefined ||
          String(nextRow.entry_hash).length === 0 ||
          nextRow.prev_hash === null ||
          nextRow.prev_hash === undefined ||
          String(nextRow.prev_hash) !== expectedPrevHash
        ) {
          return { valid: false };
        }
      } else if (nextRow.prev_hash !== null && nextRow.prev_hash !== undefined && String(nextRow.prev_hash) !== expectedPrevHash) {
        return { valid: false };
      }
    }
    return { valid: true, newAnchor: expectedPrevHash };
  }

  private verifyDenialsForRemoval(rows: Row[]): boolean {
    for (const row of rows) {
      if (!this.verifySingleDenialRow(row).valid) return false;
    }
    return true;
  }

  private insertAuditLogInTransaction(validated: AuditEvent, maxRows = MAX_AUDIT_LOG_ROWS): AuditEvent {
    let checkpointIntactBeforeWrite = this.isPreWriteCheckpointIntact();
    const sanitizedEvent: AuditEvent = {
      ...validated,
      detail: redactText(validated.detail),
      ...(validated.metadata !== undefined
        ? { metadata: redactRecord(validated.metadata) as Record<string, unknown> }
        : {}),
    };
    const latestRow = this.db
      .prepare('SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1')
      .get() as Row | undefined;
    const prevHash =
      latestRow && typeof latestRow.entry_hash === 'string' && latestRow.entry_hash.length > 0
        ? latestRow.entry_hash
        : this.getAuditChainAnchor();
    const entryHash = computeAuditEntryHash(prevHash, sanitizedEvent, this.auditHmacKey);

    this.db
      .prepare(
        'INSERT INTO audit_log (id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        sanitizedEvent.id,
        sanitizedEvent.timestamp,
        sanitizedEvent.actor,
        sanitizedEvent.role,
        sanitizedEvent.authMode ?? null,
        sanitizedEvent.clientIp ?? null,
        sanitizedEvent.requestId ?? null,
        sanitizedEvent.userAgent ?? null,
        sanitizedEvent.action,
        sanitizedEvent.targetType,
        sanitizedEvent.targetId,
        sanitizedEvent.outcome,
        sanitizedEvent.detail,
        sanitizedEvent.metadata !== undefined ? JSON.stringify(sanitizedEvent.metadata) : null,
        prevHash,
        entryHash,
      );
    if (maxRows >= 0) {
      const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM audit_log').get() as Row | undefined;
      if (Number(countRow?.count ?? 0) > maxRows) {
        const pruneTarget = this.db
          .prepare(
            'SELECT seq FROM audit_log WHERE seq IN (SELECT seq FROM audit_log ORDER BY seq DESC LIMIT -1 OFFSET ?) ORDER BY seq DESC LIMIT 1',
          )
          .get(maxRows) as Row | undefined;
        const maxSeqToDelete = pruneTarget ? Number(pruneTarget.seq) : -1;
        if (maxSeqToDelete >= 0) {
          const prefixCheck = checkpointIntactBeforeWrite
            ? this.verifyOperationalPrefixForRemoval(maxSeqToDelete)
            : { valid: false };
          if (!prefixCheck.valid) {
            checkpointIntactBeforeWrite = false;
            console.error(
              JSON.stringify({
                type: 'security_alert',
                alert: 'audit_tamper_detected_during_prune',
                table: 'audit_log',
                reason: 'row_cap',
              }),
            );
          } else {
            const deletedCount = Number(
              this.db.prepare('DELETE FROM audit_log WHERE seq <= ?').run(maxSeqToDelete).changes,
            );
            if (prefixCheck.newAnchor && prefixCheck.newAnchor.length > 0) {
              this.setAuditChainAnchor(prefixCheck.newAnchor);
            }
            if (deletedCount > 0) {
              console.error(
                JSON.stringify({
                  type: 'security_alert',
                  alert: 'audit_log_row_cap_pruned',
                  deletedCount,
                  maxRows,
                  newAnchor: this.getAuditChainAnchor(),
                }),
              );
            }
          }
        }
      }
    }
    this.finalizeCheckpointAfterWrite(checkpointIntactBeforeWrite);
    return { ...sanitizedEvent, prevHash, entryHash };
  }

  appendAuditEvent(
    event: AuditEvent,
    maxRows = MAX_AUDIT_LOG_ROWS,
    options?: AppendAuditEventOptions,
  ): void {
    const parsed = auditEventSchema.parse(event);
    const validated: AuditEvent = {
      ...parsed,
      detail: redactText(parsed.detail),
      ...(parsed.metadata !== undefined
        ? { metadata: redactRecord(parsed.metadata) as Record<string, unknown> }
        : {}),
    };
    let emittedEvent: AuditEvent;

    if (validated.outcome === 'denied') {
      const denialCoalesceWindowMs = options?.denialCoalesceWindowMs ?? DEFAULT_DENIAL_COALESCE_WINDOW_MS;
      const maxDenialRows = options?.maxDenialRows ?? MAX_AUDIT_DENIAL_ROWS;

      this.db.exec('BEGIN IMMEDIATE');
      try {
        let checkpointIntactBeforeWrite = this.isPreWriteCheckpointIntact();
        const existing = this.db
          .prepare(
            'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials WHERE actor = ? AND action = ? ORDER BY timestamp DESC, seq DESC LIMIT 1',
          )
          .get(validated.actor, validated.action) as Row | undefined;

        const existingValid = existing ? this.verifySingleDenialRow(existing).valid : true;
        if (existing && !existingValid) {
          checkpointIntactBeforeWrite = false;
        }

        const eventMs = Date.parse(validated.timestamp);
        const existingMs = existing ? Date.parse(String(existing.timestamp)) : Number.NaN;
        const canCoalesce =
          existing !== undefined &&
          existingValid &&
          denialCoalesceWindowMs > 0 &&
          Number.isFinite(eventMs) &&
          Number.isFinite(existingMs) &&
          eventMs >= existingMs &&
          eventMs - existingMs <= denialCoalesceWindowMs;

        if (canCoalesce) {
          const nextCount = Number(existing.count ?? 1) + 1;
          const firstTimestamp = String(existing.first_timestamp ?? existing.timestamp);
          const baseMeta = parseOptionalMetadata(existing.metadata) ?? {};
          const existingTargets = Array.isArray(baseMeta.observedTargets)
            ? baseMeta.observedTargets.filter((v): v is string => typeof v === 'string')
            : [`${String(existing.target_type)}:${String(existing.target_id)}`];
          const currentTarget = `${validated.targetType}:${validated.targetId}`;
          const observedTargets = existingTargets.includes(currentTarget)
            ? existingTargets
            : existingTargets.length < MAX_COALESCED_TARGETS
              ? [...existingTargets, currentTarget]
              : existingTargets;
          const existingIps = Array.isArray(baseMeta.observedIps)
            ? baseMeta.observedIps.filter((v): v is string => typeof v === 'string')
            : typeof existing.client_ip === 'string' && existing.client_ip.length > 0
              ? [existing.client_ip]
              : [];
          const observedIps =
            validated.clientIp && !existingIps.includes(validated.clientIp)
              ? existingIps.length < MAX_COALESCED_TARGETS
                ? [...existingIps, validated.clientIp]
                : existingIps
              : existingIps;
          const mergedMetadata: Record<string, unknown> = {
            ...baseMeta,
            ...(validated.metadata ?? {}),
            observedTargets,
            ...(observedIps.length > 0 ? { observedIps } : {}),
            count: nextCount,
            coalescedCount: nextCount,
            firstTimestamp,
            lastTimestamp: validated.timestamp,
          };
          const rowEvent: AuditEvent = {
            ...validated,
            id: String(existing.id),
            metadata: mergedMetadata,
          };
          const entryHash = computeAuditEntryHash('denial', rowEvent, this.auditHmacKey);
          this.db
            .prepare(
              'UPDATE audit_denials SET timestamp = ?, role = ?, auth_mode = ?, client_ip = ?, request_id = ?, user_agent = ?, target_type = ?, target_id = ?, detail = ?, count = ?, metadata = ?, entry_hash = ? WHERE seq = ?',
            )
            .run(
              validated.timestamp,
              validated.role,
              validated.authMode ?? null,
              validated.clientIp ?? null,
              validated.requestId ?? null,
              validated.userAgent ?? null,
              validated.targetType,
              validated.targetId,
              validated.detail,
              nextCount,
              JSON.stringify(mergedMetadata),
              entryHash,
              Number(existing.seq),
            );
          emittedEvent = {
            ...validated,
            metadata: mergedMetadata,
            entryHash,
          };
        } else {
          const initialMetadata: Record<string, unknown> = {
            ...(validated.metadata ?? {}),
            observedTargets: [`${validated.targetType}:${validated.targetId}`],
            ...(validated.clientIp ? { observedIps: [validated.clientIp] } : {}),
            count: 1,
            coalescedCount: 1,
            firstTimestamp: validated.timestamp,
            lastTimestamp: validated.timestamp,
          };
          const rowEvent: AuditEvent = {
            ...validated,
            metadata: initialMetadata,
          };
          const entryHash = computeAuditEntryHash('denial', rowEvent, this.auditHmacKey);
          this.db
            .prepare(
              'INSERT INTO audit_denials (id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)',
            )
            .run(
              validated.id,
              validated.timestamp,
              validated.timestamp,
              validated.actor,
              validated.role,
              validated.authMode ?? null,
              validated.clientIp ?? null,
              validated.requestId ?? null,
              validated.userAgent ?? null,
              validated.action,
              validated.targetType,
              validated.targetId,
              validated.detail,
              JSON.stringify(initialMetadata),
              entryHash,
            );
          emittedEvent = {
            ...validated,
            metadata: initialMetadata,
            entryHash,
          };
        }

        if (maxDenialRows >= 0) {
          const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM audit_denials').get() as Row | undefined;
          if (Number(countRow?.count ?? 0) > maxDenialRows) {
            const overflowRows = this.db
              .prepare(
                'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials WHERE seq IN (SELECT seq FROM audit_denials ORDER BY timestamp DESC, seq DESC LIMIT -1 OFFSET ?) ORDER BY seq ASC',
              )
              .all(maxDenialRows) as Row[];
            if (overflowRows.length > 0) {
              if (!checkpointIntactBeforeWrite || !this.verifyDenialsForRemoval(overflowRows)) {
                checkpointIntactBeforeWrite = false;
                console.error(
                  JSON.stringify({
                    type: 'security_alert',
                    alert: 'audit_tamper_detected_during_prune',
                    table: 'audit_denials',
                    reason: 'row_cap',
                  }),
                );
              } else {
                const delStmt = this.db.prepare('DELETE FROM audit_denials WHERE seq = ?');
                let deletedDenials = 0;
                for (const overflow of overflowRows) {
                  deletedDenials += Number(delStmt.run(Number(overflow.seq)).changes);
                }
                if (deletedDenials > 0) {
                  console.error(
                    JSON.stringify({
                      type: 'security_alert',
                      alert: 'audit_denials_row_cap_pruned',
                      deletedCount: deletedDenials,
                      maxDenialRows,
                    }),
                  );
                }
              }
            }
          }
        }
        this.finalizeCheckpointAfterWrite(checkpointIntactBeforeWrite);
        this.db.exec('COMMIT');
      } catch (error) {
        this.db.exec('ROLLBACK');
        throw error;
      }

      this.emitAuditStdout(emittedEvent);
      return;
    }

    this.db.exec('BEGIN IMMEDIATE');
    try {
      emittedEvent = this.insertAuditLogInTransaction(validated, maxRows);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }

    this.emitAuditStdout(emittedEvent);
  }

  private verifyAuditLogRowsOnly(): AuditChainVerification & {
    rowCount: number;
    lastSeq: number;
    lastHash: string;
    expectedAnchor: string;
  } {
    const rows = this.db
      .prepare(
        'SELECT seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash FROM audit_log ORDER BY seq ASC',
      )
      .all() as Row[];

    let checked = 0;
    let previousEntryHash: string | undefined;
    let lastSeq = 0;
    const expectedAnchor = this.getAuditChainAnchor();

    for (const row of rows) {
      const id = String(row.id);
      const entryHash = row.entry_hash;
      lastSeq = Number(row.seq ?? 0);

      if (entryHash === null || entryHash === undefined || String(entryHash).length === 0) {
        if (this.auditHmacKeys || previousEntryHash !== undefined) {
          return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash ?? '', expectedAnchor };
        }
        continue;
      }

      checked += 1;
      if (row.prev_hash === null || row.prev_hash === undefined) {
        return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash ?? '', expectedAnchor };
      }

      const prevHash = String(row.prev_hash);
      if (previousEntryHash === undefined) {
        if (prevHash !== expectedAnchor) {
          return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: '', expectedAnchor };
        }
      } else if (prevHash !== previousEntryHash) {
        return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash, expectedAnchor };
      }

      let metadata: Record<string, unknown> | undefined;
      if (row.metadata !== null && row.metadata !== undefined) {
        try {
          const decoded: unknown = JSON.parse(String(row.metadata));
          if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
            return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash ?? '', expectedAnchor };
          }
          metadata = decoded as Record<string, unknown>;
        } catch {
          return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash ?? '', expectedAnchor };
        }
      }

      const hashValid = this.verifyEntryHashAgainstRing(
        prevHash,
        {
          id,
          timestamp: String(row.timestamp),
          actor: String(row.actor),
          role: String(row.role) as AuditEvent['role'],
          ...(typeof row.auth_mode === 'string' ? { authMode: row.auth_mode as AuditEvent['authMode'] } : {}),
          ...(typeof row.client_ip === 'string' ? { clientIp: row.client_ip } : {}),
          ...(typeof row.request_id === 'string' ? { requestId: row.request_id } : {}),
          ...(typeof row.user_agent === 'string' ? { userAgent: row.user_agent } : {}),
          action: String(row.action),
          targetType: String(row.target_type),
          targetId: String(row.target_id),
          outcome: String(row.outcome) as AuditOutcome,
          detail: String(row.detail),
          ...(metadata !== undefined ? { metadata } : {}),
        },
        String(entryHash),
      );

      if (!hashValid) {
        return { valid: false, checked, brokenAtId: id, rowCount: rows.length, lastSeq, lastHash: previousEntryHash ?? '', expectedAnchor };
      }

      previousEntryHash = String(entryHash);
    }

    return {
      valid: true,
      checked,
      rowCount: rows.length,
      lastSeq,
      lastHash: previousEntryHash ?? '',
      expectedAnchor,
    };
  }

  private verifySingleDenialRow(row: Row): { valid: boolean; checked: boolean } {
    if (row.entry_hash === null || row.entry_hash === undefined || String(row.entry_hash).length === 0) {
      return { valid: !this.auditHmacKeys, checked: false };
    }
    let metadata: Record<string, unknown> | undefined;
    if (row.metadata !== null && row.metadata !== undefined) {
      try {
        metadata = parseOptionalMetadata(row.metadata);
        if (metadata === undefined) return { valid: false, checked: true };
      } catch {
        return { valid: false, checked: true };
      }
    }
    const rowCount = Number(row.count ?? 1);
    const firstTs = String(row.first_timestamp ?? '');
    const lastTs = String(row.timestamp ?? '');
    if (metadata !== undefined) {
      if (metadata.count !== undefined && metadata.count !== rowCount) {
        return { valid: false, checked: true };
      }
      if (metadata.coalescedCount !== undefined && metadata.coalescedCount !== rowCount) {
        return { valid: false, checked: true };
      }
      if (metadata.firstTimestamp !== undefined && metadata.firstTimestamp !== firstTs) {
        return { valid: false, checked: true };
      }
      if (metadata.lastTimestamp !== undefined && metadata.lastTimestamp !== lastTs) {
        return { valid: false, checked: true };
      }
    }
    if (rowCount !== 1 && metadata?.count !== rowCount && metadata?.coalescedCount !== rowCount) {
      return { valid: false, checked: true };
    }
    if (firstTs !== lastTs && metadata?.firstTimestamp !== firstTs) {
      return { valid: false, checked: true };
    }
    const hashValid = this.verifyEntryHashAgainstRing(
      'denial',
      {
        id: String(row.id),
        timestamp: String(row.timestamp),
        actor: String(row.actor),
        role: String(row.role) as AuditEvent['role'],
        ...(typeof row.auth_mode === 'string' ? { authMode: row.auth_mode as AuditEvent['authMode'] } : {}),
        ...(typeof row.client_ip === 'string' ? { clientIp: row.client_ip } : {}),
        ...(typeof row.request_id === 'string' ? { requestId: row.request_id } : {}),
        ...(typeof row.user_agent === 'string' ? { userAgent: row.user_agent } : {}),
        action: String(row.action),
        targetType: String(row.target_type),
        targetId: String(row.target_id),
        outcome: 'denied',
        detail: String(row.detail),
        ...(metadata !== undefined ? { metadata } : {}),
      },
      String(row.entry_hash),
    );
    return { valid: hashValid, checked: true };
  }

  private verifyAuditDenialRowsOnly(): { valid: boolean; checked: number } {
    const denialRows = this.db
      .prepare(
        'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials ORDER BY seq ASC',
      )
      .all() as Row[];
    let checked = 0;
    for (const row of denialRows) {
      const result = this.verifySingleDenialRow(row);
      if (result.checked) checked += 1;
      if (!result.valid) return { valid: false, checked };
    }
    return { valid: true, checked };
  }

  verifyAuditLogChain(): AuditChainVerification {
    const rowResult = this.verifyAuditLogRowsOnly();
    if (!rowResult.valid) {
      return {
        valid: false,
        checked: rowResult.checked,
        ...(rowResult.brokenAtId !== undefined ? { brokenAtId: rowResult.brokenAtId } : {}),
      };
    }

    if (this.auditHmacKeys) {
      const checkpoint = this.verifyAuditCheckpointSignature();
      if (!checkpoint.valid || !checkpoint.parsed) {
        return { valid: false, checked: rowResult.checked, brokenAtId: 'checkpoint' };
      }
      if (
        checkpoint.parsed.anchor !== rowResult.expectedAnchor ||
        checkpoint.parsed.auditCount !== rowResult.rowCount ||
        checkpoint.parsed.lastSeq !== rowResult.lastSeq ||
        checkpoint.parsed.lastHash !== rowResult.lastHash
      ) {
        return { valid: false, checked: rowResult.checked, brokenAtId: 'checkpoint' };
      }
    }

    return { valid: true, checked: rowResult.checked };
  }

  auditIntegrityStatus(): AuditIntegrityStatus {
    const chain = this.verifyAuditLogChain();
    const denialCheck = this.verifyAuditDenialRowsOnly();
    let denialsValid = denialCheck.valid;
    if (denialsValid && this.auditHmacKeys) {
      const checkpoint = this.verifyAuditCheckpointSignature();
      const liveDenials = this.computeDenialsDigest();
      if (
        !checkpoint.valid ||
        !checkpoint.parsed ||
        checkpoint.parsed.denialCount !== liveDenials.count ||
        checkpoint.parsed.denialDigest !== liveDenials.digest
      ) {
        denialsValid = false;
      }
    }
    return {
      ...chain,
      keyed: Boolean(this.auditHmacKeys),
      anchor: this.getAuditChainAnchor(),
      denialsChecked: denialCheck.checked,
      denialsValid,
      checkedAt: new Date().toISOString(),
    };
  }

  pruneRetention(options: RetentionPruneOptions = {}): RetentionPruneResult {
    const nowMs = (options.now ?? new Date()).getTime();
    const parseEnvDays = (envName: string): number | undefined => {
      const raw = process.env[envName]?.trim();
      const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
      return Number.isFinite(parsed) && parsed >= 1 ? Math.min(parsed, 3650) : undefined;
    };
    const parseDays = (val: number | undefined, envName: string, fallback: number): number => {
      if (val !== undefined && Number.isFinite(val) && val >= 1) return Math.min(val, 3650);
      return parseEnvDays(envName) ?? fallback;
    };
    const minAuditDays = isEnterpriseMode()
      ? (parseEnvDays('AUDIT_MIN_RETENTION_DAYS') ?? parseEnvDays('AUDIT_RETENTION_DAYS') ?? 90)
      : (parseEnvDays('AUDIT_MIN_RETENTION_DAYS') ?? 1);
    const requestedAuditDays = parseDays(options.auditDays, 'AUDIT_RETENTION_DAYS', 365);
    if (options.auditDays !== undefined && requestedAuditDays < minAuditDays) {
      throw new RetentionPolicyError(
        `Audit retention period (${requestedAuditDays} day(s)) cannot be lower than the configured minimum floor (${minAuditDays} day(s)).`,
      );
    }

    const cutoffIso = (days: number) => new Date(nowMs - days * 86_400_000).toISOString();
    const auditCutoff = cutoffIso(Math.max(requestedAuditDays, minAuditDays));
    const advisorCutoff = cutoffIso(parseDays(options.advisorDays, 'ADVISOR_REPORT_RETENTION_DAYS', 90));
    const incidentCutoff = cutoffIso(parseDays(options.incidentDays, 'INCIDENT_RETENTION_DAYS', 365));
    const changeCutoff = cutoffIso(parseDays(options.changeDays, 'ENTITY_CHANGE_RETENTION_DAYS', 90));

    let auditDeleted = 0;
    let advisorReportsDeleted = 0;
    let incidentsDeleted = 0;
    let changesDeleted = 0;
    let eeRecordsDeleted = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      let checkpointIntactBeforeWrite = this.isPreWriteCheckpointIntact();
      let tamperDetectedDuringPrune = false;
      advisorReportsDeleted = Number(
        this.db.prepare('DELETE FROM advisor_reports WHERE generated_at < ?').run(advisorCutoff).changes,
      );
      changesDeleted = Number(
        this.db.prepare('DELETE FROM entity_changes WHERE timestamp < ?').run(changeCutoff).changes,
      );
      incidentsDeleted = Number(
        this.db
          .prepare(
            "DELETE FROM incidents WHERE status IN ('resolved', 'failed') AND has_protected_remediation = 0 AND updated_at < ?",
          )
          .run(incidentCutoff).changes,
      );

      // Prune strictly the contiguous expired prefix in seq order, authenticating BOTH
      // operational rows (plus surviving chain continuity) AND candidate denial rows BEFORE
      // deleting from either table so tampering in either table aborts all audit deletions
      // and preserves evidence across the entire transaction.
      const auditOrderRows = this.db
        .prepare('SELECT seq, timestamp FROM audit_log ORDER BY seq ASC')
        .all() as Row[];
      let lastContiguousExpiredSeq: number | undefined;
      for (const row of auditOrderRows) {
        if (String(row.timestamp) < auditCutoff) {
          lastContiguousExpiredSeq = Number(row.seq);
        } else {
          break;
        }
      }
      const candidateDenials = this.db
        .prepare(
          'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials WHERE timestamp < ? ORDER BY seq ASC',
        )
        .all(auditCutoff) as Row[];

      const hasAuditCandidates = lastContiguousExpiredSeq !== undefined;
      const hasDenialCandidates = candidateDenials.length > 0;
      let denialsDeleted = 0;

      if (hasAuditCandidates || hasDenialCandidates) {
        const prefixCheck = hasAuditCandidates
          ? (checkpointIntactBeforeWrite
              ? this.verifyOperationalPrefixForRemoval(lastContiguousExpiredSeq!)
              : { valid: false })
          : { valid: true };
        const denialsCheckValid = hasDenialCandidates
          ? (checkpointIntactBeforeWrite && this.verifyDenialsForRemoval(candidateDenials))
          : true;

        if (!checkpointIntactBeforeWrite || !prefixCheck.valid || !denialsCheckValid) {
          checkpointIntactBeforeWrite = false;
          tamperDetectedDuringPrune = true;
          console.error(
            JSON.stringify({
              type: 'security_alert',
              alert: 'audit_tamper_detected_during_prune',
              table: !prefixCheck.valid && !denialsCheckValid ? 'both' : !prefixCheck.valid ? 'audit_log' : 'audit_denials',
              reason: 'retention',
            }),
          );
        } else {
          if (hasAuditCandidates) {
            auditDeleted = Number(
              this.db.prepare('DELETE FROM audit_log WHERE seq <= ?').run(lastContiguousExpiredSeq!).changes,
            );
            if (prefixCheck.newAnchor && prefixCheck.newAnchor.length > 0) {
              this.setAuditChainAnchor(prefixCheck.newAnchor);
            }
          }
          if (hasDenialCandidates) {
            const delDenial = this.db.prepare('DELETE FROM audit_denials WHERE seq = ?');
            for (const dRow of candidateDenials) {
              denialsDeleted += Number(delDenial.run(Number(dRow.seq)).changes);
            }
          }
        }
      }

      for (const hook of this.eeSecretHooks) eeRecordsDeleted += hook.pruneRetention?.(changeCutoff) ?? 0;

      if (tamperDetectedDuringPrune || auditDeleted > 0 || denialsDeleted > 0) {
        this.finalizeCheckpointAfterWrite(checkpointIntactBeforeWrite);
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { auditDeleted, advisorReportsDeleted, incidentsDeleted, changesDeleted, eeRecordsDeleted };
  }

  eraseIdentityData(identifier: string): ErasureResult {
    const trimmed = identifier.trim();
    const needle = trimmed.toLowerCase();
    if (needle.length < 4) {
      throw new Error('Erasure identifier must be at least 4 characters.');
    }
    const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const boundaryPattern = new RegExp(`(?<![A-Za-z0-9._%+-])${escaped}(?![A-Za-z0-9_%+-]|\\.[A-Za-z0-9_%+-])`, 'gi');
    const scrubText = (input: string): string => {
      if (!input.toLowerCase().includes(needle)) return input;
      if (input.trim().toLowerCase() === needle) return '[ERASED]';
      return input.replace(boundaryPattern, '[ERASED]');
    };
    const scrubOptText = (input: string | undefined): string | undefined =>
      input === undefined ? undefined : scrubText(input);
    // Fresh per-erasure ephemeral 256-bit HMAC key (never persisted) so opaque replacements
    // preserve graph/cross-connector equivalence within this erasure run without allowing
    // offline preimage confirmation or post-erasure key guessing (true cryptographic erasure).
    const erasureSecret = randomBytes(32);
    const erasureTag = (input: string, len = 12): string =>
      createHmac('sha256', erasureSecret).update(input).digest('hex').slice(0, len);

    const scrubUnknownStrings = (value: unknown): { next: unknown; changed: boolean } => {
      if (typeof value === 'string') {
        const next = scrubText(value);
        return { next, changed: next !== value };
      }
      if (Array.isArray(value)) {
        let changed = false;
        const next = value.map((item) => {
          const res = scrubUnknownStrings(item);
          if (res.changed) changed = true;
          return res.next;
        });
        return { next: changed ? next : value, changed };
      }
      if (value && typeof value === 'object') {
        let changed = false;
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value)) {
          let nextKey = scrubText(k);
          if (nextKey !== k) {
            changed = true;
            if (Object.prototype.hasOwnProperty.call(out, nextKey)) {
              nextKey = `${nextKey}:${erasureTag(`obj-key:${k}`, 8)}`;
            }
          }
          const res = scrubUnknownStrings(v);
          if (res.changed) changed = true;
          out[nextKey] = res.next;
        }
        return { next: changed ? out : value, changed };
      }
      return { next: value, changed: false };
    };

    let snapshotsUpdated = 0;
    let advisorReportsUpdated = 0;
    let incidentsUpdated = 0;
    let entityChangesUpdated = 0;
    let entityStatesUpdated = 0;
    let connectorMetadataUpdated = 0;
    let eeRecordsUpdated = 0;
    let skippedActiveIncidents = 0;

    const globalEntityIdMap = new Map<string, string>();
    const globalKeyMap = new Map<string, string>();
    const globalAddrMap = new Map<string, string>();
    const scopedPrivateAddrMap = new Map<string, string>();
    const globalCidrMap = new Map<string, string>();
    const globalRedundantMap = new Map<string, string>();
    const globalNameMap = new Map<string, string>();
    const preResolvedEntityIds = new Set<string>();
    const knownConnectorIds = new Set<string>();
    const rekeyGlobalEntityId = (origId: string): string => {
      const mapped = globalEntityIdMap.get(origId);
      if (mapped) return mapped;
      if (origId.startsWith('entity:')) {
        const inner = origId.slice('entity:'.length);
        const nextInner = rekeyGlobalEntityId(inner);
        if (nextInner !== inner) return `entity:${nextInner}`;
      }
      if (origId.startsWith('external:')) {
        const inner = origId.slice('external:'.length);
        let splitAt = -1;
        for (let idx = inner.indexOf('@'); idx > 0; idx = inner.indexOf('@', idx + 1)) {
          const candidateNet = inner.slice(idx + 1);
          if (
            globalEntityIdMap.has(candidateNet) ||
            preResolvedEntityIds.has(candidateNet) ||
            [...knownConnectorIds].some((cid) => candidateNet.startsWith(`${cid}:`))
          ) {
            splitAt = idx;
            break;
          }
        }
        if (splitAt > 0) {
          const hostPart = inner.slice(0, splitAt);
          const netPart = inner.slice(splitAt + 1);
          const normHost = normalizeAddress(hostPart);
          const mappedScoped = scopedPrivateAddrMap.get(`${netPart}\0${normHost}`);
          if (mappedScoped) return `external:${mappedScoped}`;
          const mappedGlobal = globalAddrMap.get(normHost);
          if (mappedGlobal) return `external:${mappedGlobal}`;
          const scrubbedHost = scrubText(hostPart);
          if (scrubbedHost !== hostPart) return `external:${scrubbedHost}`;
          const nextNet = rekeyGlobalEntityId(netPart);
          if (nextNet !== netPart) return `external:${hostPart}@${nextNet}`;
          return origId;
        }
        const mappedAddr = globalAddrMap.get(normalizeAddress(inner));
        if (mappedAddr) return `external:${mappedAddr}`;
        const nextInner = scrubText(inner);
        if (nextInner !== inner) return `external:${nextInner}`;
        return origId;
      }
      if (origId.startsWith('client:')) {
        const inner = origId.slice('client:'.length);
        const nextInner = rekeyGlobalEntityId(inner);
        if (nextInner !== inner) return `client:${nextInner}`;
      }
      if (scrubText(origId) === origId) return origId;
      for (const connId of knownConnectorIds) {
        const prefix = `${connId}:`;
        if (origId.startsWith(prefix)) {
          const rest = origId.slice(prefix.length);
          const mappedRest =
            globalEntityIdMap.get(rest) ?? `erased-ref:${erasureTag(`${connId}:${rest}`)}`;
          const qualified = `${prefix}${mappedRest}`;
          globalEntityIdMap.set(origId, qualified);
          return qualified;
        }
      }
      const opaque = `erased-ref:${erasureTag(`entity:${origId}`)}`;
      globalEntityIdMap.set(origId, opaque);
      return opaque;
    };

    const scrubAttributesRecord = (
      attrs: Record<string, string | number | boolean>,
    ): { next: Record<string, string | number | boolean>; changed: boolean } => {
      let changed = false;
      const out: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(attrs)) {
        let nextKey = scrubText(k);
        if (nextKey !== k) {
          changed = true;
          if (Object.prototype.hasOwnProperty.call(out, nextKey)) {
            nextKey = `${nextKey}:${erasureTag(`attr:${k}`, 8)}`;
          }
        }
        if (typeof v === 'string') {
          const scrubbed = scrubText(v);
          if (scrubbed !== v) changed = true;
          out[nextKey] = scrubbed;
        } else {
          out[nextKey] = v;
        }
      }
      return { next: changed ? out : attrs, changed };
    };

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const connRows = this.db
        .prepare('SELECT id, type, enabled, snapshot, last_error, warnings FROM connectors ORDER BY position')
        .all() as Row[];
      const parsedSnapshots = new Map<string, Snapshot>();
      const preSources: Source[] = [];
      const existingGlobalKeys = new Set<string>();
      const existingGlobalAddrs = new Set<string>();
      const existingGlobalCidrs = new Set<string>();
      const existingGlobalRedundant = new Set<string>();
      const existingGlobalNames = new Set<string>();
      for (const row of connRows) {
        const id = String(row.id);
        const type = String(row.type);
        const enabled = Number(row.enabled) === 1;
        knownConnectorIds.add(id);
        if (row.snapshot !== null && row.snapshot !== undefined) {
          const snap = snapshotSchema.parse(JSON.parse(String(row.snapshot)));
          parsedSnapshots.set(id, snap);
          if (enabled) preSources.push({ connectorId: id, connectorType: type, snapshot: snap });
          for (const e of snap.entities) {
            existingGlobalNames.add(e.name.toLowerCase());
            if (e.cidr) existingGlobalCidrs.add(e.cidr);
            for (const k of e.keys ?? []) existingGlobalKeys.add(k);
            for (const a of e.addresses ?? []) existingGlobalAddrs.add(normalizeAddress(a));
            for (const l of e.listens ?? []) {
              if (l.address) existingGlobalAddrs.add(normalizeAddress(l.address));
            }
          }
          for (const l of snap.links) {
            if (typeof l.redundant === 'string') existingGlobalRedundant.add(l.redundant);
            if (typeof l.from !== 'string' && 'address' in l.from) existingGlobalAddrs.add(normalizeAddress(l.from.address));
            if (typeof l.to !== 'string' && 'address' in l.to) existingGlobalAddrs.add(normalizeAddress(l.to.address));
          }
        }
      }

      const preContext = analyzeResolutionContext(preSources);
      for (const eid of preContext.entityIds) preResolvedEntityIds.add(eid);

      const referencedEntityNames = new Set<string>();
      for (const snap of parsedSnapshots.values()) {
        for (const link of snap.links) {
          for (const end of [link.from, link.to]) {
            if (typeof end !== 'string' && 'name' in end && preContext.resolveNameTarget(end.name).length === 1) {
              referencedEntityNames.add(end.name.toLowerCase());
            }
          }
        }
      }

      const protectedKeyPrefixes = [...new Set([...RESERVED_AUTHORITATIVE_KEY_PREFIXES, ...EXCLUSIVE_KEYS])];

      const resolveTargetRoot = (
        connectorId: string,
        target: Snapshot['links'][number]['from'],
      ): string | undefined => {
        if (typeof target === 'string') return preContext.lookup(connectorId, target);
        if ('name' in target) {
          const matches = preContext.resolveNameTarget(target.name);
          return matches.length === 1 ? matches[0] : undefined;
        }
        return undefined;
      };
      // When a private IP resolves to multiple scoped hosts (e.g. two containers sharing an
      // addressScope), those hosts must share one erased address token so multi-target links
      // keep all real edges rather than splitting into an external endpoint.
      const unscopedHostPrivateAddrs = new Set<string>();
      for (const [connId, snap] of parsedSnapshots) {
        for (const link of snap.links) {
          const checks: [Snapshot['links'][number]['from'], Snapshot['links'][number]['from']][] = [
            [link.from, link.to],
            [link.to, link.from],
          ];
          for (const [target, viewerTarget] of checks) {
            if (typeof target !== 'string' && 'address' in target) {
              const norm = normalizeAddress(target.address);
              if (classify(norm) === 'private') {
                const viewerRoot = resolveTargetRoot(connId, viewerTarget);
                const matched = preContext.hostsAt(viewerRoot, norm);
                if (matched.length > 1) {
                  for (const hostRoot of matched) unscopedHostPrivateAddrs.add(`${hostRoot}\0${norm}`);
                }
              }
            }
          }
        }
      }
      // Conversely, when two or more unscoped hosts without a covering network hold the same
      // private IP, the resolver treats that IP as ambiguous (resolving links to an external host).
      // Give each such holder a distinct host-scoped token so erasing the IP does not turn it into
      // a shared hostname that falsely connects the viewer to every holder.
      const unscopedPrivateHoldersByAddr = new Map<string, Set<string>>();
      for (const [connId, snap] of parsedSnapshots) {
        for (const entity of snap.entities) {
          if (entity.addressScope !== undefined) continue;
          const entityRoot = preContext.lookup(connId, entity.id);
          if (!entityRoot) continue;
          for (const rawAddr of entity.addresses ?? []) {
            const norm = normalizeAddress(rawAddr);
            if (classify(norm) !== 'private') continue;
            if (unscopedHostPrivateAddrs.has(`${entityRoot}\0${norm}`)) continue;
            if (preContext.coveringNetwork(entityRoot, norm) !== undefined) continue;
            let holders = unscopedPrivateHoldersByAddr.get(norm);
            if (!holders) {
              holders = new Set<string>();
              unscopedPrivateHoldersByAddr.set(norm, holders);
            }
            holders.add(entityRoot);
          }
        }
      }
      const ambiguousUnscopedPrivateHolders = new Set<string>();
      for (const [norm, holders] of unscopedPrivateHoldersByAddr) {
        if (holders.size > 1) {
          for (const hostRoot of holders) ambiguousUnscopedPrivateHolders.add(`${hostRoot}\0${norm}`);
        }
      }

      const allocOpaque = (
        map: Map<string, string>,
        existingSet: Set<string>,
        prefix: string,
        hashScope: string,
        orig: string,
      ): string => {
        const existing = map.get(orig);
        if (existing) return existing;
        let candidate = `${prefix}:${erasureTag(`${hashScope}:${orig}`)}`;
        let suffix = 2;
        while (existingSet.has(candidate)) {
          candidate = `${prefix}:${erasureTag(`${hashScope}:${orig}:${suffix++}`)}`;
        }
        map.set(orig, candidate);
        existingSet.add(candidate);
        return candidate;
      };
      // Preserve reserved and exclusive key prefixes unconditionally (even if the erased identifier
      // matches the scheme name such as `azure` or `uuid`), because fixed connector/protocol schemes
      // are schema discriminators enforcing resolver trust boundaries and EXCLUSIVE_KEYS separation.
      // Still rekey when the identifier matches the full scheme-qualified key (e.g. `mac:aa:bb:...`)
      // or extends past the prefix into the value portion.
      const remapSharedKey = (k: string): string => {
        const existing = globalKeyMap.get(k);
        if (existing) return existing;
        const lower = k.toLowerCase();
        const protectedPrefix = protectedKeyPrefixes.find((p) => lower.startsWith(p));
        if (protectedPrefix) {
          const valuePart = k.slice(protectedPrefix.length);
          const matchesBeyondPrefix =
            scrubText(valuePart) !== valuePart ||
            k.trim().toLowerCase() === needle ||
            [...k.matchAll(boundaryPattern)].some((m) => (m.index ?? 0) + m[0].length > protectedPrefix.length);
          if (!matchesBeyondPrefix) return k;
          return allocOpaque(globalKeyMap, existingGlobalKeys, `${protectedPrefix}erased-key`, 'global-key', k);
        }
        if (scrubText(k) === k) return k;
        const colonIdx = k.indexOf(':');
        const scheme = colonIdx > 0 ? k.slice(0, colonIdx) : '';
        const prefix = scheme && scrubText(scheme) === scheme ? `${scheme}:erased-key` : 'erased-key';
        return allocOpaque(globalKeyMap, existingGlobalKeys, prefix, 'global-key', k);
      };
      const remapSharedAddr = (addr: string): string => {
        const norm = normalizeAddress(addr);
        const existing = globalAddrMap.get(norm);
        if (existing) return existing;
        if (scrubText(addr) === addr && scrubText(norm) === norm) return addr;
        return allocOpaque(globalAddrMap, existingGlobalAddrs, 'erased-addr', 'global-addr', norm);
      };
      const remapScopedPrivateAddr = (addr: string, networkRoot: string | undefined): string => {
        const norm = normalizeAddress(addr);
        if (!networkRoot || classify(norm) !== 'private') return remapSharedAddr(addr);
        const mapKey = `${networkRoot}\0${norm}`;
        const existing = scopedPrivateAddrMap.get(mapKey);
        if (existing) return existing;
        if (scrubText(addr) === addr && scrubText(norm) === norm) return addr;
        return allocOpaque(scopedPrivateAddrMap, existingGlobalAddrs, 'erased-addr', `scoped-addr:${networkRoot}`, mapKey);
      };
      const entityAddrNetwork = (root: string | undefined, addr: string): string | undefined => {
        const norm = normalizeAddress(addr);
        if (!root || classify(norm) !== 'private') return undefined;
        if (unscopedHostPrivateAddrs.has(`${root}\0${norm}`)) return undefined;
        const covering = preContext.coveringNetwork(root, norm);
        if (covering !== undefined) return covering;
        if (ambiguousUnscopedPrivateHolders.has(`${root}\0${norm}`)) return `host:${root}`;
        return undefined;
      };
      const remapSharedCidr = (cidr: string): string => {
        const key = cidr.trim().toLowerCase();
        const existing = globalCidrMap.get(key);
        if (existing) return existing;
        if (scrubText(cidr) === cidr) return cidr;
        return allocOpaque(globalCidrMap, existingGlobalCidrs, 'erased-cidr', 'global-cidr', key);
      };
      const remapEntityName = (name: string): string => {
        const lower = name.toLowerCase();
        const existing = globalNameMap.get(lower);
        if (existing) return existing;
        if (scrubText(name) === name) return name;
        if (!referencedEntityNames.has(lower)) return scrubText(name);
        let candidate = `[ERASED:${erasureTag(`entity-name:${lower}`, 8)}]`;
        let suffix = 2;
        while (existingGlobalNames.has(candidate.toLowerCase())) {
          candidate = `[ERASED:${erasureTag(`entity-name:${lower}:${suffix++}`, 8)}]`;
        }
        globalNameMap.set(lower, candidate);
        existingGlobalNames.add(candidate.toLowerCase());
        return candidate;
      };
      const resolveLinkAddrNetwork = (viewerRoot: string | undefined, addr: string): string | undefined => {
        const norm = normalizeAddress(addr);
        if (classify(norm) !== 'private') return undefined;
        const matchedHosts = preContext.hostsAt(viewerRoot, norm);
        if (matchedHosts.length > 0) {
          return matchedHosts.length === 1 ? entityAddrNetwork(matchedHosts[0], norm) : undefined;
        }
        return preContext.coveringNetwork(viewerRoot, norm);
      };
      const remapSharedRedundant = (label: string): string =>
        globalRedundantMap.get(label) ??
        (scrubText(label) !== label
          ? allocOpaque(globalRedundantMap, existingGlobalRedundant, 'erased-redundancy', 'global-redundancy', label)
          : label);

      const updConnSnap = this.db.prepare('UPDATE connectors SET snapshot = ? WHERE id = ?');
      const updConnMeta = this.db.prepare('UPDATE connectors SET last_error = ?, warnings = ? WHERE id = ?');
      for (const row of connRows) {
        const id = String(row.id);
        const snapshot = parsedSnapshots.get(id);
        if (snapshot !== undefined) {
          let snapChanged = false;
          const placeIdMap = new Map<string, string>();
          const existingPlaceIds = new Set<string>([
            ...snapshot.entities.map((e) => e.id),
            ...(snapshot.access?.scopes.map((s) => s.id) ?? []),
          ]);

          for (const entity of snapshot.entities) {
            const entityRoot = preContext.lookup(id, entity.id);
            if (scrubText(entity.id) !== entity.id) {
              const opaque = allocOpaque(placeIdMap, existingPlaceIds, 'erased-ref', id, entity.id);
              snapChanged = true;
              if (!globalEntityIdMap.has(entity.id)) globalEntityIdMap.set(entity.id, opaque);
              globalEntityIdMap.set(`${id}:${entity.id}`, `${id}:${opaque}`);
            }
            for (const key of entity.keys ?? []) {
              remapSharedKey(key);
            }
            for (const addr of entity.addresses ?? []) {
              if (scrubText(addr) !== addr) {
                remapScopedPrivateAddr(addr, entityAddrNetwork(entityRoot, addr));
              }
            }
            for (const listen of entity.listens ?? []) {
              if (listen.address && scrubText(listen.address) !== listen.address) {
                const hostRoot = listen.on !== undefined ? preContext.lookup(id, listen.on) : entityRoot;
                remapScopedPrivateAddr(listen.address, entityAddrNetwork(hostRoot, listen.address));
              }
            }
          }
          if (snapshot.access) {
            for (const scope of snapshot.access.scopes) {
              if (scrubText(scope.id) !== scope.id) {
                allocOpaque(placeIdMap, existingPlaceIds, 'erased-ref', id, scope.id);
                snapChanged = true;
              }
            }
          }
          const remapTarget = (
            target: Snapshot['links'][number]['from'],
            viewerRoot: string | undefined,
          ): Snapshot['links'][number]['from'] => {
            if (typeof target === 'string') return placeIdMap.get(target) ?? target;
            if ('name' in target) {
              if (scrubText(target.name) === target.name) return target;
              if (preContext.resolveNameTarget(target.name).length === 1) {
                const nextName = remapEntityName(target.name);
                return nextName === target.name ? target : { name: nextName };
              }
              const nextExternalName = remapSharedAddr(target.name);
              return nextExternalName === target.name ? target : { name: nextExternalName };
            }
            if ('address' in target) {
              const coveringNet = resolveLinkAddrNetwork(viewerRoot, target.address);
              const nextAddr = remapScopedPrivateAddr(target.address, coveringNet);
              return nextAddr === target.address ? target : { ...target, address: nextAddr };
            }
            return target;
          };
          const entities = snapshot.entities.map((entity) => {
            const entityRoot = preContext.lookup(id, entity.id);
            const nextId = placeIdMap.get(entity.id) ?? entity.id;
            const nextScope = entity.addressScope !== undefined ? (placeIdMap.get(entity.addressScope) ?? entity.addressScope) : undefined;
            const nextKeys = entity.keys?.map((k) => remapSharedKey(k));
            const keysChanged = nextKeys !== undefined && nextKeys.some((k, idx) => k !== entity.keys![idx]);
            const nextAddresses = entity.addresses?.map((a) =>
              remapScopedPrivateAddr(a, entityAddrNetwork(entityRoot, a)),
            );
            const addressesChanged =
              nextAddresses !== undefined && nextAddresses.some((a, idx) => a !== entity.addresses![idx]);
            const nextListens = entity.listens?.map((l) => {
              const nextOn = l.on !== undefined ? (placeIdMap.get(l.on) ?? l.on) : undefined;
              const hostRoot = l.on !== undefined ? preContext.lookup(id, l.on) : entityRoot;
              const nextAddr =
                l.address !== undefined
                  ? remapScopedPrivateAddr(l.address, entityAddrNetwork(hostRoot, l.address))
                  : undefined;
              return nextOn === l.on && nextAddr === l.address
                ? l
                : {
                    ...l,
                    ...(nextOn !== undefined ? { on: nextOn } : {}),
                    ...(nextAddr !== undefined ? { address: nextAddr } : {}),
                  };
            });
            const listensChanged = nextListens !== undefined && nextListens.some((l, idx) => l !== entity.listens![idx]);
            const nextCidr = entity.cidr !== undefined ? remapSharedCidr(entity.cidr) : undefined;
            const cidrChanged = nextCidr !== entity.cidr;
            const name = remapEntityName(entity.name);
            const group = scrubOptText(entity.group);
            const attrsRes = entity.attributes
              ? scrubAttributesRecord(entity.attributes)
              : { next: entity.attributes, changed: false };
            if (
              nextId === entity.id &&
              nextScope === entity.addressScope &&
              !keysChanged &&
              !addressesChanged &&
              !listensChanged &&
              !cidrChanged &&
              name === entity.name &&
              group === entity.group &&
              !attrsRes.changed
            ) {
              return entity;
            }
            snapChanged = true;
            return {
              ...entity,
              id: nextId,
              name,
              ...(nextCidr !== undefined ? { cidr: nextCidr } : {}),
              ...(group !== undefined ? { group } : {}),
              ...(nextKeys !== undefined ? { keys: nextKeys } : {}),
              ...(nextAddresses !== undefined ? { addresses: nextAddresses } : {}),
              ...(nextScope !== undefined ? { addressScope: nextScope } : {}),
              ...(nextListens !== undefined ? { listens: nextListens } : {}),
              ...(attrsRes.next !== undefined ? { attributes: attrsRes.next } : {}),
            };
          });
          const links = snapshot.links.map((link) => {
            const fromViewer = resolveTargetRoot(id, link.to);
            const toViewer = resolveTargetRoot(id, link.from);
            const nextFrom = remapTarget(link.from, fromViewer);
            const nextTo = remapTarget(link.to, toViewer);
            const detail = scrubOptText(link.detail);
            const nextRedundant =
              typeof link.redundant === 'string' ? remapSharedRedundant(link.redundant) : link.redundant;
            if (
              nextFrom === link.from &&
              nextTo === link.to &&
              detail === link.detail &&
              nextRedundant === link.redundant
            ) {
              return link;
            }
            snapChanged = true;
            return {
              ...link,
              from: nextFrom,
              to: nextTo,
              ...(detail !== undefined ? { detail } : {}),
              ...(nextRedundant !== undefined ? { redundant: nextRedundant } : {}),
            };
          });
          let access = snapshot.access;
          if (access) {
            let accessChanged = false;
            const idMap = new Map<string, string>();
            const existingIds = new Set(access.identities.map((ident) => ident.id));
            for (const ident of access.identities) {
              if (scrubText(ident.id) !== ident.id) {
                let candidate = `erased:${erasureTag(`iam:${id}:${ident.id}`)}`;
                let suffix = 2;
                while (existingIds.has(candidate) || [...idMap.values()].includes(candidate)) {
                  candidate = `erased:${erasureTag(`iam:${id}:${ident.id}:${suffix++}`)}`;
                }
                idMap.set(ident.id, candidate);
                existingIds.add(candidate);
                accessChanged = true;
              }
            }
            const identities = access.identities.map((ident) => {
              const nextId = idMap.get(ident.id) ?? ident.id;
              const name = scrubText(ident.name);
              const emailMatched = ident.email !== undefined && scrubText(ident.email) !== ident.email;
              const nextEmail = emailMatched ? undefined : ident.email;
              const nextMemberOf = ident.memberOf?.map((group) => idMap.get(group) ?? group);
              const memberOfChanged =
                nextMemberOf !== undefined && nextMemberOf.some((group, idx) => group !== ident.memberOf![idx]);
              if (nextId === ident.id && name === ident.name && !emailMatched && !memberOfChanged) {
                return ident;
              }
              accessChanged = true;
              const { email: _omitted, ...rest } = ident;
              return {
                ...rest,
                id: nextId,
                name,
                ...(nextEmail !== undefined ? { email: nextEmail } : {}),
                ...(nextMemberOf !== undefined ? { memberOf: nextMemberOf } : {}),
              };
            });
            const scopes = access.scopes.map((scope) => {
              const nextId = placeIdMap.get(scope.id) ?? scope.id;
              const name = scrubText(scope.name);
              const nextContains = scope.contains?.map((place) => placeIdMap.get(place) ?? place);
              const containsChanged =
                nextContains !== undefined && nextContains.some((place, idx) => place !== scope.contains![idx]);
              if (nextId === scope.id && name === scope.name && !containsChanged) return scope;
              accessChanged = true;
              return {
                ...scope,
                id: nextId,
                name,
                ...(nextContains !== undefined ? { contains: nextContains } : {}),
              };
            });
            const grants = access.grants.map((grant) => {
              const nextIdentity = idMap.get(grant.identity) ?? grant.identity;
              const nextOn = grant.on.map((place) => placeIdMap.get(place) ?? place);
              const onChanged = nextOn.some((place, idx) => place !== grant.on[idx]);
              const role = scrubText(grant.role);
              const limits = scrubOptText(grant.limits);
              if (nextIdentity === grant.identity && !onChanged && role === grant.role && limits === grant.limits) return grant;
              accessChanged = true;
              return {
                ...grant,
                identity: nextIdentity,
                on: nextOn,
                role,
                ...(limits !== undefined ? { limits } : {}),
              };
            });
            if (accessChanged) {
              snapChanged = true;
              access = { identities, scopes, grants };
            }
          }
          if (snapChanged) {
            const validated = snapshotSchema.parse({
              entities,
              links,
              ...(access !== undefined ? { access } : {}),
            });
            updConnSnap.run(JSON.stringify(validated), id);
            snapshotsUpdated += 1;
          }
        }

        const rawLastError = typeof row.last_error === 'string' ? row.last_error : null;
        const nextLastError = rawLastError !== null ? scrubText(rawLastError) : null;
        const rawWarnings = JSON.parse(String(row.warnings)) as string[];
        const nextWarnings = rawWarnings.map((w) => scrubText(w));
        const warningsChanged = nextWarnings.some((w, i) => w !== rawWarnings[i]);
        if (nextLastError !== rawLastError || warningsChanged) {
          updConnMeta.run(nextLastError, JSON.stringify(nextWarnings), id);
          connectorMetadataUpdated += 1;
        }
      }

      const reportRows = this.db.prepare('SELECT id, report FROM advisor_reports').all() as Row[];
      const updRep = this.db.prepare('UPDATE advisor_reports SET report = ? WHERE id = ?');
      for (const row of reportRows) {
        const report = advisorReportSchema.parse(JSON.parse(String(row.report)));
        let changed = false;
        const executiveSummary = scrubText(report.executiveSummary);
        const focus = scrubOptText(report.focus);
        if (executiveSummary !== report.executiveSummary || focus !== report.focus) changed = true;
        const recommendations = report.recommendations.map((rec) => {
          const title = scrubText(rec.title);
          const recSummary = scrubText(rec.summary);
          const rationale = scrubText(rec.rationale);
          const steps = rec.steps.map((s) => scrubText(s));
          const affectedEntities = rec.affectedEntities.map((a) => scrubText(a));
          const affectedIdentities = rec.affectedIdentities.map((a) => scrubText(a));
          const stepsChanged = steps.some((s, i) => s !== rec.steps[i]);
          const affectedChanged = affectedEntities.some((a, i) => a !== rec.affectedEntities[i]);
          const identitiesChanged = affectedIdentities.some((a, i) => a !== rec.affectedIdentities[i]);
          if (
            title === rec.title &&
            recSummary === rec.summary &&
            rationale === rec.rationale &&
            !stepsChanged &&
            !affectedChanged &&
            !identitiesChanged
          ) {
            return rec;
          }
          changed = true;
          return { ...rec, title, summary: recSummary, rationale, steps, affectedEntities, affectedIdentities };
        });
        if (changed) {
          const validated = advisorReportSchema.parse({
            ...report,
            executiveSummary,
            ...(focus !== undefined ? { focus } : {}),
            recommendations,
          });
          updRep.run(JSON.stringify(validated), String(row.id));
          advisorReportsUpdated += 1;
        }
      }

      const incRows = this.db
        .prepare('SELECT id, entity_id, canonical_target_key, reconciled_budget_key, has_protected_remediation, incident FROM incidents')
        .all() as Row[];
      const activeIncidentIds = new Set<string>();
      const activeCanonicalKeys = new Set<string>();
      const updInc = this.db.prepare(
        'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, incident = ? WHERE id = ?',
      );
      for (const row of incRows) {
        const incident = incidentSchema.parse(JSON.parse(String(row.incident)));
        if (isActiveIncidentStatus(incident.status)) {
          activeIncidentIds.add(incident.id);
          activeCanonicalKeys.add(incident.canonicalTargetKey ?? `entity:${incident.entityId}`);
          if (typeof row.canonical_target_key === 'string' && row.canonical_target_key.length > 0) {
            activeCanonicalKeys.add(row.canonical_target_key);
          }
          skippedActiveIncidents += 1;
          continue;
        }
        // Never scrub SoD / accountability attribution fields (triggeredBy, approvedBy, resolvedBy, playbookUpdatedBy, configUpdatedBy) or schema discriminators.
        let changed = false;
        const nextEntityId = rekeyGlobalEntityId(incident.entityId);
        const rawColEntityId = String(row.entity_id);
        const nextColEntityId = rekeyGlobalEntityId(rawColEntityId);
        const rawCanonical = typeof row.canonical_target_key === 'string' ? row.canonical_target_key : null;
        const nextCanonical = rawCanonical !== null ? rekeyGlobalEntityId(rawCanonical) : null;
        const rawBudget = typeof row.reconciled_budget_key === 'string' ? row.reconciled_budget_key : null;
        const nextBudget = rawBudget !== null ? rekeyGlobalEntityId(rawBudget) : null;
        const entityName = scrubText(incident.entityName);
        const group = scrubOptText(incident.group);
        const triggerReason = scrubText(incident.triggerReason);
        const lastError = scrubOptText(incident.lastError);
        const nextCorrelated = incident.correlatedEntityIds.map((cid) => rekeyGlobalEntityId(cid));
        const correlatedChanged = nextCorrelated.some((cid, idx) => cid !== incident.correlatedEntityIds[idx]);
        const nextIncCanonical =
          incident.canonicalTargetKey !== undefined ? rekeyGlobalEntityId(incident.canonicalTargetKey) : undefined;
        const nextIncBudget =
          incident.reconciledBudgetKey !== undefined ? rekeyGlobalEntityId(incident.reconciledBudgetKey) : undefined;

        let inspectedTarget = incident.inspectedTarget;
        if (inspectedTarget) {
          const nextInspected = {
            ...inspectedTarget,
            entityId: rekeyGlobalEntityId(inspectedTarget.entityId),
            ...(inspectedTarget.sourceEntityId !== undefined
              ? { sourceEntityId: rekeyGlobalEntityId(inspectedTarget.sourceEntityId) }
              : {}),
            ...(inspectedTarget.namespace !== undefined
              ? { namespace: scrubText(inspectedTarget.namespace) }
              : {}),
            ...(inspectedTarget.resourceName !== undefined
              ? { resourceName: scrubText(inspectedTarget.resourceName) }
              : {}),
            ...(inspectedTarget.pinnedNodeIdentityKeys !== undefined
              ? { pinnedNodeIdentityKeys: inspectedTarget.pinnedNodeIdentityKeys.map((k) => remapSharedKey(k)) }
              : {}),
            ...(inspectedTarget.pinnedRawIds !== undefined
              ? { pinnedRawIds: inspectedTarget.pinnedRawIds.map((rawId) => rekeyGlobalEntityId(rawId)) }
              : {}),
          };
          if (JSON.stringify(nextInspected) !== JSON.stringify(inspectedTarget)) {
            changed = true;
            inspectedTarget = nextInspected;
          }
        }

        if (
          nextEntityId !== incident.entityId ||
          nextColEntityId !== rawColEntityId ||
          nextCanonical !== rawCanonical ||
          nextBudget !== rawBudget ||
          correlatedChanged ||
          nextIncCanonical !== incident.canonicalTargetKey ||
          nextIncBudget !== incident.reconciledBudgetKey ||
          entityName !== incident.entityName ||
          group !== incident.group ||
          triggerReason !== incident.triggerReason ||
          lastError !== incident.lastError
        ) {
          changed = true;
        }
        const timeline = incident.timeline.map((entry) => {
          const title = scrubText(entry.title);
          const detail = scrubText(entry.detail);
          const dataRes = entry.data ? scrubUnknownStrings(entry.data) : { next: entry.data, changed: false };
          if (title === entry.title && detail === entry.detail && !dataRes.changed) return entry;
          changed = true;
          return {
            ...entry,
            title,
            detail,
            ...(dataRes.next !== undefined ? { data: dataRes.next as Record<string, unknown> } : {}),
          };
        });
        const plannedRemediations = incident.plannedRemediations.map((rem) => {
          const title = scrubText(rem.title);
          const target = scrubText(rem.target);
          const rationale = scrubText(rem.rationale);
          const result = scrubOptText(rem.result);
          const paramsRes = rem.params ? scrubAttributesRecord(rem.params) : { next: rem.params, changed: false };
          let executionPlan = rem.executionPlan;
          let planChanged = false;
          if (executionPlan) {
            const nextPlan = {
              ...executionPlan,
              clusterName: scrubText(executionPlan.clusterName),
              ...(executionPlan.clusterKey !== undefined ? { clusterKey: scrubText(executionPlan.clusterKey) } : {}),
              ...(executionPlan.namespace !== undefined ? { namespace: scrubText(executionPlan.namespace) } : {}),
              resourceName: scrubText(executionPlan.resourceName),
              ...(executionPlan.targetEntityId !== undefined
                ? { targetEntityId: rekeyGlobalEntityId(executionPlan.targetEntityId) }
                : {}),
              ...(executionPlan.sourceEntityId !== undefined
                ? { sourceEntityId: rekeyGlobalEntityId(executionPlan.sourceEntityId) }
                : {}),
              ...(executionPlan.targetReplicaSet !== undefined
                ? { targetReplicaSet: scrubText(executionPlan.targetReplicaSet) }
                : {}),
              restoredImages: executionPlan.restoredImages.map((img) => scrubText(img)),
              diffSummary: executionPlan.diffSummary.map((line) => scrubText(line)),
            };
            if (JSON.stringify(nextPlan) !== JSON.stringify(executionPlan)) {
              planChanged = true;
              executionPlan = nextPlan;
            }
          }
          if (
            title === rem.title &&
            target === rem.target &&
            rationale === rem.rationale &&
            result === rem.result &&
            !paramsRes.changed &&
            !planChanged
          ) {
            return rem;
          }
          changed = true;
          return {
            ...rem,
            title,
            target,
            rationale,
            ...(result !== undefined ? { result } : {}),
            ...(paramsRes.next !== undefined ? { params: paramsRes.next } : {}),
            ...(executionPlan !== undefined ? { executionPlan } : {}),
          };
        });
        let rca = incident.rca;
        if (rca) {
          const summary = scrubText(rca.summary);
          const rootCause = scrubText(rca.rootCause);
          const evidence = rca.evidence.map((e) => scrubText(e));
          const restorationActions = rca.restorationActions.map((a) => scrubText(a));
          const preventiveActions = rca.preventiveActions.map((a) => scrubText(a));
          const corrSummary = scrubText(rca.changeCorrelation.summary);
          const suspected = rca.changeCorrelation.suspectedChange
            ? {
                ...rca.changeCorrelation.suspectedChange,
                description: scrubText(rca.changeCorrelation.suspectedChange.description),
                ...(rca.changeCorrelation.suspectedChange.actor !== undefined
                  ? { actor: scrubText(rca.changeCorrelation.suspectedChange.actor) }
                  : {}),
                ...(rca.changeCorrelation.suspectedChange.diff !== undefined
                  ? { diff: rca.changeCorrelation.suspectedChange.diff.map((d) => scrubText(d)) }
                  : {}),
              }
            : undefined;
          const nextImpact = {
            ...rca.impact,
            entityId: rekeyGlobalEntityId(rca.impact.entityId),
            entityName: scrubText(rca.impact.entityName),
            downstreamDown: rca.impact.downstreamDown.map((s) => scrubText(s)),
            downstreamAtRisk: rca.impact.downstreamAtRisk.map((s) => scrubText(s)),
            ...(rca.impact.observedDown !== undefined
              ? { observedDown: rca.impact.observedDown.map((s) => scrubText(s)) }
              : {}),
          };
          const nextHypotheses = rca.hypotheses?.map((h) => ({
            ...h,
            summary: scrubText(h.summary),
            supportingEvidence: h.supportingEvidence.map((e) => scrubText(e)),
          }));
          const nextRca = {
            ...rca,
            summary,
            rootCause,
            evidence,
            restorationActions,
            preventiveActions,
            impact: nextImpact,
            ...(nextHypotheses !== undefined ? { hypotheses: nextHypotheses } : {}),
            changeCorrelation: {
              ...rca.changeCorrelation,
              summary: corrSummary,
              ...(suspected !== undefined ? { suspectedChange: suspected } : {}),
            },
          };
          if (JSON.stringify(nextRca) !== JSON.stringify(rca)) {
            changed = true;
            rca = nextRca;
          }
        }
        if (changed) {
          const validated = incidentSchema.parse({
            ...incident,
            entityId: nextEntityId,
            correlatedEntityIds: nextCorrelated,
            ...(nextIncCanonical !== undefined ? { canonicalTargetKey: nextIncCanonical } : {}),
            ...(nextIncBudget !== undefined ? { reconciledBudgetKey: nextIncBudget } : {}),
            ...(inspectedTarget !== undefined ? { inspectedTarget } : {}),
            entityName,
            ...(group !== undefined ? { group } : {}),
            triggerReason,
            ...(lastError !== undefined ? { lastError } : {}),
            timeline,
            plannedRemediations,
            ...(rca !== undefined ? { rca } : {}),
          });
          updInc.run(nextColEntityId, nextCanonical, nextBudget, JSON.stringify(validated), String(row.id));
          incidentsUpdated += 1;
        }
      }

      const changeRows = this.db.prepare('SELECT id, entity_id, change FROM entity_changes').all() as Row[];
      const updChange = this.db.prepare('UPDATE entity_changes SET entity_id = ?, change = ? WHERE id = ?');
      for (const row of changeRows) {
        const change = entityChangeSchema.parse(JSON.parse(String(row.change)));
        const nextEntityId = rekeyGlobalEntityId(change.entityId);
        const nextColEntityId = rekeyGlobalEntityId(String(row.entity_id));
        const entityName = scrubText(change.entityName);
        const group = scrubOptText(change.group);
        const summary = scrubText(change.summary);
        const beforeRes = change.before ? scrubUnknownStrings(change.before) : { next: change.before, changed: false };
        const afterRes = change.after ? scrubUnknownStrings(change.after) : { next: change.after, changed: false };
        if (
          nextEntityId !== change.entityId ||
          nextColEntityId !== String(row.entity_id) ||
          entityName !== change.entityName ||
          group !== change.group ||
          summary !== change.summary ||
          beforeRes.changed ||
          afterRes.changed
        ) {
          const validated = entityChangeSchema.parse({
            ...change,
            entityId: nextEntityId,
            entityName,
            ...(group !== undefined ? { group } : {}),
            summary,
            ...(beforeRes.next !== undefined ? { before: beforeRes.next as Record<string, unknown> } : {}),
            ...(afterRes.next !== undefined ? { after: afterRes.next as Record<string, unknown> } : {}),
          });
          updChange.run(nextColEntityId, JSON.stringify(validated), String(row.id));
          entityChangesUpdated += 1;
        }
      }

      const stateRow = this.db.prepare('SELECT states FROM entity_states WHERE id = 1').get() as Row | undefined;
      if (stateRow) {
        const states = observedEntityStatesSchema.parse(JSON.parse(String(stateRow.states)));
        let statesChanged = false;
        const nextStates: Record<string, ObservedEntityState> = {};
        for (const [key, state] of Object.entries(states)) {
          const nextKey = rekeyGlobalEntityId(key);
          const nextStateId = rekeyGlobalEntityId(state.id);
          const name = globalNameMap.get(state.name.toLowerCase()) ?? scrubText(state.name);
          const group = scrubOptText(state.group);
          const attrsRes = scrubAttributesRecord(state.attributes);
          if (nextKey !== key || nextStateId !== state.id || name !== state.name || group !== state.group || attrsRes.changed) {
            statesChanged = true;
            nextStates[nextKey] = {
              ...state,
              id: nextStateId,
              name,
              ...(group !== undefined ? { group } : {}),
              attributes: attrsRes.next,
            };
          } else {
            nextStates[key] = state;
          }
        }
        if (statesChanged) {
          const validated = observedEntityStatesSchema.parse(nextStates);
          this.db
            .prepare('UPDATE entity_states SET states = ?, updated_at = ? WHERE id = 1')
            .run(JSON.stringify(validated), new Date().toISOString());
          entityStatesUpdated = 1;
        }
      }

      const streakRow = this.db.prepare('SELECT streaks FROM failure_streaks WHERE id = 1').get() as Row | undefined;
      if (streakRow) {
        const streaks = failureStreaksStorageSchema.parse(JSON.parse(String(streakRow.streaks)));
        let streaksChanged = false;
        const nextStreaks: Record<string, FailureStreakEntry | number> = {};
        for (const [key, entry] of Object.entries(streaks)) {
          const nextKey = rekeyGlobalEntityId(key);
          if (nextKey !== key) streaksChanged = true;
          nextStreaks[nextKey] = entry;
        }
        if (streaksChanged) {
          const validated = failureStreaksStorageSchema.parse(nextStreaks);
          this.db
            .prepare('UPDATE failure_streaks SET streaks = ?, updated_at = ? WHERE id = 1')
            .run(JSON.stringify(validated), new Date().toISOString());
          entityStatesUpdated = 1;
        }
      }

      const ledgerRows = this.db
        .prepare('SELECT seq, incident_id, entity_id, canonical_target_key FROM remediation_ledger')
        .all() as Row[];
      const updLedger = this.db.prepare(
        'UPDATE remediation_ledger SET entity_id = ?, canonical_target_key = ? WHERE seq = ?',
      );
      for (const row of ledgerRows) {
        const rawCanonical = String(row.canonical_target_key);
        if (activeIncidentIds.has(String(row.incident_id)) || activeCanonicalKeys.has(rawCanonical)) {
          continue;
        }
        const rawEntityId = String(row.entity_id);
        const nextEntityId = rekeyGlobalEntityId(rawEntityId);
        const nextCanonical = rekeyGlobalEntityId(rawCanonical);
        if (nextEntityId !== rawEntityId || nextCanonical !== rawCanonical) {
          updLedger.run(nextEntityId, nextCanonical, Number(row.seq));
          entityStatesUpdated = 1;
        }
      }

      for (const hook of this.eeSecretHooks) eeRecordsUpdated += hook.eraseIdentityData?.(trimmed) ?? 0;

      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }

    if (snapshotsUpdated > 0) this.snapshotRev += 1;
    return {
      snapshotsUpdated,
      advisorReportsUpdated,
      incidentsUpdated,
      entityChangesUpdated,
      entityStatesUpdated,
      connectorMetadataUpdated,
      eeRecordsUpdated,
      skippedActiveIncidents,
    };
  }

  listAuditEvents(limit = 200, options?: { outcome?: AuditOutcome }): AuditEvent[] {
    if (options?.outcome === 'denied') {
      const rows = this.db
        .prepare(
          'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials ORDER BY timestamp DESC, seq DESC LIMIT ?',
        )
        .all(limit) as Row[];
      return parseAuditDenialRows(rows).map((item) => item.event);
    }

    if (options?.outcome !== undefined) {
      const rows = this.db
        .prepare(
          'SELECT seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash FROM audit_log WHERE outcome = ? ORDER BY timestamp DESC, seq DESC LIMIT ?',
        )
        .all(options.outcome, limit) as Row[];
      return parseAuditLogRows(rows).map((item) => item.event);
    }

    const logRows = this.db
      .prepare(
        'SELECT seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash FROM audit_log ORDER BY timestamp DESC, seq DESC LIMIT ?',
      )
      .all(limit) as Row[];
    const denialRows = this.db
      .prepare(
        'SELECT seq, id, timestamp, first_timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, count, metadata, entry_hash FROM audit_denials ORDER BY timestamp DESC, seq DESC LIMIT ?',
      )
      .all(limit) as Row[];

    const merged = [...parseAuditLogRows(logRows), ...parseAuditDenialRows(denialRows)];
    merged.sort(
      (a, b) =>
        b.event.timestamp.localeCompare(a.event.timestamp) ||
        b.seq - a.seq ||
        b.event.id.localeCompare(a.event.id),
    );
    return merged.slice(0, limit).map((item) => item.event);
  }

  recordRemediationAttempt(entry: RemediationLedgerEntry, maxRows = MAX_REMEDIATION_LEDGER_ROWS): void {
    const validated = remediationLedgerEntrySchema.parse(entry);
    this.db
      .prepare(
        'INSERT INTO remediation_ledger (id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        validated.id,
        validated.timestamp,
        validated.canonicalTargetKey,
        validated.entityId,
        validated.incidentId,
        validated.operationId,
        validated.action,
        validated.outcome,
      );
    if (maxRows >= 0) {
      const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM remediation_ledger').get() as Row | undefined;
      if (Number(countRow?.count ?? 0) > maxRows) {
        this.db
          .prepare(
            'DELETE FROM remediation_ledger WHERE seq IN (SELECT seq FROM remediation_ledger ORDER BY seq DESC LIMIT -1 OFFSET ?)',
          )
          .run(maxRows);
      }
    }
  }

  reserveRemediationBudget(
    entry: RemediationLedgerEntry,
    options: ReserveRemediationBudgetOptions,
  ): ReserveRemediationBudgetResult {
    const validated = remediationLedgerEntrySchema.parse(entry);
    const maxRows = options.maxRows ?? MAX_REMEDIATION_LEDGER_ROWS;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (options.claimTarget) {
        const conflictRow = this.db
          .prepare(
            "SELECT id, status FROM incidents WHERE id != ? AND status IN ('open', 'investigating', 'awaiting_approval', 'remediating', 'verifying', 'remediated_unverified', 'investigated') AND (reconciled_budget_key = ? OR canonical_target_key = ?) LIMIT 1",
          )
          .get(
            options.claimTarget.incidentId,
            options.claimTarget.reconciledBudgetKey,
            options.claimTarget.reconciledBudgetKey,
          ) as Row | undefined;
        if (conflictRow) {
          this.db.exec('ROLLBACK');
          return {
            ok: false,
            reason: 'active_incident_conflict',
            conflictingIncidentId: String(conflictRow.id),
            conflictingStatus: String(conflictRow.status),
          };
        }
      }

      const dupRow = this.db
        .prepare('SELECT outcome FROM remediation_ledger WHERE operation_id = ? LIMIT 1')
        .get(validated.operationId) as Row | undefined;
      if (dupRow) {
        this.db.exec('ROLLBACK');
        return {
          ok: false,
          reason: 'duplicate_operation_id',
          operationId: validated.operationId,
          existingOutcome: String(dupRow.outcome),
        };
      }

      const entityRow = this.db
        .prepare(
          "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND canonical_target_key = ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
        )
        .get(options.sinceIso, validated.canonicalTargetKey) as Row | undefined;
      const entityCount = Number(entityRow?.count ?? 0);
      if (entityCount >= options.maxAttemptsPerEntity) {
        this.db.exec('ROLLBACK');
        return {
          ok: false,
          reason: 'entity_limit',
          count: entityCount,
          limit: options.maxAttemptsPerEntity,
        };
      }

      const globalRow = this.db
        .prepare(
          "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
        )
        .get(options.sinceIso) as Row | undefined;
      const globalCount = Number(globalRow?.count ?? 0);
      if (globalCount >= options.maxMutationsPerHour) {
        this.db.exec('ROLLBACK');
        return {
          ok: false,
          reason: 'global_limit',
          count: globalCount,
          limit: options.maxMutationsPerHour,
        };
      }

      if (options.claimTarget) {
        this.db
          .prepare(
            "UPDATE incidents SET reconciled_budget_key = ?, incident = json_set(incident, '$.reconciledBudgetKey', ?) WHERE id = ?",
          )
          .run(
            options.claimTarget.reconciledBudgetKey,
            options.claimTarget.reconciledBudgetKey,
            options.claimTarget.incidentId,
          );
      }

      this.db
        .prepare(
          'INSERT INTO remediation_ledger (id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        .run(
          validated.id,
          validated.timestamp,
          validated.canonicalTargetKey,
          validated.entityId,
          validated.incidentId,
          validated.operationId,
          validated.action,
          validated.outcome,
        );

      if (maxRows >= 0) {
        const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM remediation_ledger').get() as Row | undefined;
        if (Number(countRow?.count ?? 0) > maxRows) {
          this.db
            .prepare(
              'DELETE FROM remediation_ledger WHERE seq IN (SELECT seq FROM remediation_ledger ORDER BY seq DESC LIMIT -1 OFFSET ?)',
            )
            .run(maxRows);
        }
      }

      this.db.exec('COMMIT');
      return { ok: true };
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back.
      }
      throw error;
    }
  }

  claimReconciledTargetOnIncident(
    incident: Incident,
    expectedVersion: number,
    reconciledBudgetKey: string,
  ): ClaimReconciledTargetResult {
    const parsedIncident = incidentSchema.parse(incident);
    const nextVersion = expectedVersion + 1;
    const updatedIncident: Incident = {
      ...parsedIncident,
      reconciledBudgetKey,
      version: nextVersion,
    };

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const conflictRow = this.db
        .prepare(
          "SELECT id, status FROM incidents WHERE id != ? AND status IN ('open', 'investigating', 'awaiting_approval', 'remediating', 'verifying', 'remediated_unverified', 'investigated') AND (reconciled_budget_key = ? OR canonical_target_key = ?) LIMIT 1",
        )
        .get(updatedIncident.id, reconciledBudgetKey, reconciledBudgetKey) as Row | undefined;
      if (conflictRow) {
        this.db.exec('ROLLBACK');
        return {
          ok: false,
          conflictingIncidentId: String(conflictRow.id),
          conflictingStatus: String(conflictRow.status),
        };
      }

      const result = this.db
        .prepare(
          'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, status = ?, opened_at = ?, updated_at = ?, version = ?, has_protected_remediation = ?, incident = ? WHERE id = ? AND version = ?',
        )
        .run(
          updatedIncident.entityId,
          updatedIncident.canonicalTargetKey ?? null,
          updatedIncident.reconciledBudgetKey ?? null,
          updatedIncident.status,
          updatedIncident.openedAt,
          updatedIncident.updatedAt,
          nextVersion,
          hasProtectedRemediation(updatedIncident),
          JSON.stringify(updatedIncident),
          updatedIncident.id,
          expectedVersion,
        );
      if (Number(result.changes) === 0) {
        throw new IncidentConflictError(
          `Incident ${updatedIncident.id} was modified concurrently (expected version ${expectedVersion}).`,
        );
      }

      this.pruneTerminalIncidents();
      this.db.exec('COMMIT');
      return { ok: true, incident: updatedIncident };
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back.
      }
      throw error;
    }
  }

  beginRemediationExecution(params: BeginRemediationExecutionParams): BeginRemediationExecutionResult {
    const parsedIncident = incidentSchema.parse(params.incident);
    const validatedEntries = params.ledgerEntries.map((entry) => remediationLedgerEntrySchema.parse(entry));
    const maxRows = params.budgetOptions.maxRows ?? MAX_REMEDIATION_LEDGER_ROWS;
    const nextVersion = params.expectedVersion + 1;
    const updatedIncident: Incident = {
      ...parsedIncident,
      reconciledBudgetKey: params.reconciledBudgetKey,
      version: nextVersion,
    };

    const claimKeys = new Set<string>([
      params.reconciledBudgetKey,
      ...validatedEntries.map((entry) => entry.canonicalTargetKey),
    ]);

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const checkConflict = this.db.prepare(
        "SELECT id, status FROM incidents WHERE id != ? AND status IN ('open', 'investigating', 'awaiting_approval', 'remediating', 'verifying', 'remediated_unverified', 'investigated') AND (reconciled_budget_key = ? OR canonical_target_key = ?) LIMIT 1",
      );
      for (const claimKey of claimKeys) {
        const conflictRow = checkConflict.get(updatedIncident.id, claimKey, claimKey) as Row | undefined;
        if (conflictRow) {
          this.db.exec('ROLLBACK');
          return {
            ok: false,
            reason: 'active_incident_conflict',
            conflictingIncidentId: String(conflictRow.id),
            conflictingStatus: String(conflictRow.status),
          };
        }
      }

      const checkDupOp = this.db.prepare(
        'SELECT outcome FROM remediation_ledger WHERE operation_id = ? LIMIT 1',
      );
      const seenOperationIds = new Set<string>();
      for (const entry of validatedEntries) {
        const dupRow = checkDupOp.get(entry.operationId) as Row | undefined;
        if (dupRow) {
          this.db.exec('ROLLBACK');
          return {
            ok: false,
            reason: 'duplicate_operation_id',
            operationId: entry.operationId,
            existingOutcome: String(dupRow.outcome),
          };
        }
        if (seenOperationIds.has(entry.operationId)) {
          this.db.exec('ROLLBACK');
          return {
            ok: false,
            reason: 'duplicate_operation_id',
            operationId: entry.operationId,
            existingOutcome: entry.outcome,
          };
        }
        seenOperationIds.add(entry.operationId);
      }

      const requestedByTarget = new Map<string, number>();
      for (const entry of validatedEntries) {
        requestedByTarget.set(
          entry.canonicalTargetKey,
          (requestedByTarget.get(entry.canonicalTargetKey) ?? 0) + 1,
        );
      }
      const checkEntityCount = this.db.prepare(
        "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND canonical_target_key = ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
      );
      for (const [targetKey, requestedCount] of requestedByTarget) {
        const entityRow = checkEntityCount.get(params.budgetOptions.sinceIso, targetKey) as Row | undefined;
        const entityCount = Number(entityRow?.count ?? 0);
        if (entityCount + requestedCount > params.budgetOptions.maxAttemptsPerEntity) {
          this.db.exec('ROLLBACK');
          return {
            ok: false,
            reason: 'entity_limit',
            count: entityCount,
            limit: params.budgetOptions.maxAttemptsPerEntity,
          };
        }
      }

      const globalRow = this.db
        .prepare(
          "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
        )
        .get(params.budgetOptions.sinceIso) as Row | undefined;
      const globalCount = Number(globalRow?.count ?? 0);
      if (globalCount + validatedEntries.length > params.budgetOptions.maxMutationsPerHour) {
        this.db.exec('ROLLBACK');
        return {
          ok: false,
          reason: 'global_limit',
          count: globalCount,
          limit: params.budgetOptions.maxMutationsPerHour,
        };
      }

      const insertLedger = this.db.prepare(
        'INSERT INTO remediation_ledger (id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      );
      for (const entry of validatedEntries) {
        insertLedger.run(
          entry.id,
          entry.timestamp,
          entry.canonicalTargetKey,
          entry.entityId,
          entry.incidentId,
          entry.operationId,
          entry.action,
          entry.outcome,
        );
      }

      if (maxRows >= 0) {
        const countRow = this.db.prepare('SELECT COUNT(*) AS count FROM remediation_ledger').get() as Row | undefined;
        if (Number(countRow?.count ?? 0) > maxRows) {
          this.db
            .prepare(
              'DELETE FROM remediation_ledger WHERE seq IN (SELECT seq FROM remediation_ledger ORDER BY seq DESC LIMIT -1 OFFSET ?)',
            )
            .run(maxRows);
        }
      }

      const result = this.db
        .prepare(
          'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, status = ?, opened_at = ?, updated_at = ?, version = ?, has_protected_remediation = ?, incident = ? WHERE id = ? AND version = ?',
        )
        .run(
          updatedIncident.entityId,
          updatedIncident.canonicalTargetKey ?? null,
          updatedIncident.reconciledBudgetKey ?? null,
          updatedIncident.status,
          updatedIncident.openedAt,
          updatedIncident.updatedAt,
          nextVersion,
          hasProtectedRemediation(updatedIncident),
          JSON.stringify(updatedIncident),
          updatedIncident.id,
          params.expectedVersion,
        );
      if (Number(result.changes) === 0) {
        throw new IncidentConflictError(
          `Incident ${updatedIncident.id} was modified concurrently (expected version ${params.expectedVersion}).`,
        );
      }

      this.pruneTerminalIncidents();
      this.db.exec('COMMIT');
      return { ok: true, incident: updatedIncident };
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back.
      }
      throw error;
    }
  }

  commitRemediationOutcome(params: CommitRemediationOutcomeParams): CommitRemediationOutcomeResult {
    const parsedIncident = redactPlannedRemediationResults(incidentSchema.parse(params.incident));
    const nextVersion = params.expectedVersion + 1;
    const updatedIncident: Incident = { ...parsedIncident, version: nextVersion };

    const items = [
      {
        operationId: params.operationId,
        ledgerOutcome: remediationLedgerEntrySchema.shape.outcome.parse(params.ledgerOutcome),
        auditEvent: params.auditEvent ? auditEventSchema.parse(params.auditEvent) : undefined,
        onlyIfLedgerExecuting: params.onlyIfLedgerExecuting ?? false,
      },
      ...(params.additionalOutcomes ?? []).map((item) => ({
        operationId: item.operationId,
        ledgerOutcome: remediationLedgerEntrySchema.shape.outcome.parse(item.ledgerOutcome),
        auditEvent: item.auditEvent ? auditEventSchema.parse(item.auditEvent) : undefined,
        onlyIfLedgerExecuting: item.onlyIfLedgerExecuting ?? false,
      })),
    ];

    const emittedEvents: AuditEvent[] = [];

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = this.db
        .prepare(
          'UPDATE incidents SET entity_id = ?, canonical_target_key = ?, reconciled_budget_key = ?, status = ?, opened_at = ?, updated_at = ?, version = ?, has_protected_remediation = ?, incident = ? WHERE id = ? AND version = ?',
        )
        .run(
          updatedIncident.entityId,
          updatedIncident.canonicalTargetKey ?? null,
          updatedIncident.reconciledBudgetKey ?? null,
          updatedIncident.status,
          updatedIncident.openedAt,
          updatedIncident.updatedAt,
          nextVersion,
          hasProtectedRemediation(updatedIncident),
          JSON.stringify(updatedIncident),
          updatedIncident.id,
          params.expectedVersion,
        );
      if (Number(result.changes) === 0) {
        throw new IncidentConflictError(
          `Incident ${updatedIncident.id} was modified concurrently (expected version ${params.expectedVersion}).`,
        );
      }

      const checkOutcomeAudit = this.db.prepare(
        "SELECT 1 FROM audit_log WHERE action = 'monitoring.remediation.outcome' AND json_extract(metadata, '$.operationId') = ? LIMIT 1",
      );

      for (const item of items) {
        if (item.operationId) {
          if (item.onlyIfLedgerExecuting) {
            this.db
              .prepare("UPDATE remediation_ledger SET outcome = ? WHERE operation_id = ? AND outcome = 'executing'")
              .run(item.ledgerOutcome, item.operationId);
          } else {
            this.db
              .prepare('UPDATE remediation_ledger SET outcome = ? WHERE operation_id = ?')
              .run(item.ledgerOutcome, item.operationId);
          }
        }

        if (item.auditEvent) {
          const rawMetaOpId = item.auditEvent.metadata?.operationId;
          const auditOpId =
            typeof rawMetaOpId === 'string' && rawMetaOpId.length > 0
              ? rawMetaOpId
              : item.operationId;
          const alreadyLogged = auditOpId.length > 0 ? checkOutcomeAudit.get(auditOpId) : undefined;
          if (!alreadyLogged) {
            const inserted = this.insertAuditLogInTransaction(item.auditEvent, MAX_AUDIT_LOG_ROWS);
            emittedEvents.push(inserted);
          }
        }
      }

      this.pruneTerminalIncidents();
      this.db.exec('COMMIT');
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back.
      }
      throw error;
    }

    for (const event of emittedEvents) {
      this.emitAuditStdout(event);
    }

    return {
      incident: updatedIncident,
      auditRecorded: emittedEvents.length > 0,
    };
  }

  getRemediationLedgerOutcome(operationId: string): RemediationLedgerEntry['outcome'] | undefined {
    const row = this.db
      .prepare('SELECT outcome FROM remediation_ledger WHERE operation_id = ? ORDER BY seq DESC LIMIT 1')
      .get(operationId) as Row | undefined;
    if (!row) return undefined;
    const parsed = remediationLedgerEntrySchema.shape.outcome.safeParse(String(row.outcome));
    return parsed.success ? parsed.data : undefined;
  }

  reconcileOrphanedExecutingLedgerEntries(auditFactory: (row: RemediationLedgerEntry) => AuditEvent): number {
    const emittedEvents: AuditEvent[] = [];
    let updatedCount = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rows = this.db
        .prepare(
          "SELECT id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome FROM remediation_ledger WHERE outcome = 'executing' ORDER BY seq ASC",
        )
        .all() as Row[];

      if (rows.length > 0) {
        const updateRow = this.db.prepare(
          "UPDATE remediation_ledger SET outcome = 'uncertain' WHERE id = ? AND outcome = 'executing'",
        );
        const checkOutcomeAudit = this.db.prepare(
          "SELECT 1 FROM audit_log WHERE action = 'monitoring.remediation.outcome' AND json_extract(metadata, '$.operationId') = ? LIMIT 1",
        );

        for (const row of rows) {
          const parsed = remediationLedgerEntrySchema.safeParse({
            id: String(row.id),
            timestamp: String(row.timestamp),
            canonicalTargetKey: String(row.canonical_target_key),
            entityId: String(row.entity_id),
            incidentId: String(row.incident_id),
            operationId: String(row.operation_id),
            action: String(row.action),
            outcome: String(row.outcome),
          });
          const res = updateRow.run(String(row.id));
          updatedCount += Number(res.changes);
          if (!parsed.success) continue;

          const auditEvent = auditEventSchema.parse(auditFactory(parsed.data));
          const rawMetaOpId = auditEvent.metadata?.operationId;
          const auditOpId =
            typeof rawMetaOpId === 'string' && rawMetaOpId.length > 0
              ? rawMetaOpId
              : parsed.data.operationId;
          const alreadyLogged = auditOpId.length > 0 ? checkOutcomeAudit.get(auditOpId) : undefined;
          if (!alreadyLogged) {
            const inserted = this.insertAuditLogInTransaction(auditEvent, MAX_AUDIT_LOG_ROWS);
            emittedEvents.push(inserted);
          }
        }
      }

      this.db.exec('COMMIT');
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Already rolled back.
      }
      throw error;
    }

    for (const event of emittedEvents) {
      this.emitAuditStdout(event);
    }

    return updatedCount;
  }

  markExecutingLedgerEntriesUncertain(): number {
    const result = this.db
      .prepare("UPDATE remediation_ledger SET outcome = 'uncertain' WHERE outcome = 'executing'")
      .run();
    return Number(result.changes);
  }

  updateRemediationLedgerOutcome(operationId: string, outcome: RemediationLedgerEntry['outcome']): void {
    const validated = remediationLedgerEntrySchema.shape.outcome.parse(outcome);
    this.db
      .prepare('UPDATE remediation_ledger SET outcome = ? WHERE operation_id = ?')
      .run(validated, operationId);
  }

  countRecentRemediations(sinceIso: string, canonicalTargetKey?: string): number {
    const row = canonicalTargetKey
      ? (this.db
          .prepare(
            "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND canonical_target_key = ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
          )
          .get(sinceIso, canonicalTargetKey) as Row | undefined)
      : (this.db
          .prepare(
            "SELECT COUNT(*) AS count FROM remediation_ledger WHERE timestamp >= ? AND outcome IN ('executing', 'executed', 'failed', 'uncertain')",
          )
          .get(sinceIso) as Row | undefined);
    return Number(row?.count ?? 0);
  }

  listRemediationAttempts(canonicalTargetKey: string, limit = 50): RemediationLedgerEntry[] {
    const rows = this.db
      .prepare(
        'SELECT id, timestamp, canonical_target_key, entity_id, incident_id, operation_id, action, outcome FROM remediation_ledger WHERE canonical_target_key = ? ORDER BY timestamp DESC, seq DESC LIMIT ?',
      )
      .all(canonicalTargetKey, limit) as Row[];
    const results: RemediationLedgerEntry[] = [];
    for (const row of rows) {
      const parsed = remediationLedgerEntrySchema.safeParse({
        id: String(row.id),
        timestamp: String(row.timestamp),
        canonicalTargetKey: String(row.canonical_target_key),
        entityId: String(row.entity_id),
        incidentId: String(row.incident_id),
        operationId: String(row.operation_id),
        action: String(row.action),
        outcome: String(row.outcome),
      });
      if (parsed.success) {
        results.push(parsed.data);
      } else {
        console.warn(`[store] Skipping malformed remediation_ledger row ${String(row.id)}: ${parsed.error.message}`);
      }
    }
    return results;
  }

  close() {
    this.hardenDbFiles();
    this.db.close();
  }
}

const fromRow = (row: Row): StoredConnector => ({
  id: String(row.id),
  type: String(row.type),
  name: String(row.name),
  enabled: row.enabled === 1,
  intervalMinutes: Number(row.interval_minutes),
  config: JSON.parse(String(row.config)) as Config,
  lastAttemptAt: row.last_attempt_at ? String(row.last_attempt_at) : undefined,
  lastSuccessAt: row.last_success_at ? String(row.last_success_at) : undefined,
  lastError: row.last_error ? String(row.last_error) : undefined,
  warnings: JSON.parse(String(row.warnings)) as string[],
});

function computeAuditEntryHash(
  prevHash: string,
  event: Pick<
    AuditEvent,
    | 'id'
    | 'timestamp'
    | 'actor'
    | 'role'
    | 'authMode'
    | 'clientIp'
    | 'requestId'
    | 'userAgent'
    | 'action'
    | 'targetType'
    | 'targetId'
    | 'outcome'
    | 'detail'
    | 'metadata'
  >,
  hmacKey?: Buffer,
): string {
  const payload = JSON.stringify({
    prevHash,
    id: event.id,
    timestamp: event.timestamp,
    actor: event.actor,
    role: event.role,
    ...(event.authMode !== undefined ? { authMode: event.authMode } : {}),
    ...(event.clientIp !== undefined ? { clientIp: event.clientIp } : {}),
    ...(event.requestId !== undefined ? { requestId: event.requestId } : {}),
    ...(event.userAgent !== undefined ? { userAgent: event.userAgent } : {}),
    action: event.action,
    targetType: event.targetType,
    targetId: event.targetId,
    outcome: event.outcome,
    detail: event.detail,
    metadata: event.metadata ?? null,
  });
  const hasher = hmacKey ? createHmac('sha256', hmacKey) : createHash('sha256');
  return hasher.update(payload).digest('hex');
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function parseOptionalMetadata(raw: unknown): Record<string, unknown> | undefined {
  if (raw === null || raw === undefined) return undefined;
  const decoded: unknown = JSON.parse(String(raw));
  if (decoded && typeof decoded === 'object' && !Array.isArray(decoded)) {
    return decoded as Record<string, unknown>;
  }
  return undefined;
}

function parseAuditLogRows(rows: readonly Row[]): { seq: number; event: AuditEvent }[] {
  const results: { seq: number; event: AuditEvent }[] = [];
  for (const row of rows) {
    let metadata: Record<string, unknown> | undefined;
    if (row.metadata !== null && row.metadata !== undefined) {
      try {
        metadata = parseOptionalMetadata(row.metadata);
      } catch {
        console.warn(`[store] Skipping malformed audit_log metadata for ${String(row.id)}`);
        continue;
      }
    }
    const prevHash = typeof row.prev_hash === 'string' && row.prev_hash.length > 0 ? row.prev_hash : undefined;
    const entryHash = typeof row.entry_hash === 'string' && row.entry_hash.length > 0 ? row.entry_hash : undefined;
    const parsed = auditEventSchema.safeParse({
      id: String(row.id),
      timestamp: String(row.timestamp),
      actor: String(row.actor),
      role: String(row.role),
      ...(typeof row.auth_mode === 'string' ? { authMode: row.auth_mode } : {}),
      ...(typeof row.client_ip === 'string' ? { clientIp: row.client_ip } : {}),
      ...(typeof row.request_id === 'string' ? { requestId: row.request_id } : {}),
      ...(typeof row.user_agent === 'string' ? { userAgent: row.user_agent } : {}),
      action: String(row.action),
      targetType: String(row.target_type),
      targetId: String(row.target_id),
      outcome: String(row.outcome),
      detail: String(row.detail),
      ...(metadata !== undefined ? { metadata } : {}),
      ...(prevHash !== undefined ? { prevHash } : {}),
      ...(entryHash !== undefined ? { entryHash } : {}),
    });
    if (parsed.success) {
      results.push({ seq: Number(row.seq ?? 0), event: parsed.data });
    } else {
      console.warn(`[store] Skipping malformed audit_log row ${String(row.id)}: ${parsed.error.message}`);
    }
  }
  return results;
}

function parseAuditDenialRows(rows: readonly Row[]): { seq: number; event: AuditEvent }[] {
  const results: { seq: number; event: AuditEvent }[] = [];
  for (const row of rows) {
    let metadata: Record<string, unknown> | undefined;
    if (row.metadata !== null && row.metadata !== undefined) {
      try {
        metadata = parseOptionalMetadata(row.metadata);
      } catch {
        console.warn(`[store] Skipping malformed audit_denials metadata for ${String(row.id)}`);
        continue;
      }
    }
    const count = Number(row.count ?? 1);
    const firstTimestamp = String(row.first_timestamp ?? row.timestamp);
    const mergedMetadata: Record<string, unknown> = {
      ...(metadata ?? {}),
      count,
      coalescedCount: count,
      firstTimestamp,
      lastTimestamp: String(row.timestamp),
    };
    const entryHash = typeof row.entry_hash === 'string' && row.entry_hash.length > 0 ? row.entry_hash : undefined;
    const parsed = auditEventSchema.safeParse({
      id: String(row.id),
      timestamp: String(row.timestamp),
      actor: String(row.actor),
      role: String(row.role),
      ...(typeof row.auth_mode === 'string' ? { authMode: row.auth_mode } : {}),
      ...(typeof row.client_ip === 'string' ? { clientIp: row.client_ip } : {}),
      ...(typeof row.request_id === 'string' ? { requestId: row.request_id } : {}),
      ...(typeof row.user_agent === 'string' ? { userAgent: row.user_agent } : {}),
      action: String(row.action),
      targetType: String(row.target_type),
      targetId: String(row.target_id),
      outcome: 'denied',
      detail: String(row.detail),
      metadata: mergedMetadata,
      ...(entryHash !== undefined ? { entryHash } : {}),
    });
    if (parsed.success) {
      results.push({ seq: Number(row.seq ?? 0), event: parsed.data });
    } else {
      console.warn(`[store] Skipping malformed audit_denials row ${String(row.id)}: ${parsed.error.message}`);
    }
  }
  return results;
}

function redactPlannedRemediationResults(incident: Incident): Incident {
  let changed = false;
  const plannedRemediations = incident.plannedRemediations.map((rem) => {
    if (!rem.result) return rem;
    const scrubbed = redactText(rem.result);
    if (scrubbed === rem.result) return rem;
    changed = true;
    return { ...rem, result: scrubbed };
  });
  return changed ? { ...incident, plannedRemediations } : incident;
}

function redactIncidentTextFields(incident: Incident): Incident {
  let changed = false;
  const redactOpt = (value: string | undefined): string | undefined => {
    if (value === undefined || value.length === 0) return value;
    const scrubbed = redactText(value);
    if (scrubbed !== value) changed = true;
    return scrubbed;
  };
  const redactReq = (value: string): string => {
    if (value.length === 0) return value;
    const scrubbed = redactText(value);
    if (scrubbed !== value) changed = true;
    return scrubbed;
  };

  const triggerReason = redactReq(incident.triggerReason);
  const lastError = redactOpt(incident.lastError);

  const plannedRemediations = incident.plannedRemediations.map((rem) => {
    const rationale = redactReq(rem.rationale);
    const result = redactOpt(rem.result);
    if (rationale === rem.rationale && result === rem.result) return rem;
    return {
      ...rem,
      rationale,
      ...(result !== undefined ? { result } : {}),
    };
  });

  const timeline = incident.timeline.map((entry) => {
    const detail = redactReq(entry.detail);
    if (detail === entry.detail) return entry;
    return {
      ...entry,
      detail,
    };
  });

  let rca = incident.rca;
  if (rca) {
    const summary = redactReq(rca.summary);
    const rootCause = redactReq(rca.rootCause);
    const evidence = rca.evidence.map((item) => redactReq(item));
    const restorationActions = rca.restorationActions.map((item) => redactReq(item));
    const evidenceChanged = evidence.some((item, idx) => item !== rca!.evidence[idx]);
    const actionsChanged = restorationActions.some((item, idx) => item !== rca!.restorationActions[idx]);
    if (summary !== rca.summary || rootCause !== rca.rootCause || evidenceChanged || actionsChanged) {
      rca = {
        ...rca,
        summary,
        rootCause,
        evidence,
        restorationActions,
      };
    }
  }

  if (!changed) return incident;
  return {
    ...incident,
    triggerReason,
    ...(lastError !== undefined ? { lastError } : {}),
    plannedRemediations,
    timeline,
    ...(rca !== undefined ? { rca } : {}),
  };
}

function isUniqueConstraintError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const code = (error as { errstr?: string; code?: string }).code ?? '';
  return code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed|PRIMARY KEY/i.test(error.message);
}

function parseJsonRow<T>(schema: z.ZodType<T>, raw: unknown, context: string): T | undefined {
  let decoded: unknown;
  try {
    decoded = JSON.parse(String(raw));
  } catch (error) {
    console.warn(`[store] Skipping malformed ${context} row (invalid JSON): ${error instanceof Error ? error.message : String(error)}`);
    return undefined;
  }
  const parsed = schema.safeParse(decoded);
  if (!parsed.success) {
    console.warn(`[store] Skipping malformed ${context} row: ${parsed.error.message}`);
    return undefined;
  }
  return parsed.data;
}

function parseJsonRows<T>(schema: z.ZodType<T>, rows: readonly Row[], column: string, context: string): T[] {
  const results: T[] = [];
  for (const row of rows) {
    const parsed = parseJsonRow(schema, row[column], context);
    if (parsed !== undefined) {
      results.push(parsed);
    }
  }
  return results;
}
