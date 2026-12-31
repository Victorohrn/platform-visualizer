import { createHash, createHmac, randomBytes } from 'node:crypto';
import { appendFileSync, chmodSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { advisorReportSchema, storedAdvisorConfigSchema, type AdvisorReport, type StoredAdvisorConfig } from '../shared/advisor.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  auditEventSchema,
  entityChangeSchema,
  incidentSchema,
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
import type { Config, Snapshot } from './connectors/contract.ts';
import {
  decryptSecret,
  encryptSecret,
  isEncryptedSecret,
  isEnterpriseMode,
  isEnvReference,
  isHashedPushToken,
  loadAuditHmacKey,
  loadEncryptionKeys,
  secretStoragePolicy,
  type EncryptionKeyRing,
} from './crypto.ts';
import { isSensitiveKey, redactRecord, redactText } from './monitoring/redact.ts';

export class IncidentConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'IncidentConflictError';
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
const SCHEMA_VERSION = 8;

export interface StoreOptions {
  auditStdout?: (line: string) => void;
  encryptionKeys?: EncryptionKeyRing;
  auditHmacKey?: Buffer;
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
}

export interface ErasureResult {
  snapshotsUpdated: number;
  advisorReportsUpdated: number;
  incidentsUpdated: number;
}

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
  private readonly auditHmacKey?: Buffer;
  private readonly secretKeysByType = new Map<string, ReadonlySet<string>>();
  private snapshotRev = 0;

  constructor(dataDirectory: string, options: StoreOptions = {}) {
    this.auditStdout = options.auditStdout;
    this.encryptionKeys = options.encryptionKeys ?? loadEncryptionKeys();
    this.auditHmacKey = options.auditHmacKey ?? loadAuditHmacKey();
    if (options.secretKeysByType) {
      for (const [type, keys] of options.secretKeysByType) {
        this.secretKeysByType.set(type, keys);
      }
    }
    mkdirSync(dataDirectory, { recursive: true, mode: 0o700 });
    try {
      chmodSync(dataDirectory, 0o700);
    } catch {
      // Directory may be a root-owned mountpoint (e.g. Kubernetes PVC).
    }
    this.dbFile = join(dataDirectory, 'platform-visualizer.db');
    this.db = new DatabaseSync(this.dbFile);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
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
    this.migrateSchema();
    this.hardenDbFiles();
  }

  private hardenDbFiles(): void {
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
      if (isEnvReference(value) || isHashedPushToken(value) || isEncryptedSecret(value)) {
        out[key] = value;
        continue;
      }
      if (policy === 'managed_only') {
        throw new Error(
          `Inline secret for connector field "${key}" is rejected by PV_REQUIRE_MANAGED_SECRETS=true. Reference an env:PV_* variable instead.`,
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

  private unprotectConnectorConfig(id: string, config: Config): Config {
    const out: Config = {};
    for (const [key, value] of Object.entries(config)) {
      if (typeof value === 'string' && isEncryptedSecret(value)) {
        out[key] = decryptSecret(value, this.encryptionKeys, `connectors:${id}:${key}`).plaintext;
      } else {
        out[key] = value;
      }
    }
    return out;
  }

  private protectAdvisorConfig(config: StoredAdvisorConfig): StoredAdvisorConfig {
    const apiKey = config.apiKey;
    if (!apiKey || isEnvReference(apiKey) || isEncryptedSecret(apiKey)) {
      return config;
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

  rotateEncryptionKey(): { connectorsUpdated: number; advisorUpdated: boolean } {
    if (!this.encryptionKeys) {
      throw new Error('Cannot rotate encryption keys because PV_ENCRYPTION_KEY is not configured.');
    }
    let connectorsUpdated = 0;
    let advisorUpdated = false;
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
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    this.hardenDbFiles();
    return { connectorsUpdated, advisorUpdated };
  }

  private migrateSchema(): void {
    const versionRow = this.db.prepare('PRAGMA user_version').get() as Row | undefined;
    const currentVersion = Number(versionRow?.user_version ?? 0);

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
        this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
        this.db.exec('COMMIT');
      } catch (error) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          // Already rolled back.
        }
        throw error;
      }
    } else if (currentVersion !== SCHEMA_VERSION) {
      this.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION};`);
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
      config: this.unprotectConnectorConfig(base.id, base.config),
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

  private getAuditChainAnchor(): string {
    const row = this.db.prepare("SELECT value FROM audit_meta WHERE key = 'chain_anchor'").get() as Row | undefined;
    return typeof row?.value === 'string' && row.value.length > 0 ? row.value : 'genesis';
  }

  private setAuditChainAnchor(anchor: string): void {
    this.db
      .prepare("INSERT INTO audit_meta (key, value) VALUES ('chain_anchor', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .run(anchor);
  }

  private insertAuditLogInTransaction(validated: AuditEvent, maxRows = MAX_AUDIT_LOG_ROWS): AuditEvent {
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
            'SELECT entry_hash FROM audit_log WHERE seq IN (SELECT seq FROM audit_log ORDER BY seq DESC LIMIT -1 OFFSET ?) ORDER BY seq DESC LIMIT 1',
          )
          .get(maxRows) as Row | undefined;
        this.db
          .prepare(
            'DELETE FROM audit_log WHERE seq IN (SELECT seq FROM audit_log ORDER BY seq DESC LIMIT -1 OFFSET ?)',
          )
          .run(maxRows);
        if (typeof pruneTarget?.entry_hash === 'string' && pruneTarget.entry_hash.length > 0) {
          this.setAuditChainAnchor(pruneTarget.entry_hash);
        }
      }
    }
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
        const existing = this.db
          .prepare(
            'SELECT seq, id, timestamp, first_timestamp, target_type, target_id, count, metadata FROM audit_denials WHERE actor = ? AND action = ? ORDER BY timestamp DESC, seq DESC LIMIT 1',
          )
          .get(validated.actor, validated.action) as Row | undefined;

        const eventMs = Date.parse(validated.timestamp);
        const existingMs = existing ? Date.parse(String(existing.timestamp)) : Number.NaN;
        const canCoalesce =
          existing !== undefined &&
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
          const mergedMetadata: Record<string, unknown> = {
            ...baseMeta,
            ...(validated.metadata ?? {}),
            observedTargets,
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
            this.db
              .prepare(
                'DELETE FROM audit_denials WHERE seq IN (SELECT seq FROM audit_denials ORDER BY timestamp DESC, seq DESC LIMIT -1 OFFSET ?)',
              )
              .run(maxDenialRows);
          }
        }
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

  verifyAuditLogChain(): AuditChainVerification {
    const rows = this.db
      .prepare(
        'SELECT seq, id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, outcome, detail, metadata, prev_hash, entry_hash FROM audit_log ORDER BY seq ASC',
      )
      .all() as Row[];

    let checked = 0;
    let previousEntryHash: string | undefined;
    const expectedAnchor = this.getAuditChainAnchor();

    for (const row of rows) {
      const id = String(row.id);
      const entryHash = row.entry_hash;

      if (entryHash === null || entryHash === undefined) {
        if (previousEntryHash !== undefined) {
          return { valid: false, checked, brokenAtId: id };
        }
        continue;
      }

      checked += 1;
      if (row.prev_hash === null || row.prev_hash === undefined) {
        return { valid: false, checked, brokenAtId: id };
      }

      const prevHash = String(row.prev_hash);
      if (previousEntryHash === undefined) {
        if (prevHash !== expectedAnchor) {
          return { valid: false, checked, brokenAtId: id };
        }
      } else if (prevHash !== previousEntryHash) {
        return { valid: false, checked, brokenAtId: id };
      }

      let metadata: Record<string, unknown> | undefined;
      if (row.metadata !== null && row.metadata !== undefined) {
        try {
          const decoded: unknown = JSON.parse(String(row.metadata));
          if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
            return { valid: false, checked, brokenAtId: id };
          }
          metadata = decoded as Record<string, unknown>;
        } catch {
          return { valid: false, checked, brokenAtId: id };
        }
      }

      const expectedHash = computeAuditEntryHash(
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
        this.auditHmacKey,
      );

      if (expectedHash !== String(entryHash)) {
        return { valid: false, checked, brokenAtId: id };
      }

      previousEntryHash = String(entryHash);
    }

    return { valid: true, checked };
  }

  auditIntegrityStatus(): AuditIntegrityStatus {
    const chain = this.verifyAuditLogChain();
    const denialRows = this.db
      .prepare(
        'SELECT id, timestamp, actor, role, auth_mode, client_ip, request_id, user_agent, action, target_type, target_id, detail, metadata, entry_hash FROM audit_denials ORDER BY seq ASC',
      )
      .all() as Row[];
    let denialsChecked = 0;
    let denialsValid = true;
    for (const row of denialRows) {
      if (row.entry_hash === null || row.entry_hash === undefined) continue;
      denialsChecked += 1;
      let metadata: Record<string, unknown> | undefined;
      if (row.metadata !== null && row.metadata !== undefined) {
        try {
          metadata = parseOptionalMetadata(row.metadata);
        } catch {
          denialsValid = false;
          break;
        }
      }
      const expected = computeAuditEntryHash(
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
        this.auditHmacKey,
      );
      if (expected !== String(row.entry_hash)) {
        denialsValid = false;
        break;
      }
    }
    return {
      ...chain,
      keyed: Boolean(this.auditHmacKey),
      anchor: this.getAuditChainAnchor(),
      denialsChecked,
      denialsValid,
      checkedAt: new Date().toISOString(),
    };
  }

  pruneRetention(options: RetentionPruneOptions = {}): RetentionPruneResult {
    const nowMs = (options.now ?? new Date()).getTime();
    const parseDays = (val: number | undefined, envName: string, fallback: number): number => {
      if (val !== undefined && Number.isFinite(val) && val >= 1) return Math.min(val, 3650);
      const raw = process.env[envName]?.trim();
      const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
      return Number.isFinite(parsed) && parsed >= 1 ? Math.min(parsed, 3650) : fallback;
    };
    const cutoffIso = (days: number) => new Date(nowMs - days * 86_400_000).toISOString();
    const auditCutoff = cutoffIso(parseDays(options.auditDays, 'AUDIT_RETENTION_DAYS', 365));
    const advisorCutoff = cutoffIso(parseDays(options.advisorDays, 'ADVISOR_REPORT_RETENTION_DAYS', 90));
    const incidentCutoff = cutoffIso(parseDays(options.incidentDays, 'INCIDENT_RETENTION_DAYS', 365));
    const changeCutoff = cutoffIso(parseDays(options.changeDays, 'ENTITY_CHANGE_RETENTION_DAYS', 90));

    let auditDeleted = 0;
    let advisorReportsDeleted = 0;
    let incidentsDeleted = 0;
    let changesDeleted = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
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

      const lastPrunedAudit = this.db
        .prepare('SELECT entry_hash FROM audit_log WHERE timestamp < ? ORDER BY seq DESC LIMIT 1')
        .get(auditCutoff) as Row | undefined;
      if (lastPrunedAudit) {
        auditDeleted = Number(
          this.db.prepare('DELETE FROM audit_log WHERE timestamp < ?').run(auditCutoff).changes,
        );
        if (typeof lastPrunedAudit.entry_hash === 'string' && lastPrunedAudit.entry_hash.length > 0) {
          this.setAuditChainAnchor(lastPrunedAudit.entry_hash);
        }
      }
      this.db.prepare('DELETE FROM audit_denials WHERE timestamp < ?').run(auditCutoff);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { auditDeleted, advisorReportsDeleted, incidentsDeleted, changesDeleted };
  }

  eraseIdentityData(identifier: string): ErasureResult {
    const needle = identifier.trim().toLowerCase();
    if (needle.length < 3) {
      throw new Error('Erasure identifier must be at least 3 characters.');
    }
    const scrubString = (input: string): string => {
      if (!input.toLowerCase().includes(needle)) return input;
      const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return input.replace(new RegExp(escaped, 'gi'), '[ERASED]');
    };
    const scrubJson = (value: unknown): { next: unknown; changed: boolean } => {
      if (typeof value === 'string') {
        const next = scrubString(value);
        return { next, changed: next !== value };
      }
      if (Array.isArray(value)) {
        let changed = false;
        const next = value.map((item) => {
          const res = scrubJson(item);
          if (res.changed) changed = true;
          return res.next;
        });
        return { next: changed ? next : value, changed };
      }
      if (value && typeof value === 'object') {
        let changed = false;
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value)) {
          const res = scrubJson(v);
          if (res.changed) changed = true;
          out[k] = res.next;
        }
        return { next: changed ? out : value, changed };
      }
      return { next: value, changed: false };
    };

    let snapshotsUpdated = 0;
    let advisorReportsUpdated = 0;
    let incidentsUpdated = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const connRows = this.db
        .prepare('SELECT id, snapshot FROM connectors WHERE snapshot IS NOT NULL')
        .all() as Row[];
      const updConn = this.db.prepare('UPDATE connectors SET snapshot = ? WHERE id = ?');
      for (const row of connRows) {
        const parsed: unknown = JSON.parse(String(row.snapshot));
        const res = scrubJson(parsed);
        if (res.changed) {
          updConn.run(JSON.stringify(res.next), String(row.id));
          snapshotsUpdated += 1;
        }
      }

      const reportRows = this.db.prepare('SELECT id, report FROM advisor_reports').all() as Row[];
      const updRep = this.db.prepare('UPDATE advisor_reports SET report = ? WHERE id = ?');
      for (const row of reportRows) {
        const parsed: unknown = JSON.parse(String(row.report));
        const res = scrubJson(parsed);
        if (res.changed) {
          updRep.run(JSON.stringify(res.next), String(row.id));
          advisorReportsUpdated += 1;
        }
      }

      const incRows = this.db.prepare('SELECT id, incident FROM incidents').all() as Row[];
      const updInc = this.db.prepare('UPDATE incidents SET incident = ? WHERE id = ?');
      for (const row of incRows) {
        const parsed: unknown = JSON.parse(String(row.incident));
        const res = scrubJson(parsed);
        if (res.changed) {
          updInc.run(JSON.stringify(res.next), String(row.id));
          incidentsUpdated += 1;
        }
      }
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }

    if (snapshotsUpdated > 0) this.snapshotRev += 1;
    return { snapshotsUpdated, advisorReportsUpdated, incidentsUpdated };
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
