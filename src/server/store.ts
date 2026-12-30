import { chmodSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { advisorReportSchema, storedAdvisorConfigSchema, type AdvisorReport, type StoredAdvisorConfig } from '../shared/advisor.ts';
import {
  DEFAULT_MONITORING_CONFIG,
  entityChangeSchema,
  incidentSchema,
  monitoringConfigSchema,
  observedEntityStatesSchema,
  playbookSchema,
  type EntityChange,
  type Incident,
  type MonitoringConfig,
  type ObservedEntityState,
  type Playbook,
} from '../shared/monitoring.ts';
import type { Config, Snapshot } from './connectors/contract.ts';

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

  constructor(dataDirectory: string) {
    mkdirSync(dataDirectory, { recursive: true, mode: 0o700 });
    const file = join(dataDirectory, 'platform-visualizer.db');
    this.db = new DatabaseSync(file);
    chmodSync(file, 0o600);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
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
        status TEXT NOT NULL,
        opened_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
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
    `);
  }

  list(): StoredConnector[] {
    return (this.db.prepare('SELECT * FROM connectors ORDER BY position').all() as Row[]).map(fromRow);
  }

  get(id: string): StoredConnector | undefined {
    const row = this.db.prepare('SELECT * FROM connectors WHERE id = ?').get(id) as Row | undefined;
    return row && fromRow(row);
  }

  create(settings: ConnectorSettings): string {
    const id = crypto.randomUUID().slice(0, 8);
    this.db
      .prepare('INSERT INTO connectors (id, type, name, enabled, interval_minutes, config) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, settings.type, settings.name, Number(settings.enabled), settings.intervalMinutes, JSON.stringify(settings.config));
    return id;
  }

  update(id: string, settings: Omit<ConnectorSettings, 'type'>) {
    this.db
      .prepare('UPDATE connectors SET name = ?, enabled = ?, interval_minutes = ?, config = ? WHERE id = ?')
      .run(settings.name, Number(settings.enabled), settings.intervalMinutes, JSON.stringify(settings.config), id);
  }

  delete(id: string) {
    this.db.prepare('DELETE FROM connectors WHERE id = ?').run(id);
  }

  recordSuccess(id: string, snapshot: Snapshot, warnings: string[]) {
    const now = new Date().toISOString();
    this.db
      .prepare('UPDATE connectors SET snapshot = ?, warnings = ?, last_attempt_at = ?, last_success_at = ?, last_error = NULL WHERE id = ?')
      .run(JSON.stringify(snapshot), JSON.stringify(warnings), now, now, id);
  }

  recordFailure(id: string, error: string) {
    this.db.prepare('UPDATE connectors SET last_error = ?, last_attempt_at = ? WHERE id = ?').run(error, new Date().toISOString(), id);
  }

  snapshots(): { connectorId: string; snapshot: Snapshot; stale: boolean }[] {
    const rows = this.db.prepare('SELECT id, snapshot, last_error FROM connectors WHERE enabled = 1 AND snapshot IS NOT NULL ORDER BY position').all() as Row[];
    return rows.map((row) => ({ connectorId: String(row.id), snapshot: JSON.parse(String(row.snapshot)) as Snapshot, stale: row.last_error !== null }));
  }

  snapshotSize(id: string): { entities: number; links: number } {
    const row = this.db
      .prepare("SELECT json_array_length(snapshot, '$.entities') AS entities, json_array_length(snapshot, '$.links') AS links FROM connectors WHERE id = ?")
      .get(id) as Row | undefined;
    return { entities: Number(row?.entities ?? 0), links: Number(row?.links ?? 0) };
  }

  getAdvisorConfig(): StoredAdvisorConfig | undefined {
    const row = this.db.prepare('SELECT config FROM advisor_config WHERE id = 1').get() as Row | undefined;
    return row ? storedAdvisorConfigSchema.parse(JSON.parse(String(row.config))) : undefined;
  }

  saveAdvisorConfig(config: StoredAdvisorConfig): void {
    this.db
      .prepare('INSERT INTO advisor_config (id, config, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at')
      .run(JSON.stringify(config), new Date().toISOString());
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
    return row ? monitoringConfigSchema.parse(JSON.parse(String(row.config))) : { ...DEFAULT_MONITORING_CONFIG };
  }

  saveMonitoringConfig(config: MonitoringConfig): void {
    this.db
      .prepare('INSERT INTO monitoring_config (id, config, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at')
      .run(JSON.stringify(config), new Date().toISOString());
  }

  listStoredPlaybooks(): Playbook[] {
    const rows = this.db.prepare('SELECT playbook FROM playbooks ORDER BY rowid').all() as Row[];
    return rows.map((row) => playbookSchema.parse(JSON.parse(String(row.playbook))));
  }

  getStoredPlaybook(id: string): Playbook | undefined {
    const row = this.db.prepare('SELECT playbook FROM playbooks WHERE id = ?').get(id) as Row | undefined;
    return row ? playbookSchema.parse(JSON.parse(String(row.playbook))) : undefined;
  }

  savePlaybook(playbook: Playbook): void {
    this.db
      .prepare('INSERT INTO playbooks (id, playbook, updated_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET playbook = excluded.playbook, updated_at = excluded.updated_at')
      .run(playbook.id, JSON.stringify(playbook), playbook.updatedAt ?? new Date().toISOString());
  }

  deletePlaybook(id: string): boolean {
    const result = this.db.prepare('DELETE FROM playbooks WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  listIncidents(limit = 100): Incident[] {
    const rows = this.db
      .prepare('SELECT incident FROM incidents ORDER BY updated_at DESC, rowid DESC LIMIT ?')
      .all(limit) as Row[];
    return rows.map((row) => incidentSchema.parse(JSON.parse(String(row.incident))));
  }

  getIncident(id: string): Incident | undefined {
    const row = this.db.prepare('SELECT incident FROM incidents WHERE id = ?').get(id) as Row | undefined;
    return row ? incidentSchema.parse(JSON.parse(String(row.incident))) : undefined;
  }

  getActiveIncidentForEntity(entityId: string): Incident | undefined {
    const row = this.db
      .prepare(
        "SELECT incident FROM incidents WHERE entity_id = ? AND status NOT IN ('resolved', 'failed') ORDER BY updated_at DESC, rowid DESC LIMIT 1",
      )
      .get(entityId) as Row | undefined;
    return row ? incidentSchema.parse(JSON.parse(String(row.incident))) : undefined;
  }

  getLatestIncidentForEntity(entityId: string): Incident | undefined {
    const row = this.db
      .prepare('SELECT incident FROM incidents WHERE entity_id = ? ORDER BY opened_at DESC, updated_at DESC, rowid DESC LIMIT 1')
      .get(entityId) as Row | undefined;
    return row ? incidentSchema.parse(JSON.parse(String(row.incident))) : undefined;
  }

  saveIncident(incident: Incident): void {
    this.db
      .prepare(
        'INSERT INTO incidents (id, entity_id, status, opened_at, updated_at, incident) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, status = excluded.status, opened_at = excluded.opened_at, updated_at = excluded.updated_at, incident = excluded.incident',
      )
      .run(incident.id, incident.entityId, incident.status, incident.openedAt, incident.updatedAt, JSON.stringify(incident));
  }

  deleteIncident(id: string): boolean {
    const result = this.db.prepare('DELETE FROM incidents WHERE id = ?').run(id);
    return Number(result.changes) > 0;
  }

  getEntityStates(): Record<string, ObservedEntityState> | undefined {
    const row = this.db.prepare('SELECT states FROM entity_states WHERE id = 1').get() as Row | undefined;
    return row ? observedEntityStatesSchema.parse(JSON.parse(String(row.states))) : undefined;
  }

  saveEntityStates(states: Record<string, ObservedEntityState>): void {
    this.db
      .prepare('INSERT INTO entity_states (id, states, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET states = excluded.states, updated_at = excluded.updated_at')
      .run(JSON.stringify(states), new Date().toISOString());
  }

  recordEntityChanges(changes: readonly EntityChange[], maxRows = 2000): void {
    if (changes.length === 0) return;
    const insert = this.db.prepare(
      'INSERT INTO entity_changes (id, entity_id, timestamp, change) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET entity_id = excluded.entity_id, timestamp = excluded.timestamp, change = excluded.change',
    );
    this.db.exec('BEGIN');
    try {
      for (const change of changes) {
        insert.run(change.id, change.entityId, change.timestamp, JSON.stringify(change));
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
    return rows.map((row) => entityChangeSchema.parse(JSON.parse(String(row.change))));
  }

  close() {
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
