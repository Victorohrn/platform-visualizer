import { chmodSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { advisorReportSchema, storedAdvisorConfigSchema, type AdvisorReport, type StoredAdvisorConfig } from '../shared/advisor.ts';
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
