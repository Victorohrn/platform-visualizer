import type { Access, Severity } from './access.ts';
import type { Impact } from './analysis.ts';
import type { LicenseStatus } from './license.ts';
import type { Kind, Layer, Relation, Status, Topology } from './model.ts';

export const COMPLIANCE_FRAMEWORKS = ['all', 'nis2', 'iso27001', 'soc2'] as const;
export type ComplianceFramework = (typeof COMPLIANCE_FRAMEWORKS)[number];

export const COMPLIANCE_FORMATS = ['json', 'html'] as const;
export type ComplianceFormat = (typeof COMPLIANCE_FORMATS)[number];

export const DRIFT_RULE_TYPES = [
  'new_internet_exposure',
  'new_spof',
  'new_excessive_access',
  'entity_status_regression',
] as const;
export type DriftRuleType = (typeof DRIFT_RULE_TYPES)[number];

export const DRIFT_CHANNEL_TYPES = ['slack', 'teams', 'webhook'] as const;
export type DriftChannelType = (typeof DRIFT_CHANNEL_TYPES)[number];

export const DRIFT_DELIVERY_STATUSES = ['succeeded', 'failed', 'blocked'] as const;
export type DriftDeliveryStatus = (typeof DRIFT_DELIVERY_STATUSES)[number];

export function isComplianceFramework(value: string): value is ComplianceFramework {
  return (COMPLIANCE_FRAMEWORKS as readonly string[]).includes(value);
}

export function isComplianceFormat(value: string): value is ComplianceFormat {
  return (COMPLIANCE_FORMATS as readonly string[]).includes(value);
}

export function isDriftRuleType(value: string): value is DriftRuleType {
  return (DRIFT_RULE_TYPES as readonly string[]).includes(value);
}

export function isDriftChannelType(value: string): value is DriftChannelType {
  return (DRIFT_CHANNEL_TYPES as readonly string[]).includes(value);
}

export interface CompliancePostureSummary {
  enterpriseMode: boolean;
  authMode: string;
  encryptionAtRest: boolean;
  auditHmacKeyed: boolean;
  demoMode: boolean;
  connectorCount: number;
  accessCoverageCount: number;
}

export interface ComplianceAuditIntegrity {
  valid: boolean;
  checked: number;
  keyed: boolean;
  denialsValid: boolean;
  denialsChecked: number;
  brokenAtId?: string;
  anchor?: string;
  checkedAt?: string;
}

export interface ComplianceAssetEntry {
  id: string;
  name: string;
  kind: Kind;
  kindLabel: string;
  layer: Layer;
  group?: string;
  status: Status;
  internetExposed: boolean;
  exposureReason?: 'both' | 'perimeter_kind' | 'external_link';
  sources: string[];
}

export interface ComplianceSpofEntry {
  id: string;
  name: string;
  kind: Kind;
  group?: string;
  downCount: number;
  atRiskCount: number;
  blastRadius: number;
  /** A capped, worst-first sample. The counts cover every affected entity. */
  affectedEntities: Array<{
    id: string;
    name: string;
    kind: Kind;
    impact: Impact;
  }>;
}

export interface ComplianceCriticalPath {
  entrypointId: string;
  entrypointName: string;
  entrypointKind: Kind;
  exposureReason: 'both' | 'perimeter_kind' | 'external_link';
  targetId: string;
  targetName: string;
  targetKind: Kind;
  targetReasons: Array<'spof' | 'database' | 'storage'>;
  hops: number;
  path: Array<{ id: string; name: string; kind: Kind }>;
  relations: Relation[];
}

export interface ComplianceAccessAuditSummary {
  sources: string[];
  identityCount: number;
  scopeCount: number;
  grantCount: number;
  severitySummary: {
    high: number;
    medium: number;
    low: number;
    total: number;
  };
  wideScopes: Array<{ id: string; name: string; kind: string; containsCount: number }>;
  guestAndExternalPrincipals: Array<{
    id: string;
    name: string;
    kind: string;
    kindLabel: string;
    guest: boolean;
    sources: string[];
    grantCount: number;
    findingCount: number;
    worstSeverity?: Severity;
  }>;
  excessiveGrants: Array<{
    grantId: string;
    identityId: string;
    identityName: string;
    identityKind: string;
    identityKindLabel: string;
    guest: boolean;
    role: string;
    level: string;
    secrets: boolean;
    limits?: string;
    source: string;
    targets: string[];
    via: string[];
    worstSeverity: Severity;
    findings: Array<{ severity: Severity; title: string; advice: string }>;
  }>;
}

export interface ComplianceControlAssessment {
  id: string;
  title: string;
  status: 'observed' | 'attention_needed' | 'not_configured';
  evidence: string;
  gap?: string;
}

export interface ComplianceFrameworkAssessment {
  framework: Exclude<ComplianceFramework, 'all'>;
  name: string;
  reference?: string;
  summary?: {
    observed: number;
    attentionNeeded: number;
    notConfigured: number;
    total: number;
  };
  controls: ComplianceControlAssessment[];
}

export interface ComplianceExportBundle {
  schemaVersion: 'pv-compliance-export/v1';
  generatedAt: string;
  framework?: ComplianceFramework;
  organization: string;
  licenseId: string;
  tier: LicenseStatus['tier'];
  disclaimer?: string;
  posture?: CompliancePostureSummary;
  summary: {
    entities: number;
    links: number;
    identities: number;
    scopes: number;
    grants: number;
    auditIntegrityValid: boolean;
    auditEntriesChecked: number;
    auditHmacKeyed: boolean;
    internetExposedEntities?: number;
    spofCount?: number;
    excessiveAccessFindings?: number;
    highSeverityAccessFindings?: number;
  };
  auditIntegrity: ComplianceAuditIntegrity;
  assetInventory?: ComplianceAssetEntry[];
  dependencies?: {
    totalLinks: number;
    singlePointsOfFailure: ComplianceSpofEntry[];
    criticalPaths: ComplianceCriticalPath[];
    /** The search hit a limit, so paths can be missing. An empty list is then not evidence of none. */
    criticalPathsTruncated: boolean;
  };
  accessAudit?: ComplianceAccessAuditSummary;
  frameworks?: ComplianceFrameworkAssessment[];
}

export interface DriftChannelSummary {
  id: string;
  name: string;
  type: DriftChannelType;
  enabled: boolean;
  rules: DriftRuleType[];
  cooldownMinutes: number;
  webhookPreview: string;
  signingSecretConfigured: boolean;
  createdAt: string;
  updatedAt: string;
  lastDeliveryAt?: string;
  lastDeliveryStatus?: DriftDeliveryStatus;
}

export interface DriftChannelCreateInput {
  name: string;
  type: DriftChannelType;
  webhookUrl: string;
  signingSecret?: string;
  enabled?: boolean;
  rules: DriftRuleType[];
  cooldownMinutes?: number;
}

export interface DriftChannelUpdateInput {
  name?: string;
  type?: DriftChannelType;
  webhookUrl?: string;
  signingSecret?: string;
  enabled?: boolean;
  rules?: DriftRuleType[];
  cooldownMinutes?: number;
}

export interface DriftDelivery {
  id: string;
  channelId: string;
  channelName: string;
  channelType: DriftChannelType;
  timestamp: string;
  test: boolean;
  status: DriftDeliveryStatus;
  httpStatus?: number;
  eventCount: number;
  rules: DriftRuleType[];
  summary: string;
  error?: string;
}

/**
 * Lets an ee/ service keep its own tables in step with the store. All hooks are synchronous. The store
 * calls rotateEncryptionKey, eraseIdentityData and pruneRetention inside its open transaction, so those
 * may use SAVEPOINT but never BEGIN, and a throw rolls back the core change as well.
 */
export interface EeSecretHooks {
  rotateEncryptionKey(): number;
  reconcileSecretsForPolicy(): { reencrypted: number; encryptedPlaintext: number };
  /** Returns the number of records changed. */
  eraseIdentityData?(identifier: string): number;
  /** Deletes records older than the cutoff and returns how many. */
  pruneRetention?(cutoffIso: string): number;
}

export interface DriftServiceLike extends EeSecretHooks {
  listChannels(): DriftChannelSummary[];
  createChannel(input: unknown): DriftChannelSummary;
  updateChannel(id: string, input: unknown): DriftChannelSummary;
  deleteChannel(id: string): boolean | void;
  testChannel(id: string): Promise<DriftDelivery>;
  listDeliveries(limit?: number): DriftDelivery[];
  onTopologyUpdated(topology: Topology, access: Access): Promise<unknown> | void;
}
