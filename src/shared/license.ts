export const LICENSE_TIERS = ['community', 'team', 'enterprise', 'msp'] as const;
export type LicenseTier = (typeof LICENSE_TIERS)[number];

export const LICENSE_STATES = ['community', 'active', 'grace', 'expired', 'invalid'] as const;
export type LicenseState = (typeof LICENSE_STATES)[number];

export const LICENSE_EDITIONS = ['community', 'enterprise'] as const;
export type LicenseEdition = (typeof LICENSE_EDITIONS)[number];

export const DEFAULT_LICENSE_GRACE_DAYS = 14;
export const MAX_LICENSE_GRACE_DAYS = 90;
export const LICENSE_TOKEN_PREFIX = 'pvlic1.';

export const COMMERCIAL_FEATURES = [
  'compliance_export',
  'drift_alerts',
  'topology_history',
  'multi_workspace',
] as const;
export type CommercialFeature = (typeof COMMERCIAL_FEATURES)[number];

export interface CommercialFeatureInfo {
  key: CommercialFeature;
  label: string;
  description: string;
  minTier: Exclude<LicenseTier, 'community'>;
}

export const COMMERCIAL_FEATURE_CATALOG: Readonly<Record<CommercialFeature, CommercialFeatureInfo>> = {
  compliance_export: {
    key: 'compliance_export',
    label: 'Compliance Export',
    description: 'Signed point-in-time topology, IAM, and audit-integrity evidence bundles for external auditors.',
    minTier: 'team',
  },
  drift_alerts: {
    key: 'drift_alerts',
    label: 'Drift Alerts',
    description: 'Scheduled configuration and dependency drift notifications across environments.',
    minTier: 'team',
  },
  topology_history: {
    key: 'topology_history',
    label: 'Topology History',
    description: 'Long-term time-travel snapshots and historical blast-radius comparisons.',
    minTier: 'enterprise',
  },
  multi_workspace: {
    key: 'multi_workspace',
    label: 'Multi-Workspace',
    description: 'Tenant-isolated workspaces for business units and managed service providers.',
    minTier: 'msp',
  },
};

export interface LicensePayload {
  licenseId: string;
  org: string;
  tier: LicenseTier;
  features: string[];
  maxWorkspaces?: number;
  issuedAt: string;
  expiresAt: string;
  graceDays?: number;
}

export interface LicenseFeatureStatus {
  key: CommercialFeature;
  label: string;
  description: string;
  minTier: Exclude<LicenseTier, 'community'>;
  enabled: boolean;
}

export interface LicenseStatus {
  edition: LicenseEdition;
  tier: LicenseTier;
  state: LicenseState;
  eeModuleLoaded: boolean;
  demoMode?: boolean;
  licenseId?: string;
  org?: string;
  issuedAt?: string;
  expiresAt?: string;
  graceDays?: number;
  graceEndsAt?: string;
  daysRemaining?: number;
  graceDaysRemaining?: number;
  maxWorkspaces?: number;
  features: string[];
  licensedFeatures: string[];
  catalog: LicenseFeatureStatus[];
  reason?: string;
}

export function isLicenseEntitlementActive(state: LicenseState): boolean {
  switch (state) {
    case 'active':
    case 'grace':
      return true;
    case 'community':
    case 'expired':
    case 'invalid':
      return false;
    default: {
      const _exhaustive: never = state;
      return _exhaustive;
    }
  }
}

export function isCommercialFeature(value: string): value is CommercialFeature {
  return (COMMERCIAL_FEATURES as readonly string[]).includes(value);
}
