// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import type { Access } from '../src/shared/access.ts';
import {
  COMMERCIAL_FEATURES,
  COMMERCIAL_FEATURE_CATALOG,
  type CommercialFeature,
  type CommercialFeatureInfo,
  type LicenseStatus,
} from '../src/shared/license.ts';
import type { Topology } from '../src/shared/model.ts';

export interface ComplianceExportInput {
  generatedAt: string;
  license: LicenseStatus;
  topology: Topology;
  access: Access;
  auditIntegrity: {
    valid: boolean;
    checked: number;
    keyed: boolean;
    denialsValid: boolean;
    denialsChecked: number;
  };
}

export interface ComplianceExportBundle {
  schemaVersion: 'pv-compliance-export/v1';
  generatedAt: string;
  organization: string;
  licenseId: string;
  tier: LicenseStatus['tier'];
  summary: {
    entities: number;
    links: number;
    identities: number;
    scopes: number;
    grants: number;
    auditIntegrityValid: boolean;
    auditEntriesChecked: number;
    auditHmacKeyed: boolean;
  };
  auditIntegrity: ComplianceExportInput['auditIntegrity'];
}

export interface EeModule {
  readonly version: string;
  readonly features: readonly CommercialFeature[];
  readonly catalog: Readonly<Record<CommercialFeature, CommercialFeatureInfo>>;
  buildComplianceExport(input: ComplianceExportInput): ComplianceExportBundle;
}

export const eeModule: EeModule = {
  version: '1.0.0',
  features: COMMERCIAL_FEATURES,
  catalog: COMMERCIAL_FEATURE_CATALOG,
  buildComplianceExport(input) {
    return {
      schemaVersion: 'pv-compliance-export/v1',
      generatedAt: input.generatedAt,
      organization: input.license.org ?? 'Unlicensed',
      licenseId: input.license.licenseId ?? 'none',
      tier: input.license.tier,
      summary: {
        entities: input.topology.entities.length,
        links: input.topology.links.length,
        identities: input.access.identities.length,
        scopes: input.access.scopes.length,
        grants: input.access.grants.length,
        auditIntegrityValid: input.auditIntegrity.valid && input.auditIntegrity.denialsValid,
        auditEntriesChecked: input.auditIntegrity.checked,
        auditHmacKeyed: input.auditIntegrity.keyed,
      },
      auditIntegrity: input.auditIntegrity,
    };
  },
};

export default eeModule;
