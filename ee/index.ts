// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import type { DriftServiceLike } from '../src/shared/ee.ts';
import {
  COMMERCIAL_FEATURES,
  COMMERCIAL_FEATURE_CATALOG,
  type CommercialFeature,
  type CommercialFeatureInfo,
} from '../src/shared/license.ts';
import {
  buildComplianceExport,
  type ComplianceExportBundle,
  type ComplianceExportInput,
} from './compliance.ts';
import { COMPLIANCE_HTML_CSP, renderComplianceReportHtml } from './compliance-html.ts';
import { DriftAlertService, type DriftAlertServiceOptions } from './drift-service.ts';
import type { DriftChannelCreateInput, DriftChannelUpdateInput } from './drift-types.ts';

export type { ComplianceExportBundle, ComplianceExportInput } from './compliance.ts';
export type { DriftAlertServiceOptions } from './drift-service.ts';

export interface RenderedComplianceHtml {
  html: string;
  csp: string;
}

export interface DriftAlertServiceHandle extends DriftServiceLike {
  /** Returns the number of scrubbed or deleted rows. */
  eraseIdentityData(identifier: string): number;
  /** Returns the number of deleted rows. */
  pruneRetention(cutoffIso: string): number;
}

export interface EeModule {
  readonly version: string;
  readonly features: readonly CommercialFeature[];
  readonly catalog: Readonly<Record<CommercialFeature, CommercialFeatureInfo>>;
  buildComplianceExport(input: ComplianceExportInput): ComplianceExportBundle;
  renderComplianceReportHtml(bundle: ComplianceExportBundle): RenderedComplianceHtml;
  createDriftAlertService(options: DriftAlertServiceOptions): DriftAlertServiceHandle;
}

function adaptDriftService(service: DriftAlertService): DriftAlertServiceHandle {
  return {
    listChannels: () => service.listChannels(),
    createChannel: (input: unknown) => service.createChannel(input as DriftChannelCreateInput),
    updateChannel: (id: string, input: unknown) => service.updateChannel(id, input as DriftChannelUpdateInput),
    deleteChannel: (id: string) => service.deleteChannel(id),
    testChannel: (id: string) => service.testChannel(id),
    listDeliveries: (limit?: number) => service.listDeliveries(limit),
    onTopologyUpdated: (topology, access) => service.onTopologyUpdated(topology, access),
    rotateEncryptionKey: () => service.rotateEncryptionKey().channelsUpdated,
    reconcileSecretsForPolicy: () => {
      const { reencrypted, encryptedPlaintext } = service.reconcileSecretsForPolicy();
      return { reencrypted, encryptedPlaintext };
    },
    eraseIdentityData: (identifier) => service.eraseIdentityData(identifier),
    pruneRetention: (cutoffIso) => service.pruneRetention(cutoffIso),
  };
}

export const eeModule: EeModule = {
  version: '1.0.0',
  features: COMMERCIAL_FEATURES,
  catalog: COMMERCIAL_FEATURE_CATALOG,
  buildComplianceExport(input) {
    return buildComplianceExport(input);
  },
  renderComplianceReportHtml(bundle) {
    return {
      html: renderComplianceReportHtml(bundle),
      csp: COMPLIANCE_HTML_CSP,
    };
  },
  createDriftAlertService(options) {
    return adaptDriftService(new DriftAlertService(options));
  },
};

export default eeModule;
