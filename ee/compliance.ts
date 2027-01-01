// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import type { Access } from '../src/shared/access.ts';
import { COMPLIANCE_FRAMEWORKS, type ComplianceFramework } from '../src/shared/ee.ts';
import type { LicenseStatus } from '../src/shared/license.ts';
import {
  KINDS,
  LAYERS,
  layerOf,
  type Kind,
  type Layer,
  type Status,
  type Topology,
} from '../src/shared/model.ts';
import {
  OUTSIDE_KINDS,
  buildAccessAuditSummary,
  detectCriticalPathsWithMeta,
  detectInternetExposure,
  detectSinglePointsOfFailure,
  type AccessAuditSummary,
  type CriticalPath,
  type ExposureReason,
  type SinglePointOfFailure,
} from './analysis.ts';

export { COMPLIANCE_FRAMEWORKS, type ComplianceFramework };
export type SpecificComplianceFramework = Exclude<ComplianceFramework, 'all'>;

export const COMPLIANCE_EVIDENCE_DISCLAIMER =
  'This bundle is point-in-time technical evidence generated from configured Platform Visualizer connectors for auditor review. It is not a legal compliance certification, formal audit opinion, or guarantee of regulatory compliance.';

export interface ComplianceAuditIntegrity {
  valid: boolean;
  checked: number;
  keyed: boolean;
  denialsValid: boolean;
  denialsChecked: number;
}

export interface CompliancePosture {
  enterpriseMode: boolean;
  authMode: string;
  encryptionAtRest: boolean;
  auditHmacKeyed: boolean;
  demoMode: boolean;
  connectorCount: number;
  accessCoverageCount: number;
}

export interface ComplianceExportInput {
  generatedAt: string;
  framework?: ComplianceFramework;
  license: LicenseStatus;
  topology: Topology;
  access: Access;
  auditIntegrity: ComplianceAuditIntegrity;
  posture?: CompliancePosture;
}

export interface ComplianceAssetInventoryItem {
  id: string;
  name: string;
  kind: Kind;
  kindLabel: string;
  layer: Layer;
  group?: string;
  status: Status;
  internetExposed: boolean;
  exposureReason?: ExposureReason;
  sources: string[];
}

export interface ComplianceDependenciesSection {
  totalLinks: number;
  singlePointsOfFailure: SinglePointOfFailure[];
  criticalPaths: CriticalPath[];
  criticalPathsTruncated: boolean;
}

export type ComplianceControlStatus = 'observed' | 'attention_needed' | 'not_configured';

export interface ComplianceControlAssessment {
  id: string;
  title: string;
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
}

export interface ComplianceFrameworkAssessment {
  framework: SpecificComplianceFramework;
  name: string;
  reference: string;
  summary: {
    observed: number;
    attentionNeeded: number;
    notConfigured: number;
    total: number;
  };
  controls: ComplianceControlAssessment[];
}

export interface ComplianceExportSummary {
  entities: number;
  links: number;
  identities: number;
  scopes: number;
  grants: number;
  auditIntegrityValid: boolean;
  auditEntriesChecked: number;
  auditHmacKeyed: boolean;
  internetExposedEntities: number;
  spofCount: number;
  excessiveAccessFindings: number;
  highSeverityAccessFindings: number;
}

export interface ComplianceExportBundle {
  schemaVersion: 'pv-compliance-export/v1';
  generatedAt: string;
  framework: ComplianceFramework;
  disclaimer: string;
  organization: string;
  licenseId: string;
  tier: LicenseStatus['tier'];
  summary: ComplianceExportSummary;
  auditIntegrity: ComplianceAuditIntegrity;
  posture: CompliancePosture;
  assetInventory: ComplianceAssetInventoryItem[];
  dependencies: ComplianceDependenciesSection;
  accessAudit: AccessAuditSummary;
  frameworks: ComplianceFrameworkAssessment[];
}

interface FrameworkEvaluationFacts {
  totalEntities: number;
  internalEntities: number;
  downInternalEntities: number;
  totalLinks: number;
  internetExposedCount: number;
  spofCount: number;
  topSpof?: SinglePointOfFailure;
  criticalPathCount: number;
  criticalPathsTruncated: boolean;
  accessCoverageCount: number;
  identityCount: number;
  grantCount: number;
  wideScopeCount: number;
  guestOrExternalCount: number;
  highAccessFindings: number;
  mediumAccessFindings: number;
  totalAccessFindings: number;
  auditIntegrity: ComplianceAuditIntegrity;
  auditIntegrityValid: boolean;
  auditHmacKeyed: boolean;
  posture: CompliancePosture;
}

function selectFrameworks(framework: ComplianceFramework): SpecificComplianceFramework[] {
  switch (framework) {
    case 'all':
      return ['nis2', 'iso27001', 'soc2'];
    case 'nis2':
      return ['nis2'];
    case 'iso27001':
      return ['iso27001'];
    case 'soc2':
      return ['soc2'];
    default: {
      const _exhaustive: never = framework;
      return _exhaustive;
    }
  }
}

/** For controls that only see Platform Visualizer itself, so nobody reads them as organization-wide evidence. */
function selfPostureEvidence(subject: string, evidence: string): string {
  return `Scope: Platform Visualizer's own ${subject} only, not organization-wide verification. ${evidence}`;
}

export type AuthPosture = 'configured' | 'local_only' | 'demo' | 'unconfigured';

export function authPosture(authMode: string): AuthPosture {
  switch (authMode) {
    case 'proxy':
    case 'password':
      return 'configured';
    case 'loopback':
      return 'local_only';
    case 'demo':
      return 'demo';
    default:
      return 'unconfigured';
  }
}

const DEMO_EVIDENCE_GAP =
  'Demo mode serves synthetic topology and access data, which is not production audit evidence. Connect live sources and export again.';

/** Synthetic data cannot support a positive readiness claim. */
function withoutDemoClaims(
  controls: ComplianceControlAssessment[],
  demoMode: boolean,
): ComplianceControlAssessment[] {
  if (!demoMode) return controls;
  return controls.map((control) =>
    control.status === 'observed' ? { ...control, status: 'attention_needed', gap: DEMO_EVIDENCE_GAP } : control,
  );
}

function summarizeControls(
  controls: readonly ComplianceControlAssessment[],
): ComplianceFrameworkAssessment['summary'] {
  let observed = 0;
  let attentionNeeded = 0;
  let notConfigured = 0;

  for (const control of controls) {
    switch (control.status) {
      case 'observed':
        observed++;
        break;
      case 'attention_needed':
        attentionNeeded++;
        break;
      case 'not_configured':
        notConfigured++;
        break;
      default: {
        const _exhaustive: never = control.status;
        throw new Error(`Unhandled compliance control status: ${String(_exhaustive)}`);
      }
    }
  }

  return {
    observed,
    attentionNeeded,
    notConfigured,
    total: controls.length,
  };
}

function evaluateAccessControl(facts: FrameworkEvaluationFacts): {
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
} {
  if (facts.accessCoverageCount === 0 && facts.grantCount === 0) {
    return {
      status: 'not_configured',
      evidence: 'No IAM or access-control sources are currently connected (0 grants collected).',
      gap: 'Configure at least one IAM-capable read-only connector to audit least-privilege grants.',
    };
  }

  const baseEvidence = `Audited ${facts.grantCount} grants across ${facts.identityCount} identities (${facts.accessCoverageCount} access source(s)): ${facts.highAccessFindings} high, ${facts.mediumAccessFindings} medium, ${facts.totalAccessFindings} total findings; ${facts.wideScopeCount} wide scope(s); ${facts.guestOrExternalCount} guest/external principal(s).`;

  if (facts.highAccessFindings > 0 || facts.mediumAccessFindings > 0) {
    return {
      status: 'attention_needed',
      evidence: baseEvidence,
      gap: `Review and narrow ${facts.highAccessFindings} high-severity and ${facts.mediumAccessFindings} medium-severity excessive access findings.`,
    };
  }

  return {
    status: 'observed',
    evidence: baseEvidence,
  };
}

function evaluateResilienceControl(facts: FrameworkEvaluationFacts): {
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
} {
  if (facts.internalEntities === 0 || facts.totalLinks === 0) {
    return {
      status: 'not_configured',
      evidence: `Observed ${facts.internalEntities} internal asset(s) and ${facts.totalLinks} dependency link(s); insufficient topology dependency data to evaluate failure resilience.`,
      gap: 'Connect infrastructure and network connectors so dependency links can be evaluated for single points of failure.',
    };
  }

  if (facts.spofCount > 0) {
    const topDetail = facts.topSpof
      ? ` Highest impact: ${facts.topSpof.name} (${facts.topSpof.downCount} down, ${facts.topSpof.atRiskCount} at risk).`
      : '';
    return {
      status: 'attention_needed',
      evidence: `Mapped ${facts.totalLinks} dependency link(s) across ${facts.internalEntities} internal asset(s); detected ${facts.spofCount} single point(s) of failure.${topDetail}`,
      gap: `Add redundancy or failover paths for the ${facts.spofCount} identified single point(s) of failure.`,
    };
  }

  return {
    status: 'observed',
    evidence: `Mapped ${facts.totalLinks} dependency link(s) across ${facts.internalEntities} internal asset(s) with 0 single points of failure causing forced outages.`,
  };
}

function evaluateAuditIntegrityControl(facts: FrameworkEvaluationFacts): {
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
} {
  const totalChecked = facts.auditIntegrity.checked + facts.auditIntegrity.denialsChecked;
  const chainSummary = selfPostureEvidence(
    'audit log',
    `Audit chain valid=${facts.auditIntegrity.valid} (${facts.auditIntegrity.checked} entries), denials chain valid=${facts.auditIntegrity.denialsValid} (${facts.auditIntegrity.denialsChecked} entries), HMAC keyed=${facts.auditHmacKeyed}.`,
  );

  // Checked before the empty case: a wiped log also has zero entries.
  if (!facts.auditIntegrityValid) {
    return {
      status: 'attention_needed',
      evidence: chainSummary,
      gap: 'Audit log hash chain verification failed; investigate potential tampering or storage corruption immediately.',
    };
  }

  if (totalChecked === 0) {
    return {
      status: 'not_configured',
      evidence: `${chainSummary} No audit or authorization-denial entries have been recorded yet.`,
      gap: 'Enable authentication and generate auditable activity so tamper-evident audit chains can be verified.',
    };
  }

  if (!facts.auditHmacKeyed) {
    return {
      status: 'attention_needed',
      evidence: chainSummary,
      gap: 'Configure AUDIT_HMAC_KEY for tamper-evident HMAC audit chaining.',
    };
  }

  return {
    status: 'observed',
    evidence: chainSummary,
  };
}

function evaluateCryptographyControl(facts: FrameworkEvaluationFacts): {
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
} {
  const evidence = selfPostureEvidence(
    'stored credentials and audit log',
    `Encryption at rest=${facts.posture.encryptionAtRest}, HMAC-keyed audit chain=${facts.auditHmacKeyed}.`,
  );

  if (!facts.posture.encryptionAtRest && !facts.auditHmacKeyed) {
    return {
      status: 'not_configured',
      evidence,
      gap: 'Configure PV_ENCRYPTION_KEY for AES-256-GCM encryption at rest and AUDIT_HMAC_KEY for tamper-evident HMAC audit chaining.',
    };
  }

  if (!facts.posture.encryptionAtRest || !facts.auditHmacKeyed) {
    return {
      status: 'attention_needed',
      evidence,
      gap: !facts.posture.encryptionAtRest
        ? 'Configure PV_ENCRYPTION_KEY for AES-256-GCM encryption at rest.'
        : 'Configure AUDIT_HMAC_KEY for tamper-evident HMAC audit chaining.',
    };
  }

  return {
    status: 'observed',
    evidence,
  };
}

/** Zero paths from a search that was cut off is no evidence that zero paths exist. */
const TRUNCATED_PATHS_GAP =
  'The critical-path search hit its depth, link, or path cap, so more critical paths can exist. Review the dependencies of internet-exposed entrypoints by hand.';

function evaluatePerimeterControl(facts: FrameworkEvaluationFacts): {
  status: ComplianceControlStatus;
  evidence: string;
  gap?: string;
} {
  if (facts.internalEntities === 0) {
    return {
      status: 'not_configured',
      evidence: 'No internal assets have been discovered to evaluate perimeter exposure.',
      gap: 'Connect cloud, Kubernetes, or network connectors to discover internet-exposed entrypoints.',
    };
  }

  const evidence = `Observed ${facts.internetExposedCount} internet-exposed entity/entities and ${facts.criticalPathCount} critical dependency path(s) from exposed entrypoints to SPOFs, databases, or storage.`;

  if (facts.criticalPathCount > 0 || facts.criticalPathsTruncated) {
    return {
      status: 'attention_needed',
      evidence,
      gap: [
        facts.criticalPathCount > 0
          ? `Review network segmentation, WAF/ingress controls, and redundancy along the ${facts.criticalPathCount} critical path(s) from internet-exposed entrypoints.`
          : null,
        facts.criticalPathsTruncated ? TRUNCATED_PATHS_GAP : null,
      ]
        .filter((part): part is string => part !== null)
        .join(' '),
    };
  }

  return {
    status: 'observed',
    evidence,
  };
}

function evaluateFramework(
  framework: SpecificComplianceFramework,
  facts: FrameworkEvaluationFacts,
): ComplianceFrameworkAssessment {
  const accessEval = evaluateAccessControl(facts);
  const resilienceEval = evaluateResilienceControl(facts);
  const auditEval = evaluateAuditIntegrityControl(facts);
  const cryptoEval = evaluateCryptographyControl(facts);
  const perimeterEval = evaluatePerimeterControl(facts);

  switch (framework) {
    case 'nis2': {
      const riskVisibility: ComplianceControlAssessment =
        facts.internalEntities === 0
          ? {
              id: 'NIS2-Art21-2a',
              title: 'Risk analysis and information system security visibility',
              status: 'not_configured',
              evidence: `0 internal assets discovered across ${facts.posture.connectorCount} configured connector(s).`,
              gap: 'Configure read-only infrastructure connectors to maintain a current asset and exposure inventory.',
            }
          : facts.criticalPathCount > 0 || facts.criticalPathsTruncated || facts.downInternalEntities > 0
            ? {
                id: 'NIS2-Art21-2a',
                title: 'Risk analysis and information system security visibility',
                status: 'attention_needed',
                evidence: `Discovered ${facts.internalEntities} internal asset(s) from ${facts.posture.connectorCount} connector(s); ${facts.internetExposedCount} internet-exposed, ${facts.criticalPathCount} critical exposure path(s), ${facts.downInternalEntities} asset(s) currently down.`,
                gap: [
                  facts.criticalPathCount > 0
                    ? `Mitigate ${facts.criticalPathCount} critical path(s) connecting internet-exposed entrypoints to SPOFs or data stores.`
                    : null,
                  facts.criticalPathsTruncated ? TRUNCATED_PATHS_GAP : null,
                  facts.downInternalEntities > 0
                    ? `Investigate ${facts.downInternalEntities} internal asset(s) currently reporting down status.`
                    : null,
                ]
                  .filter((part): part is string => part !== null)
                  .join(' '),
              }
            : {
                id: 'NIS2-Art21-2a',
                title: 'Risk analysis and information system security visibility',
                status: 'observed',
                evidence: `Discovered ${facts.internalEntities} internal asset(s) across ${facts.posture.connectorCount} connector(s); ${facts.internetExposedCount} internet-exposed entity/entities, 0 critical exposure paths, 0 down assets.`,
              };

      const controls = withoutDemoClaims([
        riskVisibility,
        {
          id: 'NIS2-Art21-2b',
          title: 'Incident handling and tamper-evident audit logging',
          ...auditEval,
        },
        {
          id: 'NIS2-Art21-2c',
          title: 'Business continuity and single-point-of-failure resilience',
          ...resilienceEval,
        },
        {
          id: 'NIS2-Art21-2h',
          title: 'Cryptography and encryption at rest',
          ...cryptoEval,
        },
        {
          id: 'NIS2-Art21-2i',
          title: 'Access control policies and least-privilege entitlement hygiene',
          ...accessEval,
        },
      ], facts.posture.demoMode);

      return {
        framework: 'nis2',
        name: 'NIS2 Directive (EU 2022/2555)',
        reference: 'Article 21 Cybersecurity Risk-Management Measures',
        summary: summarizeControls(controls),
        controls,
      };
    }

    case 'iso27001': {
      const assetInventoryControl: ComplianceControlAssessment =
        facts.internalEntities === 0
          ? {
              id: 'ISO27001-A.5.9',
              title: 'Inventory of information and other associated assets',
              status: 'not_configured',
              evidence: `0 internal assets recorded across ${facts.posture.connectorCount} configured connector(s).`,
              gap: 'Configure connectors to maintain an automated inventory of applications, servers, and networks.',
            }
          : facts.posture.demoMode || facts.downInternalEntities > 0
            ? {
                id: 'ISO27001-A.5.9',
                title: 'Inventory of information and other associated assets',
                status: 'attention_needed',
                evidence: `Catalogued ${facts.internalEntities} internal asset(s) (${facts.totalEntities} total including external nodes); demoMode=${facts.posture.demoMode}, downAssets=${facts.downInternalEntities}.`,
                gap: [
                  facts.posture.demoMode
                    ? 'Evidence was generated from demo mode rather than live production connectors.'
                    : null,
                  facts.downInternalEntities > 0
                    ? `Verify ${facts.downInternalEntities} internal asset(s) reporting down status.`
                    : null,
                ]
                  .filter((part): part is string => part !== null)
                  .join(' '),
              }
            : {
                id: 'ISO27001-A.5.9',
                title: 'Inventory of information and other associated assets',
                status: 'observed',
                evidence: `Catalogued ${facts.internalEntities} live internal asset(s) across ${facts.posture.connectorCount} connector(s) with 0 down assets.`,
              };

      const controls = withoutDemoClaims([
        assetInventoryControl,
        {
          id: 'ISO27001-A.5.15',
          title: 'Access control and least privilege',
          ...accessEval,
        },
        {
          id: 'ISO27001-A.8.14',
          title: 'Redundancy of information processing facilities',
          ...resilienceEval,
        },
        {
          id: 'ISO27001-A.8.15',
          title: 'Logging and tamper-evident audit trail integrity',
          ...auditEval,
        },
        {
          id: 'ISO27001-A.8.20',
          title: 'Networks security and perimeter exposure',
          ...perimeterEval,
        },
        {
          id: 'ISO27001-A.8.24',
          title: 'Use of cryptography',
          ...cryptoEval,
        },
      ], facts.posture.demoMode);

      return {
        framework: 'iso27001',
        name: 'ISO/IEC 27001:2022',
        reference: 'Annex A Information Security Controls',
        summary: summarizeControls(controls),
        controls,
      };
    }

    case 'soc2': {
      const auth = facts.posture.demoMode ? 'demo' : authPosture(facts.posture.authMode);
      const postureEvidence = selfPostureEvidence(
        'login and hardening',
        `authMode=${facts.posture.authMode}, enterpriseMode=${facts.posture.enterpriseMode}, encryptionAtRest=${facts.posture.encryptionAtRest}, demoMode=${facts.posture.demoMode}.`,
      );

      const logicalAccessPosture: ComplianceControlAssessment = auth === 'demo' || auth === 'unconfigured'
        ? {
            id: 'SOC2-CC6.1',
            title: 'Logical access security and hardened platform posture',
            status: 'not_configured',
            evidence: postureEvidence,
            gap: 'Enable authenticated access (auth proxy or strong password auth), disable demo mode, and enable enterprise mode with encryption at rest.',
          }
        : auth === 'local_only' || !facts.posture.enterpriseMode || !facts.posture.encryptionAtRest
          ? {
              id: 'SOC2-CC6.1',
              title: 'Logical access security and hardened platform posture',
              status: 'attention_needed',
              evidence: postureEvidence,
              gap: [
                auth === 'local_only'
                  ? 'Loopback mode is local-only and has no login. Configure an auth proxy or password.'
                  : null,
                !facts.posture.enterpriseMode ? 'Enable PV_ENTERPRISE_MODE=true for production hardening.' : null,
                !facts.posture.encryptionAtRest ? 'Configure PV_ENCRYPTION_KEY for credential encryption at rest.' : null,
              ]
                .filter((part): part is string => part !== null)
                .join(' '),
            }
          : {
              id: 'SOC2-CC6.1',
              title: 'Logical access security and hardened platform posture',
              status: 'observed',
              evidence: postureEvidence,
            };

      const controls = withoutDemoClaims([
        logicalAccessPosture,
        {
          id: 'SOC2-CC6.3',
          title: 'Role-based access and least-privilege entitlement review',
          ...accessEval,
        },
        {
          id: 'SOC2-CC6.6',
          title: 'Logical boundary protection against external threats',
          ...perimeterEval,
        },
        {
          id: 'SOC2-CC7.2',
          title: 'System monitoring and tamper-evident audit verification',
          ...auditEval,
        },
        {
          id: 'SOC2-A1.2',
          title: 'Availability and recovery resilience (Dependency SPOF analysis)',
          ...resilienceEval,
        },
      ], facts.posture.demoMode);

      return {
        framework: 'soc2',
        name: 'AICPA SOC 2',
        reference: 'Trust Services Criteria (Security & Availability)',
        summary: summarizeControls(controls),
        controls,
      };
    }

    default: {
      const _exhaustive: never = framework;
      return _exhaustive;
    }
  }
}

/**
 * Builds an auditor-ready compliance evidence pack from live topology, IAM access,
 * tamper-evident audit chain status, and platform security posture.
 * Never exports raw entity attributes or secret values.
 */
export function buildComplianceExport(input: ComplianceExportInput): ComplianceExportBundle {
  const framework: ComplianceFramework = input.framework ?? 'all';
  const exposedMap = detectInternetExposure(input.topology);
  const singlePointsOfFailure = detectSinglePointsOfFailure(input.topology);
  const { paths: criticalPaths, truncated: criticalPathsTruncated } = detectCriticalPathsWithMeta(
    input.topology,
    exposedMap,
    singlePointsOfFailure,
  );
  const accessAudit = buildAccessAuditSummary(input.access, input.topology);

  const entitySourceSet = new Set<string>();
  for (const entity of input.topology.entities) {
    for (const source of entity.sources) entitySourceSet.add(source);
  }

  const posture: CompliancePosture = input.posture
    ? {
        enterpriseMode: input.posture.enterpriseMode,
        authMode: input.posture.authMode,
        encryptionAtRest: input.posture.encryptionAtRest,
        auditHmacKeyed: input.posture.auditHmacKeyed,
        demoMode: input.posture.demoMode,
        connectorCount: input.posture.connectorCount,
        accessCoverageCount: input.posture.accessCoverageCount,
      }
    : {
        enterpriseMode: false,
        authMode: 'unknown',
        encryptionAtRest: false,
        auditHmacKeyed: input.auditIntegrity.keyed,
        demoMode: Boolean(input.license.demoMode),
        connectorCount: entitySourceSet.size,
        accessCoverageCount: input.access.sources.length,
      };

  const assetInventory: ComplianceAssetInventoryItem[] = input.topology.entities
    .map((entity): ComplianceAssetInventoryItem => {
      const exposureReason = exposedMap.get(entity.id);
      return {
        id: entity.id,
        name: entity.name,
        kind: entity.kind,
        kindLabel: KINDS[entity.kind].label,
        layer: layerOf(entity.kind),
        ...(entity.group !== undefined ? { group: entity.group } : {}),
        status: entity.status,
        internetExposed: exposureReason !== undefined,
        ...(exposureReason !== undefined ? { exposureReason } : {}),
        sources: [...entity.sources].sort(),
      };
    })
    .sort(
      (a, b) =>
        LAYERS.indexOf(a.layer) - LAYERS.indexOf(b.layer) ||
        a.kind.localeCompare(b.kind) ||
        a.name.localeCompare(b.name) ||
        a.id.localeCompare(b.id),
    );

  const internalEntities = input.topology.entities.filter((entity) => !OUTSIDE_KINDS.has(entity.kind));
  const downInternalEntities = internalEntities.filter((entity) => entity.status === 'down').length;
  const auditIntegrityValid = input.auditIntegrity.valid && input.auditIntegrity.denialsValid;
  const auditHmacKeyed = input.auditIntegrity.keyed && posture.auditHmacKeyed;

  const facts: FrameworkEvaluationFacts = {
    totalEntities: input.topology.entities.length,
    internalEntities: internalEntities.length,
    downInternalEntities,
    totalLinks: input.topology.links.length,
    internetExposedCount: exposedMap.size,
    spofCount: singlePointsOfFailure.length,
    ...(singlePointsOfFailure[0] !== undefined ? { topSpof: singlePointsOfFailure[0] } : {}),
    criticalPathCount: criticalPaths.length,
    criticalPathsTruncated,
    accessCoverageCount: posture.accessCoverageCount,
    identityCount: input.access.identities.length,
    grantCount: input.access.grants.length,
    wideScopeCount: accessAudit.wideScopes.length,
    guestOrExternalCount: accessAudit.guestAndExternalPrincipals.length,
    highAccessFindings: accessAudit.severitySummary.high,
    mediumAccessFindings: accessAudit.severitySummary.medium,
    totalAccessFindings: accessAudit.severitySummary.total,
    auditIntegrity: { ...input.auditIntegrity },
    auditIntegrityValid,
    auditHmacKeyed,
    posture,
  };

  const frameworks = selectFrameworks(framework).map((selected) =>
    evaluateFramework(selected, facts),
  );

  return {
    schemaVersion: 'pv-compliance-export/v1',
    generatedAt: input.generatedAt,
    framework,
    disclaimer: COMPLIANCE_EVIDENCE_DISCLAIMER,
    organization: input.license.org ?? 'Unlicensed',
    licenseId: input.license.licenseId ?? 'none',
    tier: input.license.tier,
    summary: {
      entities: input.topology.entities.length,
      links: input.topology.links.length,
      identities: input.access.identities.length,
      scopes: input.access.scopes.length,
      grants: input.access.grants.length,
      auditIntegrityValid,
      auditEntriesChecked: input.auditIntegrity.checked,
      auditHmacKeyed: input.auditIntegrity.keyed,
      internetExposedEntities: exposedMap.size,
      spofCount: singlePointsOfFailure.length,
      excessiveAccessFindings: accessAudit.severitySummary.total,
      highSeverityAccessFindings: accessAudit.severitySummary.high,
    },
    auditIntegrity: { ...input.auditIntegrity },
    posture,
    assetInventory,
    dependencies: {
      totalLinks: input.topology.links.length,
      singlePointsOfFailure,
      criticalPaths,
      criticalPathsTruncated,
    },
    accessAudit,
    frameworks,
  };
}
