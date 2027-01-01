// Copyright (c) Platform Visualizer contributors.
// Licensed under the Platform Visualizer Commercial License (see ee/LICENSE).

import type { Severity } from '../src/shared/access.ts';
import { KINDS, LAYER_NAMES, RELATIONS, type Status } from '../src/shared/model.ts';
import type { CriticalTargetReason, ExposureReason } from './analysis.ts';
import {
  authPosture,
  type ComplianceControlStatus,
  type ComplianceExportBundle,
  type ComplianceFramework,
} from './compliance.ts';

export const COMPLIANCE_HTML_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"'`]/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

function frameworkDisplayLabel(framework: ComplianceFramework): string {
  switch (framework) {
    case 'all':
      return 'All frameworks (NIS2, ISO/IEC 27001, SOC 2)';
    case 'nis2':
      return 'NIS2 Directive (EU 2022/2555)';
    case 'iso27001':
      return 'ISO/IEC 27001:2022';
    case 'soc2':
      return 'AICPA SOC 2';
    default: {
      const _exhaustive: never = framework;
      return _exhaustive;
    }
  }
}

function controlStatusMeta(status: ComplianceControlStatus): { label: string; badgeClass: string } {
  switch (status) {
    case 'observed':
      return { label: 'OBSERVED', badgeClass: 'badge-ok' };
    case 'attention_needed':
      return { label: 'ATTENTION NEEDED', badgeClass: 'badge-warn' };
    case 'not_configured':
      return { label: 'NOT CONFIGURED', badgeClass: 'badge-muted' };
    default: {
      const _exhaustive: never = status;
      return _exhaustive;
    }
  }
}

function authModeMeta(authMode: string): { label: string; badgeClass: string } {
  const posture = authPosture(authMode);
  switch (posture) {
    case 'configured':
      return { label: 'CONFIGURED', badgeClass: 'badge-ok' };
    case 'local_only':
      return { label: 'LOCAL ONLY', badgeClass: 'badge-warn' };
    case 'demo':
      return { label: 'DEMO', badgeClass: 'badge-warn' };
    case 'unconfigured':
      return { label: 'UNCONFIGURED', badgeClass: 'badge-warn' };
    default: {
      const _exhaustive: never = posture;
      return _exhaustive;
    }
  }
}

function severityMeta(severity: Severity): { label: string; badgeClass: string } {
  switch (severity) {
    case 'high':
      return { label: 'HIGH', badgeClass: 'badge-danger' };
    case 'medium':
      return { label: 'MEDIUM', badgeClass: 'badge-warn' };
    case 'low':
      return { label: 'LOW', badgeClass: 'badge-muted' };
    default: {
      const _exhaustive: never = severity;
      return _exhaustive;
    }
  }
}

function entityStatusMeta(status: Status): { label: string; badgeClass: string } {
  switch (status) {
    case 'up':
      return { label: 'UP', badgeClass: 'badge-ok' };
    case 'down':
      return { label: 'DOWN', badgeClass: 'badge-danger' };
    case 'unknown':
      return { label: 'UNKNOWN', badgeClass: 'badge-muted' };
    default: {
      const _exhaustive: never = status;
      return _exhaustive;
    }
  }
}

function exposureReasonLabel(reason: ExposureReason): string {
  switch (reason) {
    case 'both':
      return 'Perimeter + external link';
    case 'perimeter_kind':
      return 'Perimeter kind';
    case 'external_link':
      return 'External link';
    default: {
      const _exhaustive: never = reason;
      return _exhaustive;
    }
  }
}

function criticalReasonLabel(reason: CriticalTargetReason): string {
  switch (reason) {
    case 'spof':
      return 'SPOF';
    case 'database':
      return 'Database';
    case 'storage':
      return 'Storage';
    default: {
      const _exhaustive: never = reason;
      return _exhaustive;
    }
  }
}

function renderBadge(label: string, badgeClass: string): string {
  return `<span class="badge ${badgeClass}">${escapeHtml(label)}</span>`;
}

function renderYesNoBadge(ok: boolean, yesLabel = 'YES', noLabel = 'NO'): string {
  return renderBadge(ok ? yesLabel : noLabel, ok ? 'badge-ok' : 'badge-warn');
}

const REPORT_STYLES = `
:root {
  color-scheme: light;
  --bg: #ffffff;
  --surface: #f8fafc;
  --border: #cbd5e1;
  --border-strong: #64748b;
  --text: #0f172a;
  --muted: #475569;
  --ok-bg: #ecfdf5;
  --ok-fg: #065f46;
  --ok-bd: #059669;
  --warn-bg: #fffbeb;
  --warn-fg: #92400e;
  --warn-bd: #d97706;
  --danger-bg: #fef2f2;
  --danger-fg: #991b1b;
  --danger-bd: #dc2626;
  --muted-bg: #f1f5f9;
  --muted-fg: #334155;
  --muted-bd: #64748b;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 28px 32px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 13px;
  line-height: 1.5;
}
.report {
  max-width: 1120px;
  margin: 0 auto;
}
header.report-header {
  border-bottom: 2px solid var(--text);
  padding-bottom: 16px;
  margin-bottom: 20px;
}
h1 {
  margin: 0 0 6px;
  font-size: 24px;
  line-height: 1.2;
  letter-spacing: -0.01em;
}
h2 {
  margin: 26px 0 10px;
  padding-bottom: 6px;
  border-bottom: 1px solid var(--border);
  font-size: 16px;
  break-after: avoid;
  page-break-after: avoid;
}
h3 {
  margin: 18px 0 8px;
  font-size: 14px;
  break-after: avoid;
  page-break-after: avoid;
}
.meta-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 8px 16px;
  margin-top: 12px;
  font-size: 12px;
  color: var(--muted);
}
.meta-item strong {
  color: var(--text);
  font-weight: 600;
}
.disclaimer {
  margin: 16px 0 20px;
  padding: 12px 14px;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-left: 4px solid var(--text);
  font-size: 12px;
  color: var(--text);
  break-inside: avoid;
  page-break-inside: avoid;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
  gap: 10px;
  margin: 14px 0 20px;
}
.kpi-card {
  padding: 12px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 4px;
  break-inside: avoid;
  page-break-inside: avoid;
}
.kpi-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.kpi-value {
  margin-top: 4px;
  font-size: 20px;
  font-weight: 700;
  color: var(--text);
}
.kpi-sub {
  margin-top: 2px;
  font-size: 11px;
  color: var(--muted);
}
.framework-card {
  margin-bottom: 18px;
  break-inside: avoid-page;
}
.framework-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
  color: var(--muted);
  font-size: 12px;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 8px 0 16px;
  font-size: 12px;
}
thead {
  display: table-header-group;
}
tr {
  break-inside: avoid;
  page-break-inside: avoid;
}
th, td {
  padding: 7px 9px;
  border: 1px solid var(--border);
  text-align: left;
  vertical-align: top;
  overflow-wrap: anywhere;
}
th {
  background: var(--surface);
  font-weight: 600;
  color: var(--text);
}
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  font-size: 11px;
}
.muted {
  color: var(--muted);
}
.empty-note {
  padding: 10px 12px;
  background: var(--surface);
  border: 1px dashed var(--border-strong);
  color: var(--muted);
  font-size: 12px;
  margin: 8px 0 14px;
}
.badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.03em;
  border: 1px solid currentColor;
  white-space: nowrap;
}
.badge-ok {
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-color: var(--ok-bd);
}
.badge-warn {
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: var(--warn-bd);
}
.badge-danger {
  background: var(--danger-bg);
  color: var(--danger-fg);
  border-color: var(--danger-bd);
}
.badge-muted {
  background: var(--muted-bg);
  color: var(--muted-fg);
  border-color: var(--muted-bd);
}
ul.compact-list {
  margin: 0;
  padding-left: 16px;
}
ul.compact-list li {
  margin-bottom: 4px;
}
footer.report-footer {
  margin-top: 28px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  font-size: 11px;
  color: var(--muted);
}
@media print {
  @page {
    margin: 14mm;
  }
  body {
    padding: 0;
    background: #ffffff;
    color: #000000;
    font-size: 11px;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }
  .report {
    max-width: none;
  }
  .kpi-card, .disclaimer, tr {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  h2, h3 {
    break-after: avoid;
    page-break-after: avoid;
  }
  thead {
    display: table-header-group;
  }
  section.page-section {
    break-before: auto;
  }
  .badge {
    border-width: 1px;
  }
}
`;

function renderFrameworkSections(bundle: ComplianceExportBundle): string {
  return bundle.frameworks
    .map((fw) => {
      const rows = fw.controls
        .map((control) => {
          const meta = controlStatusMeta(control.status);
          return `<tr>
  <td class="mono">${escapeHtml(control.id)}</td>
  <td><strong>${escapeHtml(control.title)}</strong></td>
  <td>${renderBadge(meta.label, meta.badgeClass)}</td>
  <td>${escapeHtml(control.evidence)}</td>
  <td>${control.gap ? escapeHtml(control.gap) : '<span class="muted">None observed</span>'}</td>
</tr>`;
        })
        .join('\n');

      return `<div class="framework-card">
  <h3>${escapeHtml(fw.name)}</h3>
  <div class="framework-meta">
    <span>${escapeHtml(fw.reference)}</span>
    <span>
      ${renderBadge(`Observed: ${fw.summary.observed}`, 'badge-ok')}
      ${renderBadge(`Attention needed: ${fw.summary.attentionNeeded}`, 'badge-warn')}
      ${renderBadge(`Not configured: ${fw.summary.notConfigured}`, 'badge-muted')}
    </span>
  </div>
  <table>
    <thead>
      <tr>
        <th style="width: 14%">Control ID</th>
        <th style="width: 22%">Control</th>
        <th style="width: 14%">Status</th>
        <th style="width: 28%">Observed Evidence</th>
        <th style="width: 22%">Gap / Follow-up</th>
      </tr>
    </thead>
    <tbody>
      ${rows}
    </tbody>
  </table>
</div>`;
    })
    .join('\n');
}

function renderSpofSection(bundle: ComplianceExportBundle): string {
  const { singlePointsOfFailure, criticalPaths, criticalPathsTruncated } = bundle.dependencies;

  const spofTable =
    singlePointsOfFailure.length === 0
      ? '<div class="empty-note">No single points of failure causing forced outages were detected in the current dependency graph.</div>'
      : `<table>
  <thead>
    <tr>
      <th>Entity</th>
      <th>Kind</th>
      <th>Group</th>
      <th>Down</th>
      <th>At Risk</th>
      <th>Blast Radius</th>
      <th>Affected Entities</th>
    </tr>
  </thead>
  <tbody>
    ${singlePointsOfFailure
      .map((spof) => {
        const shown = spof.affectedEntities.slice(0, 8);
        const affectedPreview = shown
          .map((item) => `${escapeHtml(item.name)} (${escapeHtml(item.impact)})`)
          .join(', ');
        const remainder =
          spof.blastRadius > shown.length
            ? ` <span class="muted">+${spof.blastRadius - shown.length} more</span>`
            : '';
        return `<tr>
  <td><strong>${escapeHtml(spof.name)}</strong><div class="mono muted">${escapeHtml(spof.id)}</div></td>
  <td>${escapeHtml(KINDS[spof.kind].label)}</td>
  <td>${spof.group ? escapeHtml(spof.group) : '<span class="muted">-</span>'}</td>
  <td>${spof.downCount}</td>
  <td>${spof.atRiskCount}</td>
  <td>${spof.blastRadius}</td>
  <td>${affectedPreview}${remainder}</td>
</tr>`;
      })
      .join('\n')}
  </tbody>
</table>`;

  const pathTable =
    criticalPaths.length === 0
      ? '<div class="empty-note">No critical dependency paths from internet-exposed entrypoints to SPOFs, databases, or storage were detected.</div>'
      : `<table>
  <thead>
    <tr>
      <th>Exposed Entrypoint</th>
      <th>Exposure</th>
      <th>Critical Target</th>
      <th>Target Risk</th>
      <th>Hops</th>
      <th>Dependency Chain</th>
    </tr>
  </thead>
  <tbody>
    ${criticalPaths
      .map((cp) => {
        const chainParts: string[] = [];
        for (let i = 0; i < cp.path.length; i++) {
          const node = cp.path[i]!;
          chainParts.push(`<strong>${escapeHtml(node.name)}</strong>`);
          const rel = cp.relations[i];
          if (rel) {
            chainParts.push(`<span class="muted">--${escapeHtml(RELATIONS[rel])}--&gt;</span>`);
          }
        }
        const reasonBadges = cp.targetReasons
          .map((reason) => renderBadge(criticalReasonLabel(reason), reason === 'spof' ? 'badge-danger' : 'badge-warn'))
          .join(' ');
        return `<tr>
  <td><strong>${escapeHtml(cp.entrypointName)}</strong><div class="mono muted">${escapeHtml(KINDS[cp.entrypointKind].label)}</div></td>
  <td>${escapeHtml(exposureReasonLabel(cp.exposureReason))}</td>
  <td><strong>${escapeHtml(cp.targetName)}</strong><div class="mono muted">${escapeHtml(KINDS[cp.targetKind].label)}</div></td>
  <td>${reasonBadges}</td>
  <td>${cp.hops}</td>
  <td>${chainParts.join(' ')}</td>
</tr>`;
      })
      .join('\n')}
  </tbody>
</table>`;

  return `<h3>Single Points of Failure (${singlePointsOfFailure.length})</h3>
${spofTable}
<h3>Critical Dependency Paths (${criticalPaths.length})</h3>
${criticalPathsTruncated ? `<p>${renderBadge('SEARCH INCOMPLETE', 'badge-warn')} The critical-path search hit its depth, link, or path cap, so more critical paths can exist than this report lists.</p>\n` : ''}${pathTable}`;
}

function renderAccessAuditSection(bundle: ComplianceExportBundle): string {
  const { accessAudit } = bundle;

  const wideScopesHtml =
    accessAudit.wideScopes.length === 0
      ? '<div class="empty-note">No wide scopes recorded.</div>'
      : `<table>
  <thead>
    <tr>
      <th>Scope Name</th>
      <th>Kind</th>
      <th>ID</th>
      <th>Direct Members</th>
    </tr>
  </thead>
  <tbody>
    ${accessAudit.wideScopes
      .map(
        (scope) => `<tr>
  <td><strong>${escapeHtml(scope.name)}</strong></td>
  <td>${escapeHtml(scope.kind)}</td>
  <td class="mono">${escapeHtml(scope.id)}</td>
  <td>${scope.containsCount}</td>
</tr>`,
      )
      .join('\n')}
  </tbody>
</table>`;

  const externalPrincipalsHtml =
    accessAudit.guestAndExternalPrincipals.length === 0
      ? '<div class="empty-note">No guest, outside, or anonymous principals recorded.</div>'
      : `<table>
  <thead>
    <tr>
      <th>Principal</th>
      <th>Kind</th>
      <th>Guest</th>
      <th>Grants</th>
      <th>Findings</th>
      <th>Worst Severity</th>
      <th>Sources</th>
    </tr>
  </thead>
  <tbody>
    ${accessAudit.guestAndExternalPrincipals
      .map((principal) => {
        const severityCell = principal.worstSeverity
          ? (() => {
              const meta = severityMeta(principal.worstSeverity);
              return renderBadge(meta.label, meta.badgeClass);
            })()
          : renderBadge('NONE', 'badge-ok');
        return `<tr>
  <td><strong>${escapeHtml(principal.name)}</strong><div class="mono muted">${escapeHtml(principal.id)}</div></td>
  <td>${escapeHtml(principal.kindLabel)}</td>
  <td>${principal.guest ? 'Yes' : 'No'}</td>
  <td>${principal.grantCount}</td>
  <td>${principal.findingCount}</td>
  <td>${severityCell}</td>
  <td>${escapeHtml(principal.sources.join(', ') || '-')}</td>
</tr>`;
      })
      .join('\n')}
  </tbody>
</table>`;

  const excessiveGrantsHtml =
    accessAudit.excessiveGrants.length === 0
      ? '<div class="empty-note">No excessive IAM grants or findings detected.</div>'
      : `<table>
  <thead>
    <tr>
      <th>Severity</th>
      <th>Identity</th>
      <th>Role &amp; Level</th>
      <th>Targets</th>
      <th>Via / Limits</th>
      <th>Findings &amp; Remediation Advice</th>
    </tr>
  </thead>
  <tbody>
    ${accessAudit.excessiveGrants
      .map((grant) => {
        const meta = severityMeta(grant.worstSeverity);
        const findingsList = grant.findings
          .map((finding) => {
            const fMeta = severityMeta(finding.severity);
            return `<li>${renderBadge(fMeta.label, fMeta.badgeClass)} <strong>${escapeHtml(finding.title)}</strong><div class="muted">${escapeHtml(finding.advice)}</div></li>`;
          })
          .join('');
        const viaAndLimits: string[] = [];
        if (grant.via.length > 0) {
          viaAndLimits.push(`Via: ${escapeHtml(grant.via.join(' -> '))}`);
        } else {
          viaAndLimits.push('Direct');
        }
        if (grant.limits) {
          viaAndLimits.push(`Limits: ${escapeHtml(grant.limits)}`);
        }
        return `<tr>
  <td>${renderBadge(meta.label, meta.badgeClass)}</td>
  <td>
    <strong>${escapeHtml(grant.identityName)}</strong>
    <div class="muted">${escapeHtml(grant.identityKindLabel)}${grant.guest ? ' (Guest)' : ''}</div>
    <div class="mono muted">${escapeHtml(grant.source)}</div>
  </td>
  <td>
    <strong>${escapeHtml(grant.role)}</strong>
    <div class="muted">Level: ${escapeHtml(grant.level)}${grant.secrets ? ' &middot; Reads secrets' : ''}</div>
  </td>
  <td>${escapeHtml(grant.targets.join(', ') || '-')}</td>
  <td>${viaAndLimits.join('<br>')}</td>
  <td><ul class="compact-list">${findingsList}</ul></td>
</tr>`;
      })
      .join('\n')}
  </tbody>
</table>`;

  return `<div class="kpi-grid">
  <div class="kpi-card">
    <div class="kpi-label">High Severity Findings</div>
    <div class="kpi-value">${accessAudit.severitySummary.high}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Medium Severity Findings</div>
    <div class="kpi-value">${accessAudit.severitySummary.medium}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Low Severity Findings</div>
    <div class="kpi-value">${accessAudit.severitySummary.low}</div>
  </div>
  <div class="kpi-card">
    <div class="kpi-label">Total Findings</div>
    <div class="kpi-value">${accessAudit.severitySummary.total}</div>
  </div>
</div>
<h3>Excessive IAM Grants (${accessAudit.excessiveGrants.length})</h3>
${excessiveGrantsHtml}
<h3>Wide Scopes (${accessAudit.wideScopes.length})</h3>
${wideScopesHtml}
<h3>Guest &amp; External Principals (${accessAudit.guestAndExternalPrincipals.length})</h3>
${externalPrincipalsHtml}`;
}

function renderAssetInventorySection(bundle: ComplianceExportBundle): string {
  if (bundle.assetInventory.length === 0) {
    return '<div class="empty-note">No infrastructure assets discovered.</div>';
  }

  const rows = bundle.assetInventory
    .map((asset) => {
      const statusMeta = entityStatusMeta(asset.status);
      const exposureCell = asset.internetExposed
        ? renderBadge(
            asset.exposureReason ? exposureReasonLabel(asset.exposureReason) : 'EXPOSED',
            'badge-warn',
          )
        : '<span class="muted">Internal</span>';
      return `<tr>
  <td><strong>${escapeHtml(asset.name)}</strong><div class="mono muted">${escapeHtml(asset.id)}</div></td>
  <td>${escapeHtml(asset.kindLabel)}</td>
  <td>${escapeHtml(LAYER_NAMES[asset.layer])}</td>
  <td>${asset.group ? escapeHtml(asset.group) : '<span class="muted">-</span>'}</td>
  <td>${renderBadge(statusMeta.label, statusMeta.badgeClass)}</td>
  <td>${exposureCell}</td>
  <td>${escapeHtml(asset.sources.join(', ') || '-')}</td>
</tr>`;
    })
    .join('\n');

  return `<table>
  <thead>
    <tr>
      <th>Asset</th>
      <th>Kind</th>
      <th>Layer</th>
      <th>Group</th>
      <th>Status</th>
      <th>Internet Exposure</th>
      <th>Sources</th>
    </tr>
  </thead>
  <tbody>
    ${rows}
  </tbody>
</table>`;
}

/**
 * Renders a self-contained, strictly escaped, print-friendly HTML compliance report
 * with zero external assets, scripts, or inline event handlers.
 */
export function renderComplianceReportHtml(bundle: ComplianceExportBundle): string {
  const { summary, auditIntegrity, posture } = bundle;
  const authMeta = authModeMeta(posture.authMode);
  const auditOverallOk = auditIntegrity.valid && auditIntegrity.denialsValid;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${escapeHtml(COMPLIANCE_HTML_CSP)}">
  <title>Compliance Evidence Pack — ${escapeHtml(bundle.organization)}</title>
  <style>${REPORT_STYLES}</style>
</head>
<body>
  <main class="report">
    <header class="report-header">
      <h1>Platform Visualizer — Compliance Evidence Pack</h1>
      <div class="meta-grid">
        <div class="meta-item"><strong>Organization:</strong> ${escapeHtml(bundle.organization)}</div>
        <div class="meta-item"><strong>Generated (UTC):</strong> <span class="mono">${escapeHtml(bundle.generatedAt)}</span></div>
        <div class="meta-item"><strong>Framework Scope:</strong> ${escapeHtml(frameworkDisplayLabel(bundle.framework))}</div>
        <div class="meta-item"><strong>License ID:</strong> <span class="mono">${escapeHtml(bundle.licenseId)}</span> (${escapeHtml(bundle.tier)})</div>
        <div class="meta-item"><strong>Schema Version:</strong> <span class="mono">${escapeHtml(bundle.schemaVersion)}</span></div>
      </div>
    </header>

    <div class="disclaimer">
      <strong>Evidence Scope &amp; Disclaimer:</strong> ${escapeHtml(bundle.disclaimer)}
    </div>

    <section class="page-section">
      <h2>Executive Summary</h2>
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Assets Mapped</div>
          <div class="kpi-value">${summary.entities}</div>
          <div class="kpi-sub">${summary.links} dependency links</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Internet Exposed</div>
          <div class="kpi-value">${summary.internetExposedEntities}</div>
          <div class="kpi-sub">${bundle.dependencies.criticalPaths.length} critical paths${bundle.dependencies.criticalPathsTruncated ? ' (search incomplete)' : ''}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Single Points of Failure</div>
          <div class="kpi-value">${summary.spofCount}</div>
          <div class="kpi-sub">Causing forced outages</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">IAM Grants Audited</div>
          <div class="kpi-value">${summary.grants}</div>
          <div class="kpi-sub">${summary.identities} identities / ${summary.scopes} scopes</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Access Findings</div>
          <div class="kpi-value">${summary.excessiveAccessFindings}</div>
          <div class="kpi-sub">${summary.highSeverityAccessFindings} high severity</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Audit Chain Integrity</div>
          <div class="kpi-value">${renderBadge(auditOverallOk ? 'VALID' : 'FAILED', auditOverallOk ? 'badge-ok' : 'badge-danger')}</div>
          <div class="kpi-sub">${summary.auditEntriesChecked} entries checked</div>
        </div>
      </div>
    </section>

    <section class="page-section">
      <h2>Audit Chain Proof &amp; Security Posture</h2>
      <table>
        <thead>
          <tr>
            <th>Control Area</th>
            <th>Observed Value</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>Audit Log Hash Chain</td>
            <td>${auditIntegrity.checked} entries verified</td>
            <td>${renderBadge(auditIntegrity.valid ? 'VALID' : 'FAILED', auditIntegrity.valid ? 'badge-ok' : 'badge-danger')}</td>
          </tr>
          <tr>
            <td>Authorization Denials Hash Chain</td>
            <td>${auditIntegrity.denialsChecked} entries verified</td>
            <td>${renderBadge(auditIntegrity.denialsValid ? 'VALID' : 'FAILED', auditIntegrity.denialsValid ? 'badge-ok' : 'badge-danger')}</td>
          </tr>
          <tr>
            <td>Audit Chain HMAC Keying</td>
            <td>${auditIntegrity.keyed ? 'Keyed HMAC-SHA256' : 'Unkeyed SHA-256'}</td>
            <td>${renderYesNoBadge(auditIntegrity.keyed, 'KEYED', 'UNKEYED')}</td>
          </tr>
          <tr>
            <td>Credential Encryption at Rest</td>
            <td>${posture.encryptionAtRest ? 'AES-256-GCM active' : 'Not configured'}</td>
            <td>${renderYesNoBadge(posture.encryptionAtRest, 'ENABLED', 'DISABLED')}</td>
          </tr>
          <tr>
            <td>Enterprise Mode</td>
            <td>${posture.enterpriseMode ? 'Hardened enterprise profile active' : 'Standard profile'}</td>
            <td>${renderYesNoBadge(posture.enterpriseMode, 'ENABLED', 'STANDARD')}</td>
          </tr>
          <tr>
            <td>Authentication Mode</td>
            <td class="mono">${escapeHtml(posture.authMode)}</td>
            <td>${renderBadge(authMeta.label, authMeta.badgeClass)}</td>
          </tr>
          <tr>
            <td>Demo Mode</td>
            <td>${posture.demoMode ? 'Synthetic demo dataset' : 'Live connector data'}</td>
            <td>${renderBadge(posture.demoMode ? 'DEMO' : 'PRODUCTION', posture.demoMode ? 'badge-warn' : 'badge-ok')}</td>
          </tr>
          <tr>
            <td>Discovery &amp; Access Coverage</td>
            <td>${posture.connectorCount} configured connector(s); ${posture.accessCoverageCount} IAM access source(s)</td>
            <td>${renderBadge(posture.connectorCount > 0 ? 'ACTIVE' : 'NONE', posture.connectorCount > 0 ? 'badge-ok' : 'badge-muted')}</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="page-section">
      <h2>Framework Readiness Assessment</h2>
      ${renderFrameworkSections(bundle)}
    </section>

    <section class="page-section">
      <h2>Dependencies, SPOFs &amp; Critical Exposure Paths</h2>
      ${renderSpofSection(bundle)}
    </section>

    <section class="page-section">
      <h2>Access &amp; IAM Audit</h2>
      ${renderAccessAuditSection(bundle)}
    </section>

    <section class="page-section">
      <h2>Asset Inventory (${bundle.assetInventory.length})</h2>
      <p class="muted">Non-secret inventory only. Environment variable values, raw attributes, and credentials are intentionally excluded.</p>
      ${renderAssetInventorySection(bundle)}
    </section>

    <footer class="report-footer">
      Generated by Platform Visualizer (${escapeHtml(bundle.schemaVersion)}) at ${escapeHtml(bundle.generatedAt)} for ${escapeHtml(bundle.organization)}. Point-in-time technical evidence only.
    </footer>
  </main>
</body>
</html>
`;
}
