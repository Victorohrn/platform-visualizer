import { useId, useState } from 'react';
import { CheckCircle2, FileDown, FileText, Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import type { LicenseStatus } from '../shared/license.ts';
import { api, type ComplianceFormat, type ComplianceFramework } from './api.ts';

interface Props {
  license?: LicenseStatus;
  canExport: boolean;
  demoMode?: boolean;
}

const FRAMEWORK_OPTIONS: readonly { value: ComplianceFramework; label: string }[] = [
  { value: 'all', label: 'All frameworks (NIS2 + ISO 27001 + SOC 2)' },
  { value: 'nis2', label: 'NIS2' },
  { value: 'iso27001', label: 'ISO 27001' },
  { value: 'soc2', label: 'SOC 2' },
];

function frameworkLabel(framework: ComplianceFramework): string {
  switch (framework) {
    case 'all':
      return 'NIS2 + ISO 27001 + SOC 2';
    case 'nis2':
      return 'NIS2';
    case 'iso27001':
      return 'ISO 27001';
    case 'soc2':
      return 'SOC 2';
    default: {
      const _exhaustive: never = framework;
      return _exhaustive;
    }
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ComplianceExportCard({ license, canExport, demoMode = false }: Props) {
  const [framework, setFramework] = useState<ComplianceFramework>('all');
  const [downloading, setDownloading] = useState<ComplianceFormat | null>(null);
  const [lastExport, setLastExport] = useState<{
    filename: string;
    sizeBytes: number;
    framework: ComplianceFramework;
    format: ComplianceFormat;
  }>();
  const [error, setError] = useState<string>();
  const frameworkId = useId();
  const headingId = useId();
  const noticeId = useId();

  const hasFeature = Boolean(license?.features.includes('compliance_export'));
  const canDownload = hasFeature && canExport;

  const statusBadge = (() => {
    if (hasFeature && canExport) return { label: 'Enabled', tone: 'up' };
    if (hasFeature && !canExport) return { label: 'Auditor role required', tone: 'at-risk' };
    if (demoMode) return { label: 'Demo mode', tone: 'needs' };
    if (license?.state === 'expired') return { label: 'Expired', tone: 'down' };
    if (license?.state === 'invalid') return { label: 'Invalid license', tone: 'down' };
    return { label: 'Community', tone: '' };
  })();

  const gateNotice = (() => {
    if (demoMode && !hasFeature) {
      return {
        tone: 'quiet' as const,
        message:
          'Compliance evidence export is a commercial Team+ feature and is disabled in the unlicensed public demo.',
      };
    }
    if (license && !license.eeModuleLoaded) {
      return {
        tone: 'quiet' as const,
        message:
          'This instance is running a pure MIT Community build without commercial ee/ modules. Core topology, IAM access auditing, and monitoring remain available under MIT.',
      };
    }
    if (license?.state === 'expired' || license?.state === 'invalid') {
      return {
        tone: 'warning' as const,
        message: `${license.reason ?? (license.state === 'expired' ? 'Your commercial license has expired.' : 'The configured license key is invalid.')} Compliance export is locked, while core topology, IAM auditing, and monitoring remain unaffected.`,
      };
    }
    if (!hasFeature) {
      return {
        tone: 'quiet' as const,
        message:
          'Compliance evidence export (compliance_export) requires an offline Team+ license configured via PV_LICENSE_KEY or PV_LICENSE_FILE.',
      };
    }
    if (!canExport) {
      return {
        tone: 'warning' as const,
        message: 'Requires auditor or admin role to generate and download compliance evidence packs.',
      };
    }
    return undefined;
  })();

  const handleDownload = async (format: ComplianceFormat) => {
    if (!canDownload || downloading) return;
    setDownloading(format);
    setError(undefined);
    setLastExport(undefined);
    try {
      const result = await api.ee.downloadComplianceExport(framework, format);
      setLastExport({
        filename: result.filename,
        sizeBytes: result.sizeBytes,
        framework,
        format,
      });
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setDownloading(null);
    }
  };

  const gateDescription = gateNotice ? noticeId : undefined;

  return (
    <section className="monitor-settings-card compliance-card" aria-labelledby={headingId}>
      <div className="monitor-settings-head">
        <h2 id={headingId}>
          <ShieldCheck size={16} aria-hidden /> Compliance evidence pack
        </h2>
        <div className="advisor-tags">
          {!hasFeature && <span className="tag low">Team+</span>}
          <span className={`tag${statusBadge.tone ? ` ${statusBadge.tone}` : ''}`}>
            {!hasFeature && <Lock size={11} aria-hidden />}
            {statusBadge.label}
          </span>
        </div>
      </div>

      <p className="quiet">
        Export a point-in-time evidence bundle covering discovered topology inventory, internet exposure, single points
        of failure, IAM access findings, and tamper-evident audit log integrity mapped to NIS2, ISO 27001, and SOC 2.
      </p>

      {gateNotice && (
        <p
          id={noticeId}
          className={`compliance-notice settings-gate${gateNotice.tone === 'warning' ? ' warning' : ''}`}
          role="status"
        >
          <Lock size={14} aria-hidden />
          <span>
            <strong>Downloads are unavailable.</strong> {gateNotice.message}
          </span>
        </p>
      )}

      <div className="compliance-controls">
        <div className="field compliance-framework-field">
          <label htmlFor={frameworkId}>Compliance framework</label>
          <select
            id={frameworkId}
            value={framework}
            disabled={!canDownload || Boolean(downloading)}
            aria-describedby={gateDescription}
            onChange={(e) => {
              setFramework(e.target.value as ComplianceFramework);
              setLastExport(undefined);
            }}
          >
            {FRAMEWORK_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="compliance-actions">
          <button
            type="button"
            className="button primary"
            disabled={!canDownload || Boolean(downloading)}
            aria-describedby={gateDescription}
            onClick={() => void handleDownload('json')}
          >
            {downloading === 'json' ? (
              <RefreshCw size={15} aria-hidden className="spinning" />
            ) : (
              <FileDown size={15} aria-hidden />
            )}
            {downloading === 'json' ? 'Generating JSON…' : 'Download JSON'}
          </button>

          <button
            type="button"
            className="button"
            disabled={!canDownload || Boolean(downloading)}
            aria-describedby={gateDescription}
            onClick={() => void handleDownload('html')}
          >
            {downloading === 'html' ? (
              <RefreshCw size={15} aria-hidden className="spinning" />
            ) : (
              <FileText size={15} aria-hidden />
            )}
            {downloading === 'html' ? 'Generating HTML…' : 'Download HTML report'}
          </button>
        </div>
      </div>

      <p className="quiet compliance-hint">
        JSON packs are machine-verifiable for GRC pipelines; HTML reports are standalone and formatted for browser
        print-to-PDF handoff to external auditors.
      </p>

      {lastExport && (
        <p className="compliance-success" role="status">
          <CheckCircle2 size={15} aria-hidden />
          <span>
            Downloaded <code>{lastExport.filename}</code> ({formatBytes(lastExport.sizeBytes)} ·{' '}
            {frameworkLabel(lastExport.framework)} {lastExport.format.toUpperCase()}).
          </span>
        </p>
      )}

      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
