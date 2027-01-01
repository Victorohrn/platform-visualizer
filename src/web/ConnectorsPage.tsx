import { useEffect, useState } from 'react';
import {
  Boxes, Cloud, CloudCog, CloudUpload, Container, FileStack, Globe, HardDrive, Hexagon, Layers, Network,
  Pencil, Plug, Plus, Radio, RefreshCw, Server, Terminal, Trash2, type LucideIcon,
} from 'lucide-react';
import type { ConnectorCategory, ConnectorInfo, ConnectorTypeInfo } from '../shared/model.ts';
import { api } from './api.ts';
import { ConnectorDialog } from './ConnectorDialog.tsx';
import { Suggestions } from './Suggestions.tsx';

const CATEGORIES: ConnectorCategory[] = ['Servers and containers', 'Networks', 'Clouds', 'Everything else'];

const CONNECTOR_ICONS: Record<string, LucideIcon> = {
  linux: Terminal, docker: Container, kubernetes: Boxes, proxmox: HardDrive, vsphere: Server,
  tailscale: Network, unifi: Radio, cloudflare: Globe, aws: Cloud, azure: CloudCog, gcp: Hexagon,
  inventory: FileStack, terraform: Layers, push: CloudUpload,
};

function ConnectorIcon({ type }: { type: string }) {
  const Icon = CONNECTOR_ICONS[type] ?? Plug;
  return <span className="connector-icon"><Icon size={19} strokeWidth={1.75} aria-hidden /></span>;
}

type Editing = { type: ConnectorTypeInfo; connector?: ConnectorInfo };

export function ConnectorsPage({ connectors, demoMode = false }: { connectors: ConnectorInfo[]; demoMode?: boolean }) {
  const [types, setTypes] = useState<ConnectorTypeInfo[]>([]);
  const [error, setError] = useState<string>();
  const [editing, setEditing] = useState<Editing>();
  useEffect(() => void api.types().then(setTypes, (e: Error) => setError(e.message)), []);

  return (
    <main className="page">
      <h1>Connectors</h1>
      {demoMode && (
        <p className="quiet" role="status">
          Read-only demo mode: adding, editing, syncing, or removing connectors is disabled.
        </p>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      {connectors.length > 0 && (
        <ul className="connections" aria-label="Connected">
          {connectors.map((connector) => {
            const type = types.find((t) => t.type === connector.type);
            return (
              <Connection
                key={connector.id}
                connector={connector}
                type={type}
                demoMode={demoMode}
                onEdit={() => !demoMode && type && setEditing({ type, connector })}
              />
            );
          })}
        </ul>
      )}
      {!demoMode && <Suggestions connectors={connectors} />}
      {CATEGORIES.map((category) => {
        const members = types.filter((t) => t.category === category);
        return members.length > 0 && (
          <section key={category} className="catalogue">
            <h2>{category}</h2>
            <ul>
              {members.map((type) => (
                <li key={type.type}>
                  <ConnectorIcon type={type.type} />
                  <div className="connection-main"><strong>{type.name}</strong><small>{type.summary}</small></div>
                  <button
                    type="button"
                    className="button"
                    disabled={demoMode}
                    title={demoMode ? 'Disabled in read-only demo mode' : undefined}
                    onClick={() => setEditing({ type })}
                    aria-label={`Add ${type.name}`}
                  >
                    <Plus size={14} aria-hidden />Add
                  </button>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
      {!demoMode && editing && <ConnectorDialog {...editing} onClose={() => setEditing(undefined)} />}
    </main>
  );
}

function Connection({
  connector,
  type,
  demoMode,
  onEdit,
}: {
  connector: ConnectorInfo;
  type: ConnectorTypeInfo | undefined;
  demoMode: boolean;
  onEdit(): void;
}) {
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string>();
  const attempt = (action: Promise<unknown>) => void action.then(() => setError(undefined), (e: Error) => setError(e.message));
  const { id, name, state, enabled } = connector;
  const isPush = connector.type === 'push';
  const status = state === 'ok' && connector.warnings.length > 0 ? 'warning' : state;
  return (
    <li className={enabled ? undefined : 'paused'}>
      <ConnectorIcon type={connector.type} />
      <div className="connection-main">
        <strong>{enabled && <span className="connector-dot" data-state={status} aria-hidden />}{name}</strong>
        <small>{type?.name ?? connector.type} · <State connector={connector} /></small>
        {enabled && connector.lastError && <p className="error">{connector.lastError}</p>}
        {enabled && !connector.lastError && connector.warnings.map((w) => <p key={w} className="warning">{w}</p>)}
        {isPush && <p className="quiet">Send to <code>PUT {location.origin}/api/push/{id}</code></p>}
        {error && <p className="error" role="alert">{error}</p>}
      </div>
      <div className="connection-actions">
        {confirming ? (
          <>
            <span>Remove it and what it found?</span>
            <button type="button" className="button danger" onClick={() => attempt(api.remove(id))}>Remove</button>
            <button type="button" className="button" autoFocus onClick={() => setConfirming(false)}>Keep</button>
          </>
        ) : (
          <>
            <label className="check" title={demoMode ? 'Disabled in read-only demo mode' : undefined}>
              <input
                className="toggle"
                type="checkbox"
                checked={enabled}
                disabled={demoMode}
                onChange={(e) => attempt(api.update(id, { enabled: e.target.checked }))}
              />
              On
            </label>
            {!isPush && (
              <button
                type="button"
                className="icon-button"
                disabled={demoMode || !enabled || state === 'running'}
                onClick={() => attempt(api.sync(id))}
                aria-label={`Sync ${name}`}
                title={demoMode ? 'Disabled in read-only demo mode' : 'Sync now'}
              >
                <RefreshCw size={16} aria-hidden className={state === 'running' ? 'spinning' : undefined} />
              </button>
            )}
            <button
              type="button"
              className="icon-button"
              disabled={demoMode}
              onClick={onEdit}
              aria-label={`Edit ${name}`}
              title={demoMode ? 'Disabled in read-only demo mode' : 'Edit'}
            >
              <Pencil size={16} aria-hidden />
            </button>
            <button
              type="button"
              className="icon-button"
              disabled={demoMode}
              onClick={() => setConfirming(true)}
              aria-label={`Remove ${name}`}
              title={demoMode ? 'Disabled in read-only demo mode' : 'Remove'}
            >
              <Trash2 size={16} aria-hidden />
            </button>
          </>
        )}
      </div>
    </li>
  );
}

function State({ connector: { enabled, state, entityCount, lastSuccessAt, type } }: { connector: ConnectorInfo }) {
  if (!enabled) return <>Off, and left out of the map</>;
  if (state === 'running') return <>Syncing</>;
  const last = lastSuccessAt && `${entityCount} found ${ago(lastSuccessAt)}`;
  if (state === 'error') return <span className="status down">Failed{last && `. Showing ${last}`}</span>;
  return <>{last ?? (type === 'push' ? 'Waiting for the first message' : 'Not synced yet')}</>;
}

function ago(time: string): string {
  const minutes = Math.round((Date.now() - Date.parse(time)) / 60_000);
  if (minutes < 1) return 'just now';
  const format = new Intl.RelativeTimeFormat('en', { numeric: 'always' });
  if (minutes < 60) return format.format(-minutes, 'minute');
  if (minutes < 48 * 60) return format.format(-Math.round(minutes / 60), 'hour');
  return format.format(-Math.round(minutes / 1440), 'day');
}
