import { useEffect, useId, useRef, useState, type SubmitEvent } from 'react';
import type { ConnectorField, ConnectorInfo, ConnectorTypeInfo } from '../shared/model.ts';
import { api } from './api.ts';

type Values = Record<string, string | boolean>;

const INTERVALS = [5, 15, 60, 360, 1440];
const intervalLabel = (minutes: number) => (minutes < 60 ? `Every ${minutes} minutes` : minutes === 60 ? 'Every hour' : minutes === 1440 ? 'Once a day' : minutes % 60 === 0 ? `Every ${minutes / 60} hours` : `Every ${minutes} minutes`);

const randomToken = () => Array.from(crypto.getRandomValues(new Uint8Array(24)), (b) => b.toString(16).padStart(2, '0')).join('');

export function ConnectorDialog({ type, connector, onClose }: { type: ConnectorTypeInfo; connector?: ConnectorInfo; onClose(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState(connector?.name ?? type.name);
  const [interval, setInterval] = useState(connector?.intervalMinutes ?? 15);
  const [values, setValues] = useState<Values>(() => connector?.config ?? Object.fromEntries(type.fields.flatMap((f) => (f.default === undefined ? [] : [[f.key, f.default]]))));
  const [error, setError] = useState<string>();
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    setSaving(true);
    try {
      const draft = { name, intervalMinutes: interval, config: values };
      await (connector ? api.update(connector.id, draft) : api.create({ type: type.type, ...draft }));
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setSaving(false);
    }
  };

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="connector-title">
      <form onSubmit={submit}>
        <h1 id="connector-title">{connector ? `Edit ${connector.name}` : `Connect ${type.name}`}</h1>
        <p className="access"><strong>Access it needs</strong>{type.access}</p>
        <div className="field">
          <label htmlFor="connector-name">Name</label>
          <input id="connector-name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} />
        </div>
        {type.fields.map((field) => (
          <Field key={field.key} field={field} value={values[field.key]} saved={connector?.secretsSet.includes(field.key) ?? false}
            onChange={(value) => setValues((old) => {
              const next = { ...old };
              if (value === undefined) delete next[field.key];
              else next[field.key] = value;
              return next;
            })} />
        ))}
        {type.type !== 'push' && (
          <div className="field">
            <label htmlFor="connector-interval">Sync</label>
            <select id="connector-interval" value={interval} onChange={(e) => setInterval(Number(e.target.value))}>
              {[...new Set([...INTERVALS, interval])].sort((a, b) => a - b).map((m) => <option key={m} value={m}>{intervalLabel(m)}</option>)}
            </select>
          </div>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose}>Cancel</button>
          <button type="submit" className="button primary" disabled={saving}>{connector ? 'Save' : 'Connect'}</button>
        </div>
      </form>
    </dialog>
  );
}

function Field({ field, value, saved, onChange }: { field: ConnectorField; value: string | boolean | undefined; saved: boolean; onChange(value: string | boolean | undefined): void }) {
  const id = useId();
  const help = field.help && <small id={`${id}-help`}>{field.help}</small>;
  const common = { id, 'aria-describedby': field.help ? `${id}-help` : undefined };
  if (field.type === 'boolean') {
    return <div className="field"><label className="check"><input {...common} type="checkbox" checked={value === true} onChange={(e) => onChange(e.target.checked)} />{field.label}</label>{help}</div>;
  }
  const content = typeof value === 'string' ? value : '';
  // A saved secret stays as it is until something is typed. An empty string removes it.
  const kept = saved && value === undefined;
  const required = field.required && !kept;
  const multiline = field.type === 'textarea' || (field.type === 'secret' && /JSON|contents|PEM/.test(field.label));
  return (
    <div className="field">
      <label htmlFor={id}>{field.label}{!field.required && field.type !== 'select' && <span className="optional"> optional</span>}</label>
      {field.type === 'select' ? (
        <select {...common} value={content} onChange={(e) => onChange(e.target.value)}>{field.options?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
      ) : multiline ? (
        <textarea {...common} rows={field.key === 'content' ? 14 : 4} spellCheck={false} required={required} value={content} placeholder={kept ? 'Saved' : field.placeholder} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <div className="with-action">
          <input {...common} type={field.type === 'secret' && !field.generate ? 'password' : 'text'} autoComplete="off" spellCheck={false} required={required} value={content} placeholder={kept ? 'Saved' : field.placeholder} onChange={(e) => onChange(e.target.value || !saved ? e.target.value : undefined)} />
          {field.generate && <button type="button" className="button" onClick={() => onChange(randomToken())}>Generate</button>}
        </div>
      )}
      {kept && !field.required && <button type="button" className="text-button" onClick={() => onChange('')}>Remove the saved value</button>}
      {saved && value === '' && <small>The saved value is removed when you save. <button type="button" className="text-button" onClick={() => onChange(undefined)}>Keep it</button></small>}
      {field.generate && content && <small>Copy it now. It is not shown again.</small>}
      {help}
      {field.type === 'secret' && !field.generate && <small>Write env:NAME to read it from an environment variable instead of storing it.</small>}
    </div>
  );
}
