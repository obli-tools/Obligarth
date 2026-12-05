import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowDown, ArrowUp, ChevronDown, Plus, Trash2 } from 'lucide-react';
import type { AppConfigIssue, JsonValue } from '@obligarth/shared';
import { bytesOf, dateOf, numberOf, typedValueKind } from '@obligarth/shared';
import { useClickOutside } from '@/hooks/useClickOutside';
import {
  DateField, FileDataField, JsonField, NumberField, TextField, chipCls, fieldCls, isJsonObject, linkBtnCls,
} from '@/components/forms';
import { issueText } from './appConfigText';

// The Keys view of the managed configuration (P0-7 §6): a typed table, one row per key, sorted by key. The type of
// a row is read from its value (a whole number is an integer, a fraction or a $real a real, a $date a date, a $data
// data), and changing it converts the value. A string offers the policy variables ({{device.name}}…: TextField).

export const KEY_TYPES = ['string', 'integer', 'real', 'boolean', 'date', 'data', 'array', 'dict'] as const;
export type KeyType = typeof KEY_TYPES[number];
type Root = Record<string, JsonValue> | undefined;

/** The type of a value as the table shows it. */
export function keyTypeOf(v: JsonValue | undefined): KeyType {
  switch (typedValueKind(v)) {
    case 'int': return 'integer';
    case 'real': return 'real';
    case 'date': return 'date';
    case 'data': return 'data';
    default: break;
  }
  if (typeof v === 'boolean') return 'boolean';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'real';
  if (Array.isArray(v)) return 'array';
  if (isJsonObject(v)) return 'dict';
  return 'string';
}

/** A value converted to another type (what can be kept is kept: a number stays the same number). */
export function convertValue(v: JsonValue | undefined, to: KeyType): JsonValue {
  const n = numberOf(v);
  switch (to) {
    case 'string': return typeof v === 'string' ? v : n !== null ? String(n) : typeof v === 'boolean' ? String(v) : dateOf(v) ?? '';
    case 'integer': return n !== null ? Math.trunc(n) : 0;
    case 'real': return { $real: n ?? 0 };
    case 'boolean': return typeof v === 'boolean' ? v : v === 'true' || n === 1;
    case 'date': return { $date: dateOf(v) ?? new Date(Math.floor(Date.now() / 1000) * 1000).toISOString().replace('.000Z', 'Z') };
    case 'data': return { $data: bytesOf(v)?.base64 ?? '' };
    case 'array': return Array.isArray(v) ? v : [];
    case 'dict': return isJsonObject(v) && typedValueKind(v) === null ? v : {};
  }
}

/** The object with a key renamed, in place (the other keys keep their order). */
function renamed(root: Record<string, JsonValue>, from: string, to: string): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(root)) out[k === from ? to : k] = v;
  return out;
}

function TypeMenu({ value, onChange, disabled }: { value: KeyType; onChange: (t: KeyType) => void; disabled?: boolean }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  useClickOutside([btn, menu], () => setOpen(false), open);
  const label = (k: KeyType) => t(`apps.configEditor.types.${k}`) || k;
  return (
    <div className="relative">
      <button ref={btn} type="button" disabled={disabled} onClick={() => setOpen(!open)} aria-haspopup="menu" aria-expanded={open}
        className={`${chipCls(true)} inline-flex items-center gap-1`} data-testid="app-config-type">
        {label(value)}<ChevronDown className="h-3 w-3" />
      </button>
      {open && (
        <div ref={menu} role="menu" className="absolute left-0 z-20 mt-1 min-w-[9rem] rounded-lg bg-bg-secondary py-1 shadow-lg ring-1 ring-border">
          {KEY_TYPES.map((k) => (
            <button key={k} type="button" role="menuitemradio" aria-checked={k === value} onClick={() => { onChange(k); setOpen(false); }}
              className={`block w-full px-3 py-1.5 text-left text-xs hover:bg-bg-hover ${k === value ? 'text-accent' : 'text-text-primary'}`}>
              {label(k)}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function ValueInput({ root, k, type, onChange, disabled }: { root: Root; k: string; type: KeyType; onChange: (r: JsonValue | undefined) => void; disabled?: boolean }) {
  const { t } = useTranslation();
  const path = [k];
  const common = { root, path, onChange, disabled, label: k };
  switch (type) {
    case 'string': return <TextField {...common} emptyRemoves={false} />;
    case 'integer': return <NumberField {...common} keyType="integer" />;
    case 'real': return (
      <NumberField {...common} keyType="real"
        onChange={(r) => { const v = isJsonObject(r) ? r[k] : undefined; onChange(typeof v === 'number' && isJsonObject(r) ? { ...r, [k]: { $real: v } } : r); }} />
    );
    case 'boolean': {
      const v = root?.[k] === true;
      return (
        <div role="radiogroup" aria-label={k} className="flex gap-1.5">
          {[true, false].map((b) => (
            <button key={String(b)} type="button" role="radio" aria-checked={v === b} disabled={disabled} className={chipCls(v === b)}
              onClick={() => onChange({ ...(root ?? {}), [k]: b })}>
              {b ? (t('policies.form.yes') || 'Yes') : (t('policies.form.no') || 'No')}
            </button>
          ))}
        </div>
      );
    }
    case 'date': return <DateField {...common} />;
    case 'data': return <FileDataField {...common} />;
    case 'array':
    case 'dict': return <JsonField {...common} />;
  }
}

export function AppConfigKeysMode({ value, onChange, issues, disabled }: {
  value: Root; onChange: (v: JsonValue | undefined) => void; issues: AppConfigIssue[]; disabled?: boolean;
}) {
  const { t } = useTranslation();
  const [desc, setDesc] = useState(false);
  const [newKey, setNewKey] = useState('');
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const root = value ?? {};
  const keys = Object.keys(root).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }) * (desc ? -1 : 1));
  const trimmed = newKey.trim();
  const exists = trimmed !== '' && Object.prototype.hasOwnProperty.call(root, trimmed);

  const add = () => {
    if (!trimmed || exists) return;
    onChange({ ...root, [trimmed]: '' });
    setNewKey('');
  };
  const rename = (from: string) => {
    const to = (drafts[from] ?? from).trim();
    setDrafts(({ [from]: _drop, ...rest }) => rest);
    if (!to || to === from || Object.prototype.hasOwnProperty.call(root, to)) return;
    onChange(renamed(root, from, to));
  };
  const remove = (k: string) => {
    const { [k]: _drop, ...rest } = root;
    onChange(rest);
  };

  return (
    <div className="space-y-2" data-testid="app-config-keys">
      {keys.length === 0
        ? <p className="text-xs text-text-muted">{t('apps.configEditor.noKeys') || 'No key yet.'}</p>
        : (
          <div>
            <button type="button" onClick={() => setDesc(!desc)} className="mb-1 inline-flex items-center gap-1 text-[11px] font-medium uppercase tracking-wide text-text-muted hover:text-text-primary">
              {t('apps.configEditor.key') || 'Key'}{desc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />}
            </button>
            <ul className="divide-y divide-border/40">
              {keys.map((k) => {
                const type = keyTypeOf(root[k]);
                const own = issues.filter((i) => i.key === k && i.severity === 'error');
                return (
                  <li key={k} className="space-y-1 rounded px-1 py-2 hover:bg-bg-hover/40" data-testid={`app-config-row-${k}`}>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <input value={drafts[k] ?? k} disabled={disabled} aria-label={t('apps.configEditor.key') || 'Key'} spellCheck={false}
                        onChange={(e) => setDrafts({ ...drafts, [k]: e.target.value })} onBlur={() => rename(k)}
                        onKeyDown={(e) => { if (e.key === 'Enter') rename(k); }}
                        className={`${fieldCls} min-w-0 flex-1 basis-40 font-mono text-xs`} />
                      <TypeMenu value={type} disabled={disabled} onChange={(to) => onChange({ ...root, [k]: convertValue(root[k], to) })} />
                      {!disabled && (
                        <button type="button" onClick={() => remove(k)} className="rounded p-1 text-text-muted hover:bg-bg-hover hover:text-red-400"
                          aria-label={t('apps.configEditor.removeKey') || 'Remove the key'} title={t('apps.configEditor.removeKey') || 'Remove the key'}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </div>
                    <ValueInput root={root} k={k} type={type} disabled={disabled} onChange={(r) => onChange(isJsonObject(r) ? r : undefined)} />
                    {own.map((i) => <p key={i.code} className="text-[11px] text-red-400">{issueText(t, i)}</p>)}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
      {!disabled && (
        <div className="flex items-center gap-1.5">
          <input value={newKey} onChange={(e) => setNewKey(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } }}
            placeholder={t('apps.configEditor.newKey') || 'New key'} spellCheck={false} data-testid="app-config-new-key"
            className={`${fieldCls} min-w-0 flex-1 font-mono text-xs`} />
          <button type="button" className={linkBtnCls} onClick={add} disabled={!trimmed || exists}>
            <Plus className="h-3.5 w-3.5" />{t('apps.configEditor.addKey') || 'Add'}
          </button>
        </div>
      )}
      {exists && <p className="text-[11px] text-red-400">{t('apps.configEditor.keyExists') || 'This key exists already.'}</p>}
    </div>
  );
}
