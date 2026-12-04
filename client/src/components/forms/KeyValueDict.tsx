import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, Trash2 } from 'lucide-react';
import { deleteAt, getAt, setAt, type JsonValue, type SchemaKeyType } from '@obligarth/shared';
import { JsonField } from './JsonField';
import { NumberField } from './NumberField';
import { TextField } from './TextField';
import { TriStateBoolean } from './TriStateBoolean';
import { fieldCls, isJsonObject, linkBtnCls, type PathFieldProps } from './types';

const SCALARS: ReadonlySet<SchemaKeyType> = new Set(['string', 'integer', 'real', 'boolean']);

/** The empty value of a type (the value of a key just added). */
function emptyOf(type: SchemaKeyType): JsonValue {
  switch (type) {
    case 'integer': case 'real': return 0;
    case 'boolean': return false;
    case 'dictionary': return {};
    case 'array': return [];
    default: return '';
  }
}

/** Does a value fit a scalar type (else it is edited as JSON)? */
function fits(type: SchemaKeyType, v: JsonValue): boolean {
  switch (type) {
    case 'string': return typeof v === 'string';
    case 'integer': case 'real': return typeof v === 'number';
    case 'boolean': return typeof v === 'boolean';
    default: return false;
  }
}

/**
 * A free dictionary (Apple's 'ANY' key): pairs of a key and a value of `valueType`; a complex value (a dictionary, an
 * array, or a value of another type) is edited as JSON. A renamed key keeps its place among the others.
 */
export function KeyValueDict({ root, path, onChange, disabled, label, valueType = 'string' }: PathFieldProps & { valueType?: SchemaKeyType }) {
  const { t } = useTranslation();
  const [newKey, setNewKey] = useState('');
  const raw = getAt(root, path);
  const obj = isJsonObject(raw) ? raw : {};
  const keys = Object.keys(obj);
  const taken = newKey.trim() !== '' && Object.prototype.hasOwnProperty.call(obj, newKey.trim());

  const rename = (from: string, to: string) => {
    const name = to.trim();
    if (!name || name === from || Object.prototype.hasOwnProperty.call(obj, name)) return;
    const next: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(obj)) next[k === from ? name : k] = v;
    onChange(setAt(root, path, next));
  };
  const add = () => {
    const name = newKey.trim();
    if (!name || taken) return;
    onChange(setAt(root, [...path, name], emptyOf(valueType)));
    setNewKey('');
  };
  return (
    <div className="space-y-2" role="group" aria-label={label}>
      {keys.map((k) => {
        const v = obj[k];
        const p = [...path, k];
        const keyLabel = t('policies.form.valueOf', { key: k }) || `Value of ${k}`;
        return (
          <div key={k} className="flex flex-col gap-1.5 sm:flex-row sm:items-start">
            <input defaultValue={k} disabled={disabled} aria-label={t('policies.form.keyName') || 'Key'}
              onBlur={(e) => { if (e.target.value.trim() && e.target.value.trim() !== k) rename(k, e.target.value); else e.target.value = k; }}
              className={`${fieldCls} font-mono text-xs sm:w-56`} />
            <div className="min-w-0 flex-1">
              {SCALARS.has(valueType) && fits(valueType, v) ? (
                valueType === 'boolean' ? <TriStateBoolean root={root} path={p} onChange={onChange} disabled={disabled} label={keyLabel} />
                  : valueType === 'string' ? <TextField root={root} path={p} onChange={onChange} disabled={disabled} label={keyLabel} emptyRemoves={false} />
                    : <NumberField root={root} path={p} onChange={onChange} disabled={disabled} label={keyLabel} keyType={valueType} />
              ) : <JsonField root={root} path={p} onChange={onChange} disabled={disabled} label={keyLabel} />}
            </div>
            {!disabled && (
              <button type="button" onClick={() => onChange(deleteAt(root, p))} aria-label={`${t('common.delete') || 'Delete'} ${k}`} title={t('common.delete') || 'Delete'}
                className="self-start rounded p-1.5 text-text-muted hover:text-red-400 coarse:min-h-10 coarse:min-w-10"><Trash2 className="h-3.5 w-3.5" /></button>
            )}
          </div>
        );
      })}
      {keys.length === 0 && <p className="text-xs text-text-muted">{t('policies.form.noKey') || 'No key.'}</p>}
      {!disabled && (
        <div className="flex flex-wrap items-center gap-2">
          <input value={newKey} onChange={(e) => setNewKey(e.target.value)} placeholder={t('policies.form.newKey') || 'New key'}
            aria-label={t('policies.form.newKey') || 'New key'} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } }}
            className={`${fieldCls} font-mono text-xs sm:w-56`} />
          <button type="button" onClick={add} disabled={!newKey.trim() || taken} className={linkBtnCls}><Plus className="h-3.5 w-3.5" />{t('policies.form.addKey') || 'Add the key'}</button>
          {taken && <span className="text-[11px] text-red-400">{t('policies.form.keyTaken') || 'This key is already there.'}</span>}
        </div>
      )}
    </div>
  );
}
