import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { deleteAt, getAt, setAt, type JsonValue } from '@obligarth/shared';
import { fieldCls, isJsonObject, sameJson, type PathFieldProps } from './types';

/** The unknown keys of the dictionary at `path` as one object (in their order). */
function pick(root: JsonValue | undefined, path: PathFieldProps['path'], names: readonly string[]): Record<string, JsonValue> {
  const obj = getAt(root, path);
  const out: Record<string, JsonValue> = {};
  if (!isJsonObject(obj)) return out;
  for (const k of names) if (Object.prototype.hasOwnProperty.call(obj, k)) out[k] = obj[k];
  return out;
}

const pretty = (o: Record<string, JsonValue>): string => (Object.keys(o).length ? JSON.stringify(o, null, 2) : '');

/**
 * "Other keys (JSON)": the keys of a dictionary the schema does not know (`unknown`), kept as they are and edited as
 * one JSON object. Applied on leaving the field: a key removed from the text is removed, a key kept keeps its place, a
 * key added comes last. A key the schema knows is refused here (its field is above).
 */
export function ExtraKeysJson({ root, path, onChange, disabled, label, unknown, isKnown }: PathFieldProps & {
  /** The names of the unknown keys present. */
  unknown: readonly string[];
  /** Does the schema know this key (then it is edited by its own field)? */
  isKnown: (name: string) => boolean;
}) {
  const { t } = useTranslation();
  const current = pick(root, path, unknown);
  const [open, setOpen] = useState(unknown.length > 0);
  const [text, setText] = useState(() => pretty(current));
  const [error, setError] = useState<string | null>(null);
  const signature = JSON.stringify(current);
  useEffect(() => {
    setText((x) => {
      try { if (x.trim() !== '' && sameJson(JSON.parse(x), current)) return x; } catch { /* replaced below */ }
      return pretty(current);
    });
    if (unknown.length > 0) setOpen(true);
  }, [signature]);
  if (disabled && unknown.length === 0) return null;

  const apply = () => {
    let next: Record<string, JsonValue> = {};
    if (text.trim() !== '') {
      try {
        const v = JSON.parse(text) as JsonValue;
        if (!isJsonObject(v)) throw new Error(t('policies.form.extraKeysObject') || 'A JSON object is expected.');
        next = v;
      } catch (err) {
        setError(t('policies.form.jsonInvalid', { message: (err as Error).message }) || `Not valid JSON: ${(err as Error).message}`);
        return;
      }
    }
    const known = Object.keys(next).filter((k) => isKnown(k));
    if (known.length) {
      setError(t('policies.form.extraKeysKnown', { keys: known.join(', ') }) || `These keys have their own field: ${known.join(', ')}`);
      return;
    }
    setError(null);
    if (sameJson(next, current)) return;
    let out: JsonValue | undefined = root;
    for (const k of unknown) if (!Object.prototype.hasOwnProperty.call(next, k)) out = deleteAt(out, [...path, k]);
    for (const [k, v] of Object.entries(next)) out = setAt(out, [...path, k], v);
    onChange(out);
  };
  const title = t('policies.form.extraKeys') || 'Other keys (JSON)';
  return (
    <div className="space-y-1">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex items-center gap-1 text-xs text-text-secondary hover:text-text-primary coarse:min-h-9">
        {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
        {title}{unknown.length > 0 && <span className="rounded-full bg-amber-400/10 px-1.5 text-[10px] text-amber-400">{unknown.length}</span>}
      </button>
      {open && (
        <>
          <textarea value={text} readOnly={disabled} aria-label={label ?? title} spellCheck={false} autoCapitalize="off" aria-invalid={!!error || undefined}
            rows={Math.min(12, Math.max(3, text.split('\n').length))} placeholder='{ "Key": "value" }'
            onChange={(e) => { setText(e.target.value); setError(null); }} onBlur={() => { if (!disabled) apply(); }}
            className={`${fieldCls} font-mono text-xs`} />
          <p className="text-[11px] text-text-muted">{t('policies.form.extraKeysHint') || 'Keys the schema does not describe: delivered as they are.'}</p>
          {error && <p className="text-[11px] text-red-400">{error}</p>}
        </>
      )}
    </div>
  );
}
