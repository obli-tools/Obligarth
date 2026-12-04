import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { deleteAt, getAt, setAt, type JsonValue } from '@obligarth/shared';
import { fieldCls, sameJson, type PathFieldProps } from './types';

const pretty = (v: JsonValue | undefined): string => (v === undefined ? '' : JSON.stringify(v, null, 2));

/**
 * Any value as JSON text (a value of type 'any', a complex value of a free dictionary, a value the form cannot draw):
 * applied when the text parses (on leaving the field), removed when emptied. A value that does not parse stays in
 * the field with its error; the root keeps its last valid value.
 */
export function JsonField({ root, path, onChange, disabled, label, rows }: PathFieldProps & { rows?: number }) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const [text, setText] = useState(() => pretty(raw));
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setText((x) => {
      try { if (x.trim() !== '' && sameJson(JSON.parse(x), raw)) return x; } catch { /* replaced below */ }
      return pretty(raw);
    });
  }, [raw]);
  const apply = () => {
    if (text.trim() === '') { setError(null); if (raw !== undefined) onChange(deleteAt(root, path)); return; }
    try {
      const v = JSON.parse(text) as JsonValue;
      setError(null);
      if (!sameJson(v, raw)) onChange(setAt(root, path, v));
    } catch (err) {
      setError(t('policies.form.jsonInvalid', { message: (err as Error).message }) || `Not valid JSON: ${(err as Error).message}`);
    }
  };
  return (
    <div className="space-y-1">
      <textarea value={text} readOnly={disabled} aria-label={label} spellCheck={false} autoCapitalize="off" aria-invalid={!!error || undefined}
        rows={rows ?? Math.min(12, Math.max(2, text.split('\n').length))}
        onChange={(e) => { setText(e.target.value); setError(null); }} onBlur={() => { if (!disabled) apply(); }}
        className={`${fieldCls} font-mono text-xs`} />
      {error && <p className="text-[11px] text-red-400">{error}</p>}
    </div>
  );
}
