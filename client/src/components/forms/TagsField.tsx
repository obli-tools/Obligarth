import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, X } from 'lucide-react';
import { deleteAt, getAt, numberToValue, setAt, type JsonValue, type SchemaKeyType } from '@obligarth/shared';
import { chipCls, fieldCls, linkBtnCls, sameJson, shortJson, type PathFieldProps } from './types';
import type { ChoiceOption } from './ChoiceField';

/**
 * An array of scalars (strings or numbers) as tags: each element a chip with its remove button, a line to add one
 * (Enter). With `options` (Apple's rangelist of the elements), the chips are the choices themselves. The number of
 * elements is bounded by `repetition`.
 */
export function TagsField({ root, path, onChange, disabled, label, elementType, options, repetition, placeholder }: PathFieldProps & {
  elementType: SchemaKeyType;
  options?: ChoiceOption[];
  repetition?: { min?: number; max?: number };
  placeholder?: string;
}) {
  const { t } = useTranslation();
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);
  const raw = getAt(root, path);
  const items: JsonValue[] = Array.isArray(raw) ? raw : [];
  const full = repetition?.max !== undefined && items.length >= repetition.max;

  const add = (v: JsonValue) => onChange(setAt(root, path, [...items, v]));
  const removeAt = (i: number) => onChange(deleteAt(root, [...path, i]));
  const commit = () => {
    const text = draft.trim();
    if (!text || full) return;
    let v: JsonValue | null = text;
    if (elementType === 'integer' || elementType === 'real') {
      v = numberToValue(text, elementType);
      if (v === null || (elementType === 'integer' && !Number.isInteger(Number(text)))) {
        setError(t('policies.form.numberExpected') || 'A number is expected.');
        return;
      }
    }
    setError(null);
    add(v);
    setDraft('');
  };

  const count = repetition && (repetition.min !== undefined || repetition.max !== undefined)
    ? <span className="text-[11px] text-text-muted">{t('policies.form.repetition', { min: repetition.min ?? 0, max: repetition.max ?? '∞' }) || `${repetition.min ?? 0} to ${repetition.max ?? '∞'} elements`}</span>
    : null;

  if (options?.length) {
    const indexOf = (o: ChoiceOption) => items.findIndex((x) => sameJson(x, o.value));
    return (
      <div className="space-y-1">
        <div role="group" aria-label={label} className="flex flex-wrap gap-1.5">
          {options.map((o, n) => {
            const i = indexOf(o);
            return (
              <button key={n} type="button" aria-pressed={i >= 0} disabled={disabled || (i < 0 && full)}
                onClick={() => (i >= 0 ? removeAt(i) : add(o.value))} className={chipCls(i >= 0)}>
                {o.label ?? shortJson(o.value)}
              </button>
            );
          })}
          {items.filter((x) => !options.some((o) => sameJson(o.value, x))).map((x, n) => (
            <span key={`x${n}`} className={chipCls(true)} title={t('policies.form.outsideList') || 'A value outside the list'}>{shortJson(x)}</span>
          ))}
        </div>
        {count}
      </div>
    );
  }
  return (
    <div className="space-y-1.5">
      {items.length > 0 && (
        <ul aria-label={label} className="flex flex-wrap gap-1.5">
          {items.map((x, i) => (
            <li key={i} className="inline-flex max-w-full items-center gap-1 rounded-full bg-bg-tertiary py-0.5 pl-2.5 pr-1 text-xs text-text-primary">
              <span className="min-w-0 break-all">{shortJson(x)}</span>
              {!disabled && (
                <button type="button" onClick={() => removeAt(i)} aria-label={`${t('common.delete') || 'Delete'} ${shortJson(x)}`}
                  className="rounded-full p-0.5 text-text-muted hover:text-red-400 coarse:min-h-8 coarse:min-w-8"><X className="h-3 w-3" /></button>
              )}
            </li>
          ))}
        </ul>
      )}
      {!disabled && !full && (
        <div className="flex items-center gap-2">
          <input value={draft} onChange={(e) => { setDraft(e.target.value); setError(null); }} placeholder={placeholder ?? (t('policies.form.addValue') || 'Add a value')}
            aria-label={label ? `${label}: ${t('policies.form.addValue') || 'Add a value'}` : undefined}
            inputMode={elementType === 'integer' ? 'numeric' : elementType === 'real' ? 'decimal' : undefined}
            onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); commit(); } }} className={`${fieldCls} sm:max-w-sm`} />
          <button type="button" onClick={commit} disabled={!draft.trim()} className={linkBtnCls}><Plus className="h-3.5 w-3.5" />{t('policies.form.add') || 'Add'}</button>
        </div>
      )}
      {count}
      {error && <p className="text-[11px] text-red-400">{error}</p>}
    </div>
  );
}
