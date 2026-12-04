import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { deleteAt, getAt, numberOf, numberText, numberToValue, setAt, type SchemaKeyType } from '@obligarth/shared';
import { fieldCls, type PathFieldProps } from './types';

/**
 * A number (integer or real), bounded by Apple's range. The text typed is kept as it is while it is not a number; a
 * typed value keeps its marker ($int, $real: numberToValue). Emptied, the key is removed.
 */
export function NumberField({ root, path, onChange, disabled, label, keyType, range, placeholder }: PathFieldProps & {
  keyType: SchemaKeyType;
  range?: { min?: number; max?: number };
  placeholder?: string;
}) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const [text, setText] = useState<string>(() => numberText(raw) ?? '');
  // The value changed elsewhere (JSON, another field): the text follows it, unless it already says the same number.
  useEffect(() => {
    const n = numberOf(raw);
    if (n === null) { if (raw === undefined) setText((x) => (x.trim() === '' ? x : '')); return; }
    setText((x) => (x.trim() !== '' && Number(x) === n ? x : numberText(raw) ?? ''));
  }, [raw]);

  const n = text.trim() === '' ? null : Number(text.trim());
  const notNumber = text.trim() !== '' && (n === null || !Number.isFinite(n) || (keyType === 'integer' && !Number.isInteger(n)));
  const below = n !== null && Number.isFinite(n) && range?.min !== undefined && n < range.min;
  const above = n !== null && Number.isFinite(n) && range?.max !== undefined && n > range.max;

  const write = (next: string) => {
    setText(next);
    if (next.trim() === '') { if (raw !== undefined) onChange(deleteAt(root, path)); return; }
    const num = Number(next.trim());
    if (!Number.isFinite(num) || (keyType === 'integer' && !Number.isInteger(num))) return;
    const v = numberToValue(next, keyType, raw);
    if (v !== null) onChange(setAt(root, path, v));
  };
  const bounds = range && (range.min !== undefined || range.max !== undefined)
    ? (t('policies.form.range', { min: range.min ?? '…', max: range.max ?? '…' }) || `${range.min ?? '…'} to ${range.max ?? '…'}`)
    : '';
  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <input value={text} disabled={disabled} aria-label={label} inputMode={keyType === 'integer' ? 'numeric' : 'decimal'}
          placeholder={placeholder} aria-invalid={notNumber || below || above || undefined}
          onChange={(e) => write(e.target.value)} className={`${fieldCls} sm:w-48`} />
        {bounds && <span className="text-[11px] text-text-muted">{bounds}</span>}
      </div>
      {raw !== undefined && numberOf(raw) === null && (
        <p className="text-[11px] text-amber-400">{t('policies.form.notNumber') || 'The current value is not a number: typing replaces it.'}</p>
      )}
      {notNumber && <p className="text-[11px] text-red-400">{keyType === 'integer' ? (t('policies.form.integerExpected') || 'A whole number is expected.') : (t('policies.form.numberExpected') || 'A number is expected.')}</p>}
      {(below || above) && <p className="text-[11px] text-red-400">{t('policies.form.outOfRange', { min: range?.min ?? '…', max: range?.max ?? '…' }) || 'Out of the allowed range.'}</p>}
    </div>
  );
}
