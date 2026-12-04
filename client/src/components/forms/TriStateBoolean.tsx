import { useTranslation } from 'react-i18next';
import { setTriState, triStateOf, type JsonValue } from '@obligarth/shared';
import { chipCls, type PathFieldProps } from './types';

/**
 * A boolean in three states (D-P02-5): Not set (the key is absent: the device keeps its default), Yes, No. Apple's
 * default is shown beside the choice; "Not set" removes the key, it never writes false.
 */
export function TriStateBoolean({ root, path, onChange, disabled, label, defaultValue }: PathFieldProps & {
  /** Apple's default (what the device does when the key is absent). */
  defaultValue?: JsonValue;
}) {
  const { t } = useTranslation();
  const value = triStateOf(root, path);
  const options: Array<{ v: boolean | undefined; text: string }> = [
    { v: undefined, text: t('policies.form.notSet') || 'Not set' },
    { v: true, text: t('policies.form.yes') || 'Yes' },
    { v: false, text: t('policies.form.no') || 'No' },
  ];
  const yesNo = (b: boolean): string => (b ? t('policies.form.yes') || 'Yes' : t('policies.form.no') || 'No');
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-1.5">
        {options.map((o) => (
          <button key={String(o.v)} type="button" role="radio" aria-checked={value === o.v} disabled={disabled}
            onClick={() => { if (value !== o.v) onChange(setTriState(root, path, o.v)); }}
            className={chipCls(value === o.v)}>
            {o.text}
          </button>
        ))}
      </div>
      {typeof defaultValue === 'boolean' && (
        <span className="text-[11px] text-text-muted">
          {t('policies.form.appleDefault', { value: yesNo(defaultValue) }) || `Apple's default: ${yesNo(defaultValue)}`}
        </span>
      )}
    </div>
  );
}
