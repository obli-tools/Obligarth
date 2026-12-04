import { useTranslation } from 'react-i18next';
import { dateOf, dateToValue, deleteAt, getAt, setAt } from '@obligarth/shared';
import { fieldCls, type PathFieldProps } from './types';

const pad = (n: number): string => String(n).padStart(2, '0');

/** The local date and time of an RFC 3339 date, as the input reads it ('YYYY-MM-DDTHH:mm'); '' when invalid. */
function toLocalInput(rfc3339: string | null): string {
  if (!rfc3339) return '';
  const d = new Date(rfc3339);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The RFC 3339 date (UTC, to the second) of a local date and time typed in. */
function fromLocalInput(local: string): string | null {
  const d = new Date(local);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** A date ({"$date": RFC 3339}), typed in the browser's time zone and stored in UTC. Emptied, the key is removed. */
export function DateField({ root, path, onChange, disabled, label }: PathFieldProps) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const value = toLocalInput(dateOf(raw));
  const write = (local: string) => {
    if (!local) { if (raw !== undefined) onChange(deleteAt(root, path)); return; }
    const iso = fromLocalInput(local);
    const v = iso ? dateToValue(iso) : null;
    if (v) onChange(setAt(root, path, v));
  };
  return (
    <div className="space-y-1">
      <input type="datetime-local" value={value} disabled={disabled} aria-label={label} onChange={(e) => write(e.target.value)} className={`${fieldCls} sm:w-64`} />
      {raw !== undefined && dateOf(raw) === null && (
        <p className="text-[11px] text-amber-400">{t('policies.form.notDate') || 'The current value is not a date: choosing one replaces it.'}</p>
      )}
    </div>
  );
}
