import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Check, ChevronDown, Search } from 'lucide-react';
import { deleteAt, getAt, setAt, type JsonValue } from '@obligarth/shared';
import { Modal } from '@/components/common/Modal';
import { chipCls, fieldCls, sameJson, shortJson, type PathFieldProps } from './types';

export interface ChoiceOption {
  value: JsonValue;
  /** Shown text; the value itself when absent. */
  label?: string;
}

/** Up to this many options, they are chips; beyond, a searchable list opens from a button. */
const CHIPS_MAX = 8;

/**
 * A choice among the values of a list (Apple's rangelist): chips, or a searchable list when there are many. "Not set"
 * removes the key. A value outside the list (written by hand) is shown and kept until another one is chosen.
 */
export function ChoiceField({ root, path, onChange, disabled, label, options, defaultValue, allowUnset = true }: PathFieldProps & {
  options: ChoiceOption[];
  /** Apple's default, marked in the list. */
  defaultValue?: JsonValue;
  allowUnset?: boolean;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState('');
  const current = getAt(root, path);
  const text = (o: ChoiceOption): string => o.label ?? shortJson(o.value);
  const outside = current !== undefined && !options.some((o) => sameJson(o.value, current));
  const pick = (v: JsonValue | undefined) => {
    setOpen(false);
    if (v === undefined) { if (current !== undefined) onChange(deleteAt(root, path)); return; }
    if (!sameJson(v, current)) onChange(setAt(root, path, v));
  };
  const isDefault = (o: ChoiceOption) => defaultValue !== undefined && sameJson(o.value, defaultValue);
  const defaultMark = t('policies.form.defaultMark') || 'default';
  const unset = t('policies.form.notSet') || 'Not set';
  const needle = q.trim().toLowerCase();
  const shown = needle ? options.filter((o) => text(o).toLowerCase().includes(needle)) : options;

  if (options.length <= CHIPS_MAX) {
    return (
      <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-1.5">
        {allowUnset && (
          <button type="button" role="radio" aria-checked={current === undefined} disabled={disabled} onClick={() => pick(undefined)} className={chipCls(current === undefined)}>
            {unset}
          </button>
        )}
        {options.map((o, i) => {
          const active = current !== undefined && sameJson(o.value, current);
          return (
            <button key={i} type="button" role="radio" aria-checked={active} disabled={disabled} onClick={() => pick(o.value)} className={chipCls(active)}>
              {text(o)}{isDefault(o) && <span className="ml-1 opacity-70">({defaultMark})</span>}
            </button>
          );
        })}
        {outside && <span className={chipCls(true)} title={t('policies.form.outsideList') || 'A value outside the list'}>{shortJson(current)}</span>}
      </div>
    );
  }

  const selected = options.find((o) => current !== undefined && sameJson(o.value, current));
  return (
    <>
      <button type="button" disabled={disabled} aria-haspopup="dialog" aria-label={label} onClick={() => { setQ(''); setOpen(true); }}
        className={`${fieldCls} flex items-center gap-2 text-left sm:w-auto sm:min-w-[16rem]`}>
        <span className={`min-w-0 flex-1 truncate ${current === undefined ? 'text-text-muted' : ''}`}>
          {current === undefined ? unset : selected ? text(selected) : shortJson(current)}
        </span>
        <ChevronDown className="h-3.5 w-3.5 shrink-0 text-text-muted" />
      </button>
      <Modal open={open} onClose={() => setOpen(false)} size="sm" title={label} bodyClassName="p-0">
        <div className="flex items-center gap-2 px-3 py-2">
          <Search className="h-4 w-4 text-text-muted" />
          <input value={q} onChange={(e) => setQ(e.target.value)} autoFocus placeholder={t('common.search') || 'Search'}
            aria-label={t('common.search') || 'Search'} className="w-full bg-transparent text-sm text-text-primary focus:outline-none" />
        </div>
        <ul className="max-h-[60vh] overflow-auto pb-2 text-sm">
          {allowUnset && !q && (
            <li><button type="button" onClick={() => pick(undefined)} className="flex w-full min-h-10 items-center gap-2 px-4 py-2 text-left text-text-muted hover:bg-bg-tertiary">
              <span className="flex-1">{unset}</span>{current === undefined && <Check className="h-4 w-4 text-accent" />}
            </button></li>
          )}
          {shown.map((o, i) => {
            const active = current !== undefined && sameJson(o.value, current);
            return (
              <li key={i}><button type="button" onClick={() => pick(o.value)}
                className={`flex w-full min-h-10 items-center gap-2 px-4 py-2 text-left hover:bg-bg-tertiary ${active ? 'text-accent' : 'text-text-primary'}`}>
                <span className="flex-1 break-words">{text(o)}{isDefault(o) && <span className="ml-1 text-xs text-text-muted">({defaultMark})</span>}</span>
                {active && <Check className="h-4 w-4 text-accent" />}
              </button></li>
            );
          })}
          {shown.length === 0 && <li className="px-4 py-3 text-text-muted">{t('policies.form.noMatch') || 'Nothing matches.'}</li>}
        </ul>
      </Modal>
    </>
  );
}
