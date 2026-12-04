import { useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown } from 'lucide-react';
import { deleteAt, getAt, setAt } from '@obligarth/shared';
import { useClickOutside } from '@/hooks/useClickOutside';
import { fieldCls, type PathFieldProps } from './types';

// =============================================================================
// A text with suggestions (lot P0-2, tranche T7): the identifier of an app of
// the catalog (widget appPicker), the VPNUUID of a per-app VPN of the
// tenant's policies (widget vpnUuid). The list is a help, never a limit: any
// text may be typed in. No native control (no datalist, no select): a list of
// the console's own, filtered by what is typed.
// =============================================================================

export interface SuggestOption {
  value: string;
  /** Shown beside the value (an app's name, a VPN's name and policy). */
  detail?: string;
}

/** The suggestions shown at most (filtered by what is typed). */
const SHOWN_MAX = 50;

/** A text input with its list of suggestions; `value` is the text, `onChange` the new one. */
export function SuggestInput({ value, onChange, options, loading = false, disabled, label, placeholder, emptyText }: {
  value: string;
  onChange: (text: string) => void;
  options: readonly SuggestOption[];
  loading?: boolean;
  disabled?: boolean;
  label?: string;
  placeholder?: string;
  /** Said when there is no suggestion at all. */
  emptyText?: string;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const boxRef = useRef<HTMLDivElement>(null);
  useClickOutside(boxRef, () => setOpen(false), open);
  const needle = value.trim().toLowerCase();
  const shown = useMemo(() => {
    const exact = options.some((o) => o.value.toLowerCase() === needle);
    const list = !needle || exact ? options
      : options.filter((o) => o.value.toLowerCase().includes(needle) || (o.detail ?? '').toLowerCase().includes(needle));
    return list.slice(0, SHOWN_MAX);
  }, [options, needle]);
  return (
    <div ref={boxRef} className="relative">
      <div className="flex items-start gap-1.5">
        <input value={value} disabled={disabled} placeholder={placeholder} aria-label={label} spellCheck={false} autoCapitalize="off"
          autoComplete="off" role="combobox" aria-expanded={open} aria-autocomplete="list"
          onFocus={() => setOpen(true)}
          onKeyDown={(e) => { if (e.key === 'Escape') setOpen(false); }}
          onChange={(e) => { onChange(e.target.value); setOpen(true); }}
          className={fieldCls} />
        {!disabled && (
          <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
            aria-label={t('policies.form.suggestions') || 'Suggestions'} title={t('policies.form.suggestions') || 'Suggestions'}
            className="shrink-0 rounded p-1.5 text-text-muted hover:bg-bg-tertiary hover:text-text-primary coarse:min-h-10 coarse:min-w-10">
            <ChevronDown className="h-4 w-4" />
          </button>
        )}
      </div>
      {open && !disabled && (
        <div role="listbox" className="absolute left-0 right-0 top-full z-20 mt-1 max-h-56 overflow-auto rounded-lg bg-bg-secondary py-1 shadow-lg ring-1 ring-border">
          {loading && <p className="px-3 py-1.5 text-xs text-text-muted">{t('common.loading') || 'Loading…'}</p>}
          {!loading && shown.length === 0 && (
            <p className="px-3 py-1.5 text-xs text-text-muted">
              {options.length === 0 ? (emptyText ?? (t('policies.form.noSuggestion') || 'No suggestion: type the value.'))
                : (t('policies.form.noSuggestionMatch') || 'No suggestion matches: the text typed is kept.')}
            </p>
          )}
          {shown.map((o) => (
            <button key={o.value} type="button" role="option" aria-selected={o.value === value}
              onClick={() => { onChange(o.value); setOpen(false); }}
              className={`block w-full px-3 py-1.5 text-left hover:bg-bg-tertiary coarse:min-h-10 ${o.value === value ? 'bg-accent/10' : ''}`}>
              <span className="block truncate font-mono text-xs text-text-primary">{o.value}</span>
              {o.detail && <span className="block truncate text-[11px] text-text-muted">{o.detail}</span>}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

/** A string of a generated form with suggestions, read and written by path. Emptied, the key is removed. */
export function SuggestField({ root, path, onChange, disabled, label, options, loading, placeholder, emptyText }: PathFieldProps & {
  options: readonly SuggestOption[];
  loading?: boolean;
  placeholder?: string;
  emptyText?: string;
}) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const value = typeof raw === 'string' ? raw : '';
  const write = (text: string) => {
    if (text === '') { if (raw !== undefined) onChange(deleteAt(root, path)); return; }
    onChange(setAt(root, path, text));
  };
  return (
    <div className="space-y-1">
      <SuggestInput value={value} onChange={write} options={options} loading={loading} disabled={disabled} label={label}
        placeholder={placeholder} emptyText={emptyText} />
      {raw !== undefined && typeof raw !== 'string' && (
        <p className="text-[11px] text-amber-400">{t('policies.form.notText') || 'The current value is not a text: typing replaces it.'}</p>
      )}
    </div>
  );
}
