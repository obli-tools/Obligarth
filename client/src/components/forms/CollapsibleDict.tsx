import { useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ChevronDown, ChevronRight, X } from 'lucide-react';
import { deleteAt, getAt } from '@obligarth/shared';
import { isJsonObject, linkBtnCls, type PathFieldProps } from './types';

/**
 * A dictionary that folds: its header (title, help, badges, the number of keys set) and its fields (`children`, drawn
 * at the paths under its own). Folded or not, nothing is written; "Clear" removes the dictionary.
 */
export function CollapsibleDict({ root, path, onChange, disabled, label, title, extra, defaultOpen = false, children }: PathFieldProps & {
  title: ReactNode;
  /** Beside the title: help, badges. */
  extra?: ReactNode;
  defaultOpen?: boolean;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const count = isJsonObject(raw) ? Object.keys(raw).length : 0;
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-lg bg-bg-primary/40">
      <div className="flex flex-wrap items-center gap-2 px-2 py-1.5">
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} aria-label={label}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left text-sm text-text-primary hover:text-accent coarse:min-h-10">
          {open ? <ChevronDown className="h-4 w-4 shrink-0" /> : <ChevronRight className="h-4 w-4 shrink-0" />}
          <span className="min-w-0 break-words font-medium">{title}</span>
          {count > 0 && <span className="shrink-0 rounded-full bg-accent/15 px-1.5 text-[10px] text-accent">{t('policies.form.keysSet', { n: count }) || `${count} set`}</span>}
        </button>
        {extra}
        {!disabled && raw !== undefined && (
          <button type="button" onClick={() => onChange(deleteAt(root, path))} className={linkBtnCls}><X className="h-3.5 w-3.5" />{t('policies.form.clear') || 'Clear'}</button>
        )}
      </div>
      {open && <div className="space-y-3 px-2 pb-2.5 sm:pl-7">{children}</div>}
    </div>
  );
}
