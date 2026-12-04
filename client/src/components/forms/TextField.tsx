import { useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Braces } from 'lucide-react';
import { POLICY_VARIABLES, deleteAt, getAt, setAt, type PolicyVariable } from '@obligarth/shared';
import { useClickOutside } from '@/hooks/useClickOutside';
import { fieldCls, type PathFieldProps } from './types';

/** Does a text use a variable ({{user.email}}…)? Its format is then checked on the device's value, not here. */
const hasVariable = (s: string): boolean => /\{\{[^{}]*\}\}/.test(s);

/** Apple's format of a string as a JavaScript expression; null when it does not compile here. */
function formatRe(format: string | undefined): RegExp | null {
  if (!format) return null;
  try { return new RegExp(format); } catch { return null; }
}

/**
 * A string: one line (or several, `multiline`), with the picker of the policy variables (POLICY_VARIABLES of shared:
 * the item is resolved per device) and the check of Apple's format. Emptied, the key is removed.
 */
export function TextField({ root, path, onChange, disabled, label, multiline = false, format, inputType = 'text', placeholder, variables = true, suggested, maxLength, emptyRemoves = true }: PathFieldProps & {
  /** Emptied, the key is removed (else '' is written: the value of a pair of a free dictionary). */
  emptyRemoves?: boolean;
  multiline?: boolean;
  /** Apple's regular expression of the value. */
  format?: string;
  /** 'url': the keyboard of an address on a phone. */
  inputType?: 'text' | 'url';
  placeholder?: string;
  /** Offer the variables (not for an identifier that names an instance). */
  variables?: boolean;
  /** The variables suggested first (an account's address: {{user.email}}); the first one is the placeholder. */
  suggested?: readonly PolicyVariable[];
  maxLength?: number;
}) {
  const { t } = useTranslation();
  const ref = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const [menu, setMenu] = useState(false);
  useClickOutside([menuRef, btnRef], () => setMenu(false), menu);
  const raw = getAt(root, path);
  const value = typeof raw === 'string' ? raw : '';
  const re = useMemo(() => formatRe(format), [format]);
  const badFormat = !!re && value !== '' && !hasVariable(value) && !re.test(value);
  const offered = variables ? (suggested ?? []).filter((v) => POLICY_VARIABLES.includes(v)) : [];
  const others = POLICY_VARIABLES.filter((v) => !offered.includes(v));
  const shownPlaceholder = placeholder ?? (offered.length ? `{{${offered[0]}}}` : undefined);

  const write = (text: string) => {
    if (text === '' && emptyRemoves) { if (raw !== undefined) onChange(deleteAt(root, path)); return; }
    onChange(setAt(root, path, text));
  };
  const insert = (name: string) => {
    const token = `{{${name}}}`;
    const el = ref.current;
    const start = el?.selectionStart ?? value.length;
    const end = el?.selectionEnd ?? value.length;
    write(value.slice(0, start) + token + value.slice(end));
    setMenu(false);
    requestAnimationFrame(() => {
      el?.focus();
      el?.setSelectionRange(start + token.length, start + token.length);
    });
  };

  const common = {
    ref, value, disabled, placeholder: shownPlaceholder, maxLength, 'aria-label': label, 'aria-invalid': badFormat || undefined,
    spellCheck: false, autoCapitalize: 'off', autoComplete: 'off',
    onChange: (e: { target: { value: string } }) => write(e.target.value),
  } as const;
  return (
    <div className="space-y-1">
      <div className="relative flex items-start gap-1.5">
        {multiline
          ? <textarea {...common} rows={Math.min(8, Math.max(2, value.split('\n').length))} className={fieldCls} />
          : <input {...common} type={inputType === 'url' ? 'url' : 'text'} inputMode={inputType === 'url' ? 'url' : undefined} className={fieldCls} />}
        {variables && !disabled && (
          <button ref={btnRef} type="button" onClick={() => setMenu(!menu)} aria-expanded={menu} aria-haspopup="menu"
            aria-label={t('policies.form.insertVariable') || 'Insert a variable'} title={t('policies.form.insertVariable') || 'Insert a variable'}
            className="shrink-0 rounded p-1.5 text-text-muted hover:bg-bg-tertiary hover:text-text-primary coarse:min-h-10 coarse:min-w-10">
            <Braces className="h-4 w-4" />
          </button>
        )}
        {menu && (
          <div ref={menuRef} role="menu" className="absolute right-0 top-full z-20 mt-1 w-64 max-w-[90vw] rounded-lg bg-bg-secondary py-1 shadow-lg ring-1 ring-border">
            <p className="px-3 py-1 text-[11px] text-text-muted">{t('policies.form.variablesHint') || 'Replaced on each device by its own value.'}</p>
            {offered.length > 0 && (
              <p className="px-3 pt-1 text-[11px] text-text-muted">{t('policies.form.variablesSuggested') || 'Suggested'}</p>
            )}
            {[...offered, ...others].map((v, i) => (
              <button key={v} type="button" role="menuitem" onClick={() => insert(v)}
                className={`block w-full px-3 py-1.5 text-left font-mono text-xs text-text-primary hover:bg-bg-tertiary coarse:min-h-10${offered.length > 0 && i === offered.length ? ' mt-1 border-t border-border pt-2' : ''}`}>
                {`{{${v}}}`}
              </button>
            ))}
          </div>
        )}
      </div>
      {raw !== undefined && typeof raw !== 'string' && (
        <p className="text-[11px] text-amber-400">{t('policies.form.notText') || 'The current value is not a text: typing replaces it.'}</p>
      )}
      {badFormat && <p className="text-[11px] text-red-400">{t('policies.form.formatMismatch') || 'The value does not have the format Apple expects.'}</p>}
    </div>
  );
}
