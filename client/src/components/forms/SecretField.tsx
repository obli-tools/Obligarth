import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FileUp, KeyRound, RotateCcw } from 'lucide-react';
import { POLICY_MAX_SECRET_VALUE_LENGTH, bytesToBase64, deleteAt, getAt, isSecretRef, isSecretValue, setAt, type JsonValue } from '@obligarth/shared';
import { fileBytes } from './FileDataField';
import { fieldCls, linkBtnCls, type PathFieldProps } from './types';

/**
 * A secret (a password, a key, an identity file): write-only. What is typed is written {"$secretValue": "…"}, moved
 * to the tenant's vault by the server at the save. A stored secret ({"$secret": "<uuid>"}) is shown "in the vault"
 * with a Replace button: its value is never asked for, never shown, never sent back to the browser.
 */
export function SecretField({ root, path, onChange, disabled, label, file = false, accept }: PathFieldProps & {
  /** The secret is a file (a PKCS #12 identity): chosen, then sent as base64. */
  file?: boolean;
  accept?: string;
}) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  // The reference read when the replacement started: Cancel puts it back.
  // Nothing is written by Replace itself: the stored reference stays until something is typed.
  const [original, setOriginal] = useState<JsonValue | null>(null);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const stored = isSecretRef(raw) && original === null;
  const typed = isSecretValue(raw) ? raw.$secretValue : '';

  const restore = () => {
    setError(null);
    if (original !== null && !isSecretRef(raw)) onChange(setAt(root, path, original));
    setOriginal(null);
  };
  const write = (text: string) => {
    if (text === '') {
      if (original !== null) onChange(setAt(root, path, original));
      else if (raw !== undefined) onChange(deleteAt(root, path));
      return;
    }
    onChange(setAt(root, path, { $secretValue: text }));
  };
  const choose = async (f: File | undefined) => {
    if (input.current) input.current.value = '';
    if (!f) return;
    const b64 = bytesToBase64(await fileBytes(f));
    if (b64.length > POLICY_MAX_SECRET_VALUE_LENGTH) {
      setError(t('policies.form.secretTooLarge') || 'The file is too large for a secret (64 KB of base64 at most).');
      return;
    }
    setError(null);
    onChange(setAt(root, path, { $secretValue: b64 }));
  };

  if (stored) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 rounded-full bg-green-400/10 px-2.5 py-1 text-xs text-green-400">
          <KeyRound className="h-3.5 w-3.5" />{t('policies.form.secretInVault') || 'In the vault'}
        </span>
        {!disabled && (
          <button type="button" onClick={() => setOriginal(raw)} className={linkBtnCls}
            aria-label={label ? `${label}: ${t('policies.form.secretReplace') || 'Replace'}` : undefined}>
            {t('policies.form.secretReplace') || 'Replace'}
          </button>
        )}
      </div>
    );
  }
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        {file ? (
          <>
            <input ref={input} type="file" accept={accept} className="hidden" aria-hidden tabIndex={-1} onChange={(e) => { void choose(e.target.files?.[0]); }} />
            {typed && <span className="rounded-full bg-amber-400/10 px-2.5 py-1 text-xs text-amber-400">{t('policies.form.secretFileChosen') || 'File chosen: sent to the vault at the save'}</span>}
            {!disabled && (
              <button type="button" onClick={() => input.current?.click()} className={linkBtnCls}>
                <FileUp className="h-3.5 w-3.5" />{t('policies.form.chooseFile') || 'Choose a file'}
              </button>
            )}
          </>
        ) : (
          <input type="password" autoComplete="new-password" value={typed} disabled={disabled} aria-label={label}
            placeholder={t('policies.form.secretPlaceholder') || 'Typed once, kept in the vault'}
            onChange={(e) => write(e.target.value)} className={`${fieldCls} sm:max-w-sm`} />
        )}
        {original !== null && !disabled && (
          <button type="button" onClick={restore} className={linkBtnCls}>
            <RotateCcw className="h-3.5 w-3.5" />{t('policies.form.secretKeep') || 'Keep the stored secret'}
          </button>
        )}
      </div>
      {raw !== undefined && !isSecretValue(raw) && !isSecretRef(raw) && (
        <p className="text-[11px] text-amber-400">{t('policies.form.secretClear') || 'This value is not in the vault: typing a new one moves it there.'}</p>
      )}
      {error && <p className="text-[11px] text-red-400">{error}</p>}
    </div>
  );
}
