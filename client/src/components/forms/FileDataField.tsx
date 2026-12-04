import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FileUp, X } from 'lucide-react';
import { bytesOf, bytesToValue, deleteAt, getAt, setAt } from '@obligarth/shared';
import { formatBytes, linkBtnCls, type PathFieldProps } from './types';

/** The bytes of a file chosen in the browser. */
export async function fileBytes(file: File): Promise<Uint8Array> {
  return new Uint8Array(await file.arrayBuffer());
}

/** The signature of a PNG file. */
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
/** The base64 of a PNG file starts so (the encoding of its signature). */
const PNG_BASE64_PREFIX = 'iVBORw0KGgo';

/** Are these bytes a PNG file (its signature)? */
export function isPngBytes(bytes: Uint8Array): boolean {
  return bytes.length >= PNG_SIGNATURE.length && PNG_SIGNATURE.every((b, i) => bytes[i] === b);
}

/** Does the accept attribute ask for PNG images only ('image/png', '.png')? */
function pngOnly(accept: string | undefined): boolean {
  return !!accept && accept.split(',').map((x) => x.trim().toLowerCase()).every((x) => x === 'image/png' || x === '.png');
}

/**
 * Binary data ({"$data": base64}) from a file: a certificate, an icon. Bounded by `maxBytes`, filtered by `accept`
 * (an accept attribute: '.cer,.pem'). The content of a certificate is never shown, only its size; a PNG image (accept
 * 'image/png': the icon of a Web Clip) is checked for its signature and previewed.
 */
export function FileDataField({ root, path, onChange, disabled, label, maxBytes, accept }: PathFieldProps & {
  maxBytes?: number;
  accept?: string;
}) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const raw = getAt(root, path);
  const data = bytesOf(raw);
  const png = pngOnly(accept);
  const preview = png && data && data.base64.startsWith(PNG_BASE64_PREFIX) ? `data:image/png;base64,${data.base64}` : null;

  const choose = async (file: File | undefined) => {
    if (input.current) input.current.value = '';
    if (!file) return;
    if (maxBytes !== undefined && file.size > maxBytes) {
      setError(t('policies.form.fileTooLarge', { max: formatBytes(maxBytes, t) }) || `The file is larger than ${formatBytes(maxBytes, t)}.`);
      return;
    }
    const bytes = await fileBytes(file);
    if (png && !isPngBytes(bytes)) {
      setError(t('policies.form.fileNotPng') || 'The file is not a PNG image.');
      return;
    }
    const v = bytesToValue(bytes);
    if (!v) return;
    setError(null);
    onChange(setAt(root, path, v));
  };
  return (
    <div className="space-y-1">
      <input ref={input} type="file" accept={accept} className="hidden" aria-hidden tabIndex={-1} onChange={(e) => { void choose(e.target.files?.[0]); }} />
      <div className="flex flex-wrap items-center gap-2 text-sm">
        {preview && (
          <img src={preview} alt={t('policies.form.iconPreview') || 'Icon preview'} data-icon-preview
            className="h-10 w-10 rounded-lg bg-bg-tertiary object-contain" />
        )}
        {data ? (
          <span className="rounded-full bg-bg-tertiary px-2.5 py-1 text-xs text-text-primary">
            {t('policies.form.fileSet', { size: formatBytes(data.bytes, t) }) || `File set (${formatBytes(data.bytes, t)})`}
          </span>
        ) : raw !== undefined ? (
          <span className="text-[11px] text-amber-400">{t('policies.form.notData') || 'The current value is not a file: choosing one replaces it.'}</span>
        ) : (
          <span className="text-xs text-text-muted">{t('policies.form.noFile') || 'No file'}</span>
        )}
        {!disabled && (
          <button type="button" aria-label={label ? `${label}: ${t('policies.form.chooseFile') || 'Choose a file'}` : undefined} onClick={() => input.current?.click()} className={linkBtnCls}>
            <FileUp className="h-3.5 w-3.5" />{data ? (t('policies.form.replaceFile') || 'Replace the file') : (t('policies.form.chooseFile') || 'Choose a file')}
          </button>
        )}
        {!disabled && raw !== undefined && (
          <button type="button" onClick={() => { setError(null); onChange(deleteAt(root, path)); }} className={linkBtnCls}>
            <X className="h-3.5 w-3.5" />{t('policies.form.removeFile') || 'Remove'}
          </button>
        )}
      </div>
      {maxBytes !== undefined && (
        <p className="text-[11px] text-text-muted">
          {t('policies.form.fileMax', { max: formatBytes(maxBytes, t) }) || `At most ${formatBytes(maxBytes, t)}`}
          {png ? ` · ${t('policies.form.pngOnly') || 'PNG'}` : accept ? ` · ${accept}` : ''}
        </p>
      )}
      {data && maxBytes !== undefined && data.bytes > maxBytes && (
        <p className="text-[11px] text-red-400">{t('policies.form.fileTooLarge', { max: formatBytes(maxBytes, t) }) || `The file is larger than ${formatBytes(maxBytes, t)}.`}</p>
      )}
      {error && <p className="text-[11px] text-red-400" role="alert">{error}</p>}
    </div>
  );
}
