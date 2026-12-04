import { useTranslation } from 'react-i18next';
import { AlertTriangle, Link2, Plus, X } from 'lucide-react';
import {
  deleteAt, getAt, isPayloadRef, setAt, shortType,
  type JsonValue, type PayloadRefSpec,
} from '@obligarth/shared';
import { chipCls, linkBtnCls, type PathFieldProps } from '@/components/forms';

// =============================================================================
// The picker of a reference to another item of the same version (lot P0-2,
// tranche T8; widget payloadRef): the identity of an enterprise Wi-Fi, its
// trust anchors (several: many), the S/MIME certificates of an account, the
// identity of an encrypted DNS. The value is {"$payloadRef": "<item id>"} (an
// array of them when the key takes many); the referenced item is delivered in
// the same profile, its PayloadUUID put in place of the marker. The types
// planned for P0-3 (SCEP, ACME) are shown greyed. A UUID typed in before the
// references (a payload installed otherwise) is kept as it is, shown apart.
// References never cross policies: the candidates are the items of the
// version only.
// =============================================================================

/** An item of the version a reference may name. */
export interface PayloadRefCandidate {
  id: string;
  type: string;
  /** What names the item for a person (its certificate file name, its instance), when it has one. */
  name: string | null;
  /** A tombstone: never a target. */
  remove: boolean;
}

const refOf = (v: JsonValue | undefined): string | null => (isPayloadRef(v) ? v.$payloadRef.toLowerCase() : null);

export function PayloadRefPicker({ root, path, onChange, disabled, label, spec, candidates, selfId, typeTitle, onAddType }: PathFieldProps & {
  spec: PayloadRefSpec;
  candidates: PayloadRefCandidate[];
  /** The item holding the key (never its own target). */
  selfId: string;
  /** The title of a type in the console's language. */
  typeTitle: (type: string) => string;
  /** Adds an item of a type to the version (the type picker opened on it); absent: no link. */
  onAddType?: (type: string) => void;
}) {
  const { t } = useTranslation();
  const value = getAt(root, path);
  const many = spec.many === true;
  const list: JsonValue[] = many ? (Array.isArray(value) ? value : []) : value === undefined ? [] : [value];
  const targets = candidates.filter((c) => c.id.toLowerCase() !== selfId.toLowerCase() && !c.remove && spec.accepts.includes(c.type));
  const known = new Set(candidates.filter((c) => !c.remove).map((c) => c.id.toLowerCase()));
  const chosen = new Set(list.map(refOf).filter((x): x is string => x !== null));
  const typed = list.filter((x): x is string => typeof x === 'string');
  const missing = [...chosen].filter((id) => !known.has(id));

  const nameOf = (c: PayloadRefCandidate, n: number): string =>
    `${typeTitle(c.type)} · ${c.name || (t('policies.form.payloadRef.unnamed', { n: n + 1 }) || `Item ${n + 1}`)}`;

  const toggle = (id: string) => {
    const marker: JsonValue = { $payloadRef: id };
    if (!many) {
      onChange(chosen.has(id.toLowerCase()) ? deleteAt(root, path) : setAt(root, path, marker));
      return;
    }
    const i = list.findIndex((x) => refOf(x) === id.toLowerCase());
    if (i >= 0) onChange(list.length === 1 ? deleteAt(root, path) : deleteAt(root, [...path, i]));
    else onChange(setAt(root, path, [...list, marker]));
  };
  const removeAt = (i: number) => {
    if (!many) { onChange(deleteAt(root, path)); return; }
    onChange(list.length === 1 ? deleteAt(root, path) : deleteAt(root, [...path, i]));
  };

  return (
    <div className="space-y-1.5" data-payload-ref={many ? 'many' : 'one'}>
      <div role="group" aria-label={label} className="flex flex-wrap gap-1.5">
        {targets.map((c) => {
          const on = chosen.has(c.id.toLowerCase());
          return (
            <button key={c.id} type="button" aria-pressed={on} disabled={disabled} onClick={() => toggle(c.id)}
              className={`${chipCls(on)} inline-flex items-center gap-1`} data-ref-target={c.id}>
              {on && <Link2 className="h-3 w-3" />}
              {nameOf(c, candidates.indexOf(c))}
            </button>
          );
        })}
        {(spec.planned ?? []).map((type) => (
          <span key={type} aria-disabled className={`${chipCls(false)} cursor-not-allowed opacity-50`} data-ref-planned={type}
            title={t('policies.form.payloadRef.planned') || 'available with the certificates (P0-3)'}>
            {typeTitle(type)} · {t('policies.form.payloadRef.planned') || 'available with the certificates (P0-3)'}
          </span>
        ))}
      </div>
      {missing.map((id) => {
        const i = list.findIndex((x) => refOf(x) === id);
        return (
          <p key={id} className="flex flex-wrap items-center gap-1.5 text-[11px] text-red-400" data-ref-missing={id}>
            <AlertTriangle className="h-3 w-3 shrink-0" />
            {t('policies.form.payloadRef.missing') || 'The referenced item is no longer in this version.'}
            {!disabled && (
              <button type="button" onClick={() => removeAt(i)} className={linkBtnCls}>
                <X className="h-3 w-3" />{t('policies.form.clear') || 'Clear'}
              </button>
            )}
          </p>
        );
      })}
      {typed.map((uuid) => {
        const i = list.indexOf(uuid);
        return (
          <p key={`typed-${i}`} className="flex flex-wrap items-center gap-1.5 text-[11px] text-text-muted" data-ref-typed>
            <span>{t('policies.form.payloadRef.typedUuid') || 'UUID typed in'}:</span>
            <span className="font-mono text-text-primary break-all">{uuid}</span>
            {!disabled && (
              <button type="button" onClick={() => removeAt(i)} className={linkBtnCls}>
                <X className="h-3 w-3" />{t('policies.form.clear') || 'Clear'}
              </button>
            )}
          </p>
        );
      })}
      {targets.length === 0 && (
        <p className="flex flex-wrap items-center gap-1.5 text-[11px] text-text-muted">
          {t('policies.form.payloadRef.none', { types: spec.accepts.map((x) => typeTitle(x) || shortType(x)).join(', ') })
            || `No item of an accepted type in this version (${spec.accepts.map(typeTitle).join(', ')}).`}
          {onAddType && !disabled && spec.accepts.map((type) => (
            <button key={type} type="button" onClick={() => onAddType(type)} className={linkBtnCls} data-ref-add={type}>
              <Plus className="h-3 w-3" />{typeTitle(type)}
            </button>
          ))}
        </p>
      )}
      <p className="text-[11px] text-text-muted">
        {t('policies.form.payloadRef.samePolicy') || 'References are limited to the same policy: the referenced item is delivered in the same profile.'}
      </p>
    </div>
  );
}
