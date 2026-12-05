import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowLeft, Search } from 'lucide-react';
import toast from 'react-hot-toast';
import {
  APPLE_FORM_GROUPS, shortType, type AppleFormGroup, type AppleFormPreset, type AppleFormTypeSummary, type JsonValue,
} from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import i18n from 'i18next';
import { CREDENTIAL_ITEM_TYPE } from '@obligarth/shared';
import { Modal } from '@/components/common/Modal';
import { apiErrorMessage, trCode } from '@/utils/apiError';
import { schemaTitle, useAppleSchemaI18n } from './appleSchemaI18n';

// =============================================================================
// The picker of the type of a new Apple item (lot P0-2 §6, PLT-16): the types
// of the summary of the catalog grouped by intention, with a search. The
// types not offered stay visible, greyed, with the reason (macOS waiting for
// D43, assets in P0-3, not qualified yet), and cannot be picked. When the
// type has presets, its form is read and the preset chosen before the item is
// added.
// =============================================================================

/** The title of a type in the console's language (the schema's English otherwise). */
export function typeTitle(x: Pick<AppleFormTypeSummary, 'type' | 'title'>): string {
  // The certificate identity of P0-3 is not an Apple payload: its name is the console's.
  if (x.type === CREDENTIAL_ITEM_TYPE) return i18n.t('pki.item.title', { defaultValue: '' }) || x.title || 'Certificate identity';
  return schemaTitle(x.type, '', x.title || shortType(x.type));
}

/** The OSes of a type, short ('iOS 17.0 · tvOS 17.0'). */
const osLine = (x: AppleFormTypeSummary): string => Object.entries(x.os).map(([os, v]) => `${os} ${v}`).join(' · ');

export function AppleTypePicker({ open, onClose, types, onAdd, focusType }: {
  open: boolean;
  onClose: () => void;
  /** The summary's types (null while it loads). */
  types: AppleFormTypeSummary[] | null;
  /** Adds an item of the type, with the values of the preset chosen (none: empty). */
  onAdd: (type: string, values?: Record<string, JsonValue>) => void;
  /** Opened on a type (the declaration superseding a key of the restrictions): the search starts with its name. */
  focusType?: string | null;
}) {
  const { t } = useTranslation();
  const i18nReady = useAppleSchemaI18n();
  const [q, setQ] = useState('');
  const [presetsOf, setPresetsOf] = useState<{ type: AppleFormTypeSummary; presets: AppleFormPreset[] } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  useEffect(() => { if (open) { setQ(focusType ?? ''); setPresetsOf(null); } }, [open, focusType]);

  const groups = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const out = new Map<AppleFormGroup, AppleFormTypeSummary[]>();
    for (const x of types ?? []) {
      const title = typeTitle(x);
      if (needle && !x.type.toLowerCase().includes(needle) && !title.toLowerCase().includes(needle) && !x.title.toLowerCase().includes(needle)) continue;
      const list = out.get(x.group) ?? [];
      list.push(x);
      out.set(x.group, list);
    }
    for (const list of out.values()) {
      list.sort((a, b) => Number(b.enabled) - Number(a.enabled) || typeTitle(a).localeCompare(typeTitle(b)));
    }
    return APPLE_FORM_GROUPS.filter((g) => out.has(g)).map((g) => ({ group: g, list: out.get(g)! }));
  // i18nReady: the titles change when the translations arrive.
  }, [types, q, i18nReady]);

  const pick = async (x: AppleFormTypeSummary) => {
    if (!x.enabled) return;
    if (x.presets > 0) {
      setBusy(x.type);
      try {
        const detail = await mdmApi.schemaForm(x.type);
        if (detail.presets.length > 0) { setPresetsOf({ type: x, presets: detail.presets }); return; }
      } catch (err) {
        toast.error(apiErrorMessage(err));
        return;
      } finally {
        setBusy(null);
      }
    }
    onAdd(x.type);
    onClose();
  };
  const greyText = (x: AppleFormTypeSummary): string =>
    trCode(`policies.form.grey.${x.greyReason ?? 'not_qualified'}`, t('policies.form.grey.not_qualified') || 'Not offered yet');

  return (
    <Modal open={open} onClose={onClose} size="lg" title={presetsOf ? typeTitle(presetsOf.type) : (t('policies.editor.addItem') || 'Add an item')}>
      {presetsOf ? (
        <div className="space-y-3 text-sm">
          <button type="button" onClick={() => setPresetsOf(null)} className="inline-flex items-center gap-1 text-xs text-text-secondary hover:text-text-primary coarse:min-h-10">
            <ArrowLeft className="h-3.5 w-3.5" />{t('policies.form.backToTypes') || 'Back to the types'}
          </button>
          <p className="text-text-secondary">{t('policies.presets.choose') || 'Start from a preset, or from an empty item.'}</p>
          <ul className="space-y-1">
            <li>
              <button type="button" onClick={() => { onAdd(presetsOf.type.type); onClose(); }} className="w-full rounded-lg px-3 py-2 text-left hover:bg-bg-tertiary coarse:min-h-11">
                <span className="text-text-primary">{t('policies.presets.empty') || 'Empty item'}</span>
              </button>
            </li>
            {presetsOf.presets.map((p) => (
              <li key={p.id}>
                <button type="button" onClick={() => { onAdd(presetsOf.type.type, p.values); onClose(); }} className="w-full rounded-lg px-3 py-2 text-left hover:bg-bg-tertiary coarse:min-h-11">
                  <span className="text-text-primary">{trCode(`policies.presets.${p.id}`, p.id)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div className="space-y-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('policies.form.searchTypes') || 'Search the types'} autoFocus
              aria-label={t('policies.form.searchTypes') || 'Search the types'}
              className="w-full rounded border border-border bg-bg-secondary py-1.5 pl-8 pr-2 text-sm text-text-primary" />
          </div>
          <div className="max-h-[60vh] overflow-auto">
            {types === null && <p className="px-2 py-4 text-sm text-text-muted">{t('policies.form.loading') || 'Loading…'}</p>}
            {types !== null && groups.length === 0 && <p className="px-2 py-4 text-sm text-text-muted">{t('policies.editor.noType') || 'No type matches.'}</p>}
            {groups.map(({ group, list }) => (
              <section key={group} className="pb-2">
                <h3 className="sticky top-0 z-10 bg-bg-primary px-2 py-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
                  {t(`policies.groups.${group}`) || group}
                </h3>
                <ul className="text-sm">
                  {list.map((x) => {
                    const body = (
                      <>
                        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <span className={x.enabled ? 'text-text-primary' : 'text-text-muted'}>{typeTitle(x)}</span>
                          <span className="rounded-full bg-bg-tertiary px-1.5 text-[10px] uppercase text-text-muted">{trCode(`policies.family.${x.family}`, x.family)}</span>
                          {!x.enabled && <span className="rounded-full bg-amber-400/10 px-1.5 text-[10px] text-amber-400">{greyText(x)}</span>}
                          {busy === x.type && <span className="text-[11px] text-text-muted">{t('policies.form.loading') || 'Loading…'}</span>}
                        </span>
                        <span className="block font-mono text-[11px] text-text-muted break-all">{x.type}</span>
                        {osLine(x) && <span className="block text-[11px] text-text-muted">{osLine(x)}</span>}
                      </>
                    );
                    return (
                      <li key={x.type}>
                        {x.enabled ? (
                          <button type="button" disabled={busy !== null} onClick={() => { void pick(x); }}
                            className="w-full rounded-lg px-2 py-2 text-left hover:bg-bg-tertiary coarse:min-h-11">{body}</button>
                        ) : (
                          <div aria-disabled="true" className="cursor-not-allowed rounded-lg px-2 py-2 opacity-70" data-grey-reason={x.greyReason}>{body}</div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </section>
            ))}
          </div>
        </div>
      )}
    </Modal>
  );
}
