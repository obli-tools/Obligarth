import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react';
import { deleteAt, getAt, setAt, type JsonValue } from '@obligarth/shared';
import { linkBtnCls, type PathFieldProps } from './types';

/**
 * An array of dictionaries as cards: each element a card (its fields drawn by `renderCard`, at the path of the
 * element), moved up or down, removed; a button adds an element (`newElement`, {} by default). The number of
 * elements is bounded by `repetition`.
 */
export function RepeatableCards({ root, path, onChange, disabled, label, renderCard, cardTitle, repetition, newElement = {} }: PathFieldProps & {
  renderCard: (index: number) => ReactNode;
  /** The title of a card (its name, else its number). */
  cardTitle?: (index: number, element: JsonValue) => string | null;
  repetition?: { min?: number; max?: number };
  newElement?: JsonValue;
}) {
  const { t } = useTranslation();
  const raw = getAt(root, path);
  const items: JsonValue[] = Array.isArray(raw) ? raw : [];
  const full = repetition?.max !== undefined && items.length >= repetition.max;
  const move = (i: number, to: number) => {
    const next = [...items];
    const [x] = next.splice(i, 1);
    next.splice(to, 0, x);
    onChange(setAt(root, path, next));
  };
  const number = (i: number) => t('policies.form.element', { n: i + 1 }) || `Element ${i + 1}`;
  return (
    <div className="space-y-2" role="group" aria-label={label}>
      {items.map((el, i) => (
        <div key={i} className="rounded-lg bg-bg-primary/60 p-2.5 space-y-2">
          <div className="flex items-center gap-1">
            <span className="min-w-0 flex-1 truncate text-xs font-medium text-text-secondary">{cardTitle?.(i, el) || number(i)}</span>
            {!disabled && (
              <>
                <button type="button" disabled={i === 0} onClick={() => move(i, i - 1)} aria-label={t('policies.form.moveUp') || 'Move up'} title={t('policies.form.moveUp') || 'Move up'}
                  className="rounded p-1 text-text-muted hover:text-text-primary disabled:opacity-30 coarse:min-h-9 coarse:min-w-9"><ArrowUp className="h-3.5 w-3.5" /></button>
                <button type="button" disabled={i === items.length - 1} onClick={() => move(i, i + 1)} aria-label={t('policies.form.moveDown') || 'Move down'} title={t('policies.form.moveDown') || 'Move down'}
                  className="rounded p-1 text-text-muted hover:text-text-primary disabled:opacity-30 coarse:min-h-9 coarse:min-w-9"><ArrowDown className="h-3.5 w-3.5" /></button>
                <button type="button" onClick={() => onChange(deleteAt(root, [...path, i]))} aria-label={`${t('common.delete') || 'Delete'} ${number(i)}`} title={t('common.delete') || 'Delete'}
                  className="rounded p-1 text-text-muted hover:text-red-400 coarse:min-h-9 coarse:min-w-9"><Trash2 className="h-3.5 w-3.5" /></button>
              </>
            )}
          </div>
          {renderCard(i)}
        </div>
      ))}
      {items.length === 0 && <p className="text-xs text-text-muted">{t('policies.form.noElement') || 'No element.'}</p>}
      <div className="flex flex-wrap items-center gap-3">
        {!disabled && !full && (
          <button type="button" onClick={() => onChange(setAt(root, path, [...items, newElement]))} className={linkBtnCls}>
            <Plus className="h-3.5 w-3.5" />{t('policies.form.addElement') || 'Add an element'}
          </button>
        )}
        {repetition && (repetition.min !== undefined || repetition.max !== undefined) && (
          <span className="text-[11px] text-text-muted">{t('policies.form.repetition', { min: repetition.min ?? 0, max: repetition.max ?? '∞' }) || `${repetition.min ?? 0} to ${repetition.max ?? '∞'} elements`}</span>
        )}
      </div>
    </div>
  );
}
