import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Pencil, Tags } from 'lucide-react';
import { Button } from '@/components/common/Button';
import { fieldCls } from './benchUi';

// The tags of a target (30/11/2026): the bench adds them to every device it prepares for this target, before installing
// its apps, so a policy assigned to a dynamic group on a tag reaches only the devices prepared from now on. Typed
// separated by commas; 5 at most, 1 to 100 characters each (the server checks them again).

const MAX = 5;

export function parseTargetTags(v: string): string[] {
  return [...new Set(v.split(',').map((x) => x.trim()).filter(Boolean))];
}

export function targetTagsOk(tags: string[]): boolean {
  return tags.length <= MAX && tags.every((x) => x.length <= 100 && !/[\u0000-\u001f\u007f]/.test(x));
}

export function TargetTagsField({ tags, editable, onSave }: { tags: string[]; editable: boolean; onSave: (next: string[]) => void | Promise<void> }) {
  const { t } = useTranslation();
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(tags.join(', '));
  const next = parseTargetTags(text);
  const ok = targetTagsOk(next);
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs text-text-muted">
      <Tags className="h-3.5 w-3.5" />
      <span>{t('bench.targetTags.label') || 'Tags given to the devices'} :</span>
      {!editing && (tags.length
        ? tags.map((x) => <span key={x} className="rounded-full bg-violet-400/10 px-2 py-0.5 font-mono text-[11px] text-violet-400">{x}</span>)
        : <span>{t('bench.targetTags.none') || 'none'}</span>)}
      {!editing && editable && (
        <Button size="sm" variant="ghost" onClick={() => { setText(tags.join(', ')); setEditing(true); }}>
          <Pencil className="mr-1 h-3.5 w-3.5" />{t('bench.nameTemplate.edit') || 'Change'}
        </Button>
      )}
      {editing && (
        <>
          <input className={`${fieldCls} max-w-sm font-mono`} value={text} autoFocus spellCheck={false} autoComplete="off"
            placeholder="store-2" aria-label={t('bench.targetTags.label') || 'Tags given to the devices'} onChange={(e) => setText(e.target.value)} />
          <Button size="sm" disabled={!ok} onClick={async () => { await onSave(next); setEditing(false); }}>{t('common.save') || 'Save'}</Button>
          <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>{t('common.cancel') || 'Cancel'}</Button>
          <span className={ok ? '' : 'text-red-400'}>{t('bench.targetTags.hint') || 'Separated by commas, 5 at most. Added to each device the bench prepares, never removed.'}</span>
        </>
      )}
    </div>
  );
}
