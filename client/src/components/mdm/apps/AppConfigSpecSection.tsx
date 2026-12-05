import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { FileCode2, Trash2 } from 'lucide-react';
import { mdmApi, type StoredConfigSpec } from '@/api/mdm.api';
import { Button } from '@/components/common/Button';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { apiErrorMessage, apiErrorStatus } from '@/utils/apiError';
import { FilePickButton, Pill, errorToast, formatDay } from './appsUi';

// The section "AppConfig specification" of an Apple app (P0-7 §6, T7): an AppConfig XML file imported (read by the
// strict reader of the server), replaced or removed, and the summary of its fields. The form of the configuration it
// generates is the editor of the assignments (T10).

const SPEC_MAX_BYTES = 256 * 1024;

export function AppConfigSpecSection({ appId, canManage }: { appId: number; canManage: boolean }) {
  const { t, i18n } = useTranslation();
  const confirm = useConfirm();
  const [spec, setSpec] = useState<StoredConfigSpec | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => {
    mdmApi.getConfigSpec(appId).then((s) => { setSpec(s); setError(null); }).catch((err) => {
      setSpec(null);
      if (apiErrorStatus(err) !== 404) setError(apiErrorMessage(err));
    });
  }, [appId]);
  useEffect(() => { load(); }, [load]);

  const importFile = async (f: File) => {
    if (f.size > SPEC_MAX_BYTES) { toast.error(t('errors.payloadTooLarge') || 'The file is too large', { duration: 8000 }); return; }
    setBusy(true);
    try {
      const out = await mdmApi.putConfigSpec(appId, await f.text());
      toast.success(out.warnings.length
        ? (t('apps.configSpec.importedWarnings', { count: out.warnings.length }) || `Specification imported (${out.warnings.length} element(s) skipped)`)
        : (t('apps.configSpec.imported') || 'Specification imported'));
      load();
    } catch (err) { errorToast(err); } finally { setBusy(false); }
  };
  const remove = async () => {
    if (!(await confirm({ message: t('apps.configSpec.confirmRemove') || 'Remove the AppConfig specification of this app? The configurations already assigned stay.', danger: true }))) return;
    setBusy(true);
    try {
      await mdmApi.deleteConfigSpec(appId);
      toast.success(t('apps.configSpec.removed') || 'Specification removed');
      setSpec(null);
    } catch (err) { errorToast(err); } finally { setBusy(false); }
  };
  const lang = i18n.language?.split('-')[0] ?? 'en';
  const local = (m: Record<string, string> | undefined): string | null => (m ? m[lang] ?? m.en ?? Object.values(m)[0] ?? null : null);

  return (
    <section className="space-y-2" data-testid="app-config-spec">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-semibold text-text-primary">{t('apps.configSpec.title') || 'AppConfig specification'}</h3>
        {canManage && (
          <span className="ml-auto flex gap-1">
            <FilePickButton accept=".xml,application/xml,text/xml" onFile={(f) => void importFile(f)} disabled={busy || spec === undefined} variant="ghost" testId="config-spec-input">
              <FileCode2 className="mr-1 h-4 w-4" />{spec ? (t('apps.configSpec.replace') || 'Replace') : (t('apps.configSpec.import') || 'Import a file')}
            </FilePickButton>
            {spec && <Button size="sm" variant="ghost" disabled={busy} onClick={remove}><Trash2 className="mr-1 h-4 w-4" />{t('common.delete') || 'Delete'}</Button>}
          </span>
        )}
      </div>
      {error && <p className="text-xs text-red-400">{error}</p>}
      {spec === undefined ? <p className="text-xs italic text-text-muted">{t('common.loading') || 'Loading…'}</p>
        : spec === null ? <p className="text-xs text-text-muted">{t('apps.configSpec.none') || 'No specification: the configuration of the app is typed as keys. Import the AppConfig file of the publisher to get a form.'}</p> : (
          <div className="space-y-2">
            <p className="text-xs text-text-muted">
              {t('apps.configSpec.summary', { fields: spec.spec.fields.length, groups: spec.spec.groups.length, date: formatDay(spec.updatedAt) })
                || `${spec.spec.fields.length} field(s) in ${spec.spec.groups.length} group(s), imported on ${formatDay(spec.updatedAt)}`}
            </p>
            <ul className="max-h-60 overflow-y-auto">
              {[...spec.spec.fields].sort((a, b) => a.key.localeCompare(b.key)).map((f) => (
                <li key={f.key} className="flex flex-wrap items-center gap-2 rounded-md px-2 py-1 text-xs hover:bg-bg-tertiary">
                  <span className="font-mono text-text-primary">{f.key}</span>
                  <Pill tone="blue">{t(`apps.configSpec.types.${f.type}`) || f.type}</Pill>
                  {f.required && <Pill tone="amber">{t('apps.configSpec.required') || 'Required'}</Pill>}
                  {local(f.label) && <span className="truncate text-text-muted">{local(f.label)}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}
    </section>
  );
}
