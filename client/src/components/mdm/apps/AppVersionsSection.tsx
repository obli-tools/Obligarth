import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { ArrowDown, ArrowUp, Plus } from 'lucide-react';
import type { AppDetail, AppVersionView, AppVersionState, IpaSigningInfo } from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import { Button } from '@/components/common/Button';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { apiErrorMessage } from '@/utils/apiError';
import { InternalAppUpload } from './InternalAppUpload';
import { ApkPackagePicker } from './ApkPackagePicker';
import { Pill, errorToast, expiryTone, formatBytes, formatDay, type PillTone } from './appsUi';

// The section "Versions" of an internal app (kinds enterprise and apk, P0-7 §6): its versions, their state, the
// deadlines of their signature (red within 7 days, amber within 30), the devices of an ad hoc profile; publishing goes
// through the second factor of the console (and a second approver when the matrix asks for one), withdrawing stops
// new deliveries without uninstalling anything.

const STATE_TONE: Record<AppVersionState, PillTone> = { uploaded: 'gray', published: 'green', withdrawn: 'amber' };
const isIpa = (s: unknown): s is IpaSigningInfo => !!s && typeof s === 'object' && 'profileKind' in s;

type SortKey = 'version' | 'created';

export function AppVersionsSection({ app, canManage, onChanged }: { app: AppDetail; canManage: boolean; onChanged: () => void }) {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [versions, setVersions] = useState<AppVersionView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: 'created', desc: true });
  const load = useCallback(() => {
    mdmApi.listAppVersions(app.id).then((l) => { setVersions(l); setError(null); }).catch((err) => { setVersions([]); setError(apiErrorMessage(err)); });
  }, [app.id]);
  useEffect(() => { load(); }, [load]);
  const sorted = useMemo(() => {
    const list = [...(versions ?? [])];
    const num = (v: AppVersionView) => Number(v.bundleVersion);
    list.sort((a, b) => {
      const d = sort.key === 'created' ? Date.parse(a.createdAt) - Date.parse(b.createdAt)
        : (Number.isFinite(num(a)) && Number.isFinite(num(b)) ? num(a) - num(b) : a.bundleVersion.localeCompare(b.bundleVersion, undefined, { numeric: true }));
      return sort.desc ? -d : d;
    });
    return list;
  }, [versions, sort]);
  const changed = () => { load(); onChanged(); };

  const publish = async (v: AppVersionView) => {
    if (!(await confirm({ message: t('apps.versions.confirmPublish', { version: label(v) }) || `Publish the version ${label(v)}? The devices the app is assigned to receive it.` }))) return;
    setBusy(v.id);
    try {
      const out = await mdmApi.publishVersion(app.id, v.id);
      if (out === null) toast(t('apps.versions.pendingApproval') || 'A second approver must accept the publication: nothing is published yet.', { duration: 8000 });
      else toast.success(t('apps.versions.published') || 'Version published');
      changed();
    } catch (err) { errorToast(err); } finally { setBusy(null); }
  };
  const withdraw = async (v: AppVersionView) => {
    if (!(await confirm({ message: t('apps.versions.confirmWithdraw', { version: label(v) }) || `Withdraw the version ${label(v)}? It is no longer delivered; nothing is uninstalled.`, danger: true, confirmLabel: t('apps.versions.withdraw') || 'Withdraw' }))) return;
    setBusy(v.id);
    try {
      await mdmApi.withdrawVersion(app.id, v.id);
      toast.success(t('apps.versions.withdrawn') || 'Version withdrawn');
      changed();
    } catch (err) { errorToast(err); } finally { setBusy(null); }
  };
  const header = (key: SortKey, text: string) => (
    <button type="button" onClick={() => setSort((s) => ({ key, desc: s.key === key ? !s.desc : true }))}
      className="inline-flex items-center gap-0.5 font-medium hover:text-text-primary">
      {text}{sort.key === key && (sort.desc ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />)}
    </button>
  );

  return (
    <section className="space-y-2" data-testid="app-versions">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-text-primary">{t('apps.versions.title') || 'Versions'}</h3>
        {canManage && !app.archivedAt && (
          <Button size="sm" variant="ghost" onClick={() => setAdding((x) => !x)}><Plus className="mr-1 h-4 w-4" />{t('apps.versions.add') || 'New version'}</Button>
        )}
      </div>
      {adding && (
        <div className="rounded-xl bg-bg-tertiary/40 p-2">
          {app.kind === 'apk'
            ? <ApkPackagePicker appId={app.id} packageName={app.identifier} onCreated={() => { setAdding(false); changed(); }} />
            : <InternalAppUpload appId={app.id} onCreated={() => { setAdding(false); changed(); }} />}
        </div>
      )}
      {error && <p className="text-xs text-red-400">{error}</p>}
      {versions === null ? <p className="text-xs italic text-text-muted">{t('common.loading') || 'Loading…'}</p>
        : versions.length === 0 ? <p className="text-xs text-text-muted">{t('apps.versions.none') || 'No version yet.'}</p> : (
          <>
            <div className="flex gap-3 px-2 text-xs text-text-muted">
              {header('version', t('apps.versions.version') || 'Version')}
              {header('created', t('apps.versions.created') || 'Added')}
            </div>
            <ul>
              {sorted.map((v) => {
                const s = isIpa(v.signing) ? v.signing : null;
                return (
                  <li key={v.id} data-version-id={v.id} className="rounded-lg px-2 py-2 transition-colors hover:bg-bg-tertiary">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-text-primary">{label(v)}</span>
                      <Pill tone={STATE_TONE[v.state]}>{t(`apps.versions.state.${v.state}`) || v.state}</Pill>
                      <span className="text-xs text-text-muted">{formatBytes(v.sizeBytes)} · {formatDay(v.createdAt)}</span>
                      {canManage && !app.archivedAt && (
                        <span className="ml-auto flex gap-1">
                          {v.state !== 'published' && (
                            <Button size="sm" variant="secondary" loading={busy === v.id} disabled={busy !== null} onClick={() => publish(v)}>
                              {t('apps.versions.publish') || 'Publish'}
                            </Button>
                          )}
                          {v.state !== 'withdrawn' && (
                            <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => withdraw(v)}>{t('apps.versions.withdraw') || 'Withdraw'}</Button>
                          )}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap gap-1 text-xs">
                      {v.minimumOsVersion && <Pill>{t('apps.versions.minOs', { version: v.minimumOsVersion }) || `OS ${v.minimumOsVersion}+`}</Pill>}
                      {s && (s.profileKind === 'enterprise'
                        ? <Pill tone="violet">{t('apps.internal.enterprise') || 'Enterprise'}</Pill>
                        : <Pill tone="blue">{t('apps.internal.adHoc', { count: v.provisionedDevices ?? 0 }) || `Ad hoc · ${v.provisionedDevices ?? 0} device(s)`}</Pill>)}
                      {s && <Pill tone={expiryTone(s.profileExpiresAt)}>{t('apps.versions.profileUntil', { date: formatDay(s.profileExpiresAt) }) || `Profile until ${formatDay(s.profileExpiresAt)}`}</Pill>}
                      {s && <Pill tone={expiryTone(s.certExpiresAt)}>{t('apps.versions.certUntil', { date: formatDay(s.certExpiresAt) }) || `Certificate until ${formatDay(s.certExpiresAt)}`}</Pill>}
                    </div>
                  </li>
                );
              })}
            </ul>
          </>
        )}
    </section>
  );
}

const label = (v: AppVersionView): string => (v.shortVersion ? `${v.shortVersion} (${v.bundleVersion})` : v.bundleVersion);
