import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import type { LegacyAgentPackageView } from '@obligarth/shared';
import { legacyAgentApi } from '@/api/legacyAgent.api';
import { mdmApi, type InternalAppCreated } from '@/api/mdm.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { apiErrorMessage } from '@/utils/apiError';
import { FilePickButton, Pill, errorToast, formatBytes, formatDay } from './appsUi';

// The tab "APK (bridge agent)" (P0-7 §6, T8): a confirmed package of the tenant's APK store becomes a version of an app
// of kind apk (created when needed). A new APK is sent through the existing route of the store (its package name and
// versionCode declared, as on the page of the bridge agent), then picked. Also used by the section Versions of an apk
// app (`appId`).

const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;

export function ApkPackagePicker({ appId, packageName, onCreated }: { appId?: number; packageName?: string; onCreated: (out: InternalAppCreated) => void }) {
  const { t } = useTranslation();
  const [packages, setPackages] = useState<LegacyAgentPackageView[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [picked, setPicked] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [pkgName, setPkgName] = useState(packageName ?? '');
  const [versionCode, setVersionCode] = useState('');
  const [versionName, setVersionName] = useState('');
  const [uploading, setUploading] = useState(false);

  const load = useCallback(() => {
    legacyAgentApi.packages().then((l) => { setPackages(l); setError(null); }).catch((err) => { setPackages([]); setError(apiErrorMessage(err)); });
  }, []);
  useEffect(() => { load(); }, [load]);
  const confirmed = useMemo(() => (packages ?? [])
    .filter((p) => p.confirmedAt !== null && (!packageName || p.packageName === packageName))
    .sort((a, b) => a.packageName.localeCompare(b.packageName) || Number(b.versionCode) - Number(a.versionCode)), [packages, packageName]);
  const unconfirmed = (packages ?? []).filter((p) => p.confirmedAt === null).length;

  const create = async () => {
    if (!picked) return;
    setBusy(true);
    try {
      const out = await mdmApi.createInternalApp({ legacyPackageId: picked, ...(appId ? { appId } : {}) });
      toast.success(out.appCreated ? (t('apps.apk.created') || 'APK app added to the catalog') : (t('apps.internal.versionAdded') || 'Version added'));
      onCreated(out);
    } catch (err) { errorToast(err); } finally { setBusy(false); }
  };
  const upload = async () => {
    if (!file) return;
    setUploading(true);
    try {
      const pkg = await legacyAgentApi.uploadPackage(file, { packageName: pkgName.trim(), versionCode: versionCode.trim(), versionName: versionName.trim() || undefined });
      toast.success(t('apps.apk.uploaded') || 'APK added to the store');
      setFile(null);
      setVersionCode('');
      setVersionName('');
      load();
      setPicked(pkg.id);
    } catch (err) { errorToast(err); } finally { setUploading(false); }
  };
  const uploadOk = !!file && PACKAGE_RE.test(pkgName.trim()) && /^[0-9]{1,10}$/.test(versionCode.trim());

  return (
    <div className="space-y-3 text-sm">
      <p className="text-xs text-text-muted">{t('apps.apk.hint') || 'Pick a confirmed package of the APK store: it becomes a version of the app, installed by the bridge agent once published.'}</p>
      {error && <p className="text-sm text-red-400">{error}</p>}
      {packages === null ? <p className="text-xs italic text-text-muted">{t('common.loading') || 'Loading…'}</p>
        : confirmed.length === 0 ? <p className="text-xs text-text-muted">{t('apps.apk.none') || 'No confirmed package in the APK store.'}</p> : (
          <ul className="max-h-[35vh] overflow-y-auto" data-testid="apk-packages">
            {confirmed.map((p) => (
              <li key={p.id}>
                <button type="button" aria-pressed={picked === p.id} onClick={() => setPicked(p.id)}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-2 py-2 text-left hover:bg-bg-tertiary coarse:min-h-12 ${picked === p.id ? 'bg-bg-tertiary' : ''}`}>
                  <span className="min-w-0">
                    <span className="block truncate font-medium text-text-primary">{p.label || p.packageName}</span>
                    {p.label && <span className="block truncate font-mono text-xs text-text-muted">{p.packageName}</span>}
                  </span>
                  <span className="flex shrink-0 flex-wrap justify-end gap-1">
                    <Pill tone="blue">{p.versionName ? `${p.versionName} (${p.versionCode})` : p.versionCode}</Pill>
                    <Pill>{formatBytes(p.sizeBytes)}</Pill>
                    <Pill>{formatDay(p.createdAt)}</Pill>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      {unconfirmed > 0 && <p className="text-xs text-amber-500">{t('apps.apk.unconfirmed', { count: unconfirmed }) || `${unconfirmed} package(s) to confirm on the page of the bridge agent`}</p>}
      <div className="flex justify-end">
        <Button size="sm" loading={busy} disabled={!picked} onClick={create}>{appId ? (t('apps.internal.addVersion') || 'Add the version') : (t('common.create') || 'Create')}</Button>
      </div>
      <div className="space-y-2 rounded-xl bg-bg-secondary p-3">
        <p className="text-xs font-semibold text-text-primary">{t('apps.apk.uploadTitle') || 'Send a new APK to the store'}</p>
        <div className="flex flex-wrap items-center gap-2">
          <FilePickButton accept=".apk,application/vnd.android.package-archive" onFile={setFile} testId="apk-input">{t('apps.internal.choose') || 'Choose a file'}</FilePickButton>
          {file && <span className="truncate text-xs text-text-muted">{file.name} · {formatBytes(file.size)}</span>}
        </div>
        {file && (
          <div className="grid gap-2 sm:grid-cols-3">
            <Input label={t('apps.apk.packageName') || 'Package name'} className="font-mono" value={pkgName} disabled={!!packageName}
              placeholder="com.example.app" autoCapitalize="off" spellCheck={false} onChange={(e) => setPkgName(e.target.value)} />
            <Input label={t('apps.apk.versionCode') || 'versionCode'} inputMode="numeric" value={versionCode} onChange={(e) => setVersionCode(e.target.value)} />
            <Input label={t('apps.apk.versionName') || 'versionName'} value={versionName} onChange={(e) => setVersionName(e.target.value)} />
          </div>
        )}
        {file && <div className="flex justify-end"><Button size="sm" variant="secondary" loading={uploading} disabled={!uploadOk} onClick={upload}>{t('apps.apk.upload') || 'Send'}</Button></div>}
      </div>
    </div>
  );
}
