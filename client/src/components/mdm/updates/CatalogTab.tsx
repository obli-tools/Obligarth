import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { RefreshCw, Upload } from 'lucide-react';
import { OS_FAMILIES, type OsFamily } from '@obligarth/shared';
import { osUpdatesApi, type OsReleasesResult } from '@/api/osUpdates.api';
import { useAuthStore } from '@/store/authStore';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { formatDateTime } from '@/components/mdm/PlatformIcon';
import { ChoicePill, FilePickButton, Pill, errorToast, formatDay } from '@/components/mdm/apps/appsUi';
import { trCode } from '@/utils/apiError';
import { SortTh, compareVersions, nextSort, type SortState } from './updatesUi';

// The Catalog tab of the Updates page (P0-8 §6): the Apple releases of the GDMF feed per family (version, build, set,
// posting and expiration dates, withdrawn, supported devices) and the state of the synchronization. The import of a
// GDMF file (an air-gapped install, OS_CATALOG_MODE=file) is offered to platform administrators only; the server
// refuses anyone else.

type SortKey = 'version' | 'posting' | 'expiration' | 'devices';

/** The translation of a synchronization error code (gdmf.http_503 → the HTTP text with its status). */
export function catalogErrorText(code: string): string {
  const http = /^gdmf\.http_(\d{3})$/.exec(code);
  if (http) return trCode('osUpdates.catalog.errorCodes.gdmf_http', `HTTP error ${http[1]}`, { status: http[1] });
  return trCode(`osUpdates.catalog.errorCodes.${code.replace(/[^a-z0-9]+/gi, '_')}`, code);
}

export function CatalogTab() {
  const { t } = useTranslation();
  const isPlatformAdmin = useAuthStore((s) => s.user?.role === 'admin');
  const [family, setFamily] = useState<OsFamily>('iOS');
  const [withdrawn, setWithdrawn] = useState(false);
  const [data, setData] = useState<OsReleasesResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [sort, setSort] = useState<SortState<SortKey>>({ key: 'version', dir: 'desc' });

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setData(await osUpdatesApi.releases(family, withdrawn));
    } catch (err) {
      errorToast(err);
    } finally {
      setLoading(false);
    }
  }, [family, withdrawn]);
  useEffect(() => { void load(); }, [load]);

  const today = new Date().toISOString().slice(0, 10);
  const rows = useMemo(() => {
    const list = (data?.releases ?? []).slice();
    list.sort((a, b) => {
      let d = 0;
      if (sort.key === 'version') d = compareVersions(a.productVersion, b.productVersion) || a.build.localeCompare(b.build);
      else if (sort.key === 'posting') d = a.postingDate.localeCompare(b.postingDate);
      else if (sort.key === 'expiration') d = (a.expirationDate ?? '9999').localeCompare(b.expirationDate ?? '9999');
      else d = a.supportedDevices.length - b.supportedDevices.length;
      return sort.dir === 'asc' ? d : -d;
    });
    return list;
  }, [data, sort]);

  const onImport = async (file: File) => {
    setImporting(true);
    try {
      const r = await osUpdatesApi.importCatalog(file);
      toast.success(t('osUpdates.catalog.imported', { upserted: r.upserted, withdrawn: r.withdrawn })
        || `Catalog imported: ${r.upserted} releases, ${r.withdrawn} withdrawn`);
      await load();
    } catch (err) {
      errorToast(err);
    } finally {
      setImporting(false);
    }
  };

  const state = data?.state;
  const onSort = (k: SortKey) => setSort(nextSort(sort, k));
  return (
    <div className="space-y-5" data-testid="os-catalog">
      <section className="flex flex-wrap items-start gap-x-8 gap-y-2 rounded-xl bg-bg-secondary p-4 text-sm" data-testid="os-catalog-state">
        <div>
          <div className="text-xs text-text-muted">{t('osUpdates.catalog.lastSuccess') || 'Last synchronization'}</div>
          <div className="text-text-primary">{state?.lastSuccessAt ? formatDateTime(state.lastSuccessAt) : (t('osUpdates.catalog.never') || 'Never')}</div>
        </div>
        <div>
          <div className="text-xs text-text-muted">{t('osUpdates.catalog.lastAttempt') || 'Last attempt'}</div>
          <div className="text-text-primary">{formatDateTime(state?.lastAttemptAt)}</div>
        </div>
        <div>
          <div className="text-xs text-text-muted">{t('osUpdates.catalog.lastError') || 'Last error'}</div>
          <div>{state?.lastErrorCode
            ? <Pill tone="red" title={state.lastErrorCode}>{catalogErrorText(state.lastErrorCode)}</Pill>
            : <Pill tone="green">{t('osUpdates.catalog.noError') || 'None'}</Pill>}</div>
        </div>
        {isPlatformAdmin && (
          <div className="ml-auto">
            <FilePickButton accept="application/json,.json" onFile={(f) => void onImport(f)} disabled={importing} testId="os-catalog-import">
              <Upload size={14} className="mr-1.5" />{t('osUpdates.catalog.import') || 'Import a GDMF file'}
            </FilePickButton>
          </div>
        )}
      </section>

      <div className="flex flex-wrap items-center gap-2">
        {OS_FAMILIES.map((f) => <ChoicePill key={f} active={family === f} onClick={() => setFamily(f)}>{f}</ChoicePill>)}
        <div className="ml-auto flex items-center gap-2">
          <ToggleSwitch size="sm" checked={withdrawn} onChange={setWithdrawn} label={t('osUpdates.catalog.showWithdrawn') || 'Show the withdrawn releases'} />
          <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
            className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
            <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <SortTh sort={sort} k="version" onSort={onSort} className="px-4">{t('osUpdates.catalog.version') || 'Version'}</SortTh>
              <th className="font-medium px-3 py-2">{t('osUpdates.catalog.build') || 'Build'}</th>
              <th className="font-medium px-3 py-2">{t('osUpdates.catalog.set') || 'Set'}</th>
              <SortTh sort={sort} k="posting" onSort={onSort}>{t('osUpdates.catalog.posted') || 'Published'}</SortTh>
              <SortTh sort={sort} k="expiration" onSort={onSort}>{t('osUpdates.catalog.expires') || 'Expires'}</SortTh>
              <SortTh sort={sort} k="devices" onSort={onSort} className="text-right">{t('osUpdates.catalog.devices') || 'Supported devices'}</SortTh>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr><td colSpan={6} className="px-4 py-6 text-center text-text-muted">{t('osUpdates.catalog.empty') || 'No release in the catalog for this family.'}</td></tr>
            )}
            {rows.map((r) => {
              const expired = !!r.expirationDate && r.expirationDate < today;
              return (
                <tr key={r.id} className={`border-t border-border/50 hover:bg-bg-tertiary ${r.withdrawnAt ? 'opacity-60' : ''}`} data-testid="os-catalog-row"
                  data-version={r.productVersion}>
                  <td className="px-4 py-2 font-mono text-xs text-text-primary">
                    {r.productVersion}
                    {r.withdrawnAt && <span className="ml-2"><Pill tone="gray">{t('osUpdates.catalog.withdrawn') || 'Withdrawn'}</Pill></span>}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs text-text-secondary">{r.build}</td>
                  <td className="px-3 py-2">
                    {r.setKind === 'public'
                      ? <Pill tone="blue">{t('osUpdates.catalog.setPublic') || 'Public'}</Pill>
                      : <Pill tone="violet">{t('osUpdates.catalog.setAsset') || 'Asset (MDM)'}</Pill>}
                  </td>
                  <td className="px-3 py-2 text-xs text-text-secondary">{formatDay(r.postingDate)}</td>
                  <td className="px-3 py-2 text-xs text-text-secondary">
                    {r.expirationDate
                      ? (expired ? <Pill tone="red">{t('osUpdates.catalog.expired', { date: formatDay(r.expirationDate) }) || `Expired ${formatDay(r.expirationDate)}`}</Pill> : formatDay(r.expirationDate))
                      : '—'}
                  </td>
                  <td className="px-3 py-2 text-right tabular-nums text-text-secondary">{r.supportedDevices.length}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
