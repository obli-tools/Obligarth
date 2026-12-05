import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { AppWindow, Search } from 'lucide-react';
import type { AppCatalogEntry, AppStoreSearchResult, VppAssetView } from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import { integrationsApi } from '@/api/integrations.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { apiErrorCode, apiErrorMessage } from '@/utils/apiError';
import { ChoicePill, Pill, errorToast } from './appsUi';

// The tab "App Store" of the modal of adding an app (P0-7 §6): a search of the App Store (debounced, 2 characters at
// least), a result picked creates the app with no other input (the server looks the id up and fills the rest). A
// pasted App Store id or bundle id is looked up instead. Without a provider (503 storeSearchUnavailable) or without a
// result, the manual form of before stays available (App Store id, identifier, name).

const DEBOUNCE_MS = 400;
const STORE_ID_RE = /^[0-9]{1,20}$/;
const BUNDLE_ID_RE = /^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;
const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;

type Status = 'idle' | 'loading' | 'done' | 'unavailable' | 'busy' | 'error';

export function AppStoreSearch({ onCreated, onOpen }: { onCreated: (a: AppCatalogEntry) => void; onOpen: (appId: number) => void }) {
  const { t } = useTranslation();
  const [term, setTerm] = useState('');
  const [platform, setPlatform] = useState<'ios' | 'ipados'>('ios');
  const [results, setResults] = useState<AppStoreSearchResult[]>([]);
  const [status, setStatus] = useState<Status>('idle');
  const [message, setMessage] = useState<string | null>(null);
  const [creating, setCreating] = useState<string | null>(null);
  const [manual, setManual] = useState(false);
  const seq = useRef(0);

  useEffect(() => {
    const q = term.trim();
    if (q.length < 2) { setResults([]); setStatus('idle'); setMessage(null); return; }
    const mine = ++seq.current;
    const timer = setTimeout(() => {
      setStatus('loading');
      const request = STORE_ID_RE.test(q) ? mdmApi.lookupAppStore({ storeId: q })
        : BUNDLE_ID_RE.test(q) ? mdmApi.lookupAppStore({ bundleId: q })
          : mdmApi.searchAppStore(q, platform);
      request.then((list) => {
        if (mine !== seq.current) return;
        setResults(list);
        setStatus('done');
        setMessage(null);
      }).catch((err) => {
        if (mine !== seq.current) return;
        const code = apiErrorCode(err);
        setResults([]);
        setStatus(code === 'storeSearchUnavailable' ? 'unavailable' : code === 'storeSearchBusy' ? 'busy' : 'error');
        setMessage(apiErrorMessage(err));
        if (code === 'storeSearchUnavailable') setManual(true);
      });
    }, DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [term, platform]);

  const pick = async (r: AppStoreSearchResult) => {
    if (r.inCatalogAppId) { onOpen(r.inCatalogAppId); return; }
    setCreating(r.storeId);
    try {
      const a = await mdmApi.createApp({ kind: 'app_store', storeId: r.storeId });
      toast.success(t('apps.created') || 'App added to the catalog');
      onCreated(a);
    } catch (err) { errorToast(err); } finally { setCreating(null); }
  };

  const empty = status === 'done' && results.length === 0;
  const q = term.trim();
  return (
    <div className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[180px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-muted" />
          <input value={term} onChange={(e) => setTerm(e.target.value)} autoFocus spellCheck={false} autoCapitalize="off"
            aria-label={t('apps.storeSearch.label') || 'Search the App Store'}
            placeholder={t('apps.storeSearch.placeholder') || 'Name, App Store id or bundle id'}
            className="w-full rounded-lg bg-bg-tertiary py-2 pl-9 pr-3 text-sm text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 coarse:min-h-10" />
        </div>
        <div className="flex gap-1" role="group" aria-label={t('apps.storeSearch.platform') || 'Platform'}>
          <ChoicePill active={platform === 'ios'} onClick={() => setPlatform('ios')}>{t('apps.storeSearch.iphone') || 'iPhone'}</ChoicePill>
          <ChoicePill active={platform === 'ipados'} onClick={() => setPlatform('ipados')}>{t('apps.storeSearch.ipad') || 'iPad'}</ChoicePill>
        </div>
      </div>
      {q.length > 0 && q.length < 2 && <p className="text-xs text-text-muted">{t('apps.storeSearch.minChars') || 'Type at least 2 characters.'}</p>}
      {status === 'loading' && <p className="text-xs italic text-text-muted">{t('apps.storeSearch.searching') || 'Searching the App Store…'}</p>}
      {message && <p className={`text-xs ${status === 'unavailable' ? 'text-text-muted' : 'text-amber-500'}`} data-testid="store-search-message">{message}</p>}
      {empty && <p className="text-xs text-text-muted">{t('apps.storeSearch.noResult') || 'No app found. Check the name or the id, or add the app by hand.'}</p>}
      {results.length > 0 && (
        <ul className="max-h-[45vh] overflow-y-auto" data-testid="store-results">
          {results.map((r) => (
            <li key={r.storeId}>
              <button type="button" disabled={creating !== null} onClick={() => pick(r)} data-store-id={r.storeId}
                className="flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left transition-colors hover:bg-bg-tertiary disabled:opacity-60 coarse:min-h-12">
                {r.iconUrl
                  ? <img src={r.iconUrl} alt="" className="h-10 w-10 shrink-0 rounded-xl" loading="lazy" referrerPolicy="no-referrer" />
                  : <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-bg-tertiary"><AppWindow className="h-5 w-5 text-text-muted" /></span>}
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-text-primary">{r.name}</span>
                  <span className="block truncate text-xs text-text-muted">{r.seller || r.bundleId || r.storeId}</span>
                  <span className="mt-1 flex flex-wrap gap-1">
                    {r.supportedPlatforms.map((p) => <Pill key={p} tone="blue">{p === 'ipados' ? (t('apps.storeSearch.ipad') || 'iPad') : p === 'ios' ? (t('apps.storeSearch.iphone') || 'iPhone') : p}</Pill>)}
                    {r.free === true && <Pill tone="green">{t('apps.storeSearch.free') || 'Free'}</Pill>}
                    {r.free === false && <Pill tone="amber">{t('apps.storeSearch.paid') || 'Paid'}</Pill>}
                    {r.vppLicenses !== null && <Pill tone="violet">{t('apps.storeSearch.vppLicences', { count: r.vppLicenses }) || `${r.vppLicenses} licence(s) available`}</Pill>}
                    {r.inCatalogAppId && <Pill tone="gray">{t('apps.storeSearch.inCatalog') || 'Already in the catalog'}</Pill>}
                  </span>
                </span>
                <span className="shrink-0 text-xs font-medium text-accent">
                  {creating === r.storeId ? (t('common.loading') || 'Loading…') : r.inCatalogAppId ? (t('apps.storeSearch.open') || 'Open') : (t('apps.storeSearch.addThis') || 'Add')}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {!manual ? (
        <button type="button" onClick={() => setManual(true)} className="text-xs font-medium text-accent hover:underline">
          {t('apps.storeSearch.manual') || 'Add by hand (App Store id, identifier, name)'}
        </button>
      ) : (
        <ManualAppForm onCreated={onCreated} initialStoreId={STORE_ID_RE.test(q) ? q : ''} initialIdentifier={BUNDLE_ID_RE.test(q) ? q : ''} />
      )}
    </div>
  );
}

/** The manual form (the fallback): from a licence of the tenant, or an App Store id typed with its identifier and name. */
function ManualAppForm({ onCreated, initialStoreId, initialIdentifier }: { onCreated: (a: AppCatalogEntry) => void; initialStoreId: string; initialIdentifier: string }) {
  const { t } = useTranslation();
  const [assets, setAssets] = useState<VppAssetView[]>([]);
  const [assetId, setAssetId] = useState<number | null>(null);
  const [storeId, setStoreId] = useState(initialStoreId);
  const [kind, setKind] = useState<'app_store' | 'custom'>('app_store');
  const [identifier, setIdentifier] = useState(initialIdentifier);
  const [name, setName] = useState('');
  const [publisher, setPublisher] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => { integrationsApi.vppAssets().then((l) => setAssets(l.filter((a) => a.productType !== 'Book' && a.appId === null))).catch(() => setAssets([])); }, []);
  const sorted = useMemo(() => [...assets].sort((a, b) => a.adamId.localeCompare(b.adamId)), [assets]);
  const ok = STORE_ID_RE.test(storeId) && IDENTIFIER_RE.test(identifier.trim()) && name.trim().length > 0;
  const create = async () => {
    setBusy(true);
    try {
      const a = await mdmApi.createApp({ kind, storeId, identifier: identifier.trim(), name: name.trim(), publisher: publisher.trim() || null });
      toast.success(t('apps.created') || 'App added to the catalog');
      onCreated(a);
    } catch (err) { errorToast(err); } finally { setBusy(false); }
  };
  return (
    <div className="space-y-3 rounded-xl bg-bg-secondary p-3" data-testid="manual-app-form">
      <p className="text-xs font-semibold text-text-primary">{t('apps.storeSearch.manualTitle') || 'Add by hand'}</p>
      {sorted.length > 0 && (
        <div>
          <p className="text-xs text-text-muted">{t('apps.fromLicence') || 'From a licence of the tenant'}</p>
          <ul className="mt-1 max-h-32 overflow-y-auto">
            {sorted.map((a) => (
              <li key={a.id}>
                <button type="button" aria-pressed={assetId === a.id} onClick={() => { setAssetId(a.id); setStoreId(a.adamId); }}
                  className={`flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-xs hover:bg-bg-tertiary ${assetId === a.id ? 'bg-bg-tertiary text-text-primary' : 'text-text-secondary'}`}>
                  <span className="font-mono">{a.adamId}</span>
                  <span className="flex gap-1"><Pill>{a.pricingParam}</Pill>
                    <Pill tone="violet">{t('apps.licenceCounts', { available: a.availableCount, total: a.totalCount }) || `${a.availableCount} available of ${a.totalCount}`}</Pill></span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
        <Input label={t('apps.storeId') || 'App Store id'} inputMode="numeric" value={storeId} placeholder="1000000001"
          onChange={(e) => { setStoreId(e.target.value.trim()); setAssetId(null); }} />
        <div className="space-y-1">
          <span className="block text-sm font-medium text-text-secondary">{t('apps.kind') || 'Kind'}</span>
          <div className="flex flex-wrap gap-1 pt-1">
            <ChoicePill active={kind === 'app_store'} onClick={() => setKind('app_store')}>{t('apps.kindAppStore') || 'App Store'}</ChoicePill>
            <ChoicePill active={kind === 'custom'} onClick={() => setKind('custom')}>{t('apps.kindCustom') || 'Custom App (Apple Business)'}</ChoicePill>
          </div>
        </div>
      </div>
      <Input label={t('apps.identifier') || 'Identifier'} className="font-mono" value={identifier} placeholder="com.example.app" autoCapitalize="off" spellCheck={false}
        onChange={(e) => setIdentifier(e.target.value)} />
      <Input label={t('apps.name') || 'Name'} maxLength={255} value={name} onChange={(e) => setName(e.target.value)} />
      <Input label={t('apps.publisher') || 'Publisher'} maxLength={255} value={publisher} onChange={(e) => setPublisher(e.target.value)} />
      <p className="text-xs text-text-muted">{t('apps.addHelp') || 'The identifier is the bundle identifier of the app; it must match what the devices report. Without a licence, the app is listed but not installed.'}</p>
      <div className="flex justify-end">
        <Button size="sm" loading={busy} disabled={!ok} onClick={create}>{t('common.create') || 'Create'}</Button>
      </div>
    </div>
  );
}
