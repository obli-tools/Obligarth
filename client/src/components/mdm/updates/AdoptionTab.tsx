import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { RefreshCw } from 'lucide-react';
import { SocketEvents, type DeviceGroupTreeNode, type OsAdoptionHistoryResult, type OsAdoptionLive, type OsAdoptionLiveRow } from '@obligarth/shared';
import { osUpdatesApi } from '@/api/osUpdates.api';
import { groupsApi } from '@/api/groups.api';
import { registerSocketListener } from '@/socket/socketListeners';
import { GroupPicker } from '@/components/common/GroupPicker';
import { platformLabel } from '@/components/mdm/PlatformIcon';
import { ChoicePill, Pill, errorToast } from '@/components/mdm/apps/appsUi';
import { trCode } from '@/utils/apiError';
import { TrendBars, type TrendDay } from './TrendBars';
import { SortTh, compareVersions, nextSort, pct, type SortState } from './updatesUi';

// The Adoption tab of the Updates page (P0-8 §6): the enrolled devices by platform, major version and version, with
// the latest release their models support (GDMF catalog), the 90-day trend from the daily snapshots, and for Android
// the versions, the age of the security patch and the system update status. A group filter narrows the live counts
// (the trend is the tenant's: snapshots are taken per tenant).

type SortKey = 'version' | 'devices';
const PATCH_ORDER = ['0-30', '31-90', '91-180', '>180', 'unknown'];

function majorOf(bucket: string): string | null {
  const m = /^(\d+)/.exec(bucket);
  return m ? m[1] : null;
}

/** The trend of one platform: per day, the devices per major version (Android patch buckets left out). */
function trendOf(history: OsAdoptionHistoryResult | null, platform: string): { days: TrendDay[]; series: string[] } {
  const h = history?.history.find((x) => x.platform === platform);
  if (!h) return { days: [], series: [] };
  const majors = new Set<string>();
  const days = h.days.map((d) => {
    const values: Record<string, number> = {};
    for (const r of d.rows) {
      if (r.bucket.startsWith('patch:')) continue;
      const m = majorOf(r.bucket) ?? '?';
      majors.add(m);
      values[m] = (values[m] ?? 0) + r.devices;
    }
    return { day: d.day, values };
  });
  return { days, series: [...majors].sort((a, b) => compareVersions(a, b)) };
}

export function AdoptionTab() {
  const { t } = useTranslation();
  const [live, setLive] = useState<OsAdoptionLive | null>(null);
  const [history, setHistory] = useState<OsAdoptionHistoryResult | null>(null);
  const [tree, setTree] = useState<DeviceGroupTreeNode[]>([]);
  const [groupId, setGroupId] = useState<number | null>(null);
  const [platform, setPlatform] = useState<string | null>(null);
  const [trendPlatform, setTrendPlatform] = useState<string | null>(null);
  const [sort, setSort] = useState<SortState<SortKey>>({ key: 'version', dir: 'desc' });
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [l, hi] = await Promise.all([osUpdatesApi.adoption({ groupId }), osUpdatesApi.history(90)]);
      setLive(l);
      setHistory(hi);
    } catch (err) {
      errorToast(err);
    } finally {
      setLoading(false);
    }
  }, [groupId]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => { groupsApi.tree().then(setTree).catch(() => setTree([])); }, []);
  useEffect(() => registerSocketListener(SocketEvents.OS_UPDATE_CHANGED, () => { void load(); }), [load]);

  const platforms = useMemo(() => [...new Set((live?.rows ?? []).map((r) => r.platform))].sort(), [live]);
  const totals = useMemo(() => {
    const m: Record<string, number> = {};
    for (const r of live?.rows ?? []) m[r.platform] = (m[r.platform] ?? 0) + r.devices;
    return m;
  }, [live]);

  // Platform → major → rows, each level sorted.
  const groups = useMemo(() => {
    const rows = (live?.rows ?? []).filter((r) => !platform || r.platform === platform);
    const cmp = (a: OsAdoptionLiveRow, b: OsAdoptionLiveRow): number => {
      const d = sort.key === 'devices' ? a.devices - b.devices : compareVersions(a.osVersion, b.osVersion);
      return sort.dir === 'asc' ? d : -d;
    };
    const byPlatform = new Map<string, Map<string, OsAdoptionLiveRow[]>>();
    for (const r of rows) {
      const majors = byPlatform.get(r.platform) ?? new Map<string, OsAdoptionLiveRow[]>();
      const k = r.major == null ? '?' : String(r.major);
      majors.set(k, [...(majors.get(k) ?? []), r]);
      byPlatform.set(r.platform, majors);
    }
    return [...byPlatform.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([p, majors]) => ({
      platform: p,
      majors: [...majors.entries()].map(([major, list]) => ({ major, rows: list.slice().sort(cmp), devices: list.reduce((n, r) => n + r.devices, 0) }))
        .sort((a, b) => {
          const d = sort.key === 'devices' ? a.devices - b.devices : compareVersions(a.major === '?' ? null : a.major, b.major === '?' ? null : b.major);
          return sort.dir === 'asc' ? d : -d;
        }),
    }));
  }, [live, platform, sort]);

  const trendPlatforms = useMemo(() => (history?.history ?? []).map((x) => x.platform).sort(), [history]);
  const tp = trendPlatform && trendPlatforms.includes(trendPlatform) ? trendPlatform : (trendPlatforms.includes('ios') ? 'ios' : trendPlatforms[0] ?? null);
  const trend = useMemo(() => (tp ? trendOf(history, tp) : { days: [], series: [] }), [history, tp]);
  const android = live?.android;
  const androidTotal = (android?.byVersion ?? []).reduce((n, r) => n + r.devices, 0);

  const statusPill = (r: OsAdoptionLiveRow) => {
    if (r.platform === 'android') return null;
    if (r.devices > 0 && r.onLatest === r.devices) return <Pill tone="green">{t('osUpdates.adoption.upToDate') || 'Up to date'}</Pill>;
    if (r.osVersion && r.latestVersions[0] === r.osVersion) return <Pill tone="blue">{t('osUpdates.adoption.latest') || 'Latest'}</Pill>;
    if (r.unknownModel === r.devices) return <Pill tone="gray">{t('osUpdates.adoption.unknownModel') || 'Model not in the catalog'}</Pill>;
    return null;
  };

  return (
    <div className="space-y-5" data-testid="os-adoption">
      <div className="flex flex-wrap items-center gap-2">
        <ChoicePill active={platform === null} onClick={() => setPlatform(null)}>{t('osUpdates.adoption.allPlatforms') || 'All platforms'}</ChoicePill>
        {platforms.map((p) => (
          <ChoicePill key={p} active={platform === p} onClick={() => setPlatform(p)}>{platformLabel(p)}</ChoicePill>
        ))}
        <div className="w-full sm:w-64 sm:ml-auto">
          <GroupPicker value={groupId} onChange={setGroupId} tree={tree} placeholder={t('osUpdates.adoption.allGroups') || 'All groups'}
            sheetTitle={t('osUpdates.adoption.group') || 'Group'} />
        </div>
        <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
          className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
        </button>
      </div>

      <div className="text-sm text-text-muted" data-testid="os-adoption-total">
        {t('osUpdates.adoption.total', { count: live?.total ?? 0 }) || `${live?.total ?? 0} enrolled devices`}
      </div>

      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <SortTh sort={sort} k="version" onSort={(k) => setSort(nextSort(sort, k))} className="px-4">{t('osUpdates.adoption.version') || 'Version'}</SortTh>
              <SortTh sort={sort} k="devices" onSort={(k) => setSort(nextSort(sort, k))} className="text-right">{t('osUpdates.adoption.devices') || 'Devices'}</SortTh>
              <th className="font-medium px-3 py-2 text-right">{t('osUpdates.adoption.share') || 'Share'}</th>
              <th className="font-medium px-3 py-2">{t('osUpdates.adoption.status') || 'Status'}</th>
              <th className="font-medium px-4 py-2">{t('osUpdates.adoption.gap') || 'Gap with the latest supported'}</th>
            </tr>
          </thead>
          <tbody>
            {groups.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-text-muted">{t('osUpdates.adoption.empty') || 'No enrolled device.'}</td></tr>
            )}
            {groups.map((g) => [
              <tr key={`p-${g.platform}`} className="border-t border-border/50 bg-bg-tertiary/40">
                <td colSpan={5} className="px-4 py-2 text-xs font-semibold uppercase tracking-wide text-text-secondary">
                  {platformLabel(g.platform)} · <span className="tabular-nums">{totals[g.platform] ?? 0}</span>
                </td>
              </tr>,
              ...g.majors.flatMap((m) => [
                <tr key={`m-${g.platform}-${m.major}`} className="border-t border-border/50">
                  <td className="px-4 py-1.5 text-xs font-medium text-text-muted">
                    {m.major === '?' ? (t('osUpdates.adoption.unknownVersion') || 'Unknown version') : (t('osUpdates.adoption.major', { major: m.major }) || `Version ${m.major}`)}
                  </td>
                  <td className="px-3 py-1.5 text-right text-xs tabular-nums text-text-muted">{m.devices}</td>
                  <td className="px-3 py-1.5 text-right text-xs tabular-nums text-text-muted">{pct(m.devices, totals[g.platform] ?? 0)}</td>
                  <td colSpan={2} />
                </tr>,
                ...m.rows.map((r) => (
                  <tr key={`r-${g.platform}-${r.osVersion ?? '?'}`} className="border-t border-border/30 hover:bg-bg-tertiary" data-testid="os-adoption-row"
                    data-platform={r.platform} data-version={r.osVersion ?? ''}>
                    <td className="px-4 py-2 pl-8 font-mono text-xs text-text-primary">{r.osVersion ?? '—'}</td>
                    <td className="px-3 py-2 text-right tabular-nums text-text-primary" data-testid="os-adoption-count">{r.devices}</td>
                    <td className="px-3 py-2 text-right tabular-nums text-text-secondary">{pct(r.devices, totals[g.platform] ?? 0)}</td>
                    <td className="px-3 py-2">{statusPill(r)}</td>
                    <td className="px-4 py-2 text-xs text-text-secondary">
                      {r.platform === 'android' ? '—' : r.behind > 0
                        ? (t('osUpdates.adoption.behind', { count: r.behind, gap: r.maxGap, latest: r.latestVersions[0] ?? '—' })
                          || `${r.behind} behind (up to ${r.maxGap} releases, latest ${r.latestVersions[0] ?? '—'})`)
                        : '—'}
                    </td>
                  </tr>
                )),
              ]),
            ])}
          </tbody>
        </table>
      </div>

      <section className="space-y-2 rounded-xl bg-bg-secondary p-4">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold text-text-primary">{t('osUpdates.trend.title') || 'Trend over 90 days'}</h2>
          <div className="ml-auto flex flex-wrap gap-1.5">
            {trendPlatforms.map((p) => (
              <ChoicePill key={p} active={tp === p} onClick={() => setTrendPlatform(p)}>{platformLabel(p)}</ChoicePill>
            ))}
          </div>
        </div>
        {history?.restricted ? (
          <p className="text-sm text-text-muted" data-testid="os-trend-restricted">
            {t('osUpdates.trend.restricted') || 'The history covers the whole tenant: it is shown only to those who see every device.'}
          </p>
        ) : trend.days.length === 0 ? (
          <p className="text-sm text-text-muted">{t('osUpdates.trend.empty') || 'No snapshot yet: the first one is taken during the night.'}</p>
        ) : (
          <TrendBars days={trend.days} series={trend.series} title={`${t('osUpdates.trend.title') || 'Trend over 90 days'} · ${platformLabel(tp)}`}
            seriesLabel={(s) => (s === '?' ? (t('osUpdates.adoption.unknownVersion') || 'Unknown version') : (t('osUpdates.adoption.major', { major: s }) || `Version ${s}`))} />
        )}
      </section>

      {android && androidTotal > 0 && (!platform || platform === 'android') && (
        <section className="grid gap-4 md:grid-cols-3" data-testid="os-adoption-android">
          <BarList title={t('osUpdates.android.byVersion') || 'Android versions'} total={androidTotal}
            items={android.byVersion.slice().sort((a, b) => compareVersions(b.osVersion, a.osVersion))
              .map((r) => ({ key: r.osVersion ?? '?', label: r.osVersion ? `Android ${r.osVersion}` : (t('osUpdates.adoption.unknownVersion') || 'Unknown version'), n: r.devices }))} />
          <BarList title={t('osUpdates.android.patchAge') || 'Age of the security patch'} total={androidTotal}
            items={android.byPatchAge.slice().sort((a, b) => PATCH_ORDER.indexOf(a.bucket) - PATCH_ORDER.indexOf(b.bucket))
              .map((r) => ({ key: r.bucket, label: r.bucket === 'unknown' ? (t('osUpdates.android.patchUnknown') || 'Not reported') : (t('osUpdates.android.patchDays', { range: r.bucket }) || `${r.bucket} days`), n: r.devices, tone: r.bucket === '>180' ? 'bg-red-400' : r.bucket === '91-180' ? 'bg-amber-400' : undefined }))} />
          <BarList title={t('osUpdates.android.updateStatus') || 'System update status'} total={androidTotal}
            items={android.byUpdateStatus.map((r) => ({ key: r.status ?? 'none',
              label: r.status ? trCode(`osUpdates.android.status.${r.status}`, r.status) : (t('osUpdates.android.statusNone') || 'Not reported'), n: r.devices }))} />
        </section>
      )}
    </div>
  );
}

function BarList({ title, items, total }: { title: string; total: number; items: { key: string; label: string; n: number; tone?: string }[] }) {
  return (
    <div className="rounded-xl bg-bg-secondary p-4">
      <h3 className="mb-2 text-sm font-semibold text-text-primary">{title}</h3>
      <ul className="space-y-1.5">
        {items.map((it) => (
          <li key={it.key} className="rounded-md px-1 py-0.5 hover:bg-bg-tertiary">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="truncate text-text-secondary">{it.label}</span>
              <span className="tabular-nums text-text-primary">{it.n} <span className="text-text-muted">· {pct(it.n, total)}</span></span>
            </div>
            <div className="mt-1 h-1.5 rounded-full bg-bg-tertiary" aria-hidden>
              <div className={`h-1.5 rounded-full ${it.tone ?? 'bg-accent'}`} style={{ width: total ? `${(it.n / total) * 100}%` : 0 }} />
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
