import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { Plus, RefreshCw } from 'lucide-react';
import { OS_UPDATE_CAPABILITY, SocketEvents, type OsCampaignState, type OsCampaignSummary } from '@obligarth/shared';
import { osUpdatesApi } from '@/api/osUpdates.api';
import { registerSocketListener } from '@/socket/socketListeners';
import { useAuthStore } from '@/store/authStore';
import { Button } from '@/components/common/Button';
import { formatDateTime } from '@/components/mdm/PlatformIcon';
import { Pill, errorToast, type PillTone } from '@/components/mdm/apps/appsUi';
import { SortTh, compareVersions, nextSort, type SortState } from './updatesUi';

// The Campaigns tab of the Updates page (P0-8 §6): the campaigns of the tenant with their state and their progress
// (devices updated / members). A row opens the campaign; a holder of mdm.updates.manage opens the wizard (T8).

type SortKey = 'name' | 'version' | 'state' | 'progress' | 'updated';

export const CAMPAIGN_STATE_TONE: Record<OsCampaignState, PillTone> = {
  draft: 'gray', scheduled: 'violet', running: 'blue', paused: 'amber', completed: 'green', cancelled: 'gray',
};

export function CampaignStatePill({ state }: { state: OsCampaignState }) {
  const { t } = useTranslation();
  const fallback: Record<OsCampaignState, string> = {
    draft: 'Draft', scheduled: 'Scheduled', running: 'Running', paused: 'Paused', completed: 'Completed', cancelled: 'Cancelled',
  };
  return <Pill tone={CAMPAIGN_STATE_TONE[state]}>{t(`osUpdates.campaignStates.${state}`) || fallback[state]}</Pill>;
}

/** Members of a campaign (devices that are neither ineligible, excluded nor left) and how many are updated. */
export function campaignProgress(c: Pick<OsCampaignSummary, 'counts'>): { updated: number; members: number } {
  const counts = c.counts ?? {};
  const members = Object.entries(counts).filter(([s]) => !['ineligible', 'excluded', 'left'].includes(s)).reduce((n, [, v]) => n + (v ?? 0), 0);
  return { updated: counts.updated ?? 0, members };
}

export function CampaignsTab() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [list, setList] = useState<OsCampaignSummary[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [sort, setSort] = useState<SortState<SortKey>>({ key: 'updated', dir: 'desc' });
  const { isAdmin, permissions } = useAuthStore();
  const canManage = isAdmin() || (permissions?.tenantCapabilities ?? []).includes(OS_UPDATE_CAPABILITY);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setList(await osUpdatesApi.list());
    } catch (err) {
      errorToast(err);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => registerSocketListener(SocketEvents.OS_UPDATE_CHANGED, () => { void load(); }), [load]);

  const rows = useMemo(() => {
    const order = ['running', 'paused', 'scheduled', 'draft', 'completed', 'cancelled'];
    const ratio = (c: OsCampaignSummary) => { const p = campaignProgress(c); return p.members ? p.updated / p.members : 0; };
    return (list ?? []).slice().sort((a, b) => {
      let d = 0;
      if (sort.key === 'name') d = a.name.localeCompare(b.name);
      else if (sort.key === 'version') d = compareVersions(a.targetVersion, b.targetVersion);
      else if (sort.key === 'state') d = order.indexOf(b.state) - order.indexOf(a.state);
      else if (sort.key === 'progress') d = ratio(a) - ratio(b);
      else d = a.updatedAt.localeCompare(b.updatedAt);
      return sort.dir === 'asc' ? d : -d;
    });
  }, [list, sort]);
  const onSort = (k: SortKey) => setSort(nextSort(sort, k));

  return (
    <div className="space-y-3" data-testid="os-campaigns">
      <div className="flex items-center justify-end gap-2">
        {canManage && (
          <Button size="sm" onClick={() => navigate('/updates/campaigns/new')} data-testid="os-campaign-new">
            <Plus size={14} className="mr-1" />{t('osUpdates.actions.newCampaign') || 'New campaign'}
          </Button>
        )}
        <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
          className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <SortTh sort={sort} k="name" onSort={onSort} className="px-4">{t('osUpdates.campaigns.name') || 'Name'}</SortTh>
              <SortTh sort={sort} k="version" onSort={onSort}>{t('osUpdates.campaigns.target') || 'Target'}</SortTh>
              <SortTh sort={sort} k="state" onSort={onSort}>{t('osUpdates.campaigns.state') || 'State'}</SortTh>
              <SortTh sort={sort} k="progress" onSort={onSort}>{t('osUpdates.campaigns.progress') || 'Progress'}</SortTh>
              <SortTh sort={sort} k="updated" onSort={onSort} className="px-4">{t('osUpdates.campaigns.updatedAt') || 'Changed'}</SortTh>
            </tr>
          </thead>
          <tbody>
            {list && rows.length === 0 && (
              <tr><td colSpan={5} className="px-4 py-6 text-center text-text-muted">{t('osUpdates.campaigns.empty') || 'No campaign yet.'}</td></tr>
            )}
            {rows.map((c) => {
              const p = campaignProgress(c);
              return (
                <tr key={c.uuid} className="border-t border-border/50 hover:bg-bg-tertiary cursor-pointer" data-testid="os-campaign-row"
                  onClick={() => navigate(`/updates/campaigns/${c.uuid}`)}>
                  <td className="px-4 py-2.5 text-text-primary">
                    <a href={`/updates/campaigns/${c.uuid}`} onClick={(e) => { e.preventDefault(); navigate(`/updates/campaigns/${c.uuid}`); }}
                      className="font-medium hover:underline">{c.name}</a>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-xs text-text-secondary">{c.osFamily} {c.targetVersion}{c.targetBuild ? ` (${c.targetBuild})` : ''}</td>
                  <td className="px-3 py-2.5">
                    <span className="inline-flex flex-wrap items-center gap-1">
                      <CampaignStatePill state={c.state} />
                      {c.enforcementWithdrawn && <Pill tone="red">{t('osUpdates.campaigns.halted') || 'Halted'}</Pill>}
                    </span>
                  </td>
                  <td className="px-3 py-2.5">
                    <div className="flex items-center gap-2 min-w-[140px]">
                      <div className="h-1.5 flex-1 rounded-full bg-bg-tertiary" aria-hidden>
                        <div className="h-1.5 rounded-full bg-green-400" style={{ width: p.members ? `${(p.updated / p.members) * 100}%` : 0 }} />
                      </div>
                      <span className="text-xs tabular-nums text-text-secondary">{p.updated}/{p.members}</span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-xs text-text-muted">{formatDateTime(c.updatedAt)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
