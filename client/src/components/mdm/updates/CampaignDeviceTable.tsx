import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { ChevronLeft, ChevronRight, UserX } from 'lucide-react';
import {
  OS_CAMPAIGN_DEVICE_STATES, OS_INELIGIBLE_REASONS, type OsCampaignDeviceState,
} from '@obligarth/shared';
import { osUpdatesApi, type OsCampaignDeviceFilter, type OsCampaignDevicePage, type OsCampaignDeviceSort } from '@/api/osUpdates.api';
import { ChoicePill, Pill, errorToast, type PillTone } from '@/components/mdm/apps/appsUi';
import { formatDateTime } from '@/components/mdm/PlatformIcon';
import { SortTh, nextSort, type SortState } from './updatesUi';

// The devices of a campaign (P0-8 §6): filtered by state and by reason, sorted, a page of 100 at a time; a row opens
// the device. A device of a live campaign may be excluded (mdm.updates.manage).

const STATE_FALLBACK: Record<OsCampaignDeviceState, string> = {
  waiting: 'Waiting', ineligible: 'Ineligible', excluded: 'Excluded', scheduled: 'Scheduled', acknowledged: 'Acknowledged',
  downloading: 'Downloading', prepared: 'Prepared', installing: 'Installing', failed: 'Failed', updated: 'Updated', overdue: 'Overdue', left: 'Left',
};
const REASON_FALLBACK: Record<string, string> = {
  platform: 'Other platform', user_enrollment: 'User Enrollment', os_below_17: 'Below iOS 17', ddm_inactive: 'Declarative management inactive',
  type_unsupported: 'Device type not supported', model_unsupported: 'Model not supported', downgrade: 'Would be a downgrade',
  release_expired: 'Release expired before the deadline', other_campaign: 'In another campaign', policy_enforcement: 'Update enforced by a policy',
  declaration_invalid: 'Declaration refused by the device', install_failed: 'Installation failed',
};

export const STATE_TONE: Record<OsCampaignDeviceState, PillTone> = {
  waiting: 'gray', ineligible: 'amber', excluded: 'gray', scheduled: 'violet', acknowledged: 'blue', downloading: 'blue', prepared: 'blue',
  installing: 'blue', failed: 'red', updated: 'green', overdue: 'red', left: 'gray',
};

export const stateLabel = (t: TFunction, s: string): string =>
  t(`osUpdates.states.${s}`) || STATE_FALLBACK[s as OsCampaignDeviceState] || s;

/** A reason code (ineligibility or failure, codes only: never a text of the device). */
export const reasonLabel = (t: TFunction, r: string): string => t(`osUpdates.reasons.${r}`, { defaultValue: '' }) || REASON_FALLBACK[r] || r;

const FILTER_REASONS = [...OS_INELIGIBLE_REASONS, 'declaration_invalid', 'install_failed'];

export function CampaignDeviceTable({ uuid, version, canExclude, onExclude }: {
  uuid: string; version: number; canExclude: boolean; onExclude: (deviceId: number, label: string) => void;
}) {
  const { t } = useTranslation();
  const [state, setState] = useState<OsCampaignDeviceState | null>(null);
  const [reason, setReason] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<SortState<OsCampaignDeviceSort>>({ key: 'ring', dir: 'asc' });
  const [data, setData] = useState<OsCampaignDevicePage | null>(null);

  const load = useCallback(async () => {
    const f: OsCampaignDeviceFilter = { page, sort: sort.key, dir: sort.dir };
    if (state) f.state = state;
    if (reason) f.reason = reason;
    try { setData(await osUpdatesApi.devices(uuid, f)); } catch (err) { errorToast(err); }
  }, [uuid, page, sort, state, reason]);
  // `version` changes on every live update of the campaign: the page is read again.
  useEffect(() => { void load(); }, [load, version]);

  const onSort = (k: OsCampaignDeviceSort) => { setSort(nextSort(sort, k)); setPage(1); };
  const pages = data ? Math.max(1, Math.ceil(data.total / data.pageSize)) : 1;
  const live = canExclude;

  return (
    <div className="space-y-3" data-testid="os-campaign-devices">
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={t('osUpdates.detail.filterState') || 'State'}>
        <span className="text-xs text-text-muted">{t('osUpdates.detail.filterState') || 'State'}</span>
        <ChoicePill active={state === null} onClick={() => { setState(null); setPage(1); }}>{t('osUpdates.detail.all') || 'All'}</ChoicePill>
        {OS_CAMPAIGN_DEVICE_STATES.map((s) => (
          <ChoicePill key={s} active={state === s} onClick={() => { setState(state === s ? null : s); setPage(1); }}>{stateLabel(t, s)}</ChoicePill>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label={t('osUpdates.detail.filterReason') || 'Reason'}>
        <span className="text-xs text-text-muted">{t('osUpdates.detail.filterReason') || 'Reason'}</span>
        <ChoicePill active={reason === null} onClick={() => { setReason(null); setPage(1); }}>{t('osUpdates.detail.all') || 'All'}</ChoicePill>
        {FILTER_REASONS.map((r) => (
          <ChoicePill key={r} active={reason === r} onClick={() => { setReason(reason === r ? null : r); setPage(1); }}>{reasonLabel(t, r)}</ChoicePill>
        ))}
      </div>

      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <SortTh sort={sort} k="device" onSort={onSort} className="px-4">{t('osUpdates.detail.device') || 'Device'}</SortTh>
              <SortTh sort={sort} k="ring" onSort={onSort}>{t('osUpdates.campaigns.ring') || 'Ring'}</SortTh>
              <SortTh sort={sort} k="state" onSort={onSort}>{t('osUpdates.campaigns.state') || 'State'}</SortTh>
              <SortTh sort={sort} k="reason" onSort={onSort}>{t('osUpdates.detail.reason') || 'Reason'}</SortTh>
              <th className="font-medium px-3 py-2">{t('osUpdates.detail.version') || 'Version'}</th>
              <SortTh sort={sort} k="deadline" onSort={onSort}>{t('osUpdates.campaigns.deadline') || 'Deadline'}</SortTh>
              <SortTh sort={sort} k="last_status" onSort={onSort}>{t('osUpdates.detail.lastStatus') || 'Last status'}</SortTh>
              {live && <th className="px-4 py-2" aria-label={t('osUpdates.actions.exclude') || 'Exclude'} />}
            </tr>
          </thead>
          <tbody>
            {data && data.devices.length === 0 && (
              <tr><td colSpan={8} className="px-4 py-6 text-center text-text-muted">{t('osUpdates.detail.noDevice') || 'No device.'}</td></tr>
            )}
            {data?.devices.map((d) => {
              const label = d.label || `#${d.deviceId}`;
              return (
                <tr key={d.deviceId} className="border-t border-border/50 hover:bg-bg-tertiary" data-testid="os-campaign-device-row">
                  <td className="px-4 py-2 min-w-[140px]">
                    <Link to={`/devices/${d.deviceId}`} className="font-medium text-text-primary hover:underline">{label}</Link>
                    {d.model && <span className="block text-[11px] text-text-muted">{d.model}</span>}
                  </td>
                  <td className="px-3 py-2 text-xs tabular-nums text-text-secondary">{d.ringPosition ?? '—'}</td>
                  <td className="px-3 py-2"><Pill tone={STATE_TONE[d.state] ?? 'gray'}>{stateLabel(t, d.state)}</Pill></td>
                  <td className="px-3 py-2 text-xs text-text-secondary">{d.reason ? reasonLabel(t, d.reason) : '—'}</td>
                  <td className="px-3 py-2 font-mono text-xs text-text-secondary whitespace-nowrap">
                    {d.osVersionAtJoin && d.osVersionAtJoin !== d.osVersion ? `${d.osVersionAtJoin} → ` : ''}{d.osVersion ?? '—'}
                  </td>
                  <td className="px-3 py-2 text-xs text-text-secondary whitespace-nowrap">{d.deadlineLocal ? d.deadlineLocal.replace('T', ' ').slice(0, 16) : '—'}</td>
                  <td className="px-3 py-2 text-xs text-text-muted whitespace-nowrap">{formatDateTime(d.lastStatusAt)}</td>
                  {live && (
                    <td className="px-4 py-2 text-right">
                      {!['excluded', 'left', 'updated'].includes(d.state) && (
                        <button type="button" onClick={() => onExclude(d.deviceId, label)} data-testid="os-campaign-exclude"
                          aria-label={`${t('osUpdates.actions.exclude') || 'Exclude'} ${label}`} title={t('osUpdates.actions.exclude') || 'Exclude'}
                          className="rounded-lg p-1.5 text-text-muted hover:bg-bg-hover hover:text-red-400 coarse:min-h-10 coarse:min-w-10">
                          <UserX size={15} />
                        </button>
                      )}
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {data && data.total > data.pageSize && (
        <div className="flex items-center justify-end gap-2 text-xs text-text-muted">
          <span>{t('osUpdates.detail.page', { page, pages }) || `Page ${page} of ${pages}`}</span>
          <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label={t('osUpdates.detail.previousPage') || 'Previous page'}
            className="rounded-lg p-1.5 hover:bg-bg-tertiary disabled:opacity-40 coarse:min-h-10 coarse:min-w-10"><ChevronLeft size={15} /></button>
          <button type="button" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label={t('osUpdates.detail.nextPage') || 'Next page'}
            className="rounded-lg p-1.5 hover:bg-bg-tertiary disabled:opacity-40 coarse:min-h-10 coarse:min-w-10"><ChevronRight size={15} /></button>
        </div>
      )}
    </div>
  );
}
