import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { ArrowLeft, Download, ExternalLink } from 'lucide-react';
import { OS_UPDATE_CAPABILITY, SocketEvents, type OsCampaign, type OsCampaignRing } from '@obligarth/shared';
import { osUpdatesApi, type OsCampaignActionResult } from '@/api/osUpdates.api';
import { registerSocketListener } from '@/socket/socketListeners';
import { useAuthStore } from '@/store/authStore';
import { Button } from '@/components/common/Button';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { LoadingSpinner } from '@/components/common/LoadingSpinner';
import { PageContainer } from '@/components/common/PageContainer';
import { formatDateTime } from '@/components/mdm/PlatformIcon';
import { Pill, errorToast } from '@/components/mdm/apps/appsUi';
import { apiErrorMessage } from '@/utils/apiError';
import { CampaignStatePill, campaignProgress } from './CampaignsTab';
import { CampaignDeviceTable, STATE_TONE, stateLabel } from './CampaignDeviceTable';

// The detail of a campaign (P0-8 §6): its state, the progress of every ring, the table of its devices, and the
// actions its state allows to a holder of mdm.updates.manage: pause, resume (step-up), next ring (step-up or second
// approver), emergency stop, cancellation, exclusion of a device, CSV export. Refreshed on OS_UPDATE_CHANGED.

const BAR_STATES = ['updated', 'installing', 'downloading', 'prepared', 'acknowledged', 'scheduled', 'overdue', 'failed'] as const;
const BAR_COLOR: Record<typeof BAR_STATES[number], string> = {
  updated: 'bg-green-400', installing: 'bg-blue-400', downloading: 'bg-blue-300', prepared: 'bg-blue-300', acknowledged: 'bg-blue-200',
  scheduled: 'bg-violet-300', overdue: 'bg-red-300', failed: 'bg-red-500',
};

function RingProgress({ ring }: { ring: OsCampaignRing }) {
  const { t } = useTranslation();
  const counts = ring.counts ?? {};
  const p = campaignProgress({ counts });
  return (
    <div className="space-y-1.5" data-testid="os-ring-progress">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-medium text-text-primary">{ring.position}. {ring.name}</span>
        <Pill tone={ring.state === 'active' ? 'blue' : ring.state === 'completed' ? 'green' : 'gray'}>{t(`osUpdates.ringStates.${ring.state}`) || ring.state}</Pill>
        <span className="text-xs text-text-muted">
          {ring.deadlineLocal
            ? `${t('osUpdates.campaigns.deadline') || 'Deadline'} ${ring.deadlineLocal.replace('T', ' ').slice(0, 16)}`
            : `${t('osUpdates.detail.deadlineOffset', { days: ring.deadlineOffsetDays, time: ring.deadlineTime.slice(0, 5) }) || `D+${ring.deadlineOffsetDays} ${ring.deadlineTime.slice(0, 5)}`}`}
        </span>
        <span className="ml-auto text-xs tabular-nums text-text-secondary">{p.updated}/{p.members}</span>
      </div>
      <div className="flex h-2 overflow-hidden rounded-full bg-bg-tertiary" role="img"
        aria-label={t('osUpdates.detail.ringBar', { updated: p.updated, members: p.members }) || `${p.updated} of ${p.members} updated`}>
        {p.members > 0 && BAR_STATES.map((s) => (counts[s] ? (
          <div key={s} className={BAR_COLOR[s]} style={{ width: `${((counts[s] ?? 0) / p.members) * 100}%` }} title={`${stateLabel(t, s)}: ${counts[s]}`} />
        ) : null))}
      </div>
      {Object.keys(counts).length > 0 && (
        <ul className="flex flex-wrap gap-1">
          {Object.entries(counts).filter(([, n]) => n).map(([s, n]) => (
            <li key={s}><Pill tone={STATE_TONE[s as keyof typeof STATE_TONE] ?? 'gray'}>{stateLabel(t, s)} · {n}</Pill></li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function CampaignDetail({ uuid }: { uuid: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const confirm = useConfirm();
  const { isAdmin, permissions } = useAuthStore();
  const canManage = isAdmin() || (permissions?.tenantCapabilities ?? []).includes(OS_UPDATE_CAPABILITY);
  const [campaign, setCampaign] = useState<OsCampaign | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setCampaign(await osUpdatesApi.get(uuid));
      setError(null);
      setVersion((v) => v + 1);
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }, [uuid]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => registerSocketListener(SocketEvents.OS_UPDATE_CHANGED, (payload: unknown) => {
    const uuids = (payload as { campaignUuids?: string[] } | null)?.campaignUuids;
    if (!Array.isArray(uuids) || uuids.includes(uuid)) void load();
  }), [load, uuid]);

  const run = async (key: string, fn: () => Promise<unknown>, done?: string) => {
    setBusy(key);
    try {
      const r = await fn();
      const action = r as OsCampaignActionResult | undefined;
      if (action && typeof action === 'object' && 'pendingApproval' in action && action.pendingApproval) {
        toast.success(t('osUpdates.detail.approvalSent', { id: action.approvalId }) || `Approval request #${action.approvalId} sent`, { duration: 8000 });
      } else if (done) toast.success(done);
      await load();
    } catch (err) {
      errorToast(err);
    } finally {
      setBusy(null);
    }
  };

  if (error) return <PageContainer><p className="text-sm text-red-400">{error}</p></PageContainer>;
  if (!campaign) return <PageContainer><LoadingSpinner /></PageContainer>;

  const c = campaign;
  const live = ['scheduled', 'running', 'paused'].includes(c.state);
  const nextRing = c.state === 'scheduled' ? c.rings.find((r) => r.position === 1 && r.state === 'pending')
    : c.state === 'running' && !c.enforcementWithdrawn ? c.rings.find((r) => r.position === (c.currentRing ?? 0) + 1 && r.state === 'pending') : undefined;

  const halt = async () => {
    const ok = await confirm({
      title: t('osUpdates.actions.halt') || 'Emergency stop',
      message: t('osUpdates.detail.haltConfirm') || 'The update declaration is withdrawn from every device at its next synchronisation and the campaign is paused. Continue?',
      confirmLabel: t('osUpdates.actions.halt') || 'Emergency stop', danger: true,
    });
    if (ok) await run('halt', () => osUpdatesApi.halt(c.uuid), t('osUpdates.detail.halted') || 'Declarations withdrawn');
  };
  const cancel = async () => {
    const ok = await confirm({
      title: t('osUpdates.actions.cancel') || 'Cancel the campaign',
      message: t('osUpdates.detail.cancelConfirm') || 'The campaign ends for good and its declarations are withdrawn. Continue?',
      confirmLabel: t('osUpdates.actions.cancel') || 'Cancel the campaign', danger: true,
    });
    if (ok) await run('cancel', () => osUpdatesApi.cancel(c.uuid), t('osUpdates.detail.cancelled') || 'Campaign cancelled');
  };
  const remove = async () => {
    const ok = await confirm({ message: t('osUpdates.detail.deleteConfirm') || 'Delete this draft?', danger: true });
    if (!ok) return;
    try { await osUpdatesApi.remove(c.uuid); navigate('/updates?tab=campaigns'); } catch (err) { errorToast(err); }
  };
  const exclude = async (deviceId: number, label: string) => {
    const ok = await confirm({ message: t('osUpdates.detail.excludeConfirm', { device: label }) || `Exclude ${label} from the campaign?`, danger: true,
      confirmLabel: t('osUpdates.actions.exclude') || 'Exclude' });
    if (ok) await run(`exclude:${deviceId}`, () => osUpdatesApi.exclude(c.uuid, deviceId), t('osUpdates.detail.excluded') || 'Device excluded');
  };

  return (
    <PageContainer className="space-y-5" data-testid="os-campaign-detail">
      <Link to="/updates?tab=campaigns" className="inline-flex items-center gap-1.5 text-sm text-text-muted hover:text-text-primary">
        <ArrowLeft size={14} />{t('osUpdates.campaigns.back') || 'Campaigns'}
      </Link>
      <div className="space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-bold text-text-primary break-all">{c.name}</h1>
          <CampaignStatePill state={c.state} />
          {c.pauseReason && <Pill tone="amber">{t(`osUpdates.detail.pauseReason.${c.pauseReason}`) || c.pauseReason}</Pill>}
          {c.enforcementWithdrawn && <Pill tone="red">{t('osUpdates.campaigns.halted') || 'Halted'}</Pill>}
        </div>
        <p className="text-sm text-text-muted">
          <span className="font-mono">{c.osFamily} {c.targetVersion}{c.targetBuild ? ` (${c.targetBuild})` : ''}</span>
          {c.startedAt && <> · {t('osUpdates.campaigns.startedAt') || 'Started'} {formatDateTime(c.startedAt)}</>}
          {c.detailsUrl && (
            <> · <a href={c.detailsUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
              {t('osUpdates.detail.detailsLink') || 'Details'}<ExternalLink size={12} /></a></>
          )}
        </p>
      </div>

      {canManage && (
        <div className="flex flex-wrap gap-2" data-testid="os-campaign-actions">
          {c.state === 'draft' && (
            <>
              <Button size="sm" onClick={() => navigate(`/updates/campaigns/${c.uuid}/edit`)}>{t('osUpdates.actions.edit') || 'Continue the draft'}</Button>
              <Button size="sm" variant="danger" onClick={() => void remove()}>{t('osUpdates.actions.delete') || 'Delete'}</Button>
            </>
          )}
          {nextRing && (
            <Button size="sm" loading={busy === 'ring'} data-testid="os-action-next-ring"
              onClick={() => void run('ring', () => osUpdatesApi.startRing(c.uuid, nextRing.position), t('osUpdates.detail.ringStarted') || 'Ring started')}>
              {t('osUpdates.actions.startRing', { name: nextRing.name }) || `Start ring ${nextRing.name}`}
            </Button>
          )}
          {c.state === 'running' && (
            <Button size="sm" variant="secondary" loading={busy === 'pause'} data-testid="os-action-pause"
              onClick={() => void run('pause', () => osUpdatesApi.pause(c.uuid), t('osUpdates.detail.paused') || 'Campaign paused')}>
              {t('osUpdates.actions.pause') || 'Pause'}
            </Button>
          )}
          {c.state === 'paused' && (
            <Button size="sm" loading={busy === 'resume'} data-testid="os-action-resume"
              onClick={() => void run('resume', () => osUpdatesApi.resume(c.uuid), t('osUpdates.detail.resumed') || 'Campaign resumed')}>
              {t('osUpdates.actions.resume') || 'Resume'}
            </Button>
          )}
          {(c.state === 'running' || c.state === 'paused') && !c.enforcementWithdrawn && (
            <Button size="sm" variant="danger" loading={busy === 'halt'} data-testid="os-action-halt" onClick={() => void halt()}>
              {t('osUpdates.actions.halt') || 'Emergency stop'}
            </Button>
          )}
          {live && (
            <Button size="sm" variant="ghost" loading={busy === 'cancel'} data-testid="os-action-cancel" onClick={() => void cancel()}>
              {t('osUpdates.actions.cancel') || 'Cancel the campaign'}
            </Button>
          )}
        </div>
      )}
      {c.state !== 'draft' && (
        <a href={osUpdatesApi.exportCsvUrl(c.uuid)} download data-testid="os-campaign-export"
          className="inline-flex items-center gap-1.5 text-sm text-accent hover:underline">
          <Download size={14} />{t('osUpdates.actions.export') || 'Export (CSV)'}
        </a>
      )}

      <section className="space-y-4 rounded-xl bg-bg-secondary p-4">
        <h2 className="text-sm font-semibold text-text-primary">{t('osUpdates.detail.rings') || 'Rings'}</h2>
        {c.rings.map((r) => <RingProgress key={r.position} ring={r} />)}
      </section>

      {c.state !== 'draft' && (
        <section className="space-y-3">
          <h2 className="text-sm font-semibold text-text-primary">{t('osUpdates.detail.devices') || 'Devices'}</h2>
          <CampaignDeviceTable uuid={c.uuid} version={version} canExclude={canManage && live} onExclude={(id, label) => void exclude(id, label)} />
        </section>
      )}
    </PageContainer>
  );
}
