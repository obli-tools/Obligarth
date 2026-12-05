import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, ArrowLeft, Plus } from 'lucide-react';
import {
  OS_UPDATE_LIMITS, type OsAdoptionLive, type OsCampaign, type OsCampaignPreview, type OsIneligibleReason, type OsRelease,
} from '@obligarth/shared';
import { osUpdatesApi, type OsSmartGroupOption } from '@/api/osUpdates.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { LoadingSpinner } from '@/components/common/LoadingSpinner';
import { PageContainer } from '@/components/common/PageContainer';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { Pill, errorToast, formatDay } from '@/components/mdm/apps/appsUi';
import {
  RingEditor, defaultRingForms, latestDeadlineDays, newRingForm, ringFormsOf, ringInputsOf, ringTargetCount, type RingForm,
} from './RingEditor';
import { compareVersions } from './updatesUi';
import { reasonLabel } from './CampaignDeviceTable';

// The campaign wizard (P0-8 §6): (1) the target version from the catalog, (2) the rings and their targets, (3) the
// deadlines and thresholds, (4) the eligibility preview per ring, (5) the launch, under a step-up or sent to a second
// approver. The draft is saved at every step (created at the first, PATCH afterwards).

const STEPS = ['version', 'rings', 'schedule', 'preview', 'launch'] as const;
type Step = typeof STEPS[number];

const DAY = 86_400_000;
const majorOf = (v: string | null | undefined): number | null => {
  const m = /^(\d+)/.exec(v ?? '');
  return m ? Number(m[1]) : null;
};

export function CampaignWizard() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { uuid } = useParams<{ uuid?: string }>();
  const location = useLocation();
  // A draft created at the first step continues on its own URL, at the step that follows (navigation state).
  const [step, setStep] = useState<Step>(() => {
    const s = (location.state as { step?: string } | null)?.step;
    return (STEPS as readonly string[]).includes(s ?? '') ? (s as Step) : 'version';
  });
  const [campaign, setCampaign] = useState<OsCampaign | null>(null);
  const [loaded, setLoaded] = useState(!uuid);
  const [releases, setReleases] = useState<OsRelease[]>([]);
  const [adoption, setAdoption] = useState<OsAdoptionLive | null>(null);
  const [smartGroups, setSmartGroups] = useState<OsSmartGroupOption[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<OsCampaignPreview | null>(null);
  const [approvalId, setApprovalId] = useState<number | null>(null);

  // The form
  const [name, setName] = useState('');
  const [version, setVersion] = useState<{ v: string; build: string | null } | null>(null);
  const [detailsUrl, setDetailsUrl] = useState('');
  const [rings, setRings] = useState<RingForm[]>(defaultRingForms);
  const [autoAdvance, setAutoAdvance] = useState(true);
  const [successPct, setSuccessPct] = useState(Math.round(OS_UPDATE_LIMITS.advanceSuccessRatio * 100));
  const [failurePct, setFailurePct] = useState(Math.round(OS_UPDATE_LIMITS.pauseFailureRatio * 100));
  const [minGraceDays, setMinGraceDays] = useState<number>(OS_UPDATE_LIMITS.minGraceDays);

  const fill = useCallback((c: OsCampaign) => {
    setCampaign(c);
    setName(c.name);
    setVersion({ v: c.targetVersion, build: c.targetBuild });
    setDetailsUrl(c.detailsUrl ?? '');
    if (c.rings.length) setRings(ringFormsOf(c.rings));
    setAutoAdvance(c.autoAdvance);
    setSuccessPct(Math.round(c.advanceSuccessRatio * 100));
    setFailurePct(Math.round(c.pauseFailureRatio * 100));
    setMinGraceDays(c.minGraceDays);
  }, []);

  useEffect(() => {
    osUpdatesApi.releases('iOS').then((r) => setReleases(r.releases)).catch(errorToast);
    osUpdatesApi.adoption({ platform: 'ios' }).then(setAdoption).catch(() => setAdoption(null));
    osUpdatesApi.smartGroups().then(setSmartGroups).catch(() => setSmartGroups([]));
  }, []);
  useEffect(() => {
    if (!uuid) return;
    osUpdatesApi.get(uuid).then((c) => {
      if (c.state !== 'draft') { navigate(`/updates/campaigns/${c.uuid}`, { replace: true }); return; }
      fill(c);
      setLoaded(true);
    }).catch((err) => { errorToast(err); setLoaded(true); });
  }, [uuid, fill, navigate]);

  // The public releases not withdrawn, newest first; a version is chosen with its build.
  const offered = useMemo(() => releases.filter((r) => !r.withdrawnAt && r.setKind === 'public')
    .sort((a, b) => compareVersions(b.productVersion, a.productVersion)), [releases]);
  const chosen = offered.find((r) => r.productVersion === version?.v && (version?.build == null || r.build === version.build)) ?? null;

  // The warnings of the first step: another major version than most of the fleet, a release that expires first.
  const fleetMajor = useMemo(() => {
    const by = new Map<number, number>();
    for (const r of adoption?.rows ?? []) if (r.major !== null && r.platform !== 'android') by.set(r.major, (by.get(r.major) ?? 0) + r.devices);
    let best: number | null = null;
    for (const [m, n] of by) if (best === null || n > (by.get(best) ?? 0)) best = m;
    return best;
  }, [adoption]);
  const majorWarning = version && fleetMajor !== null && majorOf(version.v) !== fleetMajor;
  const latestDeadline = new Date(Date.now() + latestDeadlineDays(rings) * DAY);
  const expiryWarning = chosen?.expirationDate ? new Date(chosen.expirationDate).getTime() < latestDeadline.getTime() : false;

  const fail = (err: unknown) => { setError(null); errorToast(err); };

  const saveVersion = async (next: Step): Promise<boolean> => {
    if (!name.trim() || !version) { setError(t('osUpdates.wizard.versionRequired') || 'Give a name and choose a version.'); return false; }
    const url = detailsUrl.trim();
    if (url && !/^https:\/\/\S+$/.test(url)) { setError(t('osUpdates.wizard.urlInvalid') || 'The details link must start with https://'); return false; }
    const fields = { name: name.trim(), targetVersion: version.v, targetBuild: version.build, detailsUrl: url || null };
    if (!campaign) {
      const c = await osUpdatesApi.create(fields);
      fill(c);
      navigate(`/updates/campaigns/${c.uuid}/edit`, { replace: true, state: { step: next } });
    } else {
      fill(await osUpdatesApi.update(campaign.uuid, fields));
    }
    return true;
  };

  const savePlan = async (): Promise<boolean> => {
    if (!campaign) return false;
    const empty = rings.findIndex((r, i) => ringTargetCount(r, i === rings.length - 1) === 0);
    if (empty >= 0) { setError(t('osUpdates.wizard.ringWithoutTarget', { position: empty + 1 }) || `Ring ${empty + 1} has no target.`); return false; }
    if (rings.some((r) => !r.name.trim())) { setError(t('osUpdates.wizard.ringNameRequired') || 'Every ring needs a name.'); return false; }
    if (rings.some((r) => !/^([01]\d|2[0-3]):[0-5]\d$/.test(r.deadlineTime))) { setError(t('osUpdates.wizard.timeInvalid') || 'A deadline time must be HH:MM.'); return false; }
    fill(await osUpdatesApi.update(campaign.uuid, {
      rings: ringInputsOf(rings), autoAdvance, advanceSuccessRatio: successPct / 100, pauseFailureRatio: failurePct / 100, minGraceDays,
    }));
    return true;
  };

  const go = async (next: Step) => {
    const cur = STEPS.indexOf(step);
    const target = STEPS.indexOf(next);
    setError(null);
    if (target <= cur) { setStep(next); return; }
    setBusy(true);
    try {
      if (step === 'version' && !(await saveVersion(next))) return;
      if ((step === 'rings' || step === 'schedule') && !(await savePlan())) return;
      if (next === 'preview' || next === 'launch') setPreview(await osUpdatesApi.preview(campaign?.uuid ?? uuid ?? ''));
      setStep(next);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const launch = async () => {
    if (!campaign) return;
    setBusy(true);
    try {
      const r = await osUpdatesApi.launch(campaign.uuid);
      if (r.pendingApproval) setApprovalId(r.approvalId);
      else navigate(`/updates/campaigns/${campaign.uuid}`);
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const stepLabel: Record<Step, string> = {
    version: t('osUpdates.wizard.steps.version') || 'Version',
    rings: t('osUpdates.wizard.steps.rings') || 'Rings',
    schedule: t('osUpdates.wizard.steps.schedule') || 'Deadlines',
    preview: t('osUpdates.wizard.steps.preview') || 'Preview',
    launch: t('osUpdates.wizard.steps.launch') || 'Launch',
  };
  const idx = STEPS.indexOf(step);

  if (!loaded) return <PageContainer><LoadingSpinner /></PageContainer>;

  return (
    <PageContainer className="space-y-5" data-testid="os-campaign-wizard">
      <Link to={campaign ? `/updates/campaigns/${campaign.uuid}` : '/updates?tab=campaigns'}
        className="inline-flex items-center gap-1.5 text-sm text-text-muted hover:text-text-primary">
        <ArrowLeft size={14} />{t('osUpdates.campaigns.back') || 'Campaigns'}
      </Link>
      <h1 className="text-2xl font-bold text-text-primary">
        {campaign ? campaign.name : (t('osUpdates.wizard.title') || 'New campaign')}
      </h1>

      <ol className="flex flex-wrap gap-1.5" aria-label={t('osUpdates.wizard.title') || 'New campaign'}>
        {STEPS.map((s, i) => (
          <li key={s}>
            <button type="button" disabled={busy || (i > idx && !campaign)} onClick={() => void go(s)} aria-current={s === step ? 'step' : undefined}
              className={`rounded-full px-3 py-1 text-xs font-medium coarse:min-h-10 disabled:opacity-50 ${s === step ? 'bg-accent text-white' : i < idx ? 'bg-bg-tertiary text-text-primary hover:bg-bg-hover' : 'bg-bg-tertiary text-text-muted hover:text-text-primary'}`}>
              {i + 1}. {stepLabel[s]}
            </button>
          </li>
        ))}
      </ol>

      {error && <p role="alert" className="text-sm text-red-400" data-testid="os-wizard-error">{error}</p>}

      {step === 'version' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Input label={t('osUpdates.wizard.name') || 'Name'} value={name} maxLength={OS_UPDATE_LIMITS.maxNameLength}
              onChange={(e) => setName(e.target.value)} data-testid="os-wizard-name" />
            <Input label={t('osUpdates.wizard.detailsUrl') || 'Details link (optional, https)'} value={detailsUrl} maxLength={2000}
              onChange={(e) => setDetailsUrl(e.target.value)} placeholder="https://" />
          </div>
          <div className="space-y-1.5">
            <p className="text-xs font-medium text-text-secondary">{t('osUpdates.wizard.version') || 'Target version (iOS)'}</p>
            <div className="max-h-72 overflow-auto rounded-xl bg-bg-secondary">
              <table className="w-full text-sm">
                <thead className="text-xs text-text-muted">
                  <tr className="text-left">
                    <th className="font-medium px-4 py-2">{t('osUpdates.catalog.version') || 'Version'}</th>
                    <th className="font-medium px-3 py-2">{t('osUpdates.catalog.build') || 'Build'}</th>
                    <th className="font-medium px-3 py-2">{t('osUpdates.catalog.posted') || 'Posted'}</th>
                    <th className="font-medium px-4 py-2">{t('osUpdates.catalog.expires') || 'Expires'}</th>
                  </tr>
                </thead>
                <tbody>
                  {offered.length === 0 && (
                    <tr><td colSpan={4} className="px-4 py-6 text-center text-text-muted">{t('osUpdates.catalog.empty') || 'The catalog is empty.'}</td></tr>
                  )}
                  {offered.map((r) => {
                    const on = chosen?.id === r.id;
                    return (
                      <tr key={r.id} data-testid="os-wizard-release" aria-selected={on} onClick={() => setVersion({ v: r.productVersion, build: r.build })}
                        className={`cursor-pointer border-t border-border/50 hover:bg-bg-tertiary ${on ? 'bg-accent/10' : ''}`}>
                        <td className="px-4 py-2 font-mono text-text-primary">
                          <button type="button" className="hover:underline" onClick={(e) => { e.stopPropagation(); setVersion({ v: r.productVersion, build: r.build }); }}>
                            {r.productVersion}
                          </button>
                          {on && <span className="ml-2"><Pill tone="blue">{t('osUpdates.wizard.chosen') || 'Chosen'}</Pill></span>}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs text-text-secondary">{r.build}</td>
                        <td className="px-3 py-2 text-xs text-text-muted">{formatDay(r.postingDate)}</td>
                        <td className="px-4 py-2 text-xs text-text-muted">{r.expirationDate ? formatDay(r.expirationDate) : '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
          {majorWarning && (
            <p className="flex items-start gap-2 text-sm text-amber-400" data-testid="os-wizard-major-warning">
              <AlertTriangle size={16} className="mt-0.5 shrink-0" />
              {t('osUpdates.wizard.majorWarning', { major: fleetMajor }) || `Most of the fleet runs iOS ${fleetMajor}: this campaign changes the major version.`}
            </p>
          )}
          {expiryWarning && (
            <p className="flex items-start gap-2 text-sm text-amber-400" data-testid="os-wizard-expiry-warning">
              <AlertTriangle size={16} className="mt-0.5 shrink-0" />
              {t('osUpdates.wizard.expiryWarning') || 'This release expires before the latest deadline of the plan: the devices of the last rings would not be served.'}
            </p>
          )}
        </div>
      )}

      {(step === 'rings' || step === 'schedule') && (
        <div className="space-y-4">
          {rings.map((r, i) => (
            <RingEditor key={i} ring={r} position={i + 1} last={i === rings.length - 1} mode={step === 'rings' ? 'targets' : 'schedule'}
              smartGroups={smartGroups}
              onChange={(next) => setRings(rings.map((x, j) => (j === i ? next : x)))}
              onRemove={rings.length > 1 ? () => setRings(rings.filter((_, j) => j !== i).map((x, j, all) => (j === all.length - 1 ? x : { ...x, remainder: false }))) : undefined} />
          ))}
          {step === 'rings' && rings.length < OS_UPDATE_LIMITS.maxRings && (
            <Button variant="secondary" size="sm" onClick={() => setRings([...rings.map((x) => ({ ...x, remainder: false })), { ...newRingForm(rings.length + 1), remainder: rings[rings.length - 1]?.remainder ?? false }])}>
              <Plus size={14} className="mr-1" />{t('osUpdates.wizard.addRing') || 'Add a ring'}
            </Button>
          )}
          {step === 'schedule' && (
            <section className="space-y-3 rounded-xl bg-bg-secondary p-4">
              <h2 className="text-sm font-semibold text-text-primary">{t('osUpdates.wizard.thresholds') || 'Thresholds'}</h2>
              <ToggleSwitch checked={autoAdvance} onChange={setAutoAdvance} label={t('osUpdates.wizard.autoAdvance') || 'Start the next ring by itself'}
                description={t('osUpdates.wizard.autoAdvanceHint') || 'Once the observation is over and enough devices of the ring are updated.'} />
              <div className="grid gap-3 sm:grid-cols-3">
                <Input label={t('osUpdates.wizard.successRatio') || 'Updated to advance (%)'} inputMode="numeric" value={String(successPct)}
                  onChange={(e) => setSuccessPct(Math.min(100, Math.max(0, Math.round(Number(e.target.value) || 0))))} />
                <Input label={t('osUpdates.wizard.failureRatio') || 'Failures that pause (%)'} inputMode="numeric" value={String(failurePct)}
                  onChange={(e) => setFailurePct(Math.min(100, Math.max(0, Math.round(Number(e.target.value) || 0))))} />
                <Input label={t('osUpdates.wizard.minGraceDays') || 'Minimum delay for a latecomer (days)'} inputMode="numeric" value={String(minGraceDays)}
                  onChange={(e) => setMinGraceDays(Math.min(90, Math.max(0, Math.round(Number(e.target.value) || 0))))} />
              </div>
            </section>
          )}
        </div>
      )}

      {(step === 'preview' || step === 'launch') && preview && (
        <div className="space-y-3" data-testid="os-wizard-preview">
          <p className="text-sm text-text-secondary">
            {t('osUpdates.wizard.previewTotal', { touched: preview.devicesTouched, fleet: preview.fleet })
              || `${preview.devicesTouched} device(s) will be updated, out of ${preview.fleet} enrolled.`}
          </p>
          {preview.rings.map((r) => (
            <section key={r.position} className="space-y-2 rounded-xl bg-bg-secondary p-4" data-testid="os-wizard-preview-ring">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-text-primary">{r.position}. {r.name}</h2>
                <Pill tone="green">{t('osUpdates.wizard.eligible', { count: r.eligible }) || `${r.eligible} eligible`}</Pill>
                {r.updated > 0 && <Pill tone="gray">{t('osUpdates.wizard.alreadyUpdated', { count: r.updated }) || `${r.updated} already up to date`}</Pill>}
              </div>
              {Object.keys(r.ineligible).length > 0 && (
                <ul className="flex flex-wrap gap-1.5">
                  {Object.entries(r.ineligible).map(([reason, n]) => (
                    <li key={reason} data-testid="os-wizard-reason"><Pill tone="amber">{reasonLabel(t, reason)} · {n}</Pill></li>
                  ))}
                </ul>
              )}
              {r.sample.length > 0 && (
                <ul className="divide-y divide-border/40 text-xs">
                  {r.sample.map((d) => (
                    <li key={d.deviceId} className="flex flex-wrap items-center justify-between gap-2 py-1 hover:bg-bg-tertiary">
                      <Link to={`/devices/${d.deviceId}`} className="truncate text-text-primary hover:underline">{d.label || `#${d.deviceId}`}</Link>
                      <span className="flex items-center gap-2">
                        <span className="font-mono text-text-muted">{d.osVersion ?? '—'}</span>
                        <Pill tone={d.eligibility === 'eligible' ? 'green' : d.eligibility === 'updated' ? 'gray' : 'amber'}>
                          {d.eligibility === 'eligible' ? (t('osUpdates.wizard.eligibleOne') || 'Eligible')
                            : d.eligibility === 'updated' ? (t('osUpdates.states.updated') || 'Updated') : reasonLabel(t, d.eligibility as OsIneligibleReason)}
                        </Pill>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          ))}
        </div>
      )}

      {step === 'launch' && (
        <div className="space-y-3 rounded-xl bg-bg-secondary p-4" data-testid="os-wizard-launch">
          {approvalId !== null ? (
            <p className="text-sm text-text-primary" data-testid="os-wizard-approval-sent">
              {t('osUpdates.wizard.approvalSent') || 'Approval request sent: a second approver must accept the launch.'}{' '}
              <Link to="/admin/approvals" className="text-accent hover:underline">#{approvalId}</Link>
            </p>
          ) : (
            <>
              <p className="text-sm text-text-secondary">
                {t('osUpdates.wizard.launchHint') || 'The launch asks for your second factor; a large campaign is sent to a second approver instead.'}
              </p>
              <Button onClick={() => void launch()} loading={busy} data-testid="os-wizard-launch-button">
                {t('osUpdates.actions.launch') || 'Launch the campaign'}
              </Button>
            </>
          )}
        </div>
      )}

      {step !== 'launch' && (
        <div className="flex flex-wrap justify-between gap-2">
          <Button variant="ghost" disabled={idx === 0 || busy} onClick={() => void go(STEPS[idx - 1])}>{t('osUpdates.wizard.previous') || 'Previous'}</Button>
          <Button onClick={() => void go(STEPS[idx + 1])} loading={busy} data-testid="os-wizard-next">{t('osUpdates.wizard.next') || 'Save and continue'}</Button>
        </div>
      )}
    </PageContainer>
  );
}
