import type { Knex } from 'knex';
import { audit, type AuditWriteContext } from '../../audit';
import { requestDdmRecompute } from '../../apple/ddm/engine';
import { raiseInTx, resolveInTx } from '../../apple/alerts/service';
import { afterCommit } from '../../db/afterCommit';
import { tenantFrozen } from '../../guard/frozen';
import { requestComplianceEvaluation } from '../apple/requests';
import { recordDirectChange } from '../policies/changeLedger';
import { eligibilityCode } from './eligibility';
import { activateRing, lookRingStart } from './launch';
import { enqueueDueCampaignCommands } from './scheduleFallback';
import { deadlineFor } from './membership';
import { campaignRow, computePlan, emitChanged, loadRings, toCampaign } from './service';
import { OVERDUE_FROM, decideStep, type StepDevice } from './step';

// =============================================================================
// One step of an OS update campaign (P0-8 §4, T6), the job mdm.os-updates.campaign-step, in the tenant's transaction
// (under the lock of its configuration, the campaign row locked). Does NOTHING while the tenant is frozen
// (tenantFrozen 'apple_mdm'). In order:
//   1. scheduled whose ring 1 start_at is reached → running, ring 1 activated (activateRing, launch.ts).
//   2. running, the active ring's membership refreshed (never while the enforcement is withdrawn): a device the
//      targets reach now and eligible joins as a latecomer (deadlineFor: the later of the ring's deadline and today +
//      min_grace_days); a member recorded ineligible that became eligible is scheduled the same way when no other
//      campaign holds it. A device that left the targets stays (D-OSU-5).
//   3. running or paused: the active rows of unenrolled devices → left (inactive); the active rows whose device
//      reports (devices.os_version, from the MDM inventory) the target version or later → updated.
//   3b. running: the ScheduleOSUpdate fallback (T9, scheduleFallback.ts) for the supervised iOS 15 and 16 members:
//      DownloadOnly when they enter the ring, InstallForceRestart at their deadline, once each.
//   4. decideStep (step.ts): overdue rows, automatic pause (failure_threshold, alert os_update.campaign_auto_paused),
//      automatic advance to the next ring (the size checked again as at a manual start, launch.ts lookRingStart:
//      beyond the plan by more than 20 % and beyond the thresholds, no automatic start: the ring waits for a click
//      and the alert os_update.ring_awaiting_approval is raised), completion (rows inactive, DDM recomputed).
// Every change of devices: requestDdmRecompute and requestComplianceEvaluation in bulk, OS_UPDATE_CHANGED after
// commit; the audit entries in the transaction, as the job.
// =============================================================================

export const CAMPAIGN_STEP_JOB = 'mdm.os-updates.campaign-step';
const CLOSED = ['updated', 'ineligible', 'excluded', 'left'];

export interface StepSummary {
  status: 'frozen' | 'idle' | 'done';
  started?: boolean;
  joined?: number;
  left?: number;
  updated?: number;
  overdue?: number;
  autoPaused?: boolean;
  advancedTo?: number | null;
  awaitingApproval?: number | null;
  completed?: boolean;
  /** ScheduleOSUpdate commands enqueued (T9). */
  commands?: number;
  /** Members the command bus set aside (failed / command_refused, T9). */
  commandRefused?: number;
}

const alertKey = (campaignId: number): string => `campaign:${campaignId}`;

/** Resolves the alerts of a campaign (resume, cancel, completion, a ring started). */
export async function resolveCampaignAlerts(trx: Knex.Transaction, tenantId: number, campaignId: number,
  kinds: Array<'os_update.campaign_auto_paused' | 'os_update.ring_awaiting_approval'> = ['os_update.campaign_auto_paused', 'os_update.ring_awaiting_approval']): Promise<void> {
  for (const k of kinds) await resolveInTx(trx, tenantId, k, alertKey(campaignId));
}

const ids = (rows: Array<{ device_id: number | string }>): number[] => rows.map((r) => Number(r.device_id));

export async function runCampaignStep(trx: Knex.Transaction, tenantId: number, campaignUuid: string, o: {
  now?: Date; job: { name: string; requestId: string };
}): Promise<StepSummary> {
  if (await tenantFrozen(trx, tenantId, 'apple_mdm')) return { status: 'frozen' };
  const now = o.now ?? new Date();
  const ctx: AuditWriteContext = audit.fromJob(o.job);
  let campaign = toCampaign(await campaignRow(trx, tenantId, campaignUuid, true));
  if (!['scheduled', 'running', 'paused'].includes(campaign.state)) return { status: 'idle' };
  const out: StepSummary = { status: 'done' };
  const ddm = new Set<number>();
  const compliance = new Set<number>();
  const target = { type: 'os_update_campaign', id: String(campaign.id) };

  const startRingNow = async (position: number, auto: boolean): Promise<void> => {
    const act = await activateRing(trx, tenantId, campaign, position, now);      // recomputes the DDM sets of its devices
    act.deviceIds.forEach((id) => compliance.add(id));
    await recordDirectChange(trx, tenantId, 'os_campaign_ring_start', { deviceIds: act.deviceIds, removalDeviceIds: [] });
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.ring_started', target,
      details: { uuid: campaign.uuid, position, automatic: auto, eligible: act.eligible, updated: act.updated, ineligible: act.ineligible, conflicts: act.conflicts },
    }, ctx);
    await resolveCampaignAlerts(trx, tenantId, campaign.id, ['os_update.ring_awaiting_approval']);
  };

  let rings = await loadRings(trx, tenantId, campaign.id);
  const decide = async (): Promise<ReturnType<typeof decideStep>> => {
    const rows = await trx('os_update_campaign_devices as cd')
      .join('os_update_campaign_rings as r', function joinR() { this.on('r.id', '=', 'cd.ring_id').andOn('r.tenant_id', '=', 'cd.tenant_id'); })
      .where({ 'cd.tenant_id': tenantId, 'cd.campaign_id': campaign.id })
      .select('cd.device_id', 'r.position', 'cd.state', 'cd.active',
        trx.raw(`to_char(cd.deadline_local, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline_local`)) as Array<Record<string, any>>;
    const devices: StepDevice[] = rows.map((r) => ({
      deviceId: Number(r.device_id), ringPosition: Number(r.position), state: r.state, deadlineLocal: r.deadline_local ?? null, active: !!r.active,
    }));
    return decideStep(campaign, rings.map((r) => ({
      position: r.position, state: r.ring.state, startMode: r.ring.startMode, startAt: r.ring.startAt, soakDays: r.ring.soakDays, startedAt: r.ring.startedAt,
    })), devices, now);
  };

  // 1. A scheduled campaign whose first ring is due.
  if (campaign.state === 'scheduled') {
    const d = await decide();
    if (!d.start) return { status: 'idle' };
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({ state: 'running', started_at: now, updated_at: now });
    campaign = { ...campaign, state: 'running', startedAt: now.toISOString() };
    await startRingNow(1, true);
    out.started = true;
    rings = await loadRings(trx, tenantId, campaign.id);
  }

  // 2. The membership of the active ring.
  const activeRing = rings.find((r) => r.ring.state === 'active');
  if (campaign.state === 'running' && !campaign.enforcementWithdrawn && activeRing && activeRing.ring.deadlineLocal) {
    const plan = await computePlan(trx, tenantId, campaign, rings, now);
    const members = new Map((await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id })
      .select('device_id', 'state', 'ring_id') as Array<{ device_id: number; state: string; ring_id: number }>)
      .map((m) => [Number(m.device_id), { state: m.state, ringId: Number(m.ring_id) }]));
    const deadline = deadlineFor({ deadlineLocal: activeRing.ring.deadlineLocal, startedAt: activeRing.ring.startedAt ? new Date(activeRing.ring.startedAt) : null },
      now, now, campaign.minGraceDays);
    const newcomers: number[] = [];
    const revived: number[] = [];
    for (const [deviceId, ringId] of plan.assignment) {
      if (ringId !== activeRing.id) continue;
      const e = plan.eligibility.get(deviceId);
      if (!e || eligibilityCode(e) !== 'eligible') continue;
      const m = members.get(deviceId);
      if (!m) newcomers.push(deviceId);
      else if (m.state === 'ineligible' && m.ringId === activeRing.id) revived.push(deviceId);
    }
    const joined: number[] = [];
    for (let i = 0; i < newcomers.length; i += 1000) {
      const part = newcomers.slice(i, i + 1000);
      const rows = await trx('os_update_campaign_devices').insert(part.map((id) => ({
        tenant_id: tenantId, campaign_id: campaign.id, device_id: id, ring_id: activeRing.id, state: 'scheduled', deadline_local: deadline,
        os_version_at_join: (plan.facts.get(id)?.osVersion ?? null)?.slice(0, 32) ?? null, joined_at: now, offered_at: now, state_at: now, active: true,
      }))).onConflict().ignore().returning('device_id') as Array<{ device_id: number }>;
      joined.push(...ids(rows));
    }
    if (revived.length) {
      // Only when no other campaign holds the device (the one active campaign of a device).
      const r = await trx.raw(`
        UPDATE obligarth.os_update_campaign_devices cd
           SET state = 'scheduled', reason = NULL, deadline_local = ?::timestamp, offered_at = ?, state_at = ?, active = true
         WHERE cd.tenant_id = ? AND cd.campaign_id = ? AND cd.device_id = ANY (?::int[]) AND cd.state = 'ineligible'
           AND NOT EXISTS (SELECT 1 FROM obligarth.os_update_campaign_devices o
                            WHERE o.tenant_id = cd.tenant_id AND o.device_id = cd.device_id AND o.active)
        RETURNING cd.device_id`, [deadline, now, now, tenantId, campaign.id, revived]) as { rows: Array<{ device_id: number }> };
      joined.push(...ids(r.rows));
    }
    joined.forEach((id) => { ddm.add(id); compliance.add(id); });
    out.joined = joined.length;
  }

  // 3. Unenrolled devices leave; devices on the target version are updated.
  const left = await trx.raw(`
    UPDATE obligarth.os_update_campaign_devices cd
       SET state = 'left', reason = NULL, state_at = ?, active = false
      FROM obligarth.devices d
     WHERE cd.tenant_id = ? AND cd.campaign_id = ? AND cd.active AND d.tenant_id = cd.tenant_id AND d.id = cd.device_id
       AND d.enrollment_state = 'unenrolled'
    RETURNING cd.device_id`, [now, tenantId, campaign.id]) as { rows: Array<{ device_id: number }> };
  out.left = left.rows.length;
  const updated = await trx.raw(`
    UPDATE obligarth.os_update_campaign_devices cd
       SET state = 'updated', reason = NULL, state_at = ?, updated_at_device = ?
      FROM obligarth.devices d, obligarth.os_update_campaigns c
     WHERE cd.tenant_id = ? AND cd.campaign_id = ? AND cd.active AND cd.state <> ALL (?::text[])
       AND d.tenant_id = cd.tenant_id AND d.id = cd.device_id AND c.tenant_id = cd.tenant_id AND c.id = cd.campaign_id
       AND d.os_version_num IS NOT NULL AND d.os_version_num >= obligarth.version_num(c.target_version)
    RETURNING cd.device_id`, [now, now, tenantId, campaign.id, CLOSED]) as { rows: Array<{ device_id: number }> };
  out.updated = updated.rows.length;
  ids(updated.rows).forEach((id) => { ddm.add(id); compliance.add(id); });

  // 3b. The ScheduleOSUpdate fallback (T9).
  const cmd = await enqueueDueCampaignCommands(trx, tenantId, campaign, now, `j:${CAMPAIGN_STEP_JOB}`);
  if (cmd.sent) out.commands = cmd.sent;
  if (cmd.failed.length) { out.commandRefused = cmd.failed.length; cmd.failed.forEach((id) => compliance.add(id)); }

  // 4. The decision.
  const d = await decide();
  if (d.overdue.length) {
    const r = await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id, active: true })
      .whereRaw('device_id = ANY (?::int[])', [d.overdue]).whereIn('state', [...OVERDUE_FROM])
      .update({ state: 'overdue', state_at: now }).returning('device_id') as Array<{ device_id: number }>;
    ids(r).forEach((id) => compliance.add(id));
    out.overdue = r.length;
  }
  if (d.autoPause) {
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id })
      .update({ state: 'paused', pause_reason: 'failure_threshold', updated_at: now });
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_paused', target,
      details: { uuid: campaign.uuid, reason: 'failure_threshold', position: d.autoPause.position, failed: d.autoPause.failed, members: d.autoPause.members },
    }, ctx);
    await raiseInTx(trx, tenantId, 'os_update.campaign_auto_paused', {
      discriminant: alertKey(campaign.id),
      params: { name: campaign.name, position: d.autoPause.position, failed: d.autoPause.failed, devices: d.autoPause.members },
      navigateTo: `/updates/campaigns/${campaign.uuid}`,
    });
    out.autoPaused = true;
  }
  let newlyAwaiting = false;
  if (d.advanceTo !== null) {
    const look = await lookRingStart(trx, tenantId, campaign.uuid, d.advanceTo, false, now);
    if (look.level === 'restricted') {
      const alert = await raiseInTx(trx, tenantId, 'os_update.ring_awaiting_approval', {
        discriminant: alertKey(campaign.id),
        params: { name: campaign.name, position: d.advanceTo, devices: look.size, planned: look.planned },
        navigateTo: `/updates/campaigns/${campaign.uuid}`,
      });
      out.awaitingApproval = d.advanceTo;
      out.advancedTo = null;
      // Waiting is a change only the first time (the alert is new): a later pass that finds the same wait must not
      // make every open console refetch the campaign.
      newlyAwaiting = alert.created;
    } else {
      await startRingNow(d.advanceTo, true);
      out.advancedTo = d.advanceTo;
    }
  }
  if (d.completeRing !== null) {
    await trx('os_update_campaign_rings').where({ tenant_id: tenantId, campaign_id: campaign.id, position: d.completeRing })
      .update({ state: 'completed', completed_at: now });
  }
  if (d.complete) {
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({ state: 'completed', completed_at: now, updated_at: now });
    const closed = await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id, active: true })
      .update({ active: false }).returning('device_id') as Array<{ device_id: number }>;
    ids(closed).forEach((id) => { ddm.add(id); compliance.add(id); });
    const counts = await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id })
      .groupBy('state').select('state', trx.raw('count(*)::int AS n')) as Array<{ state: string; n: number }>;
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_completed', target,
      details: { uuid: campaign.uuid, targetVersion: campaign.targetVersion, counts: Object.fromEntries(counts.map((c) => [c.state, Number(c.n)])) },
    }, ctx);
    await resolveCampaignAlerts(trx, tenantId, campaign.id);
    out.completed = true;
  }

  if (ddm.size) await requestDdmRecompute(trx, tenantId, { deviceIds: [...ddm] });
  if (compliance.size) await requestComplianceEvaluation(trx, tenantId, [...compliance]);
  const changed = out.started || out.joined || out.left || out.updated || out.overdue || out.autoPaused || out.advancedTo || newlyAwaiting
    || d.completeRing !== null || out.completed || out.commands || out.commandRefused;
  if (changed) afterCommit(trx, () => emitChanged(tenantId, [campaign.uuid]));
  return out;
}
