import type { Request } from 'express';
import type { Knex } from 'knex';
import {
  OS_UPDATE_CAMPAIGN_ACTION, OS_UPDATE_CAPABILITY, POLICY_PUBLISH_REQUEST_TYPE, type TenantCapability,
} from '@obligarth/shared';
import { db } from '../../db';
import { userActor } from '../../db/context';
import { audit, type AuditWriteContext } from '../../audit';
import { requestDdmRecompute } from '../../apple/ddm/engine';
import { resolveInTx } from '../../apple/alerts/service';
import { tenantFrozen } from '../../guard/frozen';
import { AppError } from '../../middleware/errorHandler';
import { approvalService, refuse, requireTenantCapability, type ApprovalExecution, type PendingApproval } from '../../services/approval.service';
import { restrictionService } from '../../services/restriction.service';
import { fleetShareFloor } from '../settings';
import { recentlyTouched, recordDirectChange } from '../policies/changeLedger';
import { withConfigurationLock } from '../policies/configLock';
import { quoted } from '../policies/impactPure';
import { impactChanged, stepUp, type RouteOutcome } from '../policies/publishGuard';
import { eligibilityCode } from './eligibility';
import { grewBeyond, launchLevel, planContentHash, ringStartLevel, type GuardLevel } from './guardLevel';
import { ringDeadlineLocal } from './membership';
import {
  campaignRow, checkRelease, computePlan, emitChanged, getCampaign, loadRings, toCampaign, type CampaignPlan, type RingRow,
} from './service';

// =============================================================================
// The launch of an OS update campaign and the start of its rings (P0-8 §4, T5; D-OSU-8), on the model of the guarded
// changes of the configuration (publishGuard.ts, deviceMove.ts), not registerGuardedAction:
//   - restriction mdm.os_update_campaign, floor 'sensitive' (a step-up);
//   - launch: 'restricted' (a second approver: request mdm_policy_publish, kind os_campaign_launch, the whole plan)
//     when the devices the plan touches (cumulated with the direct changes of the last hour, DM23) reach
//     PUBLISH_APPROVAL_THRESHOLDS.devicesTouched or fleetShare of the fleet, or when the matrix says so;
//   - start of a ring: a step-up; a new approval (kind os_campaign_ring_start) only when the ring is larger than the
//     plan approved at the launch (plan_snapshot) beyond recheckTolerance and beyond the thresholds;
//   - refused while the tenant is frozen (423 tenantFrozen), decided and written under the lock of the tenant's
//     configuration, the campaign row locked; the audit entry (critical) in the transaction of the effect.
// The launch: 'scheduled' when the first ring starts by itself at a future start_at, 'running' otherwise, with the
// first ring materialized: its eligible devices 'scheduled' with their deadline, the others recorded with their
// reason (inactive rows: they never hold the slot of the one active campaign of a device), and the DDM sets of the
// eligible devices recomputed in the same transaction (requestDdmRecompute). A device another campaign took
// meanwhile (the unique index of the active rows) is recorded ineligible / other_campaign, never an error.
// =============================================================================

type Q = Knex | Knex.Transaction;

export interface PlanSnapshot {
  rings: Array<{ position: number; eligible: number }>;
  devicesTouched: number;
  fleet: number;
}

const notDraft = (): AppError => new AppError(409, 'The campaign is no longer a draft', 'osCampaignNotDraft');


const frozenError = (): AppError => new AppError(423, 'The Apple management of this tenant is frozen', 'tenantFrozen');
const notStartable = (): AppError => new AppError(409, 'This ring cannot be started now', 'osCampaignRingNotStartable');

/** The eligible devices of each ring of a plan, by ring id. */
function eligibleByRing(plan: CampaignPlan): Map<number, number[]> {
  const out = new Map<number, number[]>();
  for (const [deviceId, ringId] of plan.assignment) {
    const e = plan.eligibility.get(deviceId);
    if (!e || eligibilityCode(e) !== 'eligible') continue;
    const l = out.get(ringId) ?? [];
    l.push(deviceId);
    out.set(ringId, l);
  }
  return out;
}

function snapshotOf(plan: CampaignPlan, rings: RingRow[]): { snapshot: PlanSnapshot; eligibleIds: number[] } {
  const byRing = eligibleByRing(plan);
  const eligibleIds = [...byRing.values()].flat();
  return {
    snapshot: { rings: rings.map((r) => ({ position: r.position, eligible: byRing.get(r.id)?.length ?? 0 })), devicesTouched: eligibleIds.length, fleet: plan.fleet },
    eligibleIds,
  };
}

async function matrix(tenantId: number): Promise<GuardLevel> {
  return restrictionService.getLevelFor({ tenantId, actionKey: OS_UPDATE_CAMPAIGN_ACTION }) as Promise<GuardLevel>;
}

const safeVersion = (v: string | null): string | null => (v && !/[\x00-\x1f\x7f]/.test(v) ? v.slice(0, 32) : null);
const chunks = <T>(list: T[], n = 1000): T[][] => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(i * n, (i + 1) * n));

export interface RingActivation { ringId: number; eligible: number; updated: number; ineligible: number; conflicts: number; deviceIds: number[] }

/**
 * Activates the ring at `position` of a campaign (in `trx`, the campaign row locked by the caller): the ring active
 * with its deadline (the day of `now` plus its offset, at its time), the rings before it completed, current_ring;
 * then its devices materialized (first ring wins: the devices already members of the campaign keep their ring; the
 * remainder is resolved now) and the DDM sets of the eligible ones recomputed. Exported for the campaign step (T6).
 */
export async function activateRing(trx: Knex.Transaction, tenantId: number, campaign: ReturnType<typeof toCampaign>, position: number,
  now = new Date()): Promise<RingActivation> {
  const before = await loadRings(trx, tenantId, campaign.id);
  const ring = before.find((r) => r.position === position);
  if (!ring) throw notStartable();
  const deadline = ringDeadlineLocal(now, ring.ring.deadlineOffsetDays, ring.ring.deadlineTime);
  await trx('os_update_campaign_rings').where({ tenant_id: tenantId, id: ring.id })
    .update({ state: 'active', started_at: now, deadline_local: deadline, completed_at: null });
  await trx('os_update_campaign_rings').where({ tenant_id: tenantId, campaign_id: campaign.id, state: 'active' }).where('position', '<', position)
    .update({ state: 'completed', completed_at: now });
  await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({ current_ring: position, updated_at: now });
  const rings = await loadRings(trx, tenantId, campaign.id);
  const plan = await computePlan(trx, tenantId, campaign, rings, now);
  const members = new Set((await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id })
    .pluck('device_id') as number[]).map(Number));
  const eligible: number[] = [];
  const rest: Array<{ deviceId: number; state: 'updated' | 'ineligible'; reason: string | null }> = [];
  for (const [deviceId, ringId] of plan.assignment) {
    if (ringId !== ring.id || members.has(deviceId)) continue;
    const e = plan.eligibility.get(deviceId);
    if (!e) continue;
    const code = eligibilityCode(e);
    if (code === 'eligible') eligible.push(deviceId);
    else rest.push({ deviceId, state: code === 'updated' ? 'updated' : 'ineligible', reason: code === 'updated' ? null : code });
  }
  const base = (deviceId: number) => ({
    tenant_id: tenantId, campaign_id: campaign.id, device_id: deviceId, ring_id: ring.id,
    os_version_at_join: safeVersion(plan.facts.get(deviceId)?.osVersion ?? null), joined_at: now, state_at: now,
  });
  const inserted: number[] = [];
  for (const part of chunks(eligible.sort((a, b) => a - b))) {
    // The one active campaign of a device: a device another campaign holds is skipped here, recorded below.
    const rows = await trx('os_update_campaign_devices')
      .insert(part.map((id) => ({ ...base(id), state: 'scheduled', deadline_local: deadline, offered_at: now, active: true })))
      .onConflict().ignore().returning('device_id') as Array<{ device_id: number }>;
    inserted.push(...rows.map((r) => Number(r.device_id)));
  }
  const took = new Set(inserted);
  const conflicts = eligible.filter((id) => !took.has(id));
  for (const id of conflicts) rest.push({ deviceId: id, state: 'ineligible', reason: 'other_campaign' });
  for (const part of chunks(rest)) {
    await trx('os_update_campaign_devices')
      .insert(part.map((r) => ({ ...base(r.deviceId), state: r.state, reason: r.reason, active: false })))
      .onConflict().ignore();
  }
  if (inserted.length) await requestDdmRecompute(trx, tenantId, { deviceIds: inserted });
  return {
    ringId: ring.id, eligible: inserted.length, updated: rest.filter((r) => r.state === 'updated').length,
    ineligible: rest.filter((r) => r.state === 'ineligible').length, conflicts: conflicts.length, deviceIds: inserted,
  };
}

// ── Launch ───────────────────────────────────────────────────────────────────────────────────────────────────────

interface LaunchLook {
  campaign: ReturnType<typeof toCampaign>;
  rings: RingRow[];
  snapshot: PlanSnapshot;
  eligibleIds: number[];
  level: GuardLevel;
}

async function lookLaunch(q: Q, tenantId: number, uuid: string, lock: boolean, now: Date): Promise<LaunchLook> {
  const campaign = toCampaign(await campaignRow(q, tenantId, uuid, lock));
  if (campaign.state !== 'draft') throw notDraft();
  const rings = await loadRings(q, tenantId, campaign.id);
  const empty = rings.find((r) => r.ring.targets.length === 0);
  if (!rings.length || empty) {
    throw new AppError(400, 'Invalid campaign', 'osCampaignInvalid', { reason: 'ring_without_target', position: empty?.position ?? 1 });
  }
  await checkRelease(q, campaign.osFamily, campaign.targetVersion, campaign.targetBuild);
  const plan = await computePlan(q, tenantId, campaign, rings, now);
  const { snapshot, eligibleIds } = snapshotOf(plan, rings);
  const recent = await recentlyTouched(q, tenantId);
  const cumulative = new Set([...eligibleIds, ...recent.devices]).size;
  const level = launchLevel(await matrix(tenantId), cumulative, plan.fleet, await fleetShareFloor(q, tenantId));
  return { campaign, rings, snapshot, eligibleIds, level };
}

async function performLaunch(trx: Knex.Transaction, tenantId: number, look: LaunchLook, o: {
  userId: number; approvalId: number | null; snapshot: PlanSnapshot; ctx: AuditWriteContext; now: Date;
}): Promise<{ state: 'scheduled' | 'running'; ring1: RingActivation | null }> {
  const { campaign, rings } = look;
  const first = rings[0].ring;
  const scheduled = first.startMode === 'auto' && !!first.startAt && new Date(first.startAt).getTime() > o.now.getTime();
  await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({
    state: scheduled ? 'scheduled' : 'running', started_at: scheduled ? null : o.now, plan_snapshot: JSON.stringify(o.snapshot),
    approval_id: o.approvalId, updated_by: o.userId, updated_at: o.now,
  });
  const ring1 = scheduled ? null : await activateRing(trx, tenantId, campaign, 1, o.now);
  if (o.approvalId === null) {
    await recordDirectChange(trx, tenantId, 'os_campaign_launch', { deviceIds: look.eligibleIds, removalDeviceIds: [] });
  }
  await audit.appendInTx(trx, {
    tenantId, action: 'os_update.campaign_launched', target: { type: 'os_update_campaign', id: String(campaign.id) },
    approvalIds: o.approvalId ? [o.approvalId] : undefined,
    details: {
      uuid: campaign.uuid, targetVersion: campaign.targetVersion, targetBuild: campaign.targetBuild, state: scheduled ? 'scheduled' : 'running',
      plan: o.snapshot, ring1: ring1 ? { eligible: ring1.eligible, updated: ring1.updated, ineligible: ring1.ineligible, conflicts: ring1.conflicts } : null,
    },
  }, o.ctx);
  return { state: scheduled ? 'scheduled' : 'running', ring1 };
}

const awaiting = (approval: PendingApproval, extra: Record<string, unknown>): RouteOutcome => ({
  status: 202, body: { data: { outcome: 'awaiting_approval', status: 'pending_approval', approvalId: approval.id, ...extra } },
});

/** POST /os-updates/campaigns/:uuid/launch, once the route checked mdm.updates.manage. */
export async function launchCampaign(req: Request, tenantId: number, uuid: string, now = new Date()): Promise<RouteOutcome> {
  const userId = Number(req.session.userId);
  if (await tenantFrozen(null, tenantId, 'apple_mdm')) throw frozenError();
  const first = await lookLaunch(db, tenantId, uuid, false, now);
  let proven = false;
  if (first.level !== 'restricted') {
    const refused = await stepUp(req, OS_UPDATE_CAMPAIGN_ACTION);
    if (refused) return refused;
    proven = true;
  }
  const ctx = await audit.fromRequest(req, tenantId);
  const done = await withConfigurationLock(tenantId, async (trx) => {
    if (await tenantFrozen(trx, tenantId, 'apple_mdm')) throw frozenError();
    const look = await lookLaunch(trx, tenantId, uuid, true, now);
    if (look.level === 'restricted') {
      const approval = await approvalService.createInTx(trx, {
        tenantId, userId, requestType: POLICY_PUBLISH_REQUEST_TYPE,
        description: `Launch the OS update campaign ${quoted(look.campaign.name)} (${look.campaign.osFamily} ${look.campaign.targetVersion}`
          + `${look.campaign.targetBuild ? ` ${look.campaign.targetBuild}` : ''}): ${look.snapshot.devicesTouched} device(s) over ${look.rings.length} ring(s) `
          + `(${look.snapshot.rings.map((r) => `${r.position}: ${r.eligible}`).join(', ')}), fleet ${look.snapshot.fleet}`,
        payload: {
          kind: 'os_campaign_launch', campaignUuid: look.campaign.uuid, campaignName: look.campaign.name, targetVersion: look.campaign.targetVersion,
          targetBuild: look.campaign.targetBuild, plan: look.snapshot, contentHash: planContentHash(look.campaign, look.rings),
        },
        auditCtx: ctx,
      });
      await trx('os_update_campaigns').where({ tenant_id: tenantId, id: look.campaign.id }).update({ approval_id: approval.id, updated_at: now });
      return { approval, look };
    }
    if (!proven) impactChanged();
    await performLaunch(trx, tenantId, look, { userId, approvalId: null, snapshot: look.snapshot, ctx, now });
    return { approval: null, look };
  });
  emitChanged(tenantId, [done.look.campaign.uuid]);
  if (done.approval) {
    approvalService.announceCreated(done.approval);
    return awaiting(done.approval, { plan: done.look.snapshot });
  }
  return { status: 200, body: { data: await getCampaign(tenantId, uuid, 'all') } };
}

function snapshotOfPayload(v: unknown): PlanSnapshot | null {
  const p = v as Partial<PlanSnapshot> | null;
  const n = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;
  if (!p || typeof p !== 'object' || !n(p.devicesTouched) || !n(p.fleet) || !Array.isArray(p.rings) || p.rings.length < 1 || p.rings.length > 5) return null;
  if (!p.rings.every((r) => r && n(r.position) && n(r.eligible))) return null;
  return { devicesTouched: p.devicesTouched, fleet: p.fleet, rings: p.rings.map((r) => ({ position: r.position, eligible: r.eligible })) };
}

const stale = (err: unknown): never => {
  const e = err as { statusCode?: number; message?: string };
  if (e.statusCode && e.statusCode < 500) refuse(`The launch no longer applies: ${e.message}`);
  throw err;
};

/** An approved launch (mdm_policy_publish, kind os_campaign_launch), executed as the requester. */
export async function executeCampaignLaunch(x: ApprovalExecution): Promise<void> {
  const p = (x.payload ?? {}) as { campaignUuid?: unknown; targetVersion?: unknown; targetBuild?: unknown; plan?: unknown; contentHash?: unknown };
  const approved = snapshotOfPayload(p.plan);
  if (!approved || typeof p.campaignUuid !== 'string') refuse('Malformed request of a campaign launch');
  await requireTenantCapability(x.requesterId, x.tenantId, OS_UPDATE_CAPABILITY as TenantCapability);
  const ctx = await audit.fromDbActor(userActor(x.requesterId), x.tenantId);
  const now = new Date();
  const uuid = p.campaignUuid as string;
  await withConfigurationLock(x.tenantId, async (trx) => {
    if (await tenantFrozen(trx, x.tenantId, 'apple_mdm')) refuse('The Apple management of the tenant is frozen; request the launch again');
    const look = await lookLaunch(trx, x.tenantId, uuid, true, now).catch(stale);
    if (look.campaign.targetVersion !== p.targetVersion || (look.campaign.targetBuild ?? null) !== (p.targetBuild ?? null)) {
      refuse('contentChanged: the campaign no longer targets the approved version; request the launch again');
    }
    // Rings, targets, deadlines and thresholds as approved (a request without a digest predates it: refused too).
    if (typeof p.contentHash !== 'string' || p.contentHash !== planContentHash(look.campaign, look.rings)) {
      refuse('contentChanged: the rings, targets or thresholds of the campaign changed since the request; request the launch again');
    }
    if (grewBeyond(approved!.devicesTouched, look.snapshot.devicesTouched)) {
      refuse(`impactChanged: ${look.snapshot.devicesTouched} device(s) now, ${approved!.devicesTouched} approved; request the launch again`);
    }
    for (const r of look.snapshot.rings) {
      const was = approved!.rings.find((a) => a.position === r.position)?.eligible ?? 0;
      if (grewBeyond(was, r.eligible)) refuse(`impactChanged: ring ${r.position} has ${r.eligible} device(s) now, ${was} approved; request the launch again`);
    }
    await performLaunch(trx, x.tenantId, look, { userId: x.requesterId, approvalId: x.approvalId ?? null, snapshot: approved!, ctx, now });
  }, { unbounded: true });
  emitChanged(x.tenantId, [uuid]);
}

// ── Start of a ring ──────────────────────────────────────────────────────────────────────────────────────────────

export interface RingLook {
  campaign: ReturnType<typeof toCampaign>; ring: RingRow; size: number; planned: number; level: GuardLevel;
  /** The plan approved at the launch (shown to the reviewer of a ring start). */
  snapshot: PlanSnapshot | null;
}

export async function lookRingStart(q: Q, tenantId: number, uuid: string, position: number, lock: boolean, now: Date): Promise<RingLook> {
  const campaign = toCampaign(await campaignRow(q, tenantId, uuid, lock));
  const rings = await loadRings(q, tenantId, campaign.id);
  const ring = rings.find((r) => r.position === position);
  const next = campaign.state === 'scheduled' ? position === 1 : campaign.state === 'running' && (campaign.currentRing ?? 0) + 1 === position;
  if (!ring || ring.ring.state !== 'pending' || !next || campaign.enforcementWithdrawn) throw notStartable();
  const plan = await computePlan(q, tenantId, campaign, rings, now);
  const members = new Set((await q('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id })
    .pluck('device_id') as number[]).map(Number));
  const size = (eligibleByRing(plan).get(ring.id) ?? []).filter((id) => !members.has(id)).length;
  const stored = await q('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).first('plan_snapshot') as { plan_snapshot: unknown };
  const snap = snapshotOfPayload(typeof stored.plan_snapshot === 'string' ? JSON.parse(stored.plan_snapshot) : stored.plan_snapshot);
  const planned = snap?.rings.find((r) => r.position === position)?.eligible ?? 0;
  const level = ringStartLevel(await matrix(tenantId), size, planned, plan.fleet, await fleetShareFloor(q, tenantId));
  return { campaign, ring, size, planned, level, snapshot: snap };
}

async function performRingStart(trx: Knex.Transaction, tenantId: number, look: RingLook, o: {
  userId: number; approvalId: number | null; ctx: AuditWriteContext; now: Date;
}): Promise<RingActivation> {
  const { campaign } = look;
  if (campaign.state === 'scheduled') {
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({ state: 'running', started_at: o.now });
  }
  await trx('os_update_campaigns').where({ tenant_id: tenantId, id: campaign.id }).update({ updated_by: o.userId, updated_at: o.now });
  const act = await activateRing(trx, tenantId, campaign, look.ring.position, o.now);
  if (o.approvalId === null) await recordDirectChange(trx, tenantId, 'os_campaign_ring_start', { deviceIds: act.deviceIds, removalDeviceIds: [] });
  // A ring the campaign step could not start by itself (its size): started now, its alert resolved (T6).
  await resolveInTx(trx, tenantId, 'os_update.ring_awaiting_approval', `campaign:${campaign.id}`);
  await audit.appendInTx(trx, {
    tenantId, action: 'os_update.ring_started', target: { type: 'os_update_campaign', id: String(campaign.id) },
    approvalIds: o.approvalId ? [o.approvalId] : undefined,
    details: {
      uuid: campaign.uuid, position: look.ring.position, planned: look.planned, eligible: act.eligible, updated: act.updated,
      ineligible: act.ineligible, conflicts: act.conflicts,
    },
  }, o.ctx);
  return act;
}

/** POST /os-updates/campaigns/:uuid/rings/:position/start, once the route checked mdm.updates.manage. */
export async function startRing(req: Request, tenantId: number, uuid: string, position: number, now = new Date()): Promise<RouteOutcome> {
  if (!Number.isSafeInteger(position) || position < 1 || position > 5) throw notStartable();
  const userId = Number(req.session.userId);
  if (await tenantFrozen(null, tenantId, 'apple_mdm')) throw frozenError();
  const first = await lookRingStart(db, tenantId, uuid, position, false, now);
  let proven = false;
  if (first.level !== 'restricted') {
    const refused = await stepUp(req, OS_UPDATE_CAMPAIGN_ACTION);
    if (refused) return refused;
    proven = true;
  }
  const ctx = await audit.fromRequest(req, tenantId);
  const done = await withConfigurationLock(tenantId, async (trx) => {
    if (await tenantFrozen(trx, tenantId, 'apple_mdm')) throw frozenError();
    const look = await lookRingStart(trx, tenantId, uuid, position, true, now);
    if (look.level === 'restricted') {
      const approval = await approvalService.createInTx(trx, {
        tenantId, userId, requestType: POLICY_PUBLISH_REQUEST_TYPE,
        description: `Start ring ${position} (${quoted(look.ring.ring.name)}) of the OS update campaign ${quoted(look.campaign.name)}: `
          + `${look.size} device(s), ${look.planned} in the approved plan`,
        payload: {
          kind: 'os_campaign_ring_start', campaignUuid: look.campaign.uuid, campaignName: look.campaign.name, ringName: look.ring.ring.name,
          targetVersion: look.campaign.targetVersion, targetBuild: look.campaign.targetBuild, position, size: look.size, planned: look.planned,
          plan: look.snapshot,
        },
        auditCtx: ctx,
      });
      return { approval, look };
    }
    if (!proven) impactChanged();
    await performRingStart(trx, tenantId, look, { userId, approvalId: null, ctx, now });
    return { approval: null, look };
  });
  emitChanged(tenantId, [uuid]);
  if (done.approval) {
    approvalService.announceCreated(done.approval);
    return awaiting(done.approval, { size: done.look.size, planned: done.look.planned });
  }
  return { status: 200, body: { data: await getCampaign(tenantId, uuid, 'all') } };
}

/** An approved start of a ring (mdm_policy_publish, kind os_campaign_ring_start), executed as the requester. */
export async function executeRingStart(x: ApprovalExecution): Promise<void> {
  const p = (x.payload ?? {}) as { campaignUuid?: unknown; position?: unknown; size?: unknown };
  const position = Number(p.position);
  if (typeof p.campaignUuid !== 'string' || !Number.isSafeInteger(position) || position < 1 || position > 5
    || !Number.isSafeInteger(p.size) || (p.size as number) < 0) refuse('Malformed request of a ring start');
  await requireTenantCapability(x.requesterId, x.tenantId, OS_UPDATE_CAPABILITY as TenantCapability);
  const ctx = await audit.fromDbActor(userActor(x.requesterId), x.tenantId);
  const now = new Date();
  const uuid = p.campaignUuid as string;
  await withConfigurationLock(x.tenantId, async (trx) => {
    if (await tenantFrozen(trx, x.tenantId, 'apple_mdm')) refuse('The Apple management of the tenant is frozen; request the start again');
    const look = await lookRingStart(trx, x.tenantId, uuid, position, true, now).catch((err) => {
      const e = err as { statusCode?: number; message?: string };
      if (e.statusCode && e.statusCode < 500) refuse(`The start no longer applies: ${e.message}`);
      throw err;
    });
    if (grewBeyond(p.size as number, look.size)) refuse(`impactChanged: ${look.size} device(s) now, ${p.size} approved; request the start again`);
    await performRingStart(trx, x.tenantId, look, { userId: x.requesterId, approvalId: x.approvalId ?? null, ctx, now });
  }, { unbounded: true });
  emitChanged(x.tenantId, [uuid]);
}

