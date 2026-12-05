import type { Knex } from 'knex';
import { z } from 'zod';
import {
  OS_RING_START_MODES, OS_RING_TARGET_SCOPES, OS_UPDATE_DEFAULT_RINGS, OS_UPDATE_LIMITS, SocketEvents,
  type OsCampaign, type OsCampaignDeviceState, type OsCampaignPreview, type OsCampaignRing, type OsCampaignSummary,
  type OsFamily, type OsIneligibleReason, type OsRingTarget, type OsRingTargetScope,
} from '@obligarth/shared';
import { db } from '../../db';
import { audit, type AuditWriteContext } from '../../audit';
import { AppError } from '../../middleware/errorHandler';
import { getIO } from '../../socket';
import { declarationTypesOf } from '../policies/loader';
import {
  POLICY_ENFORCEMENT_ARTIFACT_PREFIX, eligibilityCode, eligibilityOf,
  type Eligibility, type EligibilityDevice, type EligibilityRelease,
} from './eligibility';
import { dayPlus, resolveMembership, type MembershipRing } from './membership';

// =============================================================================
// OS update campaigns, drafts (P0-8 §4, T4): create, update (PATCH), delete, list, get and the preview of the plan.
// The launch and the life of a campaign (rings, pause, halt ...) come with T5.
//
//   - A draft targets a version (and optionally a build) of the catalog that is not withdrawn (os_releases).
//   - 1 to 5 rings; each ring has at least one target; 'remainder' only on the last ring, alone or with others.
//   - The targets: a group (its subtree), a dynamic group (smart_group_members, P0-5), a device; resolved here in bulk,
//     restricted to the enrolled Apple devices of the tenant.
//   - Counts of the list and of a campaign: only the devices the caller sees for a non-admin (visible: number[]).
//   - The preview counts the whole plan (input of the guard of the launch) and samples only visible devices.
// =============================================================================

type Q = Knex | Knex.Transaction;
export type Visible = number[] | 'all';
export interface Actor { userId: number }

const invalid = (reason: string, extra: Record<string, unknown> = {}): AppError =>
  new AppError(400, 'Invalid campaign', 'osCampaignInvalid', { reason, ...extra });
export const campaignNotFound = (): AppError => new AppError(404, 'Campaign not found', 'osCampaignNotFound');
const notDraft = (): AppError => new AppError(409, 'The campaign is no longer a draft', 'osCampaignNotDraft');
const awaitingApproval = (): AppError => new AppError(409, 'The launch of this campaign awaits an approval', 'osCampaignAwaitingApproval');

/** A draft whose launch awaits a second approver is frozen: the approver approves this exact plan (P0-8 review). */
async function refuseIfAwaitingApproval(q: Q, row: CampaignRow): Promise<void> {
  if (row.approval_id === null || row.approval_id === undefined) return;
  const pending = await q('pending_approvals').where({ id: row.approval_id, status: 'pending' })
    .andWhere('expires_at', '>', new Date()).first('id');
  if (pending) throw awaitingApproval();
}

// ── Validation ───────────────────────────────────────────────────────────────────────────────────────────────────

const CONTROL = /[\x00-\x1f\x7f]/;
const label = (max: number) => z.string().trim().min(1).max(max).refine((s) => !CONTROL.test(s), { message: 'control' });
const targetSchema = z.object({
  scope: z.enum(OS_RING_TARGET_SCOPES),
  id: z.number().int().positive().max(2_147_483_647).nullable().optional(),
}).strict();
const ringSchema = z.object({
  name: label(OS_UPDATE_LIMITS.ringNameMax),
  startMode: z.enum(OS_RING_START_MODES).default('manual'),
  startAt: z.string().datetime({ offset: true }).nullable().optional(),
  soakDays: z.number().int().min(0).max(OS_UPDATE_LIMITS.soakDaysMax).default(0),
  deadlineOffsetDays: z.number().int().min(0).max(OS_UPDATE_LIMITS.deadlineOffsetMaxDays),
  deadlineTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/).default(OS_UPDATE_LIMITS.defaultDeadlineTime),
  targets: z.array(targetSchema).max(OS_UPDATE_LIMITS.ringTargetsMax),
}).strict();
const fields = {
  name: label(OS_UPDATE_LIMITS.maxNameLength),
  targetVersion: z.string().regex(/^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/),
  targetBuild: z.string().regex(/^[0-9A-Za-z]{1,32}$/).nullable(),
  detailsUrl: z.string().max(2000).regex(/^https:\/\/[^\s\x00-\x1f\x7f]+$/).nullable(),
  autoAdvance: z.boolean(),
  advanceSuccessRatio: z.number().min(0).max(1),
  pauseFailureRatio: z.number().min(0).max(1),
  minGraceDays: z.number().int().min(0).max(90),
  rings: z.array(ringSchema).min(1),
};
const createSchema = z.object({
  ...fields,
  targetBuild: fields.targetBuild.optional(), detailsUrl: fields.detailsUrl.optional(), autoAdvance: fields.autoAdvance.optional(),
  advanceSuccessRatio: fields.advanceSuccessRatio.optional(), pauseFailureRatio: fields.pauseFailureRatio.optional(),
  minGraceDays: fields.minGraceDays.optional(), rings: fields.rings.optional(),
}).strict();
const patchSchema = z.object(fields).partial().strict();

type RingIn = z.infer<typeof ringSchema>;

function parseBody<T extends z.ZodTypeAny>(schema: T, body: unknown): z.infer<T> {
  // The number of rings is checked before the shape, so 6 rings give their own reason.
  const rings = (body as { rings?: unknown } | null)?.rings;
  if (Array.isArray(rings) && rings.length > OS_UPDATE_LIMITS.maxRings) throw invalid('rings_count', { max: OS_UPDATE_LIMITS.maxRings });
  const r = schema.safeParse(body);
  if (!r.success) throw new AppError(400, 'Invalid body', 'invalidBody', { issues: r.error.issues.map((i) => ({ path: i.path.join('.'), code: i.code })) });
  return r.data;
}

/** The rules of the rings beyond their shape: a target (or 'remainder') per ring, 'remainder' only on the last ring
 *  and without an id, an id for every other target, each target once. */
function checkRings(rings: RingIn[]): void {
  if (rings.length < 1 || rings.length > OS_UPDATE_LIMITS.maxRings) throw invalid('rings_count', { max: OS_UPDATE_LIMITS.maxRings });
  rings.forEach((ring, i) => {
    const position = i + 1;
    if (ring.targets.length === 0) throw invalid('ring_without_target', { position });
    const seen = new Set<string>();
    for (const t of ring.targets) {
      if (t.scope === 'remainder') {
        if (position !== rings.length) throw invalid('remainder_not_last', { position });
        if (t.id !== undefined && t.id !== null) throw invalid('target_id', { position });
      } else if (t.id === undefined || t.id === null) throw invalid('target_id', { position });
      const key = `${t.scope}:${t.id ?? 0}`;
      if (seen.has(key)) throw invalid('target_duplicate', { position });
      seen.add(key);
    }
  });
}

/** The targets exist in the tenant (one query per scope). */
async function checkTargetsExist(q: Q, tenantId: number, rings: RingIn[]): Promise<void> {
  const ids = (scope: OsRingTargetScope) => [...new Set(rings.flatMap((r) => r.targets.filter((t) => t.scope === scope).map((t) => Number(t.id))))];
  const checks: Array<[OsRingTargetScope, string]> = [['group', 'device_groups'], ['smart_group', 'smart_groups'], ['device', 'devices']];
  for (const [scope, table] of checks) {
    const want = ids(scope);
    if (!want.length) continue;
    const found = new Set((await q(table).where({ tenant_id: tenantId }).whereIn('id', want).pluck('id') as number[]).map(Number));
    const missing = want.find((id) => !found.has(id));
    if (missing !== undefined) throw invalid('target_not_found', { scope, id: missing });
  }
}

/** The target release exists in the catalog and is not withdrawn (the build too when one is given). */
export async function checkRelease(q: Q, family: OsFamily, version: string, build: string | null): Promise<void> {
  const query = q('os_releases').where({ os_family: family, product_version: version }).whereNull('withdrawn_at');
  if (build) query.andWhere({ build });
  if (!(await query.first('id'))) throw invalid('release_not_found', { version, build });
}

// ── Reading ──────────────────────────────────────────────────────────────────────────────────────────────────────

const CAMPAIGN_COLUMNS = ['id', 'uuid', 'name', 'os_family', 'target_version', 'target_build', 'details_url', 'state', 'enforcement_withdrawn',
  'pause_reason', 'current_ring', 'auto_advance', 'advance_success_ratio', 'pause_failure_ratio', 'min_grace_days', 'approval_id',
  'created_by', 'updated_by', 'created_at', 'updated_at', 'started_at', 'completed_at', 'cancelled_at'];

const iso = (v: unknown): string | null => (v === null || v === undefined ? null : new Date(v as string).toISOString());
const num = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));

export type CampaignRow = Record<string, any>;

export function toCampaign(r: CampaignRow): Omit<OsCampaign, 'rings'> & { id: number } {
  return {
    id: Number(r.id), uuid: String(r.uuid), name: r.name, osFamily: r.os_family, targetVersion: r.target_version,
    targetBuild: r.target_build ?? null, detailsUrl: r.details_url ?? null, state: r.state, enforcementWithdrawn: !!r.enforcement_withdrawn,
    pauseReason: r.pause_reason ?? null, currentRing: num(r.current_ring), autoAdvance: !!r.auto_advance,
    advanceSuccessRatio: Number(r.advance_success_ratio), pauseFailureRatio: Number(r.pause_failure_ratio), minGraceDays: Number(r.min_grace_days),
    approvalId: num(r.approval_id), createdBy: num(r.created_by), updatedBy: num(r.updated_by),
    createdAt: iso(r.created_at)!, updatedAt: iso(r.updated_at)!, startedAt: iso(r.started_at), completedAt: iso(r.completed_at),
    cancelledAt: iso(r.cancelled_at),
  };
}
const publicCampaign = <T extends { id: number }>(c: T): Omit<T, 'id'> => { const { id: _id, ...rest } = c; return rest; };

export async function campaignRow(q: Q, tenantId: number, uuid: string, forUpdate = false): Promise<CampaignRow> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid)) throw campaignNotFound();
  const query = q('os_update_campaigns').where({ tenant_id: tenantId, uuid }).first(CAMPAIGN_COLUMNS);
  if (forUpdate) query.forUpdate();
  const row = await query as CampaignRow | undefined;
  if (!row) throw campaignNotFound();
  return row;
}

export interface RingRow { id: number; position: number; ring: OsCampaignRing }

export async function loadRings(q: Q, tenantId: number, campaignId: number): Promise<RingRow[]> {
  const rows = await q('os_update_campaign_rings').where({ tenant_id: tenantId, campaign_id: campaignId }).orderBy('position')
    .select('id', 'position', 'name', 'start_mode', 'start_at', 'soak_days', 'deadline_offset_days', 'state', 'started_at', 'completed_at',
      q.raw(`to_char(deadline_time, 'HH24:MI') AS deadline_time`),
      q.raw(`to_char(deadline_local, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline_local`)) as Array<Record<string, any>>;
  const ringIds = rows.map((r) => Number(r.id));
  const targets = ringIds.length ? await q('os_update_ring_targets as t')
    .leftJoin('device_groups as g', function joinG() { this.on('g.id', '=', 't.group_id').andOn('g.tenant_id', '=', 't.tenant_id'); })
    .leftJoin('smart_groups as s', function joinS() { this.on('s.id', '=', 't.smart_group_id').andOn('s.tenant_id', '=', 't.tenant_id'); })
    .leftJoin('devices as d', function joinD() { this.on('d.id', '=', 't.device_id').andOn('d.tenant_id', '=', 't.tenant_id'); })
    .where('t.tenant_id', tenantId).whereIn('t.ring_id', ringIds).orderBy('t.id')
    .select('t.ring_id', 't.target_scope', 't.group_id', 't.smart_group_id', 't.device_id', 'g.name as group_name', 's.name as smart_name', 'd.label as device_label') as Array<Record<string, any>>
    : [];
  return rows.map((r) => ({
    id: Number(r.id), position: Number(r.position),
    ring: {
      id: Number(r.id), position: Number(r.position), name: r.name, startMode: r.start_mode, startAt: iso(r.start_at), soakDays: Number(r.soak_days),
      deadlineOffsetDays: Number(r.deadline_offset_days), deadlineTime: r.deadline_time, deadlineLocal: r.deadline_local ?? null, state: r.state,
      startedAt: iso(r.started_at), completedAt: iso(r.completed_at),
      targets: targets.filter((t) => Number(t.ring_id) === Number(r.id)).map((t): OsRingTarget => ({
        scope: t.target_scope, groupId: num(t.group_id), smartGroupId: num(t.smart_group_id), deviceId: num(t.device_id),
        label: t.group_name ?? t.smart_name ?? t.device_label ?? null,
      })),
    },
  }));
}

/** Devices of campaigns per (campaign, ring, state), only the visible ones for a non-admin. */
async function deviceCounts(q: Q, tenantId: number, campaignIds: number[], visible: Visible):
  Promise<Array<{ campaign_id: number; ring_id: number; state: OsCampaignDeviceState; n: number }>> {
  if (!campaignIds.length || (visible !== 'all' && !visible.length)) return [];
  const query = q('os_update_campaign_devices').where({ tenant_id: tenantId }).whereIn('campaign_id', campaignIds)
    .groupBy('campaign_id', 'ring_id', 'state').select('campaign_id', 'ring_id', 'state', q.raw('count(*)::int AS n'));
  if (visible !== 'all') query.whereRaw('device_id = ANY (?::int[])', [visible]);
  return (await query as Array<Record<string, any>>).map((r) => ({ campaign_id: Number(r.campaign_id), ring_id: Number(r.ring_id), state: r.state, n: Number(r.n) }));
}

export async function listCampaigns(tenantId: number, visible: Visible): Promise<OsCampaignSummary[]> {
  const rows = await db('os_update_campaigns').where({ tenant_id: tenantId }).orderBy([{ column: 'created_at', order: 'desc' }, { column: 'id', order: 'desc' }])
    .select(CAMPAIGN_COLUMNS) as CampaignRow[];
  const ids = rows.map((r) => Number(r.id));
  const [counts, rings] = await Promise.all([
    deviceCounts(db, tenantId, ids, visible),
    ids.length ? db('os_update_campaign_rings').where({ tenant_id: tenantId }).whereIn('campaign_id', ids).groupBy('campaign_id')
      .select('campaign_id', db.raw('count(*)::int AS n')) as Promise<Array<{ campaign_id: number; n: number }>> : Promise.resolve([]),
  ]);
  return rows.map((r) => {
    const c = toCampaign(r);
    const mine = counts.filter((x) => x.campaign_id === c.id);
    const byState: Partial<Record<OsCampaignDeviceState, number>> = {};
    for (const x of mine) byState[x.state] = (byState[x.state] ?? 0) + x.n;
    return {
      ...publicCampaign(c), ringCount: Number(rings.find((x) => Number(x.campaign_id) === c.id)?.n ?? 0),
      counts: byState, devices: mine.reduce((s, x) => s + x.n, 0),
    };
  });
}

export async function getCampaign(tenantId: number, uuid: string, visible: Visible): Promise<OsCampaign> {
  const c = toCampaign(await campaignRow(db, tenantId, uuid));
  const [rings, counts] = await Promise.all([loadRings(db, tenantId, c.id), deviceCounts(db, tenantId, [c.id], visible)]);
  return {
    ...publicCampaign(c),
    rings: rings.map(({ ring }) => {
      const byState: Partial<Record<OsCampaignDeviceState, number>> = {};
      for (const x of counts.filter((k) => k.ring_id === ring.id)) byState[x.state] = (byState[x.state] ?? 0) + x.n;
      return { ...ring, counts: byState };
    }),
  };
}

// ── Writing ──────────────────────────────────────────────────────────────────────────────────────────────────────

export function emitChanged(tenantId: number, uuids: string[]): void {
  try { getIO().to(`tenant:${tenantId}`).emit(SocketEvents.OS_UPDATE_CHANGED, { campaignUuids: uuids }); } catch { /* no Socket.io in this process */ }
}

const defaultRings = (): RingIn[] => OS_UPDATE_DEFAULT_RINGS.map((r, i) => ({
  name: r.name, startMode: r.startMode, startAt: null, soakDays: r.soakDays, deadlineOffsetDays: r.deadlineOffsetDays, deadlineTime: r.deadlineTime,
  // The pilot waits for its targets (a draft may be incomplete; the launch checks it); the last ring takes the rest.
  targets: i === OS_UPDATE_DEFAULT_RINGS.length - 1 ? [{ scope: 'remainder' as const }] : [],
}));

async function writeRings(trx: Knex.Transaction, tenantId: number, campaignId: number, rings: RingIn[]): Promise<void> {
  await trx('os_update_campaign_rings').where({ tenant_id: tenantId, campaign_id: campaignId }).del();
  for (const [i, r] of rings.entries()) {
    const [row] = await trx('os_update_campaign_rings').insert({
      tenant_id: tenantId, campaign_id: campaignId, position: i + 1, name: r.name, start_mode: r.startMode, start_at: r.startAt ?? null,
      soak_days: r.soakDays, deadline_offset_days: r.deadlineOffsetDays, deadline_time: r.deadlineTime,
    }).returning('id') as Array<{ id: number }>;
    if (!r.targets.length) continue;
    await trx('os_update_ring_targets').insert(r.targets.map((t) => ({
      tenant_id: tenantId, ring_id: Number(row.id), target_scope: t.scope,
      group_id: t.scope === 'group' ? t.id : null, smart_group_id: t.scope === 'smart_group' ? t.id : null, device_id: t.scope === 'device' ? t.id : null,
    })));
  }
}

function nameTaken(err: unknown): boolean {
  const e = err as { code?: string; constraint?: string };
  return e?.code === '23505' && e.constraint === 'os_update_campaigns_active_name';
}

export async function createDraft(tenantId: number, body: unknown, actor: Actor, ctx: AuditWriteContext): Promise<OsCampaign> {
  const input = parseBody(createSchema, body);
  // Draft rings may wait for their targets only when they are the defaults; rings given are checked in full.
  const rings = input.rings ?? defaultRings();
  if (input.rings) checkRings(rings);
  let created: { id: number; uuid: string };
  try {
    created = await db.transaction(async (trx) => {
      await checkRelease(trx, 'iOS', input.targetVersion, input.targetBuild ?? null);
      await checkTargetsExist(trx, tenantId, rings);
      const [row] = await trx('os_update_campaigns').insert({
        tenant_id: tenantId, name: input.name, os_family: 'iOS', target_version: input.targetVersion, target_build: input.targetBuild ?? null,
        details_url: input.detailsUrl ?? null, auto_advance: input.autoAdvance ?? true,
        advance_success_ratio: input.advanceSuccessRatio ?? OS_UPDATE_LIMITS.advanceSuccessRatio,
        pause_failure_ratio: input.pauseFailureRatio ?? OS_UPDATE_LIMITS.pauseFailureRatio,
        min_grace_days: input.minGraceDays ?? OS_UPDATE_LIMITS.minGraceDays, created_by: actor.userId, updated_by: actor.userId,
      }).returning(['id', 'uuid']) as Array<{ id: number; uuid: string }>;
      await writeRings(trx, tenantId, Number(row.id), rings);
      return { id: Number(row.id), uuid: String(row.uuid) };
    });
  } catch (err) {
    if (nameTaken(err)) throw new AppError(409, 'A campaign of this name is in progress', 'osCampaignNameTaken');
    throw err;
  }
  await audit.append({
    tenantId, action: 'os_update.campaign_created', target: { type: 'os_update_campaign', id: String(created.id) },
    details: { uuid: created.uuid, targetVersion: input.targetVersion, targetBuild: input.targetBuild ?? null, rings: rings.length,
      targets: rings.reduce((s, r) => s + r.targets.length, 0) },
  }, ctx);
  emitChanged(tenantId, [created.uuid]);
  return getCampaign(tenantId, created.uuid, 'all');
}

export async function updateDraft(tenantId: number, uuid: string, body: unknown, actor: Actor, ctx: AuditWriteContext): Promise<OsCampaign> {
  const input = parseBody(patchSchema, body);
  if (input.rings) checkRings(input.rings);
  let id: number;
  try {
    id = await db.transaction(async (trx) => {
      const row = await campaignRow(trx, tenantId, uuid, true);
      if (row.state !== 'draft') throw notDraft();
      await refuseIfAwaitingApproval(trx, row);
      const version = input.targetVersion ?? row.target_version;
      // A new version resets the build unless one is given with it.
      const build = input.targetBuild !== undefined ? input.targetBuild : (input.targetVersion !== undefined && input.targetVersion !== row.target_version ? null : row.target_build);
      if (input.targetVersion !== undefined || input.targetBuild !== undefined) await checkRelease(trx, row.os_family, version, build ?? null);
      if (input.rings) await checkTargetsExist(trx, tenantId, input.rings);
      const patch: Record<string, unknown> = { updated_by: actor.userId, updated_at: trx.fn.now(), target_version: version, target_build: build ?? null };
      if (input.name !== undefined) patch.name = input.name;
      if (input.detailsUrl !== undefined) patch.details_url = input.detailsUrl;
      if (input.autoAdvance !== undefined) patch.auto_advance = input.autoAdvance;
      if (input.advanceSuccessRatio !== undefined) patch.advance_success_ratio = input.advanceSuccessRatio;
      if (input.pauseFailureRatio !== undefined) patch.pause_failure_ratio = input.pauseFailureRatio;
      if (input.minGraceDays !== undefined) patch.min_grace_days = input.minGraceDays;
      await trx('os_update_campaigns').where({ tenant_id: tenantId, id: row.id }).update(patch);
      if (input.rings) await writeRings(trx, tenantId, Number(row.id), input.rings);
      return Number(row.id);
    });
  } catch (err) {
    if (nameTaken(err)) throw new AppError(409, 'A campaign of this name is in progress', 'osCampaignNameTaken');
    throw err;
  }
  const changed = Object.keys(input).sort();
  await audit.append({
    tenantId, action: 'os_update.campaign_updated', target: { type: 'os_update_campaign', id: String(id) },
    details: { uuid, fields: changed, targetVersion: input.targetVersion, targetBuild: input.targetBuild,
      rings: input.rings?.length, targets: input.rings?.reduce((s, r) => s + r.targets.length, 0) },
  }, ctx);
  emitChanged(tenantId, [uuid]);
  return getCampaign(tenantId, uuid, 'all');
}

export async function deleteDraft(tenantId: number, uuid: string, ctx: AuditWriteContext): Promise<void> {
  const deleted = await db.transaction(async (trx) => {
    const row = await campaignRow(trx, tenantId, uuid, true);
    if (row.state !== 'draft') throw notDraft();
    await refuseIfAwaitingApproval(trx, row);
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: row.id }).del();
    return { id: Number(row.id), name: String(row.name), targetVersion: String(row.target_version) };
  });
  await audit.append({
    tenantId, action: 'os_update.campaign_deleted', target: { type: 'os_update_campaign', id: String(deleted.id) },
    details: { uuid, targetVersion: deleted.targetVersion },
  }, ctx);
  emitChanged(tenantId, [uuid]);
}

// ── Plan and preview ─────────────────────────────────────────────────────────────────────────────────────────────

interface DeviceFacts extends EligibilityDevice { id: number; label: string | null }

/** The enrolled Apple devices each ring's explicit targets reach (one query per scope for the whole campaign). */
export async function devicesByRing(q: Q, tenantId: number, rings: RingRow[]): Promise<Map<number, Set<number>>> {
  const out = new Map<number, Set<number>>(rings.map((r) => [r.id, new Set<number>()]));
  const pairs = (scope: OsRingTargetScope, key: 'groupId' | 'smartGroupId' | 'deviceId') => rings.flatMap((r) =>
    r.ring.targets.filter((t) => t.scope === scope && t[key] !== null).map((t) => ({ ringId: r.id, id: t[key] as number })));
  const apple = (query: Knex.QueryBuilder) => query.where('d.tenant_id', tenantId).where('d.management_channel', 'apple_mdm').whereNot('d.enrollment_state', 'unenrolled');
  const add = (list: Array<{ ringId: number; id: number }>, rows: Array<{ k: number; id: number }>) => {
    const byKey = new Map<number, number[]>();
    for (const r of rows) { const l = byKey.get(Number(r.k)) ?? []; l.push(Number(r.id)); byKey.set(Number(r.k), l); }
    for (const p of list) for (const id of byKey.get(p.id) ?? []) out.get(p.ringId)!.add(id);
  };
  const groups = pairs('group', 'groupId');
  if (groups.length) {
    add(groups, await apple(q('devices as d')
      .join('device_group_closure as c', function joinC() { this.on('c.descendant_id', '=', 'd.group_id').andOn('c.tenant_id', '=', 'd.tenant_id'); })
      .whereIn('c.ancestor_id', [...new Set(groups.map((g) => g.id))])).select('c.ancestor_id as k', 'd.id'));
  }
  const smart = pairs('smart_group', 'smartGroupId');
  if (smart.length) {
    add(smart, await apple(q('devices as d')
      .join('smart_group_members as m', function joinM() { this.on('m.device_id', '=', 'd.id').andOn('m.tenant_id', '=', 'd.tenant_id'); })
      .whereIn('m.smart_group_id', [...new Set(smart.map((g) => g.id))])).select('m.smart_group_id as k', 'd.id'));
  }
  const devices = pairs('device', 'deviceId');
  if (devices.length) {
    add(devices, await apple(q('devices as d').whereIn('d.id', [...new Set(devices.map((g) => g.id))])).select('d.id as k', 'd.id'));
  }
  return out;
}

/** The facts of devices (all the enrolled Apple devices of the tenant, or `ids`), in one query. */
async function loadFacts(q: Q, tenantId: number, ids: number[] | null): Promise<Map<number, DeviceFacts>> {
  if (ids !== null && ids.length === 0) return new Map();
  const query = q('devices as d')
    .leftJoin('apple_devices as a', function joinA() { this.on('a.device_id', '=', 'd.id').andOn('a.tenant_id', '=', 'd.tenant_id'); })
    .where('d.tenant_id', tenantId).where('d.management_channel', 'apple_mdm').whereNot('d.enrollment_state', 'unenrolled')
    .select('d.id', 'd.label', 'd.platform', 'd.management_mode', 'd.os_version', 'd.supervised', 'a.ddm_enabled', 'a.ddm_client_capabilities', 'a.product_name');
  if (ids !== null) query.whereRaw('d.id = ANY (?::int[])', [ids]);
  const out = new Map<number, DeviceFacts>();
  for (const r of await query as Array<Record<string, any>>) {
    out.set(Number(r.id), {
      id: Number(r.id), label: r.label ?? null, platform: r.platform, managementMode: r.management_mode ?? null, osVersion: r.os_version ?? null,
      ddmEnabled: !!r.ddm_enabled, declarationTypes: declarationTypesOf(r.ddm_client_capabilities), productName: r.product_name ?? null,
      supervised: r.supervised === true,
    });
  }
  return out;
}

/** The target release in the catalog: the rows not withdrawn of the version (and build), their supported devices
 *  united; no expiration when one row has none, else the latest. */
export async function releaseInfo(q: Q, family: OsFamily, version: string, build: string | null): Promise<EligibilityRelease | null> {
  const query = q('os_releases').where({ os_family: family, product_version: version }).whereNull('withdrawn_at')
    .select('supported_devices', q.raw(`to_char(expiration_date, 'YYYY-MM-DD') AS expiration_date`));
  if (build) query.andWhere({ build });
  const rows = await query as Array<{ supported_devices: string[] | null; expiration_date: string | null }>;
  if (!rows.length) return null;
  const devices = new Set<string>();
  for (const r of rows) for (const d of r.supported_devices ?? []) devices.add(d);
  const expirations = rows.map((r) => r.expiration_date);
  return { supportedDevices: devices, expirationDate: expirations.some((e) => e === null) ? null : (expirations as string[]).sort().at(-1)! };
}

/** The (estimated) deadline day of each ring: its start (started_at, start_at, or now plus the soak days of the rings
 *  up to it), plus its deadline offset. */
export function ringDeadlineDays(rings: OsCampaignRing[], now: Date): Map<number, string> {
  const out = new Map<number, string>();
  let soak = 0;
  for (const r of [...rings].sort((a, b) => a.position - b.position)) {
    soak += r.soakDays;
    const start = r.startedAt ? new Date(r.startedAt) : r.startAt ? new Date(r.startAt) : new Date(now.getTime() + soak * 86_400_000);
    out.set(r.id, r.deadlineLocal ? r.deadlineLocal.slice(0, 10) : dayPlus(start, r.deadlineOffsetDays));
  }
  return out;
}

export interface CampaignPlan {
  assignment: Map<number, number>;
  eligibility: Map<number, Eligibility>;
  facts: Map<number, DeviceFacts>;
  fleet: number;
}

/** The plan of a campaign: the ring of each device (first ring wins, remainder = the eligible rest), the eligibility of
 *  each device of the plan. Bulk reads only. */
export async function computePlan(q: Q, tenantId: number, campaign: { id: number; osFamily: OsFamily; targetVersion: string; targetBuild: string | null },
  rings: RingRow[], now = new Date()): Promise<CampaignPlan> {
  const byRing = await devicesByRing(q, tenantId, rings);
  const remainder = rings.some((r) => r.ring.targets.some((t) => t.scope === 'remainder'));
  const reached = [...new Set([...byRing.values()].flatMap((s) => [...s]))];
  const members = await q('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id }).select('device_id', 'ring_id') as Array<{ device_id: number; ring_id: number }>;
  const alreadyMember = new Map(members.map((m) => [Number(m.device_id), Number(m.ring_id)]));
  const facts = await loadFacts(q, tenantId, remainder ? null : [...new Set([...reached, ...alreadyMember.keys()])]);
  const [others, enforced, release, fleetRow] = await Promise.all([
    q('os_update_campaign_devices').where({ tenant_id: tenantId, active: true }).whereNot('campaign_id', campaign.id).pluck('device_id') as Promise<number[]>,
    q('device_artifacts').where({ tenant_id: tenantId }).where('artifact_key', 'like', `${POLICY_ENFORCEMENT_ARTIFACT_PREFIX}%`)
      .whereNotIn('state', ['removing', 'removed']).distinct('device_id').pluck('device_id') as Promise<number[]>,
    releaseInfo(q, campaign.osFamily, campaign.targetVersion, campaign.targetBuild),
    q('devices').where({ tenant_id: tenantId }).whereNot('enrollment_state', 'unenrolled').count({ n: '*' }).first() as Promise<{ n: string | number } | undefined>,
  ]);
  const otherSet = new Set(others.map(Number));
  const enforcedSet = new Set(enforced.map(Number));
  const deadlines = ringDeadlineDays(rings.map((r) => r.ring), now);
  const target = { osFamily: campaign.osFamily, targetVersion: campaign.targetVersion };
  const evaluate = (f: DeviceFacts, ringId: number | undefined) => eligibilityOf(f, target, release, {
    deadlineDate: ringId === undefined ? null : deadlines.get(ringId) ?? null, otherCampaign: otherSet.has(f.id), policyEnforcement: enforcedSet.has(f.id),
  });
  // The eligible devices for 'remainder' are judged against the deadline of the last ring (the only one that has it).
  const lastRing = [...rings].sort((a, b) => a.position - b.position).at(-1)?.id;
  const eligible = remainder ? [...facts.values()].filter((f) => evaluate(f, lastRing) === 'eligible').map((f) => f.id) : [];
  const membershipRings: MembershipRing[] = rings.map((r) => ({ id: r.id, position: r.position, remainder: r.ring.targets.some((t) => t.scope === 'remainder') }));
  const assignment = resolveMembership(membershipRings, byRing, eligible, alreadyMember);
  const eligibility = new Map<number, Eligibility>();
  for (const [deviceId, ringId] of assignment) {
    const f = facts.get(deviceId);
    if (f) eligibility.set(deviceId, evaluate(f, ringId));
  }
  return { assignment, eligibility, facts, fleet: Number(fleetRow?.n ?? 0) };
}

/** The preview of a campaign: per ring the eligible, the up to date, the ineligible per reason and a sample of the
 *  devices the caller sees; the devices the launch would touch and their share of the fleet. */
export async function previewCampaign(tenantId: number, uuid: string, visible: Visible, now = new Date()): Promise<OsCampaignPreview> {
  const c = toCampaign(await campaignRow(db, tenantId, uuid));
  const rings = await loadRings(db, tenantId, c.id);
  const plan = await computePlan(db, tenantId, c, rings, now);
  const visibleSet = visible === 'all' ? null : new Set(visible);
  const total = { eligible: 0, updated: 0, ineligible: 0 };
  const out: OsCampaignPreview['rings'] = rings.map(({ id, ring }) => {
    const entry = { position: ring.position, name: ring.name, eligible: 0, updated: 0, ineligible: {} as Partial<Record<OsIneligibleReason, number>>,
      sample: [] as OsCampaignPreview['rings'][number]['sample'] };
    const devices: Array<{ f: DeviceFacts; code: ReturnType<typeof eligibilityCode> }> = [];
    for (const [deviceId, ringId] of plan.assignment) {
      if (ringId !== id) continue;
      const f = plan.facts.get(deviceId);
      const e = plan.eligibility.get(deviceId);
      if (!f || !e) continue;
      const code = eligibilityCode(e);
      if (code === 'eligible') entry.eligible += 1;
      else if (code === 'updated') entry.updated += 1;
      else entry.ineligible[code] = (entry.ineligible[code] ?? 0) + 1;
      if (!visibleSet || visibleSet.has(deviceId)) devices.push({ f, code });
    }
    const rank = (code: string) => (code === 'eligible' ? 0 : code === 'updated' ? 1 : 2);
    entry.sample = devices.sort((a, b) => rank(a.code) - rank(b.code) || a.f.id - b.f.id).slice(0, OS_UPDATE_LIMITS.previewSample)
      .map(({ f, code }) => ({ deviceId: f.id, label: f.label, osVersion: f.osVersion, eligibility: code }));
    total.eligible += entry.eligible;
    total.updated += entry.updated;
    total.ineligible += Object.values(entry.ineligible).reduce((s, n) => s + (n ?? 0), 0);
    return entry;
  });
  return {
    rings: out, total, devicesTouched: total.eligible, fleet: plan.fleet,
    fleetShare: plan.fleet > 0 ? Math.round((total.eligible / plan.fleet) * 10_000) / 10_000 : 0,
  };
}
