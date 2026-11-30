import { randomBytes } from 'node:crypto';
import type { Knex } from 'knex';
import { z } from 'zod';
import {
  BENCH_ERROR_CODES, BENCH_LIMITS, BENCH_OWNER_MIN_VERSION_CODE, BENCH_ROLE_POLICIES, BENCH_STEP_IDS, BENCH_STEP_STATUSES,
  MASTER_TENANT_ID, benchAccountAppsSummary, benchAppsCounter, benchRolePlan, sameBenchName, suggestBenchName, truncateSerial,
  type BenchProvisioningKind, type BenchProvisioningState, type BenchRolePolicy, type BenchSiteDeviceView, type BenchSiteDevicesView,
  type BenchStationSiteView, type BenchStationTenantView, type BenchStepEntry,
} from '@obligarth/shared';
import { audit } from '../audit';
import { config } from '../config';
import { db } from '../db';
import { asNone, asTenant } from '../db/context';
import { raiseMasterInTx } from '../apple/alerts/service';
import { AppError } from '../middleware/errorHandler';
import { currentServerKey } from '../legacyAgent/serverKey';
import { requestGroupEvaluation } from '../mdm/groups/triggers';
import { requestDeviceResolution } from '../mdm/policies/triggers';
import { sha256Hex } from '../legacyAgent/signature';
import { stationActor, stationAuditContext } from './actor';
import { servedRelease } from './apk.service';
import type { StationLookup } from './stations.service';
import { applyTargetTags } from './targetTags';

// =============================================================================
// The provisionings of a station (lot BANC §3.5, §3.6): the plan of a device on the bench, the single-use enrollment
// token (quotas), the journal of the steps (a white list, never free text of the device), the
// outcome. Every route of a provisioning resolves its tenant first (bench_provisioning_tenant: only this station's), then
// works in that tenant's context as i:bench-station:<id>; a target removed or suspended meanwhile abandons it (422).
// No answer depends on another tenant: a serial held elsewhere goes to the audit of the platform only.
// Lot BANC-T §9, §10: the station chooses the tenant, then the site (inside a target: the group of the site is the
// target group or below it; a site without a group belongs to every target of its tenant), then the name. The plan
// names the site (siteId): the device lands in the SITE's group when it has one (it is inside the target), else in the
// target group; its token carries the site. The name: given by the technician, else the target's template
// (name_template: {site.code}, {site.code:N}, {n}), else the prefix and the ADB serial as before; in a site, a name
// already used (devices of the site, open provisionings of the site, case ignored) is refused (409 name_taken), under a
// lock per site. The exception D3 (allowLegacyOwner) may be decided on the bench without a second factor: audited at
// each provisioning that uses it.
// Decision of 28/11/2026: no bench session any more. An APPROVED station (not suspended, not revoked: the guard) acts by
// itself within its targets (tenant and group, the sites under them): tokens, conversions, apps, the exception D3. Its
// actor is the station (i:bench-station:<id>, its owner tenant in the audit), never a technician: technicianUserId is
// gone from the entries, a bench token has no created_by (legacy_agent_tokens_created_by_check admits it for origin
// bench only) and its revocation no revoked_by.
// A conversion keeps the device's name unless the technician typed another one: the plan stores it and the outcome
// completed renames the device (devices.label, bench.device_renamed), a name of another device of the site refused (409
// name_taken) at the plan and again at the rename. GET /v1/sites/:id/devices?adbSerial=&hwSerial= marks the plugged
// device's own entry `self` (the plan's serial matching), never giving any serial.
// =============================================================================

const SERIAL = z.string().trim().regex(/^[A-Za-z0-9._:-]{1,64}$/);
const LABEL = (max: number) => z.string().max(max).transform((s) => s.replace(/[\u0000-\u001f\u007f]/g, '').trim()).pipe(z.string().min(1).max(max));
const OPT_TEXT = (max: number) => z.string().max(max).transform((s) => s.replace(/[\u0000-\u001f\u007f]/g, '').trim() || null).nullable().optional();
const SHA = z.string().transform((s) => s.replace(/:/g, '').toLowerCase()).pipe(z.string().regex(/^[0-9a-f]{64}$/));
const PACKAGE = z.string().max(255).regex(/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/);
/** A type of account (com.google, com.whatsapp…), never a name nor an address. */
const ACCOUNT_TYPE = z.string().regex(/^[A-Za-z0-9._-]{1,64}$/);

export const PlanBody = z.object({
  tenantId: z.number().int().positive(),
  groupId: z.number().int().positive(),
  /** Lot BANC-T §9: the site chosen on the card (one of the target's: GET /v1/tenants/:id/sites). */
  siteId: z.string().regex(/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/).nullable().optional(),
  /** Lot BANC-T, Q3: the exception D3 decided on the bench (audited at each use). */
  allowLegacyOwner: z.boolean().optional(),
  device: z.object({
    adbSerial: SERIAL, hwSerial: SERIAL.nullable().optional(), model: LABEL(64), manufacturer: LABEL(64),
    sdkInt: z.number().int().min(21).max(100), osRelease: OPT_TEXT(32), oneUi: OPT_TEXT(32),
  }).strict(),
  agentInstalled: z.object({
    versionCode: z.number().int().min(1).max(2_000_000_000), signerSha256: SHA.nullable().optional(), adminActive: z.boolean(),
    phase: z.enum(['NEW', 'CONFIGURED', 'ENROLLED', 'TOKEN_REJECTED', 'REVOKED']).nullable().optional(),
  }).strict().nullable(),
  deviceName: z.string().max(100).nullable().optional(),
  preflight: z.object({
    users: z.number().int().min(0).max(100), accounts: z.number().int().min(0).max(1000), accountTypes: z.array(ACCOUNT_TYPE).max(32),
    deviceOwner: PACKAGE.nullable(), profileOwners: z.number().int().min(0).max(100), agentAdminActive: z.boolean(),
    setupComplete: z.boolean().nullable(),
  }).strict(),
}).strict();
export type PlanBody = z.infer<typeof PlanBody>;

/** A detail string of a step: 64 characters at most, no address, no control character. */
const DETAIL_TEXT = z.string().max(64).regex(/^[A-Za-z0-9._:-]*$/);
export const StepBody = z.object({
  step: z.enum(BENCH_STEP_IDS),
  status: z.enum(BENCH_STEP_STATUSES),
  at: z.string().max(40).datetime({ offset: true }),
  code: z.string().regex(/^[a-z_]{1,48}$/).optional(),
  detail: z.object({
    code: z.string().regex(/^[a-z_]{1,48}$/).optional(),
    counts: z.record(z.string().regex(/^[a-z_]{1,32}$/), z.number().int().min(0).max(1_000_000))
      .refine((o) => Object.keys(o).length <= 16, 'counts: 16 keys at most').optional(),
    accountTypes: z.array(DETAIL_TEXT.min(1)).max(16).optional(),
    sdk: z.number().int().min(1).max(100).optional(),
    versionCode: z.number().int().min(1).max(2_147_483_647).optional(),
    attempt: z.number().int().min(1).max(1000).optional(),
    /** Lot BANC-A, step apps: the package of the tenant's store the entry is about. */
    packageId: z.string().regex(/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/).transform((s) => s.toLowerCase()).optional(),
    /** Step role (28/11/2026): the Android package an entry account_app_* is about (an app that carries accounts,
     *  disabled for the time of `dpm set-device-owner` then enabled again), never an account name. */
    packages: z.array(PACKAGE.max(128)).min(1).max(16).optional(),
  }).strict().optional(),
}).strict();

export const ResultBody = z.object({
  outcome: z.enum(['completed', 'failed', 'abandoned']),
  roleDeclared: z.enum(['device_owner', 'device_admin']).optional(),
  errorCode: z.enum(BENCH_ERROR_CODES).optional(),
  detail: StepBody.shape.detail,
}).strict();

const OPEN_STATES = ['planned', 'token_issued', 'enrolled'];
/** The journal of a provisioning in bytes (bench_provisionings_steps_check: 32 768), with a margin for the jsonb text form. */
const STEPS_BYTE_BUDGET = 30_000;
const TERMINAL_STATES = ['completed', 'failed', 'abandoned', 'expired'];
const iso = (v: unknown): string | null => (v ? new Date(v as string | Date).toISOString() : null);
const upper = (v: string | null | undefined): string | null => (v ? v.toUpperCase() : null);

interface Target {
  tenantId: number; tenantName: string; groupId: number; groupPath: string; rolePolicy: BenchRolePolicy; allowLegacyOwner: boolean;
  namePrefix: string | null; disableDevOptions: boolean; nameTemplate: string | null;
}

/** The targets of a station not suspended, in every tenant (its definer function). */
export async function stationTargets(stationId: string): Promise<Target[]> {
  const r = await asNone(stationActor(stationId), () => db.raw('SELECT * FROM obligarth.bench_station_targets_of(?::uuid)', [stationId])) as
    { rows: Array<Record<string, any>> };
  return r.rows.map((t) => ({
    tenantId: Number(t.tenant_id), tenantName: String(t.tenant_name), groupId: Number(t.group_id), groupPath: t.group_path ?? '',
    rolePolicy: (BENCH_ROLE_POLICIES as readonly string[]).includes(t.role_policy) ? t.role_policy : 'owner_preferred',
    allowLegacyOwner: t.allow_legacy_owner === true, namePrefix: t.name_prefix ?? null, disableDevOptions: t.disable_dev_options === true,
    nameTemplate: t.name_template ?? null,
  }));
}

// ── Tenants, sites, names (lot BANC-T §9) ───────────────────────────────────────

/** The tenants of the station's targets (not suspended), by name. */
export async function stationTenants(stationId: string): Promise<BenchStationTenantView[]> {
  const seen = new Map<number, string>();
  for (const t of await stationTargets(stationId)) if (!seen.has(t.tenantId)) seen.set(t.tenantId, t.tenantName);
  return [...seen].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name) || a.id - b.id);
}

const siteView = (r: Record<string, any>): BenchStationSiteView & { tenantId: number } => ({
  tenantId: Number(r.tenant_id), id: String(r.id), code: String(r.code), name: String(r.name), city: r.city ?? null,
  groupId: r.group_id === null || r.group_id === undefined ? null : Number(r.group_id), groupPath: r.group_path ?? null,
  deviceCount: Number(r.devices ?? 0), targetGroupIds: (Array.isArray(r.target_group_ids) ? r.target_group_ids : []).map(Number),
});

/** The sites of a tenant inside the station's targets (its definer function: 200 at most, by code). */
export async function stationSites(stationId: string, tenantId: number, search: string | null): Promise<Array<BenchStationSiteView & { tenantId: number }>> {
  const r = await asNone(stationActor(stationId), () => db.raw('SELECT * FROM obligarth.bench_station_sites(?::uuid, ?, NULL::uuid, ?)',
    [stationId, tenantId, search && search.trim() ? search.trim().slice(0, 100) : null])) as { rows: Array<Record<string, any>> };
  return r.rows.map(siteView);
}

/** One site of the station's targets (any of its tenants), or null. */
export async function stationSite(stationId: string, siteId: string): Promise<(BenchStationSiteView & { tenantId: number }) | null> {
  if (!/^[0-9a-f-]{36}$/i.test(siteId)) return null;
  const r = await asNone(stationActor(stationId), () => db.raw('SELECT * FROM obligarth.bench_station_sites(?::uuid, NULL::integer, ?::uuid, NULL::text)',
    [stationId, siteId.toLowerCase()])) as { rows: Array<Record<string, any>> };
  return r.rows[0] ? siteView(r.rows[0]) : null;
}

/** The names used in a site of the station's targets (its definer function). */
async function siteNames(stationId: string, siteId: string): Promise<BenchSiteDeviceView[]> {
  const r = await asNone(stationActor(stationId), () => db.raw('SELECT * FROM obligarth.bench_station_site_devices(?::uuid, ?::uuid)', [stationId, siteId])) as
    { rows: Array<Record<string, any>> };
  return r.rows.map((d) => ({
    kind: d.kind === 'provisioning' ? 'provisioning' : 'device', label: String(d.label ?? ''), model: d.model ?? null,
    serialTail: d.serial_tail ?? null, lastSeenAt: iso(d.last_seen_at),
  }));
}

/** The serials of the card asking (GET /v1/sites/:id/devices?adbSerial=&hwSerial=): its own device is marked. */
export interface BenchSelfSerials { adb: string; hw: string | null }

interface SerialMatch {
  id: number; uuid: string; group_id: number | null; site_id: string | null; label: string | null; management_channel: string;
  agent: number | null; revoked_at: Date | null;
}

/** The devices of the tenant the serials of the bench designate, by pairs of the same nature: the ADB serial
 *  (Build.SERIAL) against the serial the agent declared and its hint; the serial of the label (ril.serialnumber) against
 *  Samsung's and the record's. The plan's matching (one source for the plan and the mark `self`). */
async function serialMatches(trx: Knex.Transaction, tenantId: number, adb: string, hw: string | null): Promise<SerialMatch[]> {
  return await trx('devices as d')
    .leftJoin('legacy_agent_devices as a', function j() { this.on('a.device_id', '=', 'd.id').andOn('a.tenant_id', '=', 'd.tenant_id'); })
    .where('d.tenant_id', tenantId).whereNot('d.enrollment_state', 'unenrolled')
    .where((w) => {
      w.whereRaw('upper(a.claimed_serial) = ?', [upper(adb)]).orWhereRaw("upper(a.hints->>'serial') = ?", [upper(adb)]);
      if (hw) w.orWhereRaw('upper(a.samsung_serial) = ?', [upper(hw)]).orWhereRaw('upper(d.serial_number) = ?', [upper(hw)]);
    })
    .select('d.id', 'd.uuid', 'd.group_id', 'd.site_id', 'd.label', 'd.management_channel', 'a.device_id as agent', 'a.revoked_at') as SerialMatch[];
}

/** A bridge record the plan would convert (not revoked). */
const convertible = (m: SerialMatch): boolean => m.management_channel === 'legacy_agent' && m.agent !== null && !m.revoked_at;

/** GET /v1/sites/:id/devices: the names used in the site and the name the template of a target suggests. With the
 *  serials of the card (`self`), the entry of the plugged device itself (a bridge record of this site the plan would
 *  convert, matched as the plan matches) carries self: true, nothing else of it: a conversion keeps its own name. */
export async function siteDevices(stationId: string, siteId: string, groupId: number | null, self: BenchSelfSerials | null = null): Promise<BenchSiteDevicesView> {
  const site = await stationSite(stationId, siteId);
  if (!site) throw new AppError(404, 'Site not found', 'site_refused');
  const devices = await siteNames(stationId, site.id);
  if (self) {
    const own = await asTenant(site.tenantId, stationActor(stationId), () => db.transaction(async (trx) =>
      (await serialMatches(trx, site.tenantId, self.adb, self.hw))
        .filter((m) => convertible(m) && m.site_id !== null && String(m.site_id).toLowerCase() === site.id && !!m.label)
        .map((m) => String(m.label))));
    // One entry per device found (two devices of the site under the same name: the other one still holds it).
    for (const label of own) {
      const entry = devices.find((d) => d.kind === 'device' && !d.self && d.label === label);
      if (entry) entry.self = true;
    }
    // 28/11/2026 (field report): an open provisioning of the plugged phone itself (an earlier run that did not end,
    // no network) is its own name too: the plan finds it again (open_provisioning) and the station resumes it.
    if (self.adb) {
      const openNames = await asTenant(site.tenantId, stationActor(stationId), () => db.transaction(async (trx) =>
        await trx('bench_provisionings').where({ tenant_id: site.tenantId, site_id: site.id, adb_serial: self.adb })
          .whereIn('state', OPEN_STATES).whereNotNull('device_name').pluck('device_name') as string[]));
      for (const label of openNames) {
        const entry = devices.find((d) => d.kind === 'provisioning' && !d.self && d.label === label);
        if (entry) entry.self = true;
      }
    }
  }
  let nameTemplate: string | null = null;
  if (groupId !== null) {
    if (!site.targetGroupIds.includes(groupId)) throw new AppError(422, 'This site is not inside this target', 'site_refused');
    nameTemplate = (await stationTargets(stationId)).find((t) => t.tenantId === site.tenantId && t.groupId === groupId)?.nameTemplate ?? null;
  }
  // The suggestion counts every name of the site (read in its tenant), the devices outside the station's targets too,
  // which the list does not show: the plan refuses those names all the same.
  const suggestedName = nameTemplate
    ? suggestBenchName(nameTemplate, site.code, await asTenant(site.tenantId, stationActor(stationId), () => db.transaction((trx) => siteLabelsOf(trx, site.tenantId, site.id, null))))
    : null;
  return { site, devices, nameTemplate, suggestedName };
}

/** Every name used in a site: its devices under management (but `exceptDevice`), the open provisionings of the benches
 *  not yet tied to a device, and the names the open conversions of the site give their device (but `exceptDevice`'s)
 *  (tenant context). */
async function siteLabelsOf(trx: Knex.Transaction, tenantId: number, siteId: string, exceptDevice: number | null): Promise<string[]> {
  return [
    ...(await trx('devices').where({ tenant_id: tenantId, site_id: siteId }).whereNot('enrollment_state', 'unenrolled')
      .modify((q) => { if (exceptDevice !== null) q.whereNot('id', exceptDevice); }).pluck('label') as string[]),
    ...(await trx('bench_provisionings').where({ tenant_id: tenantId, site_id: siteId }).whereIn('state', OPEN_STATES)
      .where((w) => { w.whereNull('device_id').orWhere('kind', 'convert'); })
      .modify((q) => { if (exceptDevice !== null) q.where((w) => { w.whereNull('device_id').orWhereNot('device_id', exceptDevice); }); })
      .whereNotNull('device_name').pluck('device_name') as string[]),
  ];
}

/** The group `group` is `root` or below it, in the tenant (its transaction). */
export async function groupWithin(trx: Knex.Transaction, tenantId: number, group: number, root: number): Promise<boolean> {
  if (group === root) return true;
  const r = await trx.raw(`WITH RECURSIVE up(id, parent_id, depth) AS (
      SELECT g.id, g.parent_id, 0 FROM obligarth.device_groups g WHERE g.tenant_id = ? AND g.id = ?
      UNION ALL
      SELECT g.id, g.parent_id, up.depth + 1 FROM obligarth.device_groups g JOIN up ON g.id = up.parent_id AND g.tenant_id = ? WHERE up.depth < 32)
    SELECT EXISTS (SELECT 1 FROM up WHERE up.id = ?) AS inside`, [tenantId, group, tenantId, root]) as { rows: Array<{ inside: boolean }> };
  return r.rows[0]?.inside === true;
}

/** The group a device of the site lands in: the site's, when it is the target group or below it; else the target's. */
async function placementGroup(trx: Knex.Transaction, tenantId: number, targetGroup: number, siteGroup: number | null): Promise<number> {
  if (siteGroup === null) return targetGroup;
  return (await groupWithin(trx, tenantId, siteGroup, targetGroup)) ? siteGroup : targetGroup;
}

/** The target of a tenant's group among the station's, in the tenant's transaction (tenant context): not suspended. */
export async function targetIn(trx: Knex.Transaction, stationId: string, tenantId: number, groupId: number): Promise<Record<string, any> | null> {
  const t = await trx('bench_station_targets').where({ station_id: stationId, tenant_id: tenantId, group_id: groupId }).whereNull('suspended_at')
    .first('*') as Record<string, any> | undefined;
  return t ?? null;
}

/** The tenant of a provisioning of this station (null: not this station's, or unknown). */
export async function provisioningTenant(stationId: string, id: string): Promise<number | null> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) return null;
  const r = await asNone(stationActor(stationId), () => db.raw('SELECT obligarth.bench_provisioning_tenant(?::uuid, ?::uuid) AS t', [stationId, id])) as
    { rows: Array<{ t: number | null }> };
  return r.rows[0]?.t === null || r.rows[0]?.t === undefined ? null : Number(r.rows[0].t);
}

/** The audit origin of a station's request. */
export interface Origin { ip?: string; ua?: string; requestId?: string; route?: string }

// ── Plan ──────────────────────────────────────────────────────────────────────

export interface PlanAnswer {
  provisioningId: string;
  kind: BenchProvisioningKind;
  roleTarget: 'device_owner' | 'device_admin';
  fallbackAllowed: boolean;
  fallbackConfirm: boolean;
  deviceName: string | null;
  /** Lot BANC-T: the name the target's template suggests in the site (null: no template or no site). */
  suggestedName: string | null;
  siteId: string | null;
  existingDeviceUuid?: string;
  warnings: string[];
}

export async function planProvisioning(station: StationLookup, b: PlanBody, origin: Origin): Promise<PlanAnswer> {
  const adb = b.device.adbSerial;
  const hw = b.device.hwSerial ?? null;
  const open = await asNone(stationActor(station.id), () => db.raw('SELECT id, tenant_id FROM obligarth.bench_open_provisioning_of(?::uuid, ?)', [station.id, adb])) as
    { rows: Array<{ id: string }> };
  if (open.rows[0]) {
    throw new AppError(409, 'This device has an open provisioning on this station', 'open_provisioning', { provisioningId: String(open.rows[0].id) });
  }
  const target = (await stationTargets(station.id)).find((t) => t.tenantId === b.tenantId && t.groupId === b.groupId);
  if (!target) throw new AppError(422, 'This target is not one of the station', 'target_refused');
  // The site: one of the target's, in its tenant (one answer for any other, unknown or archived).
  const site = b.siteId ? await stationSite(station.id, b.siteId) : null;
  if (b.siteId && (!site || site.tenantId !== b.tenantId || !site.targetGroupIds.includes(b.groupId))) {
    throw new AppError(422, 'This site is not one of the target', 'site_refused');
  }
  // The exception D3 decided on the bench by the station within its target (28/11/2026: no session), audited at each use.
  const benchException = b.allowLegacyOwner === true && !target.allowLegacyOwner;
  const served = await servedRelease();
  const planVersion = served ? served.versionCode : (b.agentInstalled?.versionCode ?? 0);
  const serials = [upper(adb), upper(hw)].filter((s): s is string => !!s);
  const crossTenant = await asNone(stationActor(station.id), () => db.raw('SELECT obligarth.bench_identity_conflict(?::uuid, ?, ?::text[]) AS c',
    [station.id, b.tenantId, serials])) as { rows: Array<{ c: boolean }> };

  const tenantId = b.tenantId;
  const answer = await asTenant(tenantId, stationActor(station.id), () => db.transaction(async (trx): Promise<PlanAnswer> => {
    if (!(await targetIn(trx, station.id, tenantId, b.groupId))) throw new AppError(422, 'This target is not one of the station', 'target_refused');
    // The device already known in the tenant (serialMatches: the pairs of the same nature).
    const matches = await serialMatches(trx, tenantId, adb, hw);
    const warnings: string[] = [];
    const agentRecords = matches.filter(convertible);
    if (matches.some((m) => m.management_channel !== 'legacy_agent')) warnings.push('identity_conflict');
    let kind: BenchProvisioningKind = 'new';
    let deviceId: number | null = null;
    let existingUuid: string | undefined;
    let currentLabel: string | null = null;
    if (agentRecords.length > 0) {
      // Inside the target: its group or below it (a device of a site lands in the site's group, under the target: lot
      // BANC-T); the record in the target's group itself first.
      let inGroup = agentRecords.find((m) => Number(m.group_id) === b.groupId);
      for (const m of agentRecords) {
        if (inGroup) break;
        if (m.group_id !== null && await groupWithin(trx, tenantId, Number(m.group_id), b.groupId)) inGroup = m;
      }
      if (!inGroup) throw new AppError(422, 'This device is managed outside the target group', 'device_outside_target');
      if (!b.agentInstalled) throw new AppError(422, 'This device is managed but its agent is missing', 'agent_already_enrolled');
      kind = 'convert';
      deviceId = Number(inGroup.id);
      existingUuid = String(inGroup.uuid);
      currentLabel = inGroup.label ? inGroup.label.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, BENCH_LIMITS.nameMax) || null : null;
    } else if (b.agentInstalled && (b.agentInstalled.phase === 'ENROLLED'
      || ((b.agentInstalled.phase === null || b.agentInstalled.phase === undefined) && b.agentInstalled.adminActive))) {
      // An agent enrolled elsewhere would refuse the configuration (Enrollment.kt): revoke it where it is, or reset.
      throw new AppError(422, 'The agent of this device is enrolled elsewhere', 'agent_already_enrolled');
    }
    // A conversion never takes the legacy owner path (target allowLegacyOwner or the bench's exception D3): an agent
    // older than 1.4.0 cannot become owner of a device it already administers, so the device stays administrator and
    // the bench goes on (configuration, apps) instead of refusing (28/11/2026).
    const plan = benchRolePlan(target.rolePolicy, b.device.sdkInt, planVersion,
      kind === 'convert' ? false : (target.allowLegacyOwner || benchException));
    // The bench's exception counts only when it changes the plan (an agent older than 1.4.0 aimed at the owner).
    const legacyOwnerBench = benchException && plan.target === 'device_owner' && planVersion < BENCH_OWNER_MIN_VERSION_CODE;
    const given = typeof b.deviceName === 'string' ? b.deviceName.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, BENCH_LIMITS.nameMax) : '';
    // In a site: its names read under its lock (two cards of the same site never take the same name).
    let siteLabels: string[] = [];
    if (site) {
      await trx.raw('SELECT pg_advisory_xact_lock(hashtext(?))', [`bench_site_names:${site.id}`]);
      siteLabels = await siteLabelsOf(trx, tenantId, site.id, deviceId);
    }
    const suggestedName = site && target.nameTemplate ? suggestBenchName(target.nameTemplate, site.code, siteLabels) : null;
    // A conversion keeps the device's own name unless the technician typed another one (given to it at its outcome).
    const deviceName = (given || currentLabel || suggestedName || `${target.namePrefix ?? ''}${adb}`).slice(0, BENCH_LIMITS.nameMax) || null;
    // A conversion that keeps its own name changes nothing of the site's names (a duplicate it already had stays its own).
    const keepsName = kind === 'convert' && deviceName === currentLabel;
    if (deviceName && site && !keepsName && siteLabels.some((l) => sameBenchName(l, deviceName))) {
      throw new AppError(409, 'This name is already used in the site', 'name_taken', { suggestedName });
    }
    if (deviceName && kind === 'new' && !site) {
      const taken = await trx('devices').where({ tenant_id: tenantId }).whereNot('enrollment_state', 'unenrolled').where('label', deviceName).first('id');
      if (taken) warnings.push('name_taken');
    }
    if (b.preflight.setupComplete === false) warnings.push('setup_incomplete');
    const [row] = await trx('bench_provisionings').insert({
      tenant_id: tenantId, group_id: b.groupId, station_id: station.id, session_id: null, kind,
      state: kind === 'convert' ? 'enrolled' : 'planned', adb_serial: adb, hw_serial: hw, model: b.device.model,
      manufacturer: b.device.manufacturer, sdk_int: b.device.sdkInt, os_release: b.device.osRelease ?? null, one_ui: b.device.oneUi ?? null,
      device_name: deviceName, role_target: plan.target, preflight: JSON.stringify(b.preflight), device_id: deviceId,
      site_id: site ? site.id : null, legacy_owner_bench: legacyOwnerBench,
    }).returning(['id']) as Array<{ id: string }>;
    const id = String(row.id).toLowerCase();
    const ctx = await stationAuditContext(station.id, station.name, tenantId, origin);
    if (legacyOwnerBench) {
      // Q3: decided on the bench by the station within its target, without a second factor, written at each use (critical).
      await audit.appendInTx(trx, {
        tenantId, action: 'bench.legacy_owner_allowed', target: { type: 'bench_provisioning', id, ...(deviceId ? { device: deviceId } : {}) },
        details: { decidedAt: 'bench', provisioningId: id, stationId: station.id, groupId: b.groupId, agentVersionCode: planVersion },
      }, ctx);
    }
    await audit.appendInTx(trx, {
      tenantId, action: 'bench.provisioning_planned', target: { type: 'bench_provisioning', id, ...(deviceId ? { device: deviceId } : {}) },
      details: {
        provisioningId: id, stationId: station.id, kind, adbSerial: truncateSerial(adb), hwSerial: truncateSerial(hw), model: b.device.model,
        sdk: b.device.sdkInt, roleTarget: plan.target, groupId: b.groupId, warnings, ...(site ? { siteId: site.id } : {}),
        ...(kind === 'convert' && deviceName !== currentLabel ? { renameTo: deviceName } : {}),
      },
    }, ctx, { onFailure: 'spool' });
    // 30/11/2026: the tags of the target, at once when the device is known (a conversion), before its apps.
    if (deviceId && kind === 'convert') await applyTargetTags(trx, tenantId, station.id, b.groupId, deviceId, id, ctx);
    return {
      provisioningId: id, kind, roleTarget: plan.target, fallbackAllowed: plan.fallbackAllowed, fallbackConfirm: plan.fallbackConfirm,
      deviceName, suggestedName, siteId: site ? site.id : null, ...(existingUuid ? { existingDeviceUuid: existingUuid } : {}), warnings,
    };
  })).catch((err) => {
    if ((err as { code?: string; constraint?: string })?.code === '23505' && /bench_provisionings_open/.test(String((err as { constraint?: string }).constraint ?? ''))) {
      throw new AppError(409, 'This device has an open provisioning on this station', 'open_provisioning');
    }
    throw err;
  });

  // A serial held by a managed device of another tenant: the audit of the platform only, never the station's answer.
  if (crossTenant.rows[0]?.c === true) {
    const ctx = await stationAuditContext(station.id, station.name, MASTER_TENANT_ID, origin);
    await audit.append({
      tenantId: MASTER_TENANT_ID, action: 'bench.identity_conflict_cross_tenant', target: { type: 'bench_station', id: station.id },
      details: { stationId: station.id, provisioningId: answer.provisioningId, tenantId, adbSerial: truncateSerial(adb), hwSerial: truncateSerial(hw) },
    }, ctx);
  }
  return answer;
}

// ── Read ──────────────────────────────────────────────────────────────────────

/** Locks the provisioning of this station in its tenant. */
async function lockedProvisioning(trx: Knex.Transaction, station: StationLookup, tenantId: number, id: string): Promise<Record<string, any>> {
  const p = await trx('bench_provisionings').where({ tenant_id: tenantId, id, station_id: station.id }).forUpdate().first('*') as Record<string, any> | undefined;
  if (!p) throw new AppError(404, 'Provisioning not found', 'not_found');
  return p;
}

class TargetGone extends Error {}

export async function withProvisioning<T>(station: StationLookup, id: string, fn: (trx: Knex.Transaction, p: Record<string, any>, tenantId: number) => Promise<T>): Promise<T> {
  const tenantId = await provisioningTenant(station.id, id);
  if (tenantId === null) throw new AppError(404, 'Provisioning not found', 'not_found');
  try {
    return await asTenant(tenantId, stationActor(station.id), () => db.transaction(async (trx) => {
      const p = await lockedProvisioning(trx, station, tenantId, id);
      // An open provisioning whose target was removed or suspended is abandoned (422 target_refused, after the commit of
      // the abandonment). A terminal one stays readable, and its result can be sent again (idempotent, §3.5).
      if (OPEN_STATES.includes(p.state) && !(await targetIn(trx, station.id, tenantId, Number(p.group_id)))) throw new TargetGone();
      return fn(trx, p, tenantId);
    }));
  } catch (err) {
    if (err instanceof TargetGone) {
      // The abandonment of an open provisioning, in its own transaction (the one above rolled back with the throw).
      await asTenant(tenantId, stationActor(station.id), () => db.transaction(async (trx) => {
        const p = await lockedProvisioning(trx, station, tenantId, id);
        if (OPEN_STATES.includes(p.state)) {
          await trx('bench_provisionings').where({ tenant_id: tenantId, id }).update({
            state: 'abandoned', error_code: 'target_refused', outcome_at: new Date(), updated_at: new Date(),
          });
          await revokeOpenToken(trx, tenantId, p, null);
        }
      }));
      throw new AppError(422, 'The target of this provisioning is no longer one of the station', 'target_refused');
    }
    throw err;
  }
}

/**
 * A target suspended or removed (a protective action of the platform or of the tenant), in that action's transaction (the
 * tenant's context): the open provisionings of (station, tenant, group) abandoned (target_refused) and their bench tokens
 * not consumed revoked by the user who acted, so that no device enrolls into the group with a token already issued.
 */
export async function closeTargetProvisionings(trx: Knex.Transaction, tenantId: number, stationId: string, groupId: number, userId: number | null):
  Promise<{ provisioningsAbandoned: number; enrollmentsRevoked: number }> {
  const open = await trx('bench_provisionings').where({ tenant_id: tenantId, station_id: stationId, group_id: groupId }).whereIn('state', OPEN_STATES)
    .forUpdate().select('id', 'enrollment_token_id') as Array<Record<string, any>>;
  let enrollmentsRevoked = 0;
  for (const p of open) if (await revokeOpenToken(trx, tenantId, p, userId)) enrollmentsRevoked++;
  if (open.length > 0) {
    const now = new Date();
    await trx('bench_provisionings').where({ tenant_id: tenantId }).whereIn('id', open.map((p) => p.id))
      .update({ state: 'abandoned', error_code: 'target_refused', outcome_at: now, updated_at: now });
  }
  return { provisioningsAbandoned: open.length, enrollmentsRevoked };
}

/** The token of a provisioning not consumed, revoked (by `by`, a user of the console; null: by the station itself). */
async function revokeOpenToken(trx: Knex.Transaction, tenantId: number, p: Record<string, any>, by: number | null): Promise<boolean> {
  if (!p.enrollment_token_id) return false;
  const n = await trx('legacy_agent_enrollment_tokens').where({ tenant_id: tenantId, id: p.enrollment_token_id }).whereNull('revoked_at')
    .where('uses', '<', trx.raw('max_uses')).update({ revoked_at: new Date(), revoked_by: by });
  return n > 0;
}

export interface ProvisioningState {
  state: BenchProvisioningState;
  kind: BenchProvisioningKind;
  deviceUuid: string | null;
  managementMode: string | null;
  identityState: string | null;
  agent: { deviceOwner: boolean; adminActive: boolean; versionCode: number; lastSeenAt: string | null; knoxState: string; adbEnabled: boolean | null } | null;
  tokenExpiresAt: string | null;
  errorCode: string | null;
  /** Lot BANC-T: what the provisioning was planned with (a station resuming it after a restart keeps these, not the
   *  choice of its new card). */
  deviceName: string | null;
  site: { id: string; code: string; name: string } | null;
  roleTarget: 'device_owner' | 'device_admin';
  legacyOwnerBench: boolean;
  /** Lot BANC-A: the target the provisioning was planned in (one of the station's own: a station resuming a « compléter
   *  les apps » applies ITS rules, the ADB cut, never those of the card's choice). */
  tenantId: number;
  groupId: number;
}

export async function provisioningState(station: StationLookup, id: string): Promise<ProvisioningState> {
  return withProvisioning(station, id, async (trx, p, tenantId) => {
    const dev = p.device_id ? await trx('devices as d')
      .leftJoin('legacy_agent_devices as a', function j() { this.on('a.device_id', '=', 'd.id').andOn('a.tenant_id', '=', 'd.tenant_id'); })
      .where({ 'd.tenant_id': tenantId, 'd.id': p.device_id })
      .first('d.uuid', 'd.management_mode', 'a.identity_state', 'a.device_owner', 'a.admin_active', 'a.agent_version_code', 'a.last_poll_at',
        'a.knox_state', 'a.adb_enabled', 'a.device_id as agent') as Record<string, any> | undefined : undefined;
    const site = p.site_id ? await trx('sites').where({ tenant_id: tenantId, id: p.site_id }).first('id', 'code', 'name') as
      { id: string; code: string; name: string } | undefined : undefined;
    const tok = p.enrollment_token_id ? await trx('legacy_agent_enrollment_tokens').where({ tenant_id: tenantId, id: p.enrollment_token_id })
      .first('expires_at', 'revoked_at', 'uses', 'max_uses') as Record<string, any> | undefined : undefined;
    return {
      state: p.state, kind: p.kind, deviceUuid: dev?.uuid ? String(dev.uuid) : null, managementMode: dev?.management_mode ?? null,
      identityState: dev?.identity_state ?? null,
      agent: dev?.agent ? {
        deviceOwner: dev.device_owner === true, adminActive: dev.admin_active === true, versionCode: Number(dev.agent_version_code),
        lastSeenAt: iso(dev.last_poll_at), knoxState: dev.knox_state, adbEnabled: typeof dev.adb_enabled === 'boolean' ? dev.adb_enabled : null,
      } : null,
      tokenExpiresAt: tok && !tok.revoked_at && Number(tok.uses) < Number(tok.max_uses) ? iso(tok.expires_at) : null,
      errorCode: p.error_code ?? null,
      deviceName: p.device_name ?? null,
      site: site ? { id: String(site.id), code: String(site.code), name: String(site.name) } : null,
      roleTarget: p.role_target, legacyOwnerBench: p.legacy_owner_bench === true,
      tenantId, groupId: Number(p.group_id),
    };
  });
}

// ── Token ─────────────────────────────────────────────────────────────────────

/** The tokens a station issued since a time, in every tenant (its definer function, in the token's transaction: the
 *  actor is the station's). */
const tokenCount = async (trx: Knex.Transaction, stationId: string, sinceMs: number): Promise<number> => {
  const r = await trx.raw('SELECT obligarth.bench_station_token_count(?::uuid, ?::timestamptz) AS n',
    [stationId, new Date(Date.now() - sinceMs).toISOString()]) as { rows: Array<{ n: number }> };
  return Number(r.rows[0]?.n ?? 0);
};

export async function issueToken(station: StationLookup, id: string, origin: Origin): Promise<{ config: string; expiresAt: string }> {
  const key = await currentServerKey();
  if (!key) throw new AppError(503, 'The instance key of the Android agents is unavailable', 'server_unavailable');
  const publicId = randomBytes(16).toString('base64url');
  const secret = randomBytes(32).toString('base64url');
  const token = `OLE1.${publicId}.${secret}`;

  const out = await withProvisioning(station, id, async (trx, p, tenantId) => {
    if (p.kind !== 'new' || !['planned', 'token_issued'].includes(p.state)) throw new AppError(409, 'No token for this provisioning in its state', 'bad_state');
    // The quotas of the station, counted under its lock in the token's transaction: cards asking at the same time never
    // pass the cap, and the 80 % crossing is seen once.
    await trx.raw('SELECT pg_advisory_xact_lock(hashtext(?))', [`bench_tokens:${station.id}`]);
    const hour = await tokenCount(trx, station.id, 3_600_000);
    const day = await tokenCount(trx, station.id, 86_400_000);
    if (hour >= BENCH_LIMITS.tokensPerStationPerHour || day >= BENCH_LIMITS.tokensPerStationPerDay) {
      throw new AppError(429, 'The token quota of the station is reached', 'rate_limited');
    }
    const ctx = await stationAuditContext(station.id, station.name, tenantId, origin);
    if (await revokeOpenToken(trx, tenantId, p, null)) {
      await audit.appendInTx(trx, {
        tenantId, action: 'legacy_agent.token_revoked', target: { type: 'legacy_agent_token', id: String(p.enrollment_token_id) },
        details: { reason: 'bench_reissue', provisioningId: id, stationId: station.id },
      }, ctx);
    }
    const label = `Banc ${station.name} · ${id.slice(0, 8)}`.slice(0, 100);
    // Lot BANC-T: the site of the plan, read again (archived meanwhile: refused); the device lands in its group when that
    // group is inside the target (else the target's group).
    let siteId: string | null = null;
    let groupId = Number(p.group_id);
    if (p.site_id) {
      const site = await trx('sites').where({ tenant_id: tenantId, id: p.site_id }).first('id', 'group_id', 'archived_at') as
        { id: string; group_id: number | null; archived_at: Date | null } | undefined;
      if (!site || site.archived_at) throw new AppError(422, 'The site of this provisioning is no longer usable', 'site_refused');
      siteId = String(site.id);
      groupId = await placementGroup(trx, tenantId, groupId, site.group_id === null ? null : Number(site.group_id));
    }
    const [tok] = await trx('legacy_agent_enrollment_tokens').insert({
      tenant_id: tenantId, public_id: publicId, secret_sha256: sha256Hex(Buffer.from(secret, 'utf8')), label, group_id: groupId, site_id: siteId,
      // No created_by: the station issues it (legacy_agent_tokens_created_by_check admits it for origin bench).
      max_uses: 1, expires_at: trx.raw('now() + make_interval(mins => ?)', [BENCH_LIMITS.tokenTtlMinutes]), created_by: null, origin: 'bench',
      bench_provisioning_id: id, created_by_station: station.id,
    }).returning(['id', 'expires_at']) as Array<{ id: string; expires_at: Date }>;
    // Critical: written before the answer, in the token's transaction (a failure gives no token).
    await audit.appendInTx(trx, {
      tenantId, action: 'bench.token_issued', target: { type: 'bench_provisioning', id },
      details: { provisioningId: id, stationId: station.id, tokenId: String(tok.id), adbSerial: truncateSerial(p.adb_serial) },
    }, ctx);
    await trx('bench_provisionings').where({ tenant_id: tenantId, id }).update({
      state: 'token_issued', enrollment_token_id: tok.id, updated_at: new Date(),
    });
    return { expiresAt: new Date(tok.expires_at).toISOString(), deviceName: p.device_name ?? null, adbSerial: String(p.adb_serial), day };
  });
  const day = out.day;

  // 80 % of the daily quota: a platform alert and its audit entry (protective), once per crossing.
  if (day + 1 >= Math.ceil(BENCH_LIMITS.tokensPerStationPerDay * 0.8) && day < Math.ceil(BENCH_LIMITS.tokensPerStationPerDay * 0.8)) {
    try {
      await asNone(stationActor(station.id), () => db.transaction(async (trx) => {
        await raiseMasterInTx(trx, 'bench.token_quota', {
          discriminant: station.id, params: { count: day + 1, quota: BENCH_LIMITS.tokensPerStationPerDay }, navigateTo: '/manage/bench-stations',
        }, stationActor(station.id), null);
      }));
      await audit.append({
        tenantId: MASTER_TENANT_ID, action: 'bench.token_quota', target: { type: 'bench_station', id: station.id },
        details: { stationId: station.id, count: day + 1, quota: BENCH_LIMITS.tokensPerStationPerDay },
      }, await stationAuditContext(station.id, station.name, MASTER_TENANT_ID, origin));
    } catch { /* the quota itself holds */ }
  }

  // The configuration v1 the console already gives (base64url): shown once, never readable again.
  const conf = {
    v: 1, server: config.apple.mdmPublicBase ?? '', token, serverKeySha256: key.sha256, knoxLicenseKey: null,
    hints: { deviceName: out.deviceName, serial: out.adbSerial, imei: null, provisioningId: id },
  };
  return { config: Buffer.from(JSON.stringify(conf), 'utf8').toString('base64url'), expiresAt: out.expiresAt };
}

// ── Steps ─────────────────────────────────────────────────────────────────────

export async function appendStep(station: StationLookup, id: string, entry: z.infer<typeof StepBody>): Promise<{ steps: number; dropped: number }> {
  return withProvisioning(station, id, async (trx, p, tenantId) => {
    const current: BenchStepEntry[] = Array.isArray(p.steps) ? p.steps : (typeof p.steps === 'string' ? JSON.parse(p.steps) : []);
    const next = [...current, entry as BenchStepEntry];
    // The oldest entries leave first: beyond the count, then beyond the byte budget (under the CHECK of 32 KiB), so that
    // an entry never fails the update and the station's queue never blocks (§3.5).
    let over = Math.max(0, next.length - BENCH_LIMITS.maxStepsPerProvisioning);
    while (over < next.length - 1 && Buffer.byteLength(JSON.stringify(next.slice(over)), 'utf8') > STEPS_BYTE_BUDGET) over++;
    const kept = next.slice(over);
    await trx('bench_provisionings').where({ tenant_id: tenantId, id }).update({
      steps: JSON.stringify(kept), steps_dropped: Number(p.steps_dropped ?? 0) + over, updated_at: new Date(),
    });
    return { steps: kept.length, dropped: Number(p.steps_dropped ?? 0) + over };
  });
}

// ── Outcome ───────────────────────────────────────────────────────────────────

/** The name of a conversion completed (28/11/2026): the device takes the name of its plan when it differs (its
 *  display_name, so devices.label), as a new device takes it at its enrollment; a name another device of the site took
 *  meanwhile is not given (warning name_taken, the device keeps its name). The templates that read {{device.name}} and
 *  the dynamic groups on the name follow, as for a rename of the console. */
async function renameConverted(trx: Knex.Transaction, tenantId: number, stationId: string, id: string, p: Record<string, any>,
  warnings: string[], ctx: Awaited<ReturnType<typeof stationAuditContext>>): Promise<void> {
  const to = typeof p.device_name === 'string' ? p.device_name.trim().slice(0, BENCH_LIMITS.nameMax) : '';
  if (!to || !p.device_id) return;
  const deviceId = Number(p.device_id);
  const dev = await trx('devices').where({ tenant_id: tenantId, id: deviceId }).forUpdate().first('label', 'site_id') as
    { label: string | null; site_id: string | null } | undefined;
  if (!dev || dev.label === to) return;
  const siteId = p.site_id ? String(p.site_id) : (dev.site_id ? String(dev.site_id) : null);
  if (siteId) {
    await trx.raw('SELECT pg_advisory_xact_lock(hashtext(?))', [`bench_site_names:${siteId.toLowerCase()}`]);
    if ((await siteLabelsOf(trx, tenantId, siteId, deviceId)).some((l) => sameBenchName(l, to))) { warnings.push('name_taken'); return; }
  }
  await trx('devices').where({ tenant_id: tenantId, id: deviceId }).update({ display_name: to, updated_at: new Date() });
  await audit.appendInTx(trx, {
    tenantId, action: 'bench.device_renamed', target: { type: 'device', id: String(deviceId), device: deviceId },
    details: { provisioningId: id, stationId, from: dev.label ?? null, to, ...(siteId ? { siteId } : {}) },
  }, ctx);
  await requestDeviceResolution(trx, tenantId, [deviceId]);
  await requestGroupEvaluation(trx, tenantId, [deviceId]);
}

export async function recordResult(station: StationLookup, id: string, b: z.infer<typeof ResultBody>, origin: Origin):
  Promise<{ state: BenchProvisioningState; warnings: string[] }> {
  return withProvisioning(station, id, async (trx, p, tenantId) => {
    if (TERMINAL_STATES.includes(p.state)) {
      if (p.state === b.outcome && (b.errorCode ?? null) === (p.error_code ?? null)) return { state: p.state, warnings: [] };
      throw new AppError(409, 'This provisioning has another outcome already', 'bad_state');
    }
    const warnings: string[] = [];
    const set: Record<string, unknown> = { state: b.outcome, outcome_at: new Date(), updated_at: new Date(), role_declared: b.roleDeclared ?? null };
    if (b.outcome === 'completed') {
      if (p.state !== 'enrolled' || !p.device_id) throw new AppError(409, 'The device is not enrolled', 'not_enrolled');
      const sat = await trx('legacy_agent_devices').where({ tenant_id: tenantId, device_id: p.device_id })
        .first('device_owner', 'agent_version_code') as { device_owner: boolean; agent_version_code: number } | undefined;
      if (!sat) throw new AppError(409, 'The device is not enrolled', 'not_enrolled');
      if (p.kind === 'convert' && p.role_target === 'device_owner' && sat.device_owner !== true) {
        throw new AppError(409, 'The agent has not reported the owner role yet', 'not_verified');
      }
      // An agent older than 1.4.0 declared owner (exception D3): a warning of the console only, never the mode; and only
      // when the provisioning aimed at the owner on a target that carries the exception (allow_legacy_owner). Any other
      // such declaration is ignored (kept in the audit entry below).
      const legacyOwner = b.roleDeclared === 'device_owner' && Number(sat.agent_version_code) < BENCH_OWNER_MIN_VERSION_CODE;
      // Never on a provisioning « compléter les apps » (lot BANC-A): it changes nothing of the role.
      const exception = legacyOwner && p.kind !== 'apps' && p.role_target === 'device_owner'
        && (p.legacy_owner_bench === true || (await targetIn(trx, station.id, tenantId, Number(p.group_id)))?.allow_legacy_owner === true);
      if (legacyOwner && !exception) warnings.push('owner_declaration_ignored');
      if (exception) {
        await trx('legacy_agent_devices').where({ tenant_id: tenantId, device_id: p.device_id }).update({ bench_owner_declared: true, updated_at: new Date() });
        warnings.push('owner_unconfirmed');
      }
      set.error_code = null;
    } else {
      set.error_code = b.errorCode ?? null;
      await revokeOpenToken(trx, tenantId, p, null);
    }
    await trx('bench_provisionings').where({ tenant_id: tenantId, id }).update(set);
    const ctx = await stationAuditContext(station.id, station.name, tenantId, origin);
    // 28/11/2026: a conversion completed gives its device the name of its plan (typed on the card), when it differs.
    if (b.outcome === 'completed' && p.kind === 'convert') await renameConverted(trx, tenantId, station.id, id, p, warnings, ctx);
    const journal = Array.isArray(p.steps) ? p.steps : (typeof p.steps === 'string' ? JSON.parse(p.steps) : []);
    const apps = benchAppsCounter(journal);
    // 28/11/2026: the apps disabled to hide accounts for `dpm set-device-owner`, and whether they were enabled again.
    const accountApps = benchAccountAppsSummary(journal);
    await audit.appendInTx(trx, {
      tenantId, action: `bench.provisioning_${b.outcome}`, target: { type: 'bench_provisioning', id, ...(p.device_id ? { device: Number(p.device_id) } : {}) },
      details: {
        provisioningId: id, stationId: station.id, kind: p.kind, roleTarget: p.role_target, roleDeclared: b.roleDeclared ?? null,
        errorCode: set.error_code ?? null, warnings,
        // Lot BANC-A: the counter of the step apps (its last summary), when it ran.
        ...(apps ? { apps } : {}),
        ...(accountApps ? { accountApps } : {}),
      },
    }, ctx, { onFailure: 'spool' });
    return { state: b.outcome, warnings };
  });
}
