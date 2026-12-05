import type { Request } from 'express';
import type { Knex } from 'knex';
import {
  OS_CAMPAIGN_DEVICE_STATES, OS_UPDATE_CAMPAIGN_ACTION,
  type OsCampaign, type OsCampaignDevice, type OsCampaignDeviceState,
} from '@obligarth/shared';
import { db } from '../../db';
import { audit, type AuditWriteContext } from '../../audit';
import { requestDdmRecompute } from '../../apple/ddm/engine';
import { privacyRulesFor, type PrivacyRules } from '../../apple/devices/privacy';
import { tenantFrozen } from '../../guard/frozen';
import { AppError } from '../../middleware/errorHandler';
import { csvSafeText } from '../../reports/csv';
import { requestComplianceEvaluation } from '../apple/requests';
import { withConfigurationLock } from '../policies/configLock';
import { stepUp, type RouteOutcome } from '../policies/publishGuard';
import { campaignNotFound, campaignRow, emitChanged, getCampaign, toCampaign, type Visible } from './service';
import { resolveCampaignAlerts } from './stepRun';

// =============================================================================
// The life of a launched OS update campaign (P0-8 §4, T6; D-OSU-8), once the route checked mdm.updates.manage:
//   pause    running → paused (manual). Protective: no step-up. The declarations stay served during a pause (the
//            devices keep their deadline); only the progression (membership, automatic advance) stops.
//   resume   paused → running: a step-up (restriction mdm.os_update_campaign), refused while the tenant is frozen
//            (423), critical audit os_update.campaign_resumed; clears pause_reason and enforcement_withdrawn (the
//            declarations of an emergency stop come back), resolves the alerts of the campaign.
//   halt     the emergency stop: enforcement_withdrawn, the campaign paused (protective): every active member's DDM
//            set recomputed, the declaration leaves it at the next synchronization. Only resume delivers again.
//   cancel   scheduled, running or paused → cancelled, rows inactive, DDM recomputed (protective).
//   exclude  one device: excluded, inactive, its DDM recomputed (standard os_update.device_excluded).
// Every change is written under the lock of the tenant's configuration, the campaign row locked. The freeze handler
// 'os-updates' (index.ts) pauses the running campaigns of a frozen tenant (tenant_frozen) and never resumes them.
// Reading: the devices of a campaign (paginated) and their CSV export, only the visible devices for a non-admin; the
// name as the device list shows it (label, else #id), the serial number only where the privacy rules of the device's
// ownership keep it (as the reports).
// =============================================================================

type Q = Knex | Knex.Transaction;
const conflict = (): AppError => new AppError(409, 'The campaign is not in a state that allows this action', 'osCampaignStateInvalid');
const frozenError = (): AppError => new AppError(423, 'The Apple management of this tenant is frozen', 'tenantFrozen');

interface ActionCtx { userId: number; ctx: AuditWriteContext }

async function activeDevices(trx: Knex.Transaction, tenantId: number, campaignId: number): Promise<number[]> {
  return (await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaignId, active: true })
    .pluck('device_id') as Array<number | string>).map(Number);
}

async function recompute(trx: Knex.Transaction, tenantId: number, deviceIds: number[]): Promise<void> {
  if (!deviceIds.length) return;
  await requestDdmRecompute(trx, tenantId, { deviceIds });
  await requestComplianceEvaluation(trx, tenantId, deviceIds);
}

/** Pauses the running campaigns of a tenant (the freeze; or any protective caller), in `trx`. Returns their uuids. */
export async function pauseRunningCampaigns(trx: Knex.Transaction, tenantId: number, reason: 'tenant_frozen', ctx: AuditWriteContext): Promise<string[]> {
  const rows = await trx('os_update_campaigns').where({ tenant_id: tenantId, state: 'running' }).forUpdate()
    .select('id', 'uuid') as Array<{ id: number; uuid: string }>;
  const now = new Date();
  for (const r of rows) {
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: r.id }).update({ state: 'paused', pause_reason: reason, updated_at: now });
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_paused', target: { type: 'os_update_campaign', id: String(r.id) },
      details: { uuid: String(r.uuid), reason },
    }, ctx);
  }
  return rows.map((r) => String(r.uuid));
}

async function change(tenantId: number, uuid: string, fn: (trx: Knex.Transaction, c: ReturnType<typeof toCampaign>, now: Date) => Promise<void>): Promise<OsCampaign> {
  await withConfigurationLock(tenantId, async (trx) => {
    const c = toCampaign(await campaignRow(trx, tenantId, uuid, true));
    await fn(trx, c, new Date());
  });
  emitChanged(tenantId, [uuid]);
  return getCampaign(tenantId, uuid, 'all');
}

export function pauseCampaign(tenantId: number, uuid: string, a: ActionCtx): Promise<OsCampaign> {
  return change(tenantId, uuid, async (trx, c, now) => {
    if (c.state !== 'running') throw conflict();
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: c.id }).update({ state: 'paused', pause_reason: 'manual', updated_by: a.userId, updated_at: now });
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_paused', target: { type: 'os_update_campaign', id: String(c.id) }, details: { uuid: c.uuid, reason: 'manual' },
    }, a.ctx);
  });
}

export function haltCampaign(tenantId: number, uuid: string, a: ActionCtx): Promise<OsCampaign> {
  return change(tenantId, uuid, async (trx, c, now) => {
    if ((c.state !== 'running' && c.state !== 'paused') || c.enforcementWithdrawn) throw conflict();
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: c.id }).update({
      state: 'paused', pause_reason: c.pauseReason ?? 'manual', enforcement_withdrawn: true, updated_by: a.userId, updated_at: now,
    });
    const devices = await activeDevices(trx, tenantId, c.id);
    await recompute(trx, tenantId, devices);
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_halted', target: { type: 'os_update_campaign', id: String(c.id) },
      details: { uuid: c.uuid, devices: devices.length },
    }, a.ctx);
  });
}

export function cancelCampaign(tenantId: number, uuid: string, a: ActionCtx): Promise<OsCampaign> {
  return change(tenantId, uuid, async (trx, c, now) => {
    if (!['scheduled', 'running', 'paused'].includes(c.state)) throw conflict();
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: c.id }).update({
      state: 'cancelled', pause_reason: null, cancelled_at: now, updated_by: a.userId, updated_at: now,
    });
    const devices = (await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: c.id, active: true })
      .update({ active: false }).returning('device_id') as Array<{ device_id: number }>).map((r) => Number(r.device_id));
    await recompute(trx, tenantId, devices);
    await resolveCampaignAlerts(trx, tenantId, c.id);
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_cancelled', target: { type: 'os_update_campaign', id: String(c.id) },
      details: { uuid: c.uuid, state: c.state, devices: devices.length },
    }, a.ctx);
  });
}

/** POST /resume: a step-up; refused while the tenant is frozen. */
export async function resumeCampaign(req: Request, tenantId: number, uuid: string): Promise<RouteOutcome> {
  if (await tenantFrozen(null, tenantId, 'apple_mdm')) throw frozenError();
  const first = toCampaign(await campaignRow(db, tenantId, uuid));
  if (first.state !== 'paused') throw conflict();
  const refused = await stepUp(req, OS_UPDATE_CAMPAIGN_ACTION);
  if (refused) return refused;
  const userId = Number(req.session.userId);
  const ctx = await audit.fromRequest(req, tenantId);
  const data = await change(tenantId, uuid, async (trx, c, now) => {
    if (await tenantFrozen(trx, tenantId, 'apple_mdm')) throw frozenError();
    if (c.state !== 'paused') throw conflict();
    await trx('os_update_campaigns').where({ tenant_id: tenantId, id: c.id }).update({
      state: 'running', pause_reason: null, enforcement_withdrawn: false, started_at: c.startedAt ?? now, updated_by: userId, updated_at: now,
    });
    if (c.enforcementWithdrawn) await recompute(trx, tenantId, await activeDevices(trx, tenantId, c.id));
    await resolveCampaignAlerts(trx, tenantId, c.id);
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.campaign_resumed', target: { type: 'os_update_campaign', id: String(c.id) },
      details: { uuid: c.uuid, pauseReason: c.pauseReason, enforcementRestored: c.enforcementWithdrawn },
    }, ctx);
  });
  return { status: 200, body: { data } };
}

export async function excludeDevice(tenantId: number, uuid: string, deviceId: number, visible: Visible, a: ActionCtx): Promise<OsCampaign> {
  if (visible !== 'all' && !visible.includes(deviceId)) throw new AppError(404, 'Device not found in this campaign', 'osCampaignDeviceNotFound');
  return change(tenantId, uuid, async (trx, c, now) => {
    if (!['scheduled', 'running', 'paused'].includes(c.state)) throw conflict();
    const row = await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: c.id, device_id: deviceId }).forUpdate()
      .first('state', 'active') as { state: OsCampaignDeviceState; active: boolean } | undefined;
    if (!row) throw new AppError(404, 'Device not found in this campaign', 'osCampaignDeviceNotFound');
    if (row.state === 'excluded') throw conflict();
    await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: c.id, device_id: deviceId })
      .update({ state: 'excluded', reason: null, active: false, state_at: now });
    if (row.active) await recompute(trx, tenantId, [deviceId]);
    await audit.appendInTx(trx, {
      tenantId, action: 'os_update.device_excluded', target: { type: 'os_update_campaign', id: String(c.id) },
      details: { uuid: c.uuid, deviceId, previousState: row.state },
    }, a.ctx);
  });
}

// ── Reading: the devices of a campaign, the CSV export ─────────────────────────────────────────────────────────────

export const CAMPAIGN_DEVICES_PAGE = 100;
const EXPORT_MAX = 50_000;

export const CAMPAIGN_DEVICE_SORTS = ['ring', 'device', 'state', 'reason', 'deadline', 'last_status'] as const;
export type CampaignDeviceSort = typeof CAMPAIGN_DEVICE_SORTS[number];
export interface DevicesQuery {
  ring?: number; state?: OsCampaignDeviceState; reason?: string; page?: number; sort?: CampaignDeviceSort; dir?: 'asc' | 'desc';
}

// The columns a page of devices may be sorted on (never a value of the caller in the SQL).
const SORT_COLUMNS: Record<CampaignDeviceSort, string> = {
  ring: 'r.position', device: 'd.label', state: 'cd.state', reason: 'cd.reason', deadline: 'cd.deadline_local', last_status: 'cd.last_status_at',
};

interface DeviceLine extends OsCampaignDevice { serialNumber: string | null; model: string | null; osVersion: string | null; showSerial: boolean }

async function deviceLines(q: Q, tenantId: number, uuid: string, visible: Visible, f: DevicesQuery, limit: number, offset: number):
  Promise<{ total: number; lines: DeviceLine[] }> {
  const c = toCampaign(await campaignRow(q, tenantId, uuid));
  if (visible !== 'all' && !visible.length) return { total: 0, lines: [] };
  if (f.state && !(OS_CAMPAIGN_DEVICE_STATES as readonly string[]).includes(f.state)) throw new AppError(400, 'Invalid query', 'invalidQuery');
  const base = q('os_update_campaign_devices as cd')
    .join('os_update_campaign_rings as r', function joinR() { this.on('r.id', '=', 'cd.ring_id').andOn('r.tenant_id', '=', 'cd.tenant_id'); })
    .join('devices as d', function joinD() { this.on('d.id', '=', 'cd.device_id').andOn('d.tenant_id', '=', 'cd.tenant_id'); })
    .where({ 'cd.tenant_id': tenantId, 'cd.campaign_id': c.id });
  if (visible !== 'all') base.whereRaw('cd.device_id = ANY (?::int[])', [visible]);
  if (f.ring !== undefined) base.where('r.position', f.ring);
  if (f.state) base.where('cd.state', f.state);
  if (f.reason) base.where('cd.reason', f.reason);
  const total = Number((await base.clone().count({ n: '*' }).first() as { n: string | number } | undefined)?.n ?? 0);
  const dir = f.dir === 'desc' ? 'desc' : 'asc';
  const sort = f.sort && f.sort !== 'ring' ? [{ column: SORT_COLUMNS[f.sort], order: dir, nulls: 'last' as const }] : [];
  const rows = await base.clone().orderBy([...sort, { column: 'r.position', order: f.sort === 'ring' ? dir : 'asc' }, { column: 'd.label' }, { column: 'cd.device_id' }]).limit(limit).offset(offset)
    .select('cd.device_id', 'd.uuid as device_uuid', 'd.label', 'd.ownership', 'd.management_mode', 'd.serial_number', 'd.model_name', 'd.model',
      'd.os_version', 'cd.ring_id', 'r.position', 'cd.state', 'cd.reason', 'cd.os_version_at_join', 'cd.joined_at', 'cd.offered_at',
      'cd.updated_at_device', 'cd.last_status_at', 'cd.state_at', 'cd.active',
      q.raw(`to_char(cd.deadline_local, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline_local`)) as Array<Record<string, any>>;
  const rules = new Map<string, PrivacyRules>();
  const iso = (v: unknown): string | null => (v ? new Date(v as string).toISOString() : null);
  const lines: DeviceLine[] = [];
  for (const r of rows) {
    const type = r.management_mode === 'user_enrollment' ? 'User Enrollment (Device)' : 'Device';
    const key = `${r.ownership}:${type}`;
    if (!rules.has(key)) rules.set(key, await privacyRulesFor(q, tenantId, r.ownership, type));
    const showSerial = rules.get(key)!.storeSerialNumber;
    lines.push({
      deviceId: Number(r.device_id), deviceUuid: r.device_uuid ? String(r.device_uuid) : undefined, label: r.label || `#${r.device_id}`,
      ringId: Number(r.ring_id), ringPosition: Number(r.position), state: r.state, reason: r.reason ?? null, deadlineLocal: r.deadline_local ?? null,
      osVersionAtJoin: r.os_version_at_join ?? null, joinedAt: iso(r.joined_at)!, offeredAt: iso(r.offered_at), updatedAtDevice: iso(r.updated_at_device),
      lastStatusAt: iso(r.last_status_at), stateAt: iso(r.state_at)!, active: !!r.active,
      serialNumber: showSerial ? (r.serial_number ?? null) : null, model: r.model_name ?? r.model ?? null, osVersion: r.os_version ?? null, showSerial,
    });
  }
  return { total, lines };
}

/** GET /os-updates/campaigns/:uuid/devices: one page of the devices (filtered by ring and state). */
export async function listCampaignDevices(tenantId: number, uuid: string, visible: Visible, f: DevicesQuery):
  Promise<{ devices: Array<OsCampaignDevice & { serialNumber: string | null; model: string | null; osVersion: string | null }>; total: number; page: number; pageSize: number }> {
  const page = Math.max(1, f.page ?? 1);
  const { total, lines } = await deviceLines(db, tenantId, uuid, visible, f, CAMPAIGN_DEVICES_PAGE, (page - 1) * CAMPAIGN_DEVICES_PAGE);
  return { devices: lines.map(({ showSerial: _s, ...l }) => l), total, page, pageSize: CAMPAIGN_DEVICES_PAGE };
}

const CSV_COLUMNS = ['device', 'serial_number', 'model', 'ring', 'state', 'reason', 'os_version_at_join', 'os_version', 'deadline', 'last_status_at'];

const field = (v: unknown): string => {
  const text = v === null || v === undefined ? '' : String(v);
  return `"${csvSafeText(v, text).replace(/"/g, '""')}"`;
};

/** GET /os-updates/campaigns/:uuid/export.csv: every device of the campaign the caller sees (50 000 at most). The
 *  serial number column only when the privacy rules keep it for one device at least (as the reports). */
export async function exportCampaignCsv(tenantId: number, uuid: string, visible: Visible): Promise<{ fileName: string; csv: string }> {
  const c = toCampaign(await campaignRow(db, tenantId, uuid));
  if (c.state === 'draft') throw campaignNotFound();
  const { lines } = await deviceLines(db, tenantId, uuid, visible, {}, EXPORT_MAX, 0);
  const withSerial = lines.some((l) => l.showSerial);
  const columns = CSV_COLUMNS.filter((k) => withSerial || k !== 'serial_number');
  const out = [columns.join(',')];
  for (const l of lines) {
    const row: Record<string, unknown> = {
      device: l.label, serial_number: l.serialNumber ?? '', model: l.model ?? '', ring: l.ringPosition, state: l.state, reason: l.reason ?? '',
      os_version_at_join: l.osVersionAtJoin ?? '', os_version: l.osVersion ?? '', deadline: l.deadlineLocal ?? '', last_status_at: l.lastStatusAt ?? '',
    };
    out.push(columns.map((k) => field(row[k])).join(','));
  }
  return { fileName: `os-update-campaign-${c.uuid}.csv`, csv: `${out.join('\r\n')}\r\n` };
}
