import express, { Router, type NextFunction, type Request, type Response } from 'express';
import { OS_CAMPAIGN_DEVICE_STATES, OS_FAMILIES, OS_UPDATE_CAPABILITY, OS_UPDATE_LIMITS, type OsFamily, type TenantCapability } from '@obligarth/shared';
import { audit } from '../../audit';
import { asIdentity, userActor } from '../../db/context';
import { AppError } from '../../middleware/errorHandler';
import { requireRole, requireTenantCapability } from '../../middleware/rbac';
import { requirePlatformAdmin } from '../../services/approval.service';
import { z } from 'zod';
import { db } from '../../db';
import { visibleDevices } from '../policies/publishGuard';
import { adoptionHistory, liveAdoption } from './adoption';
import { applyOsCatalogBody, getCatalogState, listOsReleases, notifyNewReleases, OS_CATALOG_SYNC_ACTOR } from './catalog';
import { GDMF_MAX_BYTES, GdmfError, gdmfSha256 } from './catalog.gdmf';
import { launchCampaign, startRing } from './launch';
import {
  CAMPAIGN_DEVICE_SORTS, cancelCampaign, excludeDevice, exportCampaignCsv, haltCampaign, listCampaignDevices, pauseCampaign, resumeCampaign,
} from './lifecycle';
import { createDraft, deleteDraft, getCampaign, listCampaigns, previewCampaign, updateDraft } from './service';

// =============================================================================
// Console API of the catalog of Apple OS releases (P0-8 §4, T2), mounted by createMdmRouter (after requireTenant).
//   GET  /os-releases?family=iOS[&includeWithdrawn=1]  any member of the tenant: { releases, state } (the catalog is
//                                                       public data common to the instance; the state without the
//                                                       body's fingerprint)
//   POST /os-releases/import                            platform administrators only: a body in the GDMF format (JSON,
//                                                       or application/octet-stream up to 8 MiB for a file beyond the
//                                                       1 MiB of the JSON parser), the same parser and writes as the
//                                                       synchronization (identity context of the administrator),
//                                                       audited os_update.catalog_imported. Works in every mode (the
//                                                       file mode relies on it).
//   GET  /os-updates/adoption?platform=&groupId=        any member (T3): live counts of the enrolled devices the caller
//                                                       sees (permissionService.getVisibleDeviceIds for a non-admin);
//                                                       groupId: the group and its subgroups.
//   GET  /os-updates/adoption/history?days=90           any member (T3): the daily snapshots (1..400 days) of the whole
//                                                       tenant; empty with restricted: true for a caller who does not
//                                                       see every enrolled device (no group filter on the history).
//   GET    /os-updates/campaigns                       any member (T4): the campaigns, devices counted per state (the
//                                                       visible ones only for a non-admin)
//   POST   /os-updates/campaigns                       mdm.updates.manage: a draft (D-OSU-4 rings by default)
//   GET    /os-updates/campaigns/:uuid                 any member: the campaign, its rings and targets, counts per ring
//   PATCH  /os-updates/campaigns/:uuid                 mdm.updates.manage: a draft only (409 osCampaignNotDraft)
//   DELETE /os-updates/campaigns/:uuid                 mdm.updates.manage: a draft only
//   POST   /os-updates/campaigns/:uuid/preview         mdm.updates.manage: eligibility and sizes per ring (the whole
//                                                       plan), a sample of the devices the caller sees
//   POST   /os-updates/campaigns/:uuid/launch          mdm.updates.manage (T5, launch.ts): 200 the campaign, 202
//                                                       { outcome: 'awaiting_approval', approvalId } beyond the
//                                                       thresholds, the step-up challenge otherwise; 423 tenantFrozen
//   POST   /os-updates/campaigns/:uuid/rings/:position/start
//                                                       mdm.updates.manage (T5): the same answers
//   POST   /os-updates/campaigns/:uuid/pause | /halt | /cancel
//                                                       mdm.updates.manage (T6, lifecycle.ts): protective, no step-up
//   POST   /os-updates/campaigns/:uuid/resume          mdm.updates.manage: a step-up; 423 tenantFrozen
//   POST   /os-updates/campaigns/:uuid/devices/:deviceId/exclude
//                                                       mdm.updates.manage: the device excluded (a visible one)
//   GET    /os-updates/campaigns/:uuid/devices?ring=&state=&page=
//                                                       any member: one page of the devices (the visible ones)
//   GET    /os-updates/campaigns/:uuid/export.csv      any member: the same devices as CSV (privacy rules of the
//                                                       reports: serial number only where they keep it)
// =============================================================================

type Handler = (req: Request, res: Response) => Promise<void>;
function h(fn: Handler) {
  return (req: Request, res: Response, next: NextFunction): void => { fn(req, res).catch(next); };
}

const router = Router();

function familyOf(v: unknown): OsFamily {
  const s = typeof v === 'string' && v ? v : 'iOS';
  if (!(OS_FAMILIES as readonly string[]).includes(s)) throw new AppError(400, 'Unknown OS family', 'osFamilyInvalid');
  return s as OsFamily;
}

router.get('/os-releases', h(async (req, res) => {
  const family = familyOf(req.query.family);
  const includeWithdrawn = req.query.includeWithdrawn === '1' || req.query.includeWithdrawn === 'true';
  const [releases, state] = await Promise.all([listOsReleases(family, { includeWithdrawn }), getCatalogState()]);
  res.json({ data: { family, releases, state } });
}));

const rawBody = express.raw({ type: 'application/octet-stream', limit: GDMF_MAX_BYTES });

router.post('/os-releases/import', requireRole('admin'), rawBody, h(async (req, res) => {
  const userId = Number(req.session?.userId);
  try {
    await requirePlatformAdmin(userId);
  } catch {
    throw new AppError(403, 'Platform administrators only', 'platformAdminRequired');
  }
  // A raw file (octet-stream) or an already parsed JSON body.
  let body: unknown = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : req.body;
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body);
    } catch {
      throw new AppError(400, 'The file is not JSON', 'osCatalogNotJson');
    }
  }
  let outcome;
  try {
    outcome = await asIdentity(userActor(userId), () => applyOsCatalogBody(body, gdmfSha256(body)));
  } catch (err) {
    if (err instanceof GdmfError) throw new AppError(400, 'The file is not a GDMF catalog', 'osCatalogInvalid', { code: err.code });
    if ((err as { code?: unknown })?.code === '22023') throw new AppError(400, 'The file is not a GDMF catalog', 'osCatalogInvalid', { code: 'gdmf.refused' });
    throw err;
  }
  const tenantId = Number(req.tenantId);
  await audit.append({
    tenantId, action: 'os_update.catalog_imported', target: { type: 'os_catalog', id: 'apple' },
    details: { groups: outcome.groups, upserted: outcome.upserted, withdrawn: outcome.withdrawn, restored: outcome.restored, rejected: outcome.rejected, counts: outcome.counts },
  }, await audit.fromRequest(req, tenantId));
  // The alert is raised in the context of the synchronization task (a platform alert, as os_catalog.stale).
  await notifyNewReleases(OS_CATALOG_SYNC_ACTOR, outcome.newReleases);
  res.json({ data: { ...outcome, state: await getCatalogState() } });
}));

const PLATFORMS = ['ios', 'ipados', 'macos', 'tvos', 'visionos', 'android'] as const;
const adoptionQuery = z.object({
  platform: z.enum(PLATFORMS).optional(),
  groupId: z.coerce.number().int().positive().max(2_147_483_647).optional(),
}).strict();
const historyQuery = z.object({
  days: z.coerce.number().int().min(1).max(OS_UPDATE_LIMITS.adoptionRetentionDays).default(90),
}).strict();

function parseQuery<T extends z.ZodTypeAny>(schema: T, query: unknown): z.infer<T> {
  const r = schema.safeParse(query);
  if (!r.success) throw new AppError(400, 'Invalid query', 'invalidQuery', { issues: r.error.issues.map((i) => ({ path: i.path.join('.'), code: i.code })) });
  return r.data;
}

router.get('/os-updates/adoption', h(async (req, res) => {
  const q = parseQuery(adoptionQuery, req.query);
  const tenantId = Number(req.tenantId);
  if (q.groupId !== undefined && !(await db('device_groups').where({ id: q.groupId, tenant_id: tenantId }).first('id'))) {
    throw new AppError(404, 'Group not found', 'groupNotFound');
  }
  const visible = await visibleDevices(req);
  res.json({ data: await liveAdoption(db, tenantId, { platform: q.platform, groupId: q.groupId, visibleDeviceIds: visible }) });
}));

router.get('/os-updates/adoption/history', h(async (req, res) => {
  const q = parseQuery(historyQuery, req.query);
  const tenantId = Number(req.tenantId);
  res.json({ data: await adoptionHistory(db, tenantId, q.days, await visibleDevices(req)) });
}));

const manage = requireTenantCapability(OS_UPDATE_CAPABILITY as TenantCapability);
const actorOf = (req: Request) => ({ userId: Number(req.session.userId) });
const uuidOf = (req: Request): string => String(req.params.uuid ?? '');

router.get('/os-updates/campaigns', h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await listCampaigns(tenantId, await visibleDevices(req)) });
}));

router.post('/os-updates/campaigns', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  const campaign = await createDraft(tenantId, req.body, actorOf(req), await audit.fromRequest(req, tenantId));
  res.status(201).json({ data: campaign });
}));

router.get('/os-updates/campaigns/:uuid', h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await getCampaign(tenantId, uuidOf(req), await visibleDevices(req)) });
}));

router.patch('/os-updates/campaigns/:uuid', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await updateDraft(tenantId, uuidOf(req), req.body, actorOf(req), await audit.fromRequest(req, tenantId)) });
}));

router.delete('/os-updates/campaigns/:uuid', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  await deleteDraft(tenantId, uuidOf(req), await audit.fromRequest(req, tenantId));
  res.status(204).end();
}));

router.post('/os-updates/campaigns/:uuid/preview', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await previewCampaign(tenantId, uuidOf(req), await visibleDevices(req)) });
}));

function send(res: Response, out: { status: number; body: unknown; headers?: Record<string, string> }): void {
  for (const [k, v] of Object.entries(out.headers ?? {})) res.setHeader(k, v);
  res.status(out.status).json(out.body);
}

router.post('/os-updates/campaigns/:uuid/launch', manage, h(async (req, res) => {
  send(res, await launchCampaign(req, Number(req.tenantId), uuidOf(req)));
}));

router.post('/os-updates/campaigns/:uuid/rings/:position/start', manage, h(async (req, res) => {
  const position = /^[1-5]$/.test(String(req.params.position ?? '')) ? Number(req.params.position) : NaN;
  if (Number.isNaN(position)) throw new AppError(400, 'Invalid ring position', 'invalidBody');
  send(res, await startRing(req, Number(req.tenantId), uuidOf(req), position));
}));

router.post('/os-updates/campaigns/:uuid/pause', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await pauseCampaign(tenantId, uuidOf(req), { userId: actorOf(req).userId, ctx: await audit.fromRequest(req, tenantId) }) });
}));

router.post('/os-updates/campaigns/:uuid/halt', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await haltCampaign(tenantId, uuidOf(req), { userId: actorOf(req).userId, ctx: await audit.fromRequest(req, tenantId) }) });
}));

router.post('/os-updates/campaigns/:uuid/cancel', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  res.json({ data: await cancelCampaign(tenantId, uuidOf(req), { userId: actorOf(req).userId, ctx: await audit.fromRequest(req, tenantId) }) });
}));

router.post('/os-updates/campaigns/:uuid/resume', manage, h(async (req, res) => {
  send(res, await resumeCampaign(req, Number(req.tenantId), uuidOf(req)));
}));

router.post('/os-updates/campaigns/:uuid/devices/:deviceId/exclude', manage, h(async (req, res) => {
  const tenantId = Number(req.tenantId);
  const deviceId = /^[1-9][0-9]{0,9}$/.test(String(req.params.deviceId ?? '')) ? Number(req.params.deviceId) : NaN;
  if (!Number.isSafeInteger(deviceId)) throw new AppError(400, 'Invalid device', 'invalidBody');
  res.json({ data: await excludeDevice(tenantId, uuidOf(req), deviceId, await visibleDevices(req), { userId: actorOf(req).userId, ctx: await audit.fromRequest(req, tenantId) }) });
}));

const devicesQuery = z.object({
  ring: z.coerce.number().int().min(1).max(OS_UPDATE_LIMITS.maxRings).optional(),
  state: z.enum(OS_CAMPAIGN_DEVICE_STATES).optional(),
  page: z.coerce.number().int().min(1).max(100_000).optional(),
  reason: z.string().regex(/^[a-z][a-z0-9_]{0,47}$/).optional(),
  sort: z.enum(CAMPAIGN_DEVICE_SORTS).optional(),
  dir: z.enum(['asc', 'desc']).optional(),
}).strict();

router.get('/os-updates/campaigns/:uuid/devices', h(async (req, res) => {
  const q = parseQuery(devicesQuery, req.query);
  res.json({ data: await listCampaignDevices(Number(req.tenantId), uuidOf(req), await visibleDevices(req), q) });
}));

router.get('/os-updates/campaigns/:uuid/export.csv', h(async (req, res) => {
  const out = await exportCampaignCsv(Number(req.tenantId), uuidOf(req), await visibleDevices(req));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${out.fileName}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.send(`﻿${out.csv}`);
}));

export default router;
