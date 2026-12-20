import express, { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import {
  LEGACY_AGENT_PROVISIONING_MIN_VERSION_CODE, LEGACY_AGENT_TOKEN_BOUNDS, SITE_LIMITS as L, SITE_PROVISIONING_DEFAULTS, SITE_SHEET_DEFAULTS, SITE_VALUE_KEY_RE,
  type SiteEnrollmentSheet, type SiteProvisioningQr,
} from '@obligarth/shared';
import { audit } from '../audit';
import { AppError } from '../middleware/errorHandler';
import { adoptHeaderStepUpProof } from '../middleware/captureStepUpProof';
import { requireTenantCapability } from '../middleware/rbac';
import { permissionService } from '../services/permission.service';
import { parseRequestDeviceId } from '../services/deviceScope.service';
import { consumeBatch, insertBatch } from './batches';
import {
  CONSOLE_IMPORT_TOOL, SiteChangeBody, guardDeviceSite, guardSiteWrite, prevDigestOf, requireGroupWrite, requirePolicyManage, whoOf,
} from './guard';
import { checkSite } from './model';
import {
  applyFromDevices, applyImport, archiveSite, createSite, fromDevicesImpact, fromDevicesUpdatedSites, importImpactChange, importPlanNow,
  importUpdatedSites, listSites, managedDevicesOfSites, planChanged, previewFromDevices, previewImport, requireImportGroups, requireSiteReach, setDevicesSite,
  siteAfter, siteChanges, siteDetail, sitePolicyImpact, siteRow, siteValueKeys, updateSite, usableSiteInTx, type Visible,
} from './service';
import { db } from '../db';
import { agentApkUrl, enrollmentQrPng, issueEnrollmentToken, tokenLimiter, tokenView } from '../legacyAgent/tokens';
import { ProvisioningWifiBody, provisioningApkUrl, provisioningQrJson, provisioningQrPng, provisioningWifi } from '../legacyAgent/provisioningQr';
import { checkedApk, servedRelease, signerAdmitted } from '../bench/apk.service';
import { listPolicyWifi, policyWifiForQr } from '../legacyAgent/provisioningPolicyWifi';
import { config } from '../config';

// =============================================================================
// Console API of the sites (lot P1-SITE §2.3), mounted at /api/sites in the tenant of the session; the site of one
// device at /api/mdm/devices/:id/site (createDeviceSiteRouter, before the registry's router):
//   GET    /sites?q=&archived=          the sites, with the counts of their devices by state (any member: the devices the
//                                       caller sees; their values only with devices.manage or mdm.policies.manage)
//   GET    /sites/value-keys            the keys of the values of the sites (variable picker of the templates)
//   GET    /sites/:id                   one site, its devices, their state and what to do
//   POST   /sites                       devices.manage: a site (write access on the group it names)
//   PATCH  /sites/:id                   devices.manage: its fields (values replaced as a whole)
//   POST   /sites/:id/archive|restore   devices.manage: an archived site keeps its row, refused while it has devices
//   POST   /sites/:id/devices           devices.manage: { deviceIds[] } attached (500 at most, write access on each);
//                                       several whose agent policy changes: guarded as below (reviews F029/F116)
//   POST   /sites/import?dryRun=&digest= devices.manage: a CSV file (text/csv, 2 MiB): the plan (dry run, the default,
//                                       with its digest and policy impact), or applied with dryRun=false (the digest of
//                                       the dry run shown: 409 planChanged when the plan made again differs)
//   POST   /sites/from-devices          devices.manage: { codeKey, nameKey, valuesKeys, dryRun, digest } the sites made
//                                       from the custom fields of the devices, the devices attached (dry run by default)
//   POST   /sites/:id/enrollment-sheet  mdm.enrollment.manage: { label?, days?, maxUses? } the printable sheet of the site
//                                       (lot P1-QR §3.2): a token of the site in its group (30 days, 5 phones by
//                                       default), its QR code, the sheets of the site still active revoked; shown once
//   GET    /sites/:id/provisioning-wifi mdm.enrollment.manage: the WPA2-PSK networks of the published agent policies (SSID,
//                                       policy; never a secret) the QR code may carry
//   POST   /sites/:id/provisioning-qr   mdm.enrollment.manage: { label?, days?, maxUses?, wifi? | policyWifi? (+ mdm.policies.manage) } the QR code of Android's
//                                       setup wizard for a new phone (agent 1.5.7): a token of the site (1 day, 5 phones
//                                       by default; the sheet of the site keeps working), the public APK of the agent
//                                       (the version served, 10507 at least: 409 otherwise) and the Wi-Fi typed, which
//                                       is written in the QR code only (never stored, logged nor audited); shown once
//   PUT    /mdm/devices/:id/site        devices.manage: { siteId | null }; one device (here or above): free, unless the
//                                       tenant restricts sites.device_site (opt-in) and its agent policy changes
// A write that changes what the templates of a site's devices read (code, name, city or values of a site, an import
// that updates sites, the sites from the custom fields) is guarded as the import of per-device values (sites/guard.ts):
// mdm.policies.manage, the caller's rights on every device of the sites changed, the restrictable action sites.apply
// (a second factor; a second person when the tenant restricts it: 202 pending_approval). The publication thresholds no
// longer ask a second person (decision of the owner, 28/11/2026).
// A change of site never moves the device: the answer names the group of the site and the devices outside it, the
// console then asks for the guarded move (POST /api/mdm/devices/:id/group or the batch, S12).
// =============================================================================

const wrap = (fn: (req: Request, res: Response) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction): void => { fn(req, res).catch(next); };

function body<S extends z.ZodTypeAny>(schema: S, req: Request): z.infer<S> {
  const parsed = schema.safeParse(req.body ?? {});
  if (!parsed.success) throw new AppError(400, parsed.error.issues[0]?.message ?? 'Invalid request', 'invalidRequest');
  return parsed.data;
}

/** The devices the caller sees ('all': an administrator). */
async function visibleOf(req: Request): Promise<Visible> {
  if (req.session.role === 'admin') return 'all';
  return permissionService.getVisibleDeviceIds(req.session.userId!, false);
}

/** Every device is one of the tenant the caller may write, else 404 (unknown or unseen) or 403. */
export async function requireDevicesWrite(req: Request, tenantId: number, ids: number[]): Promise<void> {
  const unique = [...new Set(ids)];
  const found = (await db('devices').where({ tenant_id: tenantId }).whereRaw('id = ANY (?::int[])', [unique]).pluck('id') as number[]).map(Number);
  if (found.length !== unique.length) throw new AppError(404, 'Device not found');
  if (req.session.role === 'admin') return;
  const userId = req.session.userId!;
  for (const id of unique) {
    if (!(await permissionService.canReadDevice(userId, id, false))) throw new AppError(404, 'Device not found');
    if (!(await permissionService.canWriteDevice(userId, id, false))) throw new AppError(403, 'Insufficient permissions');
  }
}

const DevicesBody = z.object({ deviceIds: z.array(z.number().int().positive()).min(1).max(L.bulkDevices) }).strict();
const DeviceSiteBody = z.object({ siteId: z.string().uuid().nullable() }).strict();
const keyName = z.string().regex(SITE_VALUE_KEY_RE);
const digestText = z.string().regex(/^[0-9a-f]{64}$/);
const FromDevicesBody = z.object({
  codeKey: keyName.optional(), nameKey: keyName.optional(), valuesKeys: z.array(keyName).max(L.valuesMax).optional(),
  dryRun: z.boolean().optional(), digest: digestText.optional(),
}).strict();
const SheetBody = z.object({
  label: z.string().trim().min(1).max(100).optional(),
  days: z.number().int().min(1).max(LEGACY_AGENT_TOKEN_BOUNDS.daysMax).optional(),
  maxUses: z.number().int().min(1).max(LEGACY_AGENT_TOKEN_BOUNDS.maxUsesMax).optional(),
}).strict();
const PolicyWifiBody = z.object({
  policyId: z.number({ message: 'policyWifi.policyId: a number' }).int().positive(),
  ssid: z.string({ message: 'policyWifi.ssid: a text' }).min(1).max(64),
}).strict();
const ProvisioningBody = SheetBody.extend({ wifi: ProvisioningWifiBody.optional(), policyWifi: PolicyWifiBody.optional() }).strict()
  .refine((b) => !(b.wifi && b.policyWifi), 'wifi and policyWifi: one of them only');
const isDryRun = (v: unknown): boolean => !(v === 'false' || v === '0' || v === false);
/** The digest of the dry run a console apply sends back (?digest=), or none. */
function digestOfQuery(v: unknown): string | undefined {
  if (v === undefined || v === '') return undefined;
  const p = digestText.safeParse(v);
  if (!p.success) throw new AppError(400, 'Invalid digest', 'invalidRequest');
  return p.data;
}

/**
 * Review F034: the values of the sites (store codes, identifiers the files of the phones read) are data of the client:
 * read by those who manage the devices or the policies (devices.manage or mdm.policies.manage); any other member sees
 * the sites, their code, name, city and devices, not their values.
 */
async function readsValues(req: Request, tenantId: number): Promise<boolean> {
  if (req.session.role === 'admin') return true;
  const userId = req.session.userId!;
  return (await permissionService.userHasTenantCapability(userId, tenantId, 'devices.manage'))
    || (await permissionService.userHasTenantCapability(userId, tenantId, 'mdm.policies.manage'));
}
const withoutValues = <T extends { values: Record<string, string> }>(s: T): T => ({ ...s, values: {} });

export function createSitesRouter(): Router {
  const router = Router();
  const manage = requireTenantCapability('devices.manage');

  router.get('/', wrap(async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 200) : undefined;
    const archived = req.query.archived === 'true' || req.query.archived === '1';
    const sites = await listSites(req.tenantId!, { q, archived, visible: await visibleOf(req) });
    const reads = await readsValues(req, req.tenantId!);
    res.json({ success: true, data: reads ? sites : sites.map(withoutValues) });
  }));

  router.get('/value-keys', wrap(async (req, res) => {
    res.json({ success: true, data: await siteValueKeys(req.tenantId!) });
  }));

  router.post('/import', manage, express.text({ type: ['text/csv', 'text/plain', 'application/csv'], limit: L.importBytes }), wrap(async (req, res) => {
    // A raw body: the proof of a second factor comes in the header (the client sends the same bytes again).
    adoptHeaderStepUpProof(req);
    const csv = typeof req.body === 'string' ? req.body : '';
    if (!csv.trim()) throw new AppError(400, 'A CSV file is required (Content-Type text/csv)', 'invalidRequest');
    const lines = csv.split(/\r?\n/).filter((l) => l.trim()).length;
    if (lines - 1 > L.importRows) throw new AppError(413, `At most ${L.importRows} lines per import`, 'importTooLarge');
    const tenantId = req.tenantId!;
    res.setHeader('Cache-Control', 'no-store');
    if (isDryRun(req.query.dryRun)) { res.json({ success: true, data: await previewImport(tenantId, csv) }); return; }
    const expected = digestOfQuery(req.query.digest);
    const { plan, existing } = await importPlanNow(tenantId, csv);
    if (expected !== undefined && plan.result.digest !== expected) throw planChanged();
    const updated = importUpdatedSites(plan);
    const who = whoOf(req);
    await requireImportGroups(who, plan);
    const ctx = await audit.fromRequest(req, tenantId);
    // Only new sites: no device reads them yet, nothing rendered changes.
    if (!updated.length) {
      res.json({ success: true, data: await applyImport(tenantId, csv, ctx, { expectDigest: plan.result.digest, source: 'console', who }) });
      return;
    }
    await requirePolicyManage(req, tenantId);
    await requireSiteReach(db, tenantId, who, updated);
    const impact = await sitePolicyImpact(db, tenantId, importImpactChange(plan, existing));
    // The CSV text is kept for a second person (too large for the sealed part of an approval); consumed by the apply.
    const batchId = await db.transaction((trx) => insertBatch(trx, {
      tenantId, userId: who.userId, tool: CONSOLE_IMPORT_TOOL, request: { csv }, digest: plan.result.digest,
    }));
    const ok = await guardSiteWrite(req, res, {
      tenantId, deviceIds: await managedDevicesOfSites(db, tenantId, updated), impact,
      description: `Import sites: ${plan.result.created} to create, ${plan.result.updated} to update (${impact} device(s) whose agent policy changes)`,
      payload: { op: 'import', created: plan.result.created, updated: plan.result.updated, codes: plan.writes.map((w) => w.site.code).slice(0, 100) },
      sealed: { op: 'import', batchId, digest: plan.result.digest },
    });
    if (!ok) {
      // A second factor asked (the request comes again): the batch kept for nobody goes. Filed for approval: it stays.
      if (res.statusCode !== 202) await db('site_batches').where({ tenant_id: tenantId, id: batchId }).delete().catch(() => undefined);
      return;
    }
    res.json({ success: true, data: await applyImport(tenantId, csv, ctx, { expectDigest: plan.result.digest, source: 'console', who },
      (trx) => consumeBatch(trx, tenantId, batchId)) });
  }));

  router.post('/from-devices', manage, wrap(async (req, res) => {
    const b = body(FromDevicesBody, req);
    const tenantId = req.tenantId!;
    const keys = { code: b.codeKey ?? 'codeMag', name: b.nameKey ?? 'nameMag', values: b.valuesKeys ?? [] };
    const visible = await visibleOf(req);
    const plan = await previewFromDevices(tenantId, keys, visible);
    if (b.dryRun !== false) { res.json({ success: true, data: { ...plan.result, policyImpact: await fromDevicesImpact(tenantId, plan) } }); return; }
    if (b.digest !== undefined && plan.result.digest !== b.digest) throw planChanged();
    const who = whoOf(req);
    const canWrite = (ids: number[]): Promise<void> => (ids.length ? requireDevicesWrite(req, tenantId, ids) : Promise.resolve());
    const ctx = await audit.fromRequest(req, tenantId);
    const apply = () => applyFromDevices(tenantId, keys, visible, ctx, { expectDigest: plan.result.digest, source: 'console', canWrite, who });
    const updated = fromDevicesUpdatedSites(plan);
    const attach = plan.attach.map((a) => a.deviceId);
    if (!plan.writes.length && !attach.length) { res.json({ success: true, data: await apply() }); return; }
    await requirePolicyManage(req, tenantId);
    await canWrite(attach);
    await requireSiteReach(db, tenantId, who, updated);
    const impact = await fromDevicesImpact(tenantId, plan);
    const created = plan.writes.filter((w) => w.kind === 'create').length;
    const ok = await guardSiteWrite(req, res, {
      tenantId, deviceIds: [...new Set([...attach, ...(await managedDevicesOfSites(db, tenantId, updated))])], impact,
      description: `Sites from the custom fields ${keys.code} / ${keys.name}: ${created} site(s) to create, ${updated.length} to complete, ${attach.length} device(s) to attach (${impact} device(s) whose agent policy changes)`,
      payload: { op: 'from_devices', keys, created, completed: updated.length, attach: attach.length },
      sealed: { op: 'from_devices', keys, digest: plan.result.digest },
    });
    if (!ok) return;
    res.json({ success: true, data: await apply() });
  }));

  router.get('/:id', wrap(async (req, res) => {
    const site = await siteDetail(req.tenantId!, String(req.params.id), await visibleOf(req));
    res.json({ success: true, data: (await readsValues(req, req.tenantId!)) ? site : withoutValues(site) });
  }));

  router.post('/', manage, wrap(async (req, res) => {
    const b = body(SiteChangeBody, req);
    const tenantId = req.tenantId!;
    await requireGroupWrite(whoOf(req), b.groupId);
    const row = await createSite(tenantId, b, await audit.fromRequest(req, tenantId));
    res.status(201).json({ success: true, data: await siteDetail(tenantId, row.id, await visibleOf(req)) });
  }));

  router.patch('/:id', manage, wrap(async (req, res) => {
    const tenantId = req.tenantId!;
    // The site of the route first: an unknown one (or another tenant's) answers 404 whatever the body.
    const prev = await siteRow(db, tenantId, String(req.params.id));
    const b = body(SiteChangeBody, req);
    const who = whoOf(req);
    const ctx = await audit.fromRequest(req, tenantId);
    const { site, issues } = checkSite(b, false);
    const diff = issues.length ? null : siteChanges(prev, site);
    if (diff?.fields.includes('groupId')) await requireGroupWrite(who, site.groupId);
    const prevDigest = prevDigestOf(prev);
    // The site the guard looked at is the one changed (another write in between: planChanged).
    const before = async (_trx: unknown, current: typeof prev): Promise<void> => { if (prevDigestOf(current) !== prevDigest) throw planChanged(); };
    if (diff?.rendered && !prev.archived) {
      await requirePolicyManage(req, tenantId);
      await requireSiteReach(db, tenantId, who, [prev.id]);
      const impact = await sitePolicyImpact(db, tenantId, { sites: [siteAfter(prev, site)] });
      const ok = await guardSiteWrite(req, res, {
        tenantId, deviceIds: await managedDevicesOfSites(db, tenantId, [prev.id]), impact,
        description: `Change the site ${prev.code}: ${diff.fields.join(', ')}${diff.valueKeys.length ? ` (${diff.valueKeys.slice(0, 10).join(', ')})` : ''} (${impact} device(s) whose agent policy changes)`,
        payload: { op: 'update', siteId: prev.id, code: prev.code, fields: diff.fields, valueKeys: diff.valueKeys },
        sealed: { op: 'update', siteId: prev.id, body: b, prevDigest },
      });
      if (!ok) return;
    }
    const row = await updateSite(tenantId, prev.id, b, ctx, undefined, { who, before });
    res.json({ success: true, data: await siteDetail(tenantId, row.id, await visibleOf(req)) });
  }));

  for (const [path, archived] of [['archive', true], ['restore', false]] as const) {
    router.post(`/:id/${path}`, manage, wrap(async (req, res) => {
      const tenantId = req.tenantId!;
      const row = await archiveSite(tenantId, String(req.params.id), await audit.fromRequest(req, tenantId), archived);
      res.json({ success: true, data: await siteDetail(tenantId, row.id, await visibleOf(req)) });
    }));
  }

  // The enrollment sheet (lot P1-QR §3.2): the capability of the tokens, as POST /api/legacy-agent/tokens. The site is
  // read again under the sites lock in the token's transaction (an archive in between: 409 siteArchived).
  router.post('/:id/enrollment-sheet', requireTenantCapability('mdm.enrollment.manage'), tokenLimiter, wrap(async (req, res) => {
    const tenantId = req.tenantId!;
    // The site of the route first: an unknown one (or another tenant's) answers 404 whatever the body.
    const site = await siteRow(db, tenantId, String(req.params.id));
    const b = body(SheetBody, req);
    // Review F035: the phones of the sheet enter the group of the site, as a move into it: write access on that group.
    await requireGroupWrite(whoOf(req), site.groupId);
    let current = site;
    // No group on the sheet: the enrollment reads the site's (a change of its group reaches the sheets already printed).
    const { token, revokedPrevious } = await issueEnrollmentToken(req, tenantId, {
      label: b.label ?? `Fiche ${site.code}`.slice(0, 100), groupId: null, siteId: site.id, siteSheet: true,
      days: b.days ?? SITE_SHEET_DEFAULTS.days, maxUses: b.maxUses ?? SITE_SHEET_DEFAULTS.maxUses,
    }, async (trx) => { current = await usableSiteInTx(trx, tenantId, site.id); });
    const apkUrl = agentApkUrl();
    const out: SiteEnrollmentSheet = {
      site: { id: current.id, code: current.code, name: current.name, city: current.city }, token, revokedPrevious,
      apkUrl, apkQrPng: apkUrl ? await enrollmentQrPng(apkUrl) : null,
    };
    res.setHeader('Cache-Control', 'no-store');
    res.status(201).json({ success: true, data: out });
  }));

  // The provisioning QR code of a new phone (agent 1.5.7): the capability, the limiter and the token of the sheet; the
  // token is an ordinary one of the site (the printed sheet keeps working). Nothing is issued when no version of the
  // agent can be downloaded by the setup wizard. The Wi-Fi leaves the request as soon as it is read: it reaches the
  // QR code only (the audit entry says whether one was given).
  router.get('/:id/provisioning-wifi', requireTenantCapability('mdm.enrollment.manage'), wrap(async (req, res) => {
    const tenantId = req.tenantId!;
    const site = await siteRow(db, tenantId, String(req.params.id));
    await requireGroupWrite(whoOf(req), site.groupId);
    res.json({ success: true, data: await listPolicyWifi(tenantId) });
  }));

  router.post('/:id/provisioning-qr', requireTenantCapability('mdm.enrollment.manage'), tokenLimiter, wrap(async (req, res) => {
    const tenantId = req.tenantId!;
    res.setHeader('Cache-Control', 'no-store');
    // The site of the route first: an unknown one (or another tenant's) answers 404 whatever the body.
    const site = await siteRow(db, tenantId, String(req.params.id));
    const b = body(ProvisioningBody, req);
    if (req.body && typeof req.body === 'object') delete (req.body as Record<string, unknown>).wifi;
    await requireGroupWrite(whoOf(req), site.groupId);
    // The Wi-Fi of a policy: its passphrase opened in the vault, the right to manage the policies first (the QR code
    // shows it to whoever decodes the image).
    if (b.policyWifi) await requirePolicyManage(req, tenantId);
    const wifi = b.wifi ? provisioningWifi(b.wifi) : b.policyWifi ? await policyWifiForQr(tenantId, b.policyWifi.policyId, b.policyWifi.ssid) : null;
    // The APK the phone downloads: the version served to new installs (pinned, else the latest of an admitted signer),
    // by its own public link (?v=<versionCode>: the same file as long as the version is not withdrawn).
    const release = await servedRelease();
    if (!release || !signerAdmitted(release.signerSha256) || !(await checkedApk(release)).ok) {
      throw new AppError(409, 'No version of the agent can be downloaded', 'provisioningAgentUnavailable');
    }
    if (release.versionCode < LEGACY_AGENT_PROVISIONING_MIN_VERSION_CODE) {
      throw new AppError(409, `The agent served (${release.versionName}) cannot be provisioned by QR code`, 'provisioningAgentTooOld',
        { versionName: release.versionName, minVersionCode: LEGACY_AGENT_PROVISIONING_MIN_VERSION_CODE });
    }
    const apkUrl = provisioningApkUrl(config.publicUrl, release.versionCode);
    if (!apkUrl) throw new AppError(409, 'The public address of the instance must be an https URL', 'provisioningNoPublicUrl');
    let current = site;
    const { token } = await issueEnrollmentToken(req, tenantId, {
      label: b.label ?? `Provisioning ${site.code}`.slice(0, 100), groupId: null, siteId: site.id, siteSheet: false,
      days: b.days ?? SITE_PROVISIONING_DEFAULTS.days, maxUses: b.maxUses ?? SITE_PROVISIONING_DEFAULTS.maxUses,
      auditDetails: {
        provisioning: true, agentVersionCode: release.versionCode, wifi: wifi !== null,
        ...(b.policyWifi ? { wifiSource: 'policy', wifiPolicyId: b.policyWifi.policyId } : b.wifi ? { wifiSource: 'typed' } : {}),
      },
    }, async (trx) => { current = await usableSiteInTx(trx, tenantId, site.id); });
    const qrPng = await provisioningQrPng(provisioningQrJson({ apkUrl, signerSha256: release.signerSha256, config: token.config, wifi }));
    const out: SiteProvisioningQr = {
      site: { id: current.id, code: current.code, name: current.name, city: current.city },
      // The view only: neither the secret nor the configuration (they are in the image).
      token: tokenView({
        id: token.id, public_id: token.publicId, label: token.label, group_id: token.groupId, max_uses: token.maxUses, uses: token.uses,
        expires_at: token.expiresAt, revoked_at: token.revokedAt, created_at: token.createdAt, last_used_at: token.lastUsedAt, origin: token.origin,
        site_id: token.siteId, site_sheet: token.siteSheet,
      }),
      qrPng, agent: { versionCode: release.versionCode, versionName: release.versionName }, wifi: wifi !== null,
    };
    res.status(201).json({ success: true, data: out });
  }));

  router.post('/:id/devices', manage, wrap(async (req, res) => {
    const tenantId = req.tenantId!;
    // The site of the route first: an unknown one (or another tenant's) answers 404 whatever the body.
    const site = await siteRow(db, tenantId, String(req.params.id));
    const b = body(DevicesBody, req);
    const ids = [...new Set(b.deviceIds)];
    await requireDevicesWrite(req, tenantId, ids);
    if (site.archived) throw new AppError(409, 'This site is archived', 'siteArchived');
    // Reviews F029/F116: attaching several devices changes what their templates read ({{site.*}}) as a change of the
    // values does: when it changes their agent policy, the same guard (mdm.policies.manage, sites.apply, the
    // thresholds). One device stays a write on that device (the record's change of site, PUT /mdm/devices/:id/site),
    // unless the tenant restricts sites.device_site (guardDeviceSite: opt-in, no level by default).
    if (ids.length === 1) {
      if (!(await guardDeviceSite(req, res, { tenantId, deviceId: ids[0], siteId: site.id }))) return;
    } else {
      const impact = await sitePolicyImpact(db, tenantId, { attach: ids.map((deviceId) => ({ deviceId, site })) });
      if (impact > 0) {
        await requirePolicyManage(req, tenantId);
        const ok = await guardSiteWrite(req, res, {
          tenantId, deviceIds: ids, impact,
          description: `Attach ${ids.length} device(s) to the site ${site.code} (${impact} device(s) whose agent policy changes)`,
          payload: { op: 'attach', siteId: site.id, code: site.code, devices: ids.length },
          sealed: { op: 'attach', siteId: site.id, deviceIds: ids },
        });
        if (!ok) return;
      }
    }
    res.json({ success: true, data: await setDevicesSite(tenantId, ids, site.id, await audit.fromRequest(req, tenantId)) });
  }));

  return router;
}

/** PUT /api/mdm/devices/:id/site — { siteId | null }, in the session's tenant. */
export function createDeviceSiteRouter(): Router {
  const router = Router();
  router.put('/devices/:id/site', requireTenantCapability('devices.manage'), wrap(async (req, res) => {
    const id = parseRequestDeviceId(req.params.id);
    if (id === null) throw new AppError(404, 'Device not found');
    const tenantId = req.tenantId!;
    // The device of the route first: an unknown one (or another tenant's) answers 404 whatever the body.
    await requireDevicesWrite(req, tenantId, [id]);
    const b = body(DeviceSiteBody, req);
    // Reviews F029/F116: free unless the tenant restricts sites.device_site (opt-in) and the change rewrites its policy.
    if (!(await guardDeviceSite(req, res, { tenantId, deviceId: id, siteId: b.siteId ?? null }))) return;
    res.json({ success: true, data: await setDevicesSite(tenantId, [id], b.siteId, await audit.fromRequest(req, tenantId)) });
  }));
  return router;
}
