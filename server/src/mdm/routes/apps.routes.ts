import { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { db } from '../../db';
import { audit } from '../../audit';
import { AppError } from '../../middleware/errorHandler';
import { requireTenantCapability } from '../../middleware/rbac';
import { archiveApp, createApp, getApp, listApps, parseAppId, patchApp } from '../apps/appCatalogService';
import { lookupStore, prefetchStoreLookup, searchStore } from '../apps/storeMetadata';
import { STORE_PLATFORMS, isStoreSearchError, validTerm, type StorePlatform } from '../apps/storeSearch';
import { emitPolicyChanged } from '../policies/publish';
import {
  PUBLISH_ACTION, PUBLISH_APPROVAL, checkPublishable, createInternalVersion, entryOf, listVersions, parseVersionId, publishVersion,
  readStoredIpa, receiveInternalUpload, withdrawVersion,
} from '../apps/internal/versions';
import { createApkVersion, readCatalogPackage } from '../apps/internal/apk';
import type { ApprovalRequestType } from '../../services/approval.service';
import { APP_INTERNAL_LIMITS, type JsonValue } from '@obligarth/shared';
import { PlistImportError, importConfigPlist } from '../apps/appConfigImport';
import { getAppConfigSpec, importAppConfigSpec, removeAppConfigSpec, validateAgainstSpec } from '../apps/appConfigSpecStore';
import { checkConfigValue } from '../apps/appConfigValues';

// =============================================================================
// Console API of the catalog of apps (docs: modele-donnees-mdm §8, §10.6; lot
// C4), mounted at /api/mdm in the tenant of the session. Reads: any member;
// writes: mdm.apps.manage. The assignments of an app go through
// POST /api/mdm/assignments/changes (resourceType 'app', with its options),
// the impact preview and the restriction mdm.policy_publish, like a policy's.
//   GET  /apps?archived=1&q=     the catalog (licences of every live token)
//   POST /apps                   from a licence of the tenant, or by App Store id
//   GET  /apps/:id               the page: installs (counts), delivery by state
//   PATCH /apps/:id              name, publisher, icon, platforms (none withdrawn while assignments remain), minimum OS
//   POST /apps/:id/archive       refused while assignments remain
// P0-7 T2 (§4.1), mdm.apps.manage, no audit entry per search (public data, never a datum of a tenant sent):
//   GET  /app-store/search?term=&platform=ios|ipados&country=   400 invalidRequest (term of 2 to 100 characters),
//                                503 storeSearchUnavailable (provider off or absent), 503 storeSearchBusy + Retry-After
//                                (instance bucket, 30 searches a minute per user, 429 of the provider)
//   GET  /app-store/lookup?storeId=|bundleId=&country=           the same refusals
// Each result carries inCatalogAppId and vppLicenses (the tenant's). POST /apps fills identifier, name, publisher,
// icon, minimum OS (and the platforms without a licence) from the lookup of storeId (audit details.source).
// =============================================================================

const router = Router();
const manage = requireTenantCapability('mdm.apps.manage');

type Handler = (req: Request, res: Response) => Promise<void>;
function h(fn: Handler) {
  return (req: Request, res: Response, next: NextFunction): void => { fn(req, res).catch(next); };
}

/** A refusal of the App Store search as the API answers it (Retry-After on a 503 busy). */
function storeRefusal(res: Response, err: unknown): never {
  if (!isStoreSearchError(err)) throw err;
  if (err.code === 'invalidRequest') throw new AppError(400, err.message, 'invalidRequest');
  if (err.code === 'storeSearchBusy') {
    const seconds = Math.max(1, Math.ceil((err.retryAfterMs ?? 60_000) / 1000));
    res.setHeader('Retry-After', String(seconds));
    throw new AppError(503, 'The App Store provider is busy: try again in a moment', 'storeSearchBusy', { retryAfterSeconds: seconds });
  }
  if (err.code === 'storeSearchUnavailable') throw new AppError(503, 'The App Store search is not available on this instance', 'storeSearchUnavailable');
  throw new AppError(502, 'The App Store provider could not be reached', 'storeSearchFailed');
}

router.get('/app-store/search', manage, h(async (req, res) => {
  const term = typeof req.query.term === 'string' ? req.query.term : '';
  if (!validTerm(term)) throw new AppError(400, 'term: 2 to 100 characters', 'invalidRequest', { field: 'term' });
  const platform = (typeof req.query.platform === 'string' && req.query.platform ? req.query.platform : 'ios') as StorePlatform;
  if (!(STORE_PLATFORMS as readonly string[]).includes(platform)) throw new AppError(400, 'platform: ios or ipados', 'invalidRequest', { field: 'platform' });
  try {
    const out = await searchStore(db, req.tenantId!, req.session.userId ?? null, { term, platform, country: req.query.country });
    res.json({ data: out.results, meta: { storefront: out.storefront, provider: out.provider } });
  } catch (err) { storeRefusal(res, err); }
}));

router.get('/app-store/lookup', manage, h(async (req, res) => {
  try {
    const out = await lookupStore(db, req.tenantId!, { storeId: req.query.storeId, bundleId: req.query.bundleId, country: req.query.country });
    res.json({ data: out.results, meta: { storefront: out.storefront } });
  } catch (err) { storeRefusal(res, err); }
}));

router.get('/apps', h(async (req, res) => {
  res.json({ data: await listApps(db, req.tenantId!, { archived: req.query.archived === '1', q: typeof req.query.q === 'string' ? req.query.q : undefined }) });
}));

router.post('/apps', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const ctx = await audit.fromRequest(req, tenantId);
  // The lookup of the App Store id before the transaction (never a network call while a transaction is open).
  const store = await prefetchStoreLookup(db, tenantId, req.body);
  const { entry, source } = await db.transaction((trx) => createApp(trx, tenantId, req.session.userId ?? null, req.body, { store })).catch((err) => {
    if (err instanceof AppError && err.code === 'storeSearchBusy') res.setHeader('Retry-After', String(err.details?.retryAfterSeconds ?? 60));
    throw err;
  });
  await audit.append({
    tenantId, action: 'app.created', target: { type: 'app', id: String(entry.id) }, details: { kind: entry.kind, storeId: entry.storeId, source },
  }, ctx);
  res.status(201).json({ data: entry });
}));

router.get('/apps/:id', h(async (req, res) => {
  res.json({ data: await getApp(db, req.tenantId!, parseAppId(req.params.id)) });
}));

router.patch('/apps/:id', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const id = parseAppId(req.params.id);
  const { requestTenantResolution } = await import('../policies/triggers');
  const { entry, fields } = await db.transaction(async (trx) => {
    const out = await patchApp(trx, tenantId, id, req.body);
    // The platforms change the availability of the app on the devices it is assigned to (a platform withdrawn is
    // refused while assignments remain): resolved again, requested with the change itself.
    if (out.fields.includes('supported_platforms')) await requestTenantResolution(trx, tenantId);
    return out;
  });
  if (fields.length) {
    await audit.append({ tenantId, action: 'app.updated', target: { type: 'app', id: String(id) }, details: { fields } }, await audit.fromRequest(req, tenantId));
    if (fields.includes('supported_platforms')) emitPolicyChanged(tenantId, []);
  }
  res.json({ data: entry });
}));

router.post('/apps/:id/archive', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const id = parseAppId(req.params.id);
  const entry = await db.transaction((trx) => archiveApp(trx, tenantId, id));
  await audit.append({ tenantId, action: 'app.archived', target: { type: 'app', id: String(id) }, details: {} }, await audit.fromRequest(req, tenantId));
  res.json({ data: entry });
}));

// ── Internal apps (P0-7 §4.3, T5): the two-step upload, the versions, their publication and withdrawal ───────────────
//   POST /apps/internal/upload   raw body (application/octet-stream), read as a stream: SHA-256, 413 payloadTooLarge
//                                beyond apps.internal_max_file_bytes or the quota apps.internal_quota_bytes; the IPA read
//                                and checked (422 with the code of the refusal): InternalAppUploadResult
//   POST /apps/internal          {sha256, appId?}: the version 'uploaded' (the enterprise app created when needed)
//   GET  /apps/:id/versions      AppVersionView[]
//   POST /apps/:id/versions/:vid/publish    restriction mdm.app_internal_publish (second factor at least; 202 when a
//                                second approver is required): app.version_published (critical)
//   POST /apps/:id/versions/:vid/withdraw   no new delivery, nothing uninstalled
// The upload is mounted with the JSON routes: the JSON parser of the API reads application/json only, the raw body of
// an upload reaches this handler unread (nginx: its own location, client/nginx.conf).
const IPA_MEDIA_TYPES = new Set(['application/octet-stream', 'application/x-itunes-ipa', 'application/zip']);

router.post('/apps/internal/upload', manage, h(async (req, res) => {
  const ctype = String(req.headers['content-type'] ?? '').toLowerCase().split(';')[0].trim();
  if (!IPA_MEDIA_TYPES.has(ctype)) throw new AppError(415, 'Send the IPA as application/octet-stream', 'unsupportedMediaType');
  if (req.headers['content-encoding'] !== undefined) throw new AppError(415, 'Compressed uploads are refused', 'unsupportedMediaType');
  const declared = req.headers['content-length'] !== undefined ? Number(req.headers['content-length']) : null;
  const result = await receiveInternalUpload(req, req.tenantId!, Number.isFinite(declared) ? declared : null);
  res.status(201).json({ data: result });
}));

// P0-7 T8: {legacyPackageId, appId?} makes a version of an APK of the bridge agent (a confirmed package of the tenant's
// APK store, POST /api/legacy-agent/packages), in an app of kind apk.
const InternalVersionBody = z.union([
  z.object({ sha256: z.string().regex(/^[0-9a-fA-F]{64}$/), appId: z.number().int().positive().optional() }).strict(),
  z.object({ legacyPackageId: z.string().uuid(), appId: z.number().int().positive().optional() }).strict(),
]);

router.post('/apps/internal', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const b = InternalVersionBody.safeParse(req.body ?? {});
  if (!b.success) {
    const i = b.error.issues[0];
    throw new AppError(400, `${i?.path.join('.') || 'request'}: ${i?.message ?? 'invalid'}`, 'invalidRequest');
  }
  const ctx = await audit.fromRequest(req, tenantId);
  const apk = 'legacyPackageId' in b.data;
  let out: Awaited<ReturnType<typeof createInternalVersion>>;
  if ('legacyPackageId' in b.data) {
    // The package read (its file, when present) before the transaction.
    const pkg = await readCatalogPackage(db, tenantId, b.data.legacyPackageId);
    const appId = b.data.appId;
    out = await db.transaction((trx) => createApkVersion(trx, tenantId, req.session.userId ?? null, pkg, appId));
  } else {
    // The stored file read and checked again before the transaction (never what the client says of it).
    const stored = await readStoredIpa(tenantId, b.data.sha256);
    const appId = b.data.appId;
    out = await db.transaction((trx) => createInternalVersion(trx, tenantId, req.session.userId ?? null, stored, appId));
  }
  if (out.appCreated) {
    await audit.append({
      tenantId, action: 'app.created', target: { type: 'app', id: String(out.appId) },
      details: apk ? { kind: 'apk', storeId: null, source: 'legacy_package' } : { kind: 'enterprise', storeId: null, source: 'internal_upload' },
    }, ctx);
  }
  await audit.append({
    tenantId, action: 'app.version_uploaded', target: { type: 'app', id: String(out.appId) },
    details: { versionId: out.version.id, versionUuid: out.version.uuid, sha256: out.version.sha256, sizeBytes: out.version.sizeBytes,
      bundleVersion: out.version.bundleVersion, profileKind: 'profileKind' in out.version.signing ? out.version.signing.profileKind : null,
      ...(apk ? { fileKind: 'apk', legacyPackageId: (b.data as { legacyPackageId: string }).legacyPackageId.toLowerCase() } : {}) },
  }, ctx);
  res.status(201).json({ data: { app: await entryOf(tenantId, out.appId), version: out.version, appCreated: out.appCreated } });
}));

router.get('/apps/:id/versions', h(async (req, res) => {
  res.json({ data: await listVersions(db, req.tenantId!, parseAppId(req.params.id)) });
}));

router.post('/apps/:id/versions/:vid/publish', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const appId = parseAppId(req.params.id);
  const versionId = parseVersionId(req.params.vid);
  // What would refuse it anyway is said before the second factor is asked.
  const v = await checkPublishable(db, tenantId, appId, versionId);
  // What the approver reads (ApprovalsPage): the app, the version, its file and, for an IPA, its profile's expiry.
  const appRow = await db('apps').where({ tenant_id: tenantId, id: appId }).first('name', 'identifier') as { name: string | null; identifier: string } | undefined;
  const profileExpiresAt = typeof v.signing?.profileExpiresAt === 'string' ? v.signing.profileExpiresAt : null;
  const { applyRestriction } = await import('../../services/restriction.service');
  const approved = await applyRestriction(res, {
    req, actionKey: PUBLISH_ACTION, approvalRequestType: PUBLISH_APPROVAL as ApprovalRequestType,
    approvalDescription: `Publish the version ${v.bundle_version}${v.short_version ? ` (${v.short_version})` : ''} of the internal app #${appId}`,
    approvalPayload: {
      action: 'app.version_publish', appId, versionId, sha256: v.sha256,
      appName: appRow?.name ?? null, identifier: appRow?.identifier ?? null, fileKind: v.file_kind,
      bundleVersion: v.bundle_version, shortVersion: v.short_version, profileExpiresAt,
    },
  });
  if (!approved) return;
  const ctx = await audit.fromRequest(req, tenantId);
  const version = await db.transaction((trx) => publishVersion(trx, tenantId, appId, versionId, { ctx, expectedSha: v.sha256 }));
  emitPolicyChanged(tenantId, []);
  res.json({ data: version });
}));

router.post('/apps/:id/versions/:vid/withdraw', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const appId = parseAppId(req.params.id);
  const versionId = parseVersionId(req.params.vid);
  const ctx = await audit.fromRequest(req, tenantId);
  const out = await db.transaction((trx) => withdrawVersion(trx, tenantId, appId, versionId));
  await audit.append({
    tenantId, action: 'app.version_withdrawn', target: { type: 'app', id: String(appId) },
    details: { versionId: out.version.id, versionUuid: out.version.uuid, sha256: out.version.sha256, wasPublished: out.wasPublished },
  }, ctx);
  emitPolicyChanged(tenantId, []);
  res.json({ data: out.version });
}));

// ── AppConfig (P0-7 §4.5, T7), mdm.apps.manage ──────────────────────────────────────────────────────────────────────
//   POST /app-config/plist-import   a property list (text/plain, application/xml, text/xml: XML; application/octet-stream:
//                                   binary), 256 KiB at most: { config (typed JSON), suspectSecrets (key paths) }; nothing
//                                   stored, no audit entry, never a value in a log
//   GET    /apps/:id/config-spec    the specification of the app ({spec, source, rawSha256, updatedAt}, or null)
//   PUT    /apps/:id/config-spec    an AppConfig XML file (text/xml, application/xml), 256 KiB at most, read by the strict
//                                   reader (no DTD, predefined entities only, 24 levels): 422 appConfigSpecInvalid,
//                                   422 appConfigBundleMismatch (its bundleId is another app's); app.config_spec_imported
//   DELETE /apps/:id/config-spec    404 appConfigSpecNotFound; app.config_spec_removed
//   POST   /apps/:id/config/validate {config}: {issues, hasSpec} (the check of the publication, without publishing)
// Apple apps only (422 appConfigSpecAppleOnly). The raw bodies reach these handlers unread (the JSON parser of the API
// reads application/json only).
const PLIST_TEXT_TYPES = new Set(['text/plain', 'application/xml', 'text/xml', 'application/x-plist', 'application/x-apple-plist']);
const XML_TYPES = new Set(['application/xml', 'text/xml']);

const mediaType = (req: Request): string => String(req.headers['content-type'] ?? '').toLowerCase().split(';')[0].trim();

/** The raw body of a request, `limit` bytes at most (413 payloadTooLarge, up front on Content-Length or while reading). */
async function boundedBody(req: Request, limit: number): Promise<Buffer> {
  if (req.headers['content-encoding'] !== undefined && req.headers['content-encoding'] !== 'identity') {
    throw new AppError(415, 'Compressed bodies are refused', 'unsupportedMediaType');
  }
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) throw new AppError(413, 'The file is too large', 'payloadTooLarge', { limit });
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string);
    size += b.length;
    if (size > limit) {
      req.resume();
      throw new AppError(413, 'The file is too large', 'payloadTooLarge', { limit });
    }
    chunks.push(b);
  }
  return Buffer.concat(chunks, size);
}

router.post('/app-config/plist-import', manage, h(async (req, res) => {
  const type = mediaType(req);
  if (!PLIST_TEXT_TYPES.has(type) && type !== 'application/octet-stream') {
    throw new AppError(415, 'Send the property list as text/plain, application/xml or application/octet-stream', 'unsupportedMediaType');
  }
  const body = await boundedBody(req, APP_INTERNAL_LIMITS.plistImportBytes);
  try {
    res.json({ data: importConfigPlist(body) });
  } catch (err) {
    if (err instanceof PlistImportError) {
      if (err.code === 'too_large') throw new AppError(413, 'The property list is too large', 'payloadTooLarge', { limit: APP_INTERNAL_LIMITS.plistImportBytes });
      throw new AppError(422, `The property list cannot be imported: ${err.message}`, 'plistImportInvalid', { reason: err.code });
    }
    throw err;
  }
}));

router.get('/apps/:id/config-spec', manage, h(async (req, res) => {
  res.json({ data: await getAppConfigSpec(db, req.tenantId!, parseAppId(req.params.id)) });
}));

router.put('/apps/:id/config-spec', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const id = parseAppId(req.params.id);
  if (!XML_TYPES.has(mediaType(req))) throw new AppError(415, 'Send the AppConfig file as text/xml or application/xml', 'unsupportedMediaType');
  const raw = await boundedBody(req, APP_INTERNAL_LIMITS.configSpecBytes);
  const ctx = await audit.fromRequest(req, tenantId);
  const out = await db.transaction((trx) => importAppConfigSpec(trx, tenantId, id, req.session.userId ?? null, raw));
  await audit.append({
    tenantId, action: 'app.config_spec_imported', target: { type: 'app', id: String(id) },
    details: { source: out.source, rawSha256: out.rawSha256, keys: out.spec.fields.length, warnings: out.warnings.length, replaced: out.replaced },
  }, ctx);
  res.json({ data: out });
}));

router.delete('/apps/:id/config-spec', manage, h(async (req, res) => {
  const tenantId = req.tenantId!;
  const id = parseAppId(req.params.id);
  const ctx = await audit.fromRequest(req, tenantId);
  await db.transaction((trx) => removeAppConfigSpec(trx, tenantId, id));
  await audit.append({ tenantId, action: 'app.config_spec_removed', target: { type: 'app', id: String(id) }, details: {} }, ctx);
  res.json({ data: { removed: true } });
}));

const ValidateBody = z.object({ config: z.record(z.string(), z.unknown()).optional() }).strict();

router.post('/apps/:id/config/validate', manage, h(async (req, res) => {
  const id = parseAppId(req.params.id);
  const b = ValidateBody.safeParse(req.body ?? {});
  if (!b.success) throw new AppError(400, 'config: an object', 'invalidRequest', { field: 'config' });
  if (b.data.config !== undefined) {
    const problem = checkConfigValue(b.data.config, 0, 'config');
    if (problem) throw new AppError(400, problem, 'invalidRequest', { field: 'config' });
  }
  res.json({ data: await validateAgainstSpec(db, req.tenantId!, id, b.data.config as Record<string, JsonValue> | undefined) });
}));

export default router;
