import type { Knex } from 'knex';
import type { Readable } from 'node:stream';
import type { AppCatalogEntry, AppVersionView, InternalAppUploadResult } from '@obligarth/shared';
import { audit, type AuditWriteContext } from '../../../audit';
import { db } from '../../../db';
import { userActor } from '../../../db/context';
import { refuse, requireTenantCapability, type ApprovalExecution } from '../../../services/approval.service';
import { AppError } from '../../../middleware/errorHandler';
import * as blobStore from '../../../storage/blobStore';
import { appVersionView, getApp, parseAppId } from '../appCatalogService';
import { requestTenantResolution } from '../../policies/triggers';
import { IpaError, parseIpa, type ParsedIpa } from './ipa';
import { expiryState, resolveExpiryAlerts, signatureEnd } from './maintenance';
import { requestArtifactReconcile } from '../../apple/requests';
import { requestRequiredAppsTenant } from '../../../legacyAgent/requiredApps';
import { apkVersionNewer } from './apk';

// =============================================================================
// The versions of an internal app (IPA, P0-7 §4.3, T5; D6, D7, D8): the two-step upload (the file received by
// content into the tenant's store, read and checked; then the version, with the app 'enterprise' it belongs to),
// their list, their publication (restriction mdm.app_internal_publish: a second factor at least, a second approver
// when the matrix says 'restricted', the entry app.version_published critical in the transaction of the effect) and
// their withdrawal (no new delivery, nothing uninstalled). An app 'enterprise' is created only here (never by
// POST /apps): platform_family apple, no store id, licence 'none', its name from the IPA, no icon.
// Limits (app_config, modifiable by the platform administrator, D6): apps.internal_max_file_bytes (2 GiB) per file,
// apps.internal_quota_bytes (20 GiB) per tenant. A file uploaded and never made a version is removed by the
// collection of the files (files-gc) after 7 days.
// =============================================================================

export const IPA_EXT = 'ipa';
export const MAX_FILE_KEY = 'apps.internal_max_file_bytes';
export const QUOTA_KEY = 'apps.internal_quota_bytes';
export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024 * 1024;
export const DEFAULT_QUOTA_BYTES = 20 * 1024 * 1024 * 1024;
/** app_versions_size_check: the largest file a version may name. */
const HARD_MAX_FILE_BYTES = 4 * 1024 * 1024 * 1024;
/** The restriction of the publication (D7). */
export const PUBLISH_ACTION = 'mdm.app_internal_publish';
/** The approval type of a publication the matrix holds at 'restricted'. */
export const PUBLISH_APPROVAL = 'mdm_app_version_publish';

const SHA_RE = /^[0-9a-f]{64}$/;

/** A positive byte count of app_config, its default otherwise (bounded). */
export function bytesSetting(raw: unknown, fallback: number, max: number): number {
  const s = typeof raw === 'string' ? raw.trim() : typeof raw === 'number' ? String(raw) : '';
  if (!/^[0-9]{1,15}$/.test(s)) return fallback;
  const n = Number(s);
  return n > 0 && n <= max ? n : fallback;
}

/** The limits in force (read at each upload: a change of app_config applies at once). */
export async function internalLimits(q: Knex | Knex.Transaction = db): Promise<{ maxFileBytes: number; quotaBytes: number }> {
  const rows = await q('app_config').whereIn('key', [MAX_FILE_KEY, QUOTA_KEY]).select('key', 'value') as Array<{ key: string; value: unknown }>;
  const of = (k: string): unknown => rows.find((r) => r.key === k)?.value;
  return {
    maxFileBytes: bytesSetting(of(MAX_FILE_KEY), DEFAULT_MAX_FILE_BYTES, HARD_MAX_FILE_BYTES),
    quotaBytes: bytesSetting(of(QUOTA_KEY), DEFAULT_QUOTA_BYTES, Number.MAX_SAFE_INTEGER),
  };
}

/** An IpaError as the API answers it (422 with its code). */
export function ipaRefusal(err: unknown): never {
  if (err instanceof IpaError) throw new AppError(422, err.message, err.code);
  throw err;
}

/** The enterprise app of the tenant with this bundle id (not archived), if any. */
async function enterpriseAppOf(q: Knex | Knex.Transaction, tenantId: number, identifier: string): Promise<{ id: number; kind: string } | null> {
  const r = await q('apps').where({ tenant_id: tenantId, platform_family: 'apple', identifier }).whereNull('archived_at').first('id', 'kind') as
    { id: number; kind: string } | undefined;
  return r ? { id: Number(r.id), kind: r.kind } : null;
}

/** Is a file of the store named by a version of the tenant? */
async function fileReferenced(q: Knex | Knex.Transaction, tenantId: number, sha256: string): Promise<boolean> {
  return !!(await q('app_versions').where({ tenant_id: tenantId, sha256, file_kind: IPA_EXT }).first('id'));
}

/**
 * Step 1: the upload is read as a stream into the tenant's store (the bound of a file and what the quota leaves), then
 * read and checked. A file refused by the checks is removed at once unless a version names it.
 */
export async function receiveInternalUpload(src: Readable, tenantId: number,
  declaredBytes: number | null): Promise<InternalAppUploadResult> {
  const limits = await internalLimits();
  const usedBytes = await blobStore.usage(tenantId);
  const file = await blobStore.receiveStream(src, {
    tenantId, ext: IPA_EXT, maxBytes: limits.maxFileBytes, quotaBytes: limits.quotaBytes, usedBytes, declaredBytes,
  });
  let parsed: ParsedIpa;
  try {
    parsed = await parseIpa(blobStore.blobPath(tenantId, file.sha256, IPA_EXT));
  } catch (err) {
    if (!file.reused && !(await fileReferenced(db, tenantId, file.sha256))) await blobStore.remove(tenantId, file.sha256, IPA_EXT).catch(() => undefined);
    return ipaRefusal(err);
  }
  const existing = await enterpriseAppOf(db, tenantId, parsed.identifier);
  return {
    sha256: file.sha256, size: file.size, fileKind: 'ipa',
    parsed: {
      identifier: parsed.identifier, name: parsed.name, bundleVersion: parsed.bundleVersion, shortVersion: parsed.shortVersion,
      minimumOsVersion: parsed.minimumOsVersion, supportedPlatforms: parsed.supportedPlatforms, signing: parsed.signing,
      provisionedDevices: parsed.provisionedUdids ? parsed.provisionedUdids.length : null,
      existingAppId: existing && existing.kind === 'enterprise' ? existing.id : null,
    },
  };
}

export interface StoredIpa { sha256: string; size: number; parsed: ParsedIpa }

/** Step 2, outside a transaction: the stored file read and checked again (never what the client says of it). */
export async function readStoredIpa(tenantId: number, rawSha: unknown): Promise<StoredIpa> {
  const sha256 = typeof rawSha === 'string' ? rawSha.trim().toLowerCase() : '';
  if (!SHA_RE.test(sha256)) throw new AppError(400, 'sha256: 64 hexadecimal characters', 'invalidRequest', { field: 'sha256' });
  const size = await blobStore.blobSize(tenantId, sha256, IPA_EXT);
  if (!size) throw new AppError(404, 'Upload the IPA first (POST /api/mdm/apps/internal/upload)', 'ipaNotUploaded');
  try {
    return { sha256, size, parsed: await parseIpa(blobStore.blobPath(tenantId, sha256, IPA_EXT)) };
  } catch (err) {
    return ipaRefusal(err);
  }
}

export interface CreatedVersion {
  appId: number;
  appCreated: boolean;
  version: AppVersionView;
}

interface VersionRow {
  id: number; uuid: string; app_id: number; file_kind: 'ipa' | 'apk'; sha256: string; size_bytes: string | number; bundle_version: string;
  short_version: string | null; minimum_os_version: string | null; supported_platforms: string[] | null; signing: Record<string, unknown> | null;
  provisioned_udids: string[] | null; state: AppVersionView['state']; created_at: Date; published_at: Date | null; withdrawn_at: Date | null;
  legacy_package_id?: string | null;
}

/**
 * Step 2, in a transaction: the version of the stored IPA, in the app `appId` (same bundle id required) or in the
 * tenant's enterprise app of that bundle id, created when there is none. 409 appIdentifierExists when the bundle id is
 * an app of another kind; 409 versionExists when the app has this file already.
 */
export async function createInternalVersion(trx: Knex.Transaction, tenantId: number, userId: number | null, stored: StoredIpa,
  rawAppId: unknown): Promise<CreatedVersion> {
  const p = stored.parsed;
  let appId: number;
  let appCreated = false;
  if (rawAppId !== undefined && rawAppId !== null) {
    appId = parseAppId(rawAppId);
    const app = await trx('apps').where({ tenant_id: tenantId, id: appId }).forUpdate().first('kind', 'identifier', 'archived_at') as
      { kind: string; identifier: string; archived_at: Date | null } | undefined;
    if (!app) throw new AppError(404, 'App not found', 'appNotFound');
    if (app.kind !== 'enterprise') throw new AppError(409, 'This app is not an internal app', 'appKindMismatch');
    if (app.archived_at) throw new AppError(409, 'An archived app does not change', 'appArchived');
    if (app.identifier !== p.identifier) {
      throw new AppError(409, 'The bundle identifier of the IPA is not the one of this app', 'bundleIdMismatch', { identifier: p.identifier });
    }
  } else {
    const existing = await enterpriseAppOf(trx, tenantId, p.identifier);
    if (existing && existing.kind !== 'enterprise') {
      throw new AppError(409, 'An app of the catalog of another kind already has this identifier', 'appIdentifierExists');
    }
    if (existing) appId = existing.id;
    else {
      try {
        const [row] = await trx('apps').insert({
          tenant_id: tenantId, platform_family: 'apple', kind: 'enterprise', identifier: p.identifier, store_id: null, name: p.name,
          publisher: p.signing.teamName, icon_url: null, supported_platforms: trx.raw('?::varchar[]', [p.supportedPlatforms]),
          minimum_os_version: p.minimumOsVersion, license_mode: 'none', created_by: userId, metadata: JSON.stringify({ source: 'internal_upload' }),
        }).returning('id') as Array<{ id: number }>;
        appId = Number(row.id);
        appCreated = true;
      } catch (err) {
        if ((err as { code?: string }).code === '23505') throw new AppError(409, 'An app of the catalog already has this identifier', 'appIdentifierExists');
        throw err;
      }
    }
  }
  try {
    const [row] = await trx('app_versions').insert({
      tenant_id: tenantId, app_id: appId, file_kind: IPA_EXT, sha256: stored.sha256, size_bytes: stored.size,
      bundle_version: p.bundleVersion, short_version: p.shortVersion, minimum_os_version: p.minimumOsVersion,
      supported_platforms: trx.raw('?::varchar[]', [p.supportedPlatforms]), signing: JSON.stringify(p.signing),
      provisioned_udids: p.provisionedUdids ? trx.raw('?::varchar[]', [p.provisionedUdids]) : null, state: 'uploaded', created_by: userId,
    }).returning('*') as VersionRow[];
    return { appId, appCreated, version: appVersionView(row) };
  } catch (err) {
    const e = err as { code?: string; constraint?: string };
    if (e.code === '23505' && e.constraint === 'app_versions_sha_uq') throw new AppError(409, 'This IPA is a version of this app already', 'versionExists');
    throw err;
  }
}

/** The versions of an app of the tenant, newest first (404 when the app is not the tenant's). */
export async function listVersions(q: Knex | Knex.Transaction, tenantId: number, appId: number): Promise<AppVersionView[]> {
  if (!(await q('apps').where({ tenant_id: tenantId, id: appId }).first('id'))) throw new AppError(404, 'App not found', 'appNotFound');
  const rows = await q('app_versions').where({ tenant_id: tenantId, app_id: appId }).orderBy([{ column: 'created_at', order: 'desc' }, { column: 'id', order: 'desc' }])
    .limit(500).select() as VersionRow[];
  return rows.map(appVersionView);
}

export function parseVersionId(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) throw new AppError(404, 'Version not found', 'appVersionNotFound');
  return n;
}

async function versionRow(q: Knex | Knex.Transaction, tenantId: number, appId: number, versionId: number, lock = false): Promise<VersionRow> {
  let qb = q('app_versions').where({ tenant_id: tenantId, app_id: appId, id: versionId });
  if (lock) qb = qb.forUpdate();
  const r = await qb.first() as VersionRow | undefined;
  if (!r) throw new AppError(404, 'Version not found', 'appVersionNotFound');
  return r;
}

/** Is the profile of a version expired (or without a date)? An APK has no profile. */
export function profileExpired(signing: Record<string, unknown> | null, fileKind: string, now: Date = new Date()): boolean {
  if (fileKind !== IPA_EXT) return false;
  const at = typeof signing?.profileExpiresAt === 'string' ? new Date(signing.profileExpiresAt).getTime() : NaN;
  return !Number.isFinite(at) || at <= now.getTime();
}

/** What may be published: 404, 409 appVersionAlreadyPublished, 409 profileExpired, 409 versionNotNewer (an APK of the
 *  bridge agent, P0-7 T8: its versionCode strictly above the published one's, never a downgrade the devices refuse);
 *  the version's row otherwise. */
export async function checkPublishable(q: Knex | Knex.Transaction, tenantId: number, appId: number, versionId: number, lock = false): Promise<VersionRow> {
  const app = await q('apps').where({ tenant_id: tenantId, id: appId }).first('kind', 'archived_at') as { kind: string; archived_at: Date | null } | undefined;
  if (!app) throw new AppError(404, 'App not found', 'appNotFound');
  if (app.kind !== 'enterprise' && app.kind !== 'apk') throw new AppError(409, 'This app is not an internal app', 'appKindMismatch');
  if (app.archived_at) throw new AppError(409, 'An archived app does not change', 'appArchived');
  const v = await versionRow(q, tenantId, appId, versionId, lock);
  if (v.state === 'published') throw new AppError(409, 'This version is published already', 'appVersionAlreadyPublished');
  if (profileExpired(v.signing, v.file_kind)) throw new AppError(409, 'The provisioning profile of this version is expired', 'profileExpired');
  if (app.kind === 'apk') {
    const published = await q('app_versions').where({ tenant_id: tenantId, app_id: appId, state: 'published' }).first('bundle_version') as
      { bundle_version: string } | undefined;
    if (!apkVersionNewer(v.bundle_version, published?.bundle_version ?? null)) {
      throw new AppError(409, 'The versionCode of this APK is not above the published one', 'versionNotNewer',
        { versionCode: v.bundle_version, publishedVersionCode: published?.bundle_version ?? null });
    }
  }
  return v;
}

export interface PublishOptions {
  ctx: AuditWriteContext;
  approvalId?: number;
  /** The file the request was made for (an approval executed later): another file refuses. */
  expectedSha?: string;
}

/**
 * What a publication changes for the delivery (P0-7 T6): the artifacts of the app left waiting by a withdrawal
 * (version_withdrawn) are taken up again (the version published again may be the same file, the same artifact: the
 * resolution changes nothing for them); the alerts of the app's signature are resolved when the version is valid for
 * more than 30 days (EXPIRY_WARNING_DAYS).
 */
async function afterPublication(trx: Knex.Transaction, tenantId: number, appId: number, row: VersionRow): Promise<void> {
  const app = await trx('apps').where({ tenant_id: tenantId, id: appId }).first('identifier') as { identifier: string } | undefined;
  if (app) {
    const waiting = await trx('device_artifacts').where({ tenant_id: tenantId, artifact_key: `app:${app.identifier}`, state: 'pending' })
      .whereRaw("jsonb_exists(state_reasons, 'version_withdrawn')")
      .update({ state_reasons: '[]', state_at: new Date() }).returning('device_id') as Array<{ device_id: number }>;
    if (waiting.length) await requestArtifactReconcile(trx, tenantId, waiting.map((w) => Number(w.device_id)));
  }
  if (expiryState(signatureEnd(row.signing)).kind === 'valid') await resolveExpiryAlerts(trx, tenantId, appId);
}

/**
 * Publishes a version (in `trx`, after the restriction): the published one of the app goes back to 'uploaded', this
 * one becomes 'published', the tenant is resolved again; app.version_published (critical) in the transaction.
 */
export async function publishVersion(trx: Knex.Transaction, tenantId: number, appId: number, versionId: number, o: PublishOptions): Promise<AppVersionView> {
  // The app row first (the order of every writer of the app's versions: no deadlock between two publications).
  await trx('apps').where({ tenant_id: tenantId, id: appId }).forUpdate().first('id');
  const v = await checkPublishable(trx, tenantId, appId, versionId, true);
  if (o.expectedSha && v.sha256 !== o.expectedSha) throw new AppError(409, 'The version changed since the request', 'appVersionChanged');
  const previous = await trx('app_versions').where({ tenant_id: tenantId, app_id: appId, state: 'published' }).first('id') as { id: number } | undefined;
  if (previous) await trx('app_versions').where({ tenant_id: tenantId, id: previous.id }).update({ state: 'uploaded' });
  const [row] = await trx('app_versions').where({ tenant_id: tenantId, id: versionId })
    .update({ state: 'published', published_at: trx.fn.now() }).returning('*') as VersionRow[];
  await requestTenantResolution(trx, tenantId);
  // An APK of the bridge agent (P0-7 T8): the required-apps job reads the published version at each pass (the effective
  // state does not change); a pass of the tenant now installs the new versionCode.
  if (row.file_kind === 'apk') await requestRequiredAppsTenant(trx, tenantId);
  else await afterPublication(trx, tenantId, appId, row);
  const s = row.signing ?? {};
  await audit.appendInTx(trx, {
    tenantId, action: 'app.version_published', target: { type: 'app', id: String(appId) },
    approvalIds: o.approvalId ? [o.approvalId] : undefined,
    details: {
      versionId: Number(row.id), versionUuid: row.uuid, sha256: row.sha256, bundleVersion: row.bundle_version, shortVersion: row.short_version,
      profileKind: typeof s.profileKind === 'string' ? s.profileKind : null, teamId: typeof s.teamId === 'string' ? s.teamId : null,
      previousVersionId: previous ? Number(previous.id) : null, approvalId: o.approvalId ?? null,
      ...(row.file_kind === 'apk' ? { fileKind: 'apk', legacyPackageId: row.legacy_package_id ?? null } : {}),
    },
  }, o.ctx);
  return appVersionView(row);
}

/** Withdraws a version: no new delivery, nothing uninstalled; the tenant is resolved again. */
export async function withdrawVersion(trx: Knex.Transaction, tenantId: number, appId: number, versionId: number):
  Promise<{ version: AppVersionView; wasPublished: boolean }> {
  await trx('apps').where({ tenant_id: tenantId, id: appId }).forUpdate().first('id');
  const v = await versionRow(trx, tenantId, appId, versionId, true);
  if (v.state === 'withdrawn') throw new AppError(409, 'This version is withdrawn already', 'appVersionWithdrawn');
  const [row] = await trx('app_versions').where({ tenant_id: tenantId, id: versionId })
    .update({ state: 'withdrawn', withdrawn_at: trx.fn.now() }).returning('*') as VersionRow[];
  await requestTenantResolution(trx, tenantId);
  if (row.file_kind === 'apk') await requestRequiredAppsTenant(trx, tenantId);
  return { version: appVersionView(row), wasPublished: v.state === 'published' };
}

/** The catalog entry of an app (after a creation). */
export async function entryOf(tenantId: number, appId: number): Promise<AppCatalogEntry> {
  const d = await getApp(db, tenantId, appId);
  const { installs: _i, delivery: _d, ...entry } = d;
  return entry;
}

/**
 * The executor of an approved publication (mdm_app_version_publish, the matrix at 'restricted'): as the requester,
 * whose activity and capability mdm.apps.manage are read again; the version must still be the file of the request,
 * publishable (not published, profile not expired), its app the tenant's enterprise app.
 */
export async function executeAppVersionPublish(x: ApprovalExecution): Promise<void> {
  const p = (x.payload ?? {}) as { action?: unknown; appId?: unknown; versionId?: unknown; sha256?: unknown };
  const appId = Number(p.appId);
  const versionId = Number(p.versionId);
  const sha256 = typeof p.sha256 === 'string' ? p.sha256 : '';
  if (p.action !== 'app.version_publish' || !Number.isSafeInteger(appId) || appId <= 0 || !Number.isSafeInteger(versionId) || versionId <= 0
    || !SHA_RE.test(sha256)) {
    refuse('Malformed publication request');
  }
  await requireTenantCapability(x.requesterId, x.tenantId, 'mdm.apps.manage');
  const ctx = await audit.fromDbActor(userActor(x.requesterId), x.tenantId);
  try {
    await db.transaction((trx) => publishVersion(trx, x.tenantId, appId, versionId, { ctx, approvalId: x.approvalId, expectedSha: sha256 }));
  } catch (err) {
    const e = err as { statusCode?: number; message?: string };
    if (err instanceof AppError && e.statusCode && e.statusCode < 500) refuse(e.message ?? 'Publication refused');
    throw err;
  }
}
