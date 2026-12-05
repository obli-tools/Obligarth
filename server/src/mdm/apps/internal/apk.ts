import type { Knex } from 'knex';
import { access } from 'node:fs/promises';
import path from 'node:path';
import type { AppVersionView } from '@obligarth/shared';
import { AppError } from '../../../middleware/errorHandler';
import { apkDir } from '../../../legacyAgent/config';
import { ApkManifestError, apkManifestOfFile, type ApkManifest } from '../../../legacyAgent/apkManifest';
import { ApkFormatError, apkSignersOfFile, type ApkSigners } from '../../../legacyAgent/apkSigner';
import { appVersionView, parseAppId } from '../appCatalogService';
import type { CreatedVersion } from './versions';

// =============================================================================
// An APK of the bridge agent in the catalog (P0-7 §4.4, T8; D9): an app of kind 'apk' (family android, licence 'none',
// platforms ['android']) whose versions name a package of the tenant's APK store (legacy_agent_packages, confirmed:
// review F028). The file is the store's (apkDir(), the bridge agent's mechanics unchanged): its identity (package name,
// versionCode, versionName) and its signer are read from the file when it is there and readable, the declared values
// of the package otherwise (D9 b: the agent checks them again at install). The installs are the required-apps job's
// (legacyAgent/requiredApps.ts), never a parallel reconciliation.
// =============================================================================

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface CatalogPackage {
  id: string;
  packageName: string;
  versionCode: number;
  versionName: string | null;
  label: string | null;
  sha256: string;
  sizeBytes: number;
  signerSha256: string | null;
  /** 'file': read from the APK; 'declared': the package's declared values (no file, or not readable). */
  identity: 'file' | 'declared';
}

/** The single signer of an APK (v3 block first, then v2), null when there is none or several (pure). */
export function singleSignerOf(s: ApkSigners): string | null {
  for (const b of [s.v3, s.v2]) if (b && b.length === 1) return b[0];
  return null;
}

/**
 * What the catalog keeps of a package (pure): the file's identity when it was read, the declared one otherwise. The
 * installs carry the package's declared values (installParamsOf): a file that says otherwise is refused (422
 * apkIdentityMismatch), never a version whose installs would fail on every device.
 */
export function catalogPackageOf(row: Record<string, any>, manifest: ApkManifest | null, signers: ApkSigners | null): CatalogPackage {
  const declared = { packageName: String(row.package_name), versionCode: Number(row.version_code) };
  if (manifest && (manifest.packageName !== declared.packageName || manifest.versionCode !== declared.versionCode)) {
    throw new AppError(422, 'The package name or versionCode read from the APK is not the one declared for this package', 'apkIdentityMismatch',
      { packageName: manifest.packageName, versionCode: String(manifest.versionCode) });
  }
  const fileSigner = signers ? singleSignerOf(signers) : null;
  const declaredSigner = row.signer_sha256 ? String(row.signer_sha256).trim() : null;
  if (fileSigner && declaredSigner && fileSigner !== declaredSigner) {
    throw new AppError(422, 'The signer declared is not the certificate that signs this APK', 'signerMismatch');
  }
  return {
    id: String(row.id).toLowerCase(), packageName: declared.packageName, versionCode: declared.versionCode,
    versionName: manifest ? manifest.versionName : (row.version_name ?? null), label: row.label ?? null, sha256: String(row.sha256).trim(),
    sizeBytes: Number(row.size_bytes), signerSha256: fileSigner ?? declaredSigner, identity: manifest ? 'file' : 'declared',
  };
}

/**
 * The package `rawId` of the tenant, outside a transaction (the file is read here, never in one): 404
 * packageNotFound, 409 packageNotConfirmed (a package sent back by a device and not vouched for, F028), 422 when the
 * file contradicts the declared identity.
 */
export async function readCatalogPackage(q: Knex | Knex.Transaction, tenantId: number, rawId: unknown): Promise<CatalogPackage> {
  const id = typeof rawId === 'string' ? rawId.trim().toLowerCase() : '';
  if (!UUID_RE.test(id)) throw new AppError(400, 'legacyPackageId: a uuid', 'invalidRequest', { field: 'legacyPackageId' });
  const row = await q('legacy_agent_packages').where({ tenant_id: tenantId, id }).first() as Record<string, any> | undefined;
  if (!row) throw new AppError(404, 'Package not found', 'packageNotFound');
  if (!row.confirmed_at) throw new AppError(409, 'Confirm this package before adding it to the catalog', 'packageNotConfirmed');
  const file = path.join(apkDir(), `${String(row.sha256).trim()}.apk`);
  let manifest: ApkManifest | null = null;
  let signers: ApkSigners | null = null;
  if (await access(file).then(() => true, () => false)) {
    try { manifest = await apkManifestOfFile(file); } catch (err) { if (!(err instanceof ApkManifestError)) throw err; }
    try { signers = await apkSignersOfFile(file); } catch (err) { if (!(err instanceof ApkFormatError)) throw err; }
  }
  return catalogPackageOf(row, manifest, signers);
}

/**
 * The version of a package, in the app `rawAppId` (kind apk, same package required) or in the tenant's apk app of that
 * package, created when there is none (in `trx`). 409 appIdentifierExists when the package is an app of another kind
 * (a Play app: apps_identifier_uq), 409 versionExists when the app has this file already.
 */
export async function createApkVersion(trx: Knex.Transaction, tenantId: number, userId: number | null, pkg: CatalogPackage,
  rawAppId: unknown): Promise<CreatedVersion> {
  let appId: number;
  let appCreated = false;
  if (rawAppId !== undefined && rawAppId !== null) {
    appId = parseAppId(rawAppId);
    const app = await trx('apps').where({ tenant_id: tenantId, id: appId }).forUpdate().first('kind', 'identifier', 'archived_at') as
      { kind: string; identifier: string; archived_at: Date | null } | undefined;
    if (!app) throw new AppError(404, 'App not found', 'appNotFound');
    if (app.kind !== 'apk') throw new AppError(409, 'This app is not an APK of the bridge agent', 'appKindMismatch');
    if (app.archived_at) throw new AppError(409, 'An archived app does not change', 'appArchived');
    if (app.identifier !== pkg.packageName) {
      throw new AppError(409, 'The package name of the APK is not the one of this app', 'bundleIdMismatch', { identifier: pkg.packageName });
    }
  } else {
    const existing = await trx('apps').where({ tenant_id: tenantId, platform_family: 'android', identifier: pkg.packageName }).whereNull('archived_at')
      .forUpdate().first('id', 'kind') as { id: number; kind: string } | undefined;
    if (existing && existing.kind !== 'apk') {
      throw new AppError(409, 'An app of the catalog of another kind already has this package name', 'appIdentifierExists');
    }
    if (existing) appId = Number(existing.id);
    else {
      try {
        const [row] = await trx('apps').insert({
          tenant_id: tenantId, platform_family: 'android', kind: 'apk', identifier: pkg.packageName, store_id: null,
          name: (pkg.label ?? pkg.packageName).slice(0, 200), publisher: null, icon_url: null,
          supported_platforms: trx.raw('?::varchar[]', [['android']]), minimum_os_version: null, license_mode: 'none', created_by: userId,
          metadata: JSON.stringify({ source: 'legacy_package' }),
        }).returning('id') as Array<{ id: number }>;
        appId = Number(row.id);
        appCreated = true;
      } catch (err) {
        if ((err as { code?: string }).code === '23505') throw new AppError(409, 'An app of the catalog already has this package name', 'appIdentifierExists');
        throw err;
      }
    }
  }
  try {
    const [row] = await trx('app_versions').insert({
      tenant_id: tenantId, app_id: appId, file_kind: 'apk', sha256: pkg.sha256, size_bytes: pkg.sizeBytes,
      bundle_version: String(pkg.versionCode), short_version: pkg.versionName, minimum_os_version: null,
      supported_platforms: trx.raw('?::varchar[]', [['android']]),
      signing: JSON.stringify(pkg.signerSha256 ? { signerSha256: pkg.signerSha256 } : {}),
      legacy_package_id: pkg.id, state: 'uploaded', created_by: userId,
    }).returning('*') as Array<Parameters<typeof appVersionView>[0]>;
    return { appId, appCreated, version: appVersionView(row) as AppVersionView };
  } catch (err) {
    const e = err as { code?: string; constraint?: string };
    if (e.code === '23505' && e.constraint === 'app_versions_sha_uq') throw new AppError(409, 'This APK is a version of this app already', 'versionExists');
    throw err;
  }
}

/** A versionCode (bundle_version of an apk version) as a number, null when it is not one. */
export function versionCodeOf(v: string | null | undefined): number | null {
  return typeof v === 'string' && /^[0-9]{1,15}$/.test(v) ? Number(v) : null;
}

/** Is `candidate` a version code strictly above the published one (pure; none published: any)? */
export function apkVersionNewer(candidate: string, published: string | null): boolean {
  const c = versionCodeOf(candidate);
  if (c === null) return false;
  if (published === null) return true;
  const p = versionCodeOf(published);
  return p === null || c > p;
}
