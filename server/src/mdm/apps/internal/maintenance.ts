import type { Knex } from 'knex';
import { raiseInTx, resolveInTx } from '../../../apple/alerts/service';
import * as blobStore from '../../../storage/blobStore';

// =============================================================================
// The tasks of the internal apps (P0-7 §4.3, T6):
//   mdm.apps-internal-expiry (daily): the signature of the published version of each internal app of a tenant, the
//     earlier of the expiry of its provisioning profile and of its developer certificate: the alert
//     apps.internal_profile_expiring from 30 days before (critical from 7 days), then apps.internal_profile_expired;
//     both resolved once the version delivered is valid for more than 30 days again (a version signed again
//     published: versions.ts resolves them at once), or when nothing is published any more;
//   mdm.apps-files-gc (weekly): the files of the tenant's store (CUSTOM_DIR/app-files/<tenant>) that no version names
//     and that are older than 7 days: an upload never made a version, or the file of versions all deleted (an app
//     deleted); the temporary files of interrupted uploads. Never a file a version names.
// =============================================================================

/** The alert starts this many days before the end of the signature. */
export const EXPIRY_WARNING_DAYS = 30;
/** And becomes critical this many days before. */
export const EXPIRY_CRITICAL_DAYS = 7;
/** A file no version names is kept this long (an upload whose version is still to be made). */
export const FILES_GC_GRACE_DAYS = 7;
const DAY_MS = 86_400_000;

const EXPIRING = 'apps.internal_profile_expiring';
const EXPIRED = 'apps.internal_profile_expired';

/** The end of the signature of a version: the earlier of the profile's and the certificate's (null: neither readable). */
export function signatureEnd(signing: Record<string, unknown> | null | undefined): Date | null {
  const dates = [signing?.profileExpiresAt, signing?.certExpiresAt]
    .map((v) => (typeof v === 'string' ? new Date(v).getTime() : NaN)).filter((t) => Number.isFinite(t));
  return dates.length ? new Date(Math.min(...dates)) : null;
}

export type ExpiryState = { kind: 'valid' } | { kind: 'expiring'; daysLeft: number; critical: boolean } | { kind: 'expired' };

/** Where a signature ending at `end` stands at `now` (pure). No date: expired (nothing tells it is valid). */
export function expiryState(end: Date | null, now: Date = new Date()): ExpiryState {
  if (!end || end.getTime() <= now.getTime()) return { kind: 'expired' };
  const daysLeft = Math.ceil((end.getTime() - now.getTime()) / DAY_MS);
  if (daysLeft > EXPIRY_WARNING_DAYS) return { kind: 'valid' };
  return { kind: 'expiring', daysLeft, critical: daysLeft <= EXPIRY_CRITICAL_DAYS };
}

/** Resolves both alerts of an app (in the tenant's transaction). */
export async function resolveExpiryAlerts(trx: Knex.Transaction, tenantId: number, appId: number): Promise<void> {
  await resolveInTx(trx, tenantId, EXPIRING, appId);
  await resolveInTx(trx, tenantId, EXPIRED, appId);
}

/**
 * The alerts of the signatures of a tenant's internal apps (in its transaction, tenant context). Returns how many apps
 * are expiring and expired.
 */
export async function checkInternalExpiryInTx(trx: Knex.Transaction, tenantId: number, now: Date = new Date()): Promise<{ expiring: number; expired: number }> {
  const rows = await trx('apps as a')
    .leftJoin('app_versions as v', function j() {
      this.on('v.tenant_id', '=', 'a.tenant_id').andOn('v.app_id', '=', 'a.id').andOnVal('v.state', '=', 'published').andOnVal('v.file_kind', '=', 'ipa');
    })
    .where({ 'a.tenant_id': tenantId, 'a.kind': 'enterprise' })
    .orderBy('a.id')
    .select('a.id', 'a.name', 'a.archived_at', 'v.id as version_id', 'v.bundle_version', 'v.short_version', 'v.signing') as
    Array<{ id: number; name: string; archived_at: Date | null; version_id: number | null; bundle_version: string | null; short_version: string | null;
      signing: Record<string, unknown> | null }>;
  let expiring = 0;
  let expired = 0;
  for (const r of rows) {
    const appId = Number(r.id);
    if (r.archived_at || r.version_id === null) {
      await resolveExpiryAlerts(trx, tenantId, appId);
      continue;
    }
    const end = signatureEnd(r.signing);
    const state = expiryState(end, now);
    const params = {
      appName: r.name, version: r.short_version ?? r.bundle_version ?? '', notAfter: end ? end.toISOString().slice(0, 10) : '',
      ...(state.kind === 'expiring' ? { daysLeft: state.daysLeft } : {}),
    };
    if (state.kind === 'valid') {
      await resolveExpiryAlerts(trx, tenantId, appId);
    } else if (state.kind === 'expiring') {
      expiring++;
      await resolveInTx(trx, tenantId, EXPIRED, appId);
      await raiseInTx(trx, tenantId, EXPIRING, { discriminant: appId, params, navigateTo: '/apps', ...(state.critical ? { severity: 'critical' as const } : {}) });
    } else {
      expired++;
      await resolveInTx(trx, tenantId, EXPIRING, appId);
      await raiseInTx(trx, tenantId, EXPIRED, { discriminant: appId, params, navigateTo: '/apps' });
    }
  }
  return { expiring, expired };
}

/**
 * The collection of a tenant's store (in its context: `q` reads its versions): the files no version names, older
 * than FILES_GC_GRACE_DAYS, and the temporary files as old. Returns what was removed.
 */
export async function collectAppFiles(q: Knex | Knex.Transaction, tenantId: number, now: Date = new Date()): Promise<{ files: number; bytes: number }> {
  const referenced = new Set((await q('app_versions').where({ tenant_id: tenantId }).distinct('sha256') as Array<{ sha256: string }>)
    .map((r) => String(r.sha256).trim()));
  const orphans = await blobStore.listOrphans(tenantId, referenced, new Date(now.getTime() - FILES_GC_GRACE_DAYS * DAY_MS));
  let files = 0;
  let bytes = 0;
  for (const o of orphans) {
    // Read again just before the deletion: a version made meanwhile keeps its file.
    if (o.sha256 && await q('app_versions').where({ tenant_id: tenantId, sha256: o.sha256 }).first('id')) continue;
    await blobStore.removeOrphan(tenantId, o);
    files++;
    bytes += o.size;
  }
  return { files, bytes };
}
