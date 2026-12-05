import type { Knex } from 'knex';
import { readFileSync } from 'node:fs';
import { MASTER_TENANT_ID, type OsCatalogState, type OsFamily, type OsRelease, type OsReleaseSetKind } from '@obligarth/shared';
import { config, type OsCatalogMode } from '../../config';
import { db } from '../../db';
import { asNone, type DbActor } from '../../db/context';
import { raiseAlert, resolveAlert } from '../../apple/alerts/service';
import { logger } from '../../utils/logger';
import { fetchGdmf, gdmfErrorCode, GdmfError, groupForApply, parseGdmf, type GdmfParseResult } from './catalog.gdmf';

// =============================================================================
// The catalog of Apple OS releases (P0-8 §4, T2), common to the whole instance.
//   - syncOsCatalog(mode): in mode gdmf only, fetch the feed (catalog.gdmf.ts), parse it, then write every family and
//     set kind it has through obligarth.os_catalog_apply (T1 migration 20261206100000), in one transaction of the
//     synchronization task's context ('none', actor j:mdm.os-catalog.sync). A failure (network, TLS, format, an empty
//     feed, a refusal of the function) records its code by os_catalog_record_failure and keeps the previous catalog
//     untouched (the transaction rolled back). The platform alert os_catalog.stale is raised when no synchronization
//     succeeded for 48 hours, resolved by the next success.
//   - the optional platform alert os_catalog.new_release (§4): the public releases (version, build) a write adds to a
//     family that already had public releases (never on the first import of a family), raised after the commit.
//   - applyOsCatalogBody: the same parser and writes for the import of a file by a platform administrator (identity
//     context of that administrator; routes.ts).
//   - listOsReleases, getCatalogState: the reads (every context may read both tables).
//   - latestVersionProvider: the highest public, non withdrawn release of a family that supports a product type
//     (T3 eligibility, P0-12 later).
// =============================================================================

export const OS_CATALOG_SYNC_JOB = 'mdm.os-catalog.sync';
export const OS_CATALOG_SYNC_ACTOR: DbActor = { type: 'job', name: OS_CATALOG_SYNC_JOB };
/** Without a successful synchronization for this long, the platform alert os_catalog.stale is raised (mode gdmf). */
export const OS_CATALOG_STALE_HOURS = 48;

export interface OsCatalogApplyOutcome {
  /** Groups written (family:setKind). */
  groups: number;
  upserted: number;
  withdrawn: number;
  restored: number;
  rejected: number;
  counts: Record<string, number>;
  /** The public releases this write added ("iOS 18.2 (22C152)"), the families written before only; latest first. */
  newReleases: string[];
}

/** At most this many releases are named by os_catalog.new_release (the rest is counted). */
const NEW_RELEASE_NAMED = 8;

export type OsCatalogSyncOutcome =
  | ({ status: 'ok' } & OsCatalogApplyOutcome)
  | { status: 'skipped'; mode: OsCatalogMode | 'invalid' }
  | { status: 'failed'; code: string };

/** Write a parsed feed (one transaction, in the caller's database context). An empty feed is refused (gdmf.empty). */
async function applyParsed(parsed: GdmfParseResult, sha256: string | null): Promise<OsCatalogApplyOutcome> {
  const groups = groupForApply(parsed.releases);
  if (!groups.length) throw new GdmfError('gdmf.empty', 'no release of a known family in the feed');
  return db.transaction(async (trx: Knex.Transaction) => {
    const out: OsCatalogApplyOutcome = { groups: groups.length, upserted: 0, withdrawn: 0, restored: 0, rejected: parsed.rejected, counts: parsed.counts, newReleases: [] };
    for (const g of groups) {
      if (g.setKind === 'public') out.newReleases.push(...await newPublicReleases(trx, g.family, g.rows));
      const r = await trx.raw('SELECT obligarth.os_catalog_apply(?, ?, ?::jsonb, ?) AS r', [g.family, g.setKind, JSON.stringify(g.rows), sha256]);
      const v = (r.rows?.[0]?.r ?? {}) as { upserted?: number; withdrawn?: number; restored?: number };
      out.upserted += Number(v.upserted ?? 0);
      out.withdrawn += Number(v.withdrawn ?? 0);
      out.restored += Number(v.restored ?? 0);
    }
    return out;
  });
}

/** The (version, build) pairs of `rows` absent from the public releases of `family` (withdrawn ones included: a
 *  restored release is not new). Nothing when the family has no public release yet (a first import). */
async function newPublicReleases(trx: Knex.Transaction, family: OsFamily, rows: ReadonlyArray<Record<string, unknown>>): Promise<string[]> {
  const known = await trx('os_releases').select('product_version', 'build').where({ os_family: family, set_kind: 'public' }) as
    Array<{ product_version: string; build: string }>;
  if (!known.length) return [];
  const seen = new Set(known.map((k) => `${k.product_version}|${k.build}`));
  const fresh = rows.filter((r) => !seen.has(`${String(r.productVersion)}|${String(r.build)}`))
    .map((r) => ({ v: String(r.productVersion), b: String(r.build) }));
  const num = (v: string) => v.split('.').map((x) => Number(x) || 0).reduce((a, x, i) => a + x * [1e6, 1e3, 1][i] , 0);
  fresh.sort((a, b) => num(b.v) - num(a.v) || b.b.localeCompare(a.b));
  return fresh.map((r) => `${family} ${r.v} (${r.b})`);
}

/** Raise os_catalog.new_release for the releases a write added (one open alert, updated by the next additions until
 *  read and resolved). Never throws. */
export async function notifyNewReleases(actor: DbActor, releases: readonly string[]): Promise<void> {
  if (!releases.length) return;
  const named = releases.slice(0, NEW_RELEASE_NAMED).join(', ');
  const more = releases.length - Math.min(releases.length, NEW_RELEASE_NAMED);
  await raiseAlert(actor, MASTER_TENANT_ID, 'os_catalog.new_release', {
    params: { releases: more > 0 ? `${named} (+${more})` : named, count: releases.length },
    navigateTo: '/updates?tab=catalog',
  });
}

/** Parse and write a feed given as a body (the import of a file: identity context of the administrator). */
export async function applyOsCatalogBody(body: unknown, sha256: string | null): Promise<OsCatalogApplyOutcome> {
  return applyParsed(parseGdmf(body), sha256);
}

/** The laboratory origin and authority (the stage lab only; refused at start elsewhere, config.ts). */
function labTarget(): { baseUrl: string; ca: string } | null {
  const c = config.osCatalog;
  if (config.stage !== 'lab' || !c.labBaseUrl || !c.labCaFile) return null;
  return { baseUrl: c.labBaseUrl, ca: readFileSync(c.labCaFile, 'utf8') };
}

async function recordFailure(code: string): Promise<void> {
  const safe = /^[a-z0-9_.]{1,48}$/.test(code) ? code : 'gdmf.unexpected';
  try {
    await asNone(OS_CATALOG_SYNC_ACTOR, () => db.raw('SELECT obligarth.os_catalog_record_failure(?)', [safe]));
  } catch (err) {
    logger.error({ code: safe, err: (err as { code?: unknown })?.code }, 'os catalog: failure not recorded');
  }
}

/** Raise or resolve os_catalog.stale from the state row (mode gdmf). Never throws. */
async function checkStale(): Promise<void> {
  try {
    const state = await asNone(OS_CATALOG_SYNC_ACTOR, () => getCatalogState());
    const last = state.lastSuccessAt ? new Date(state.lastSuccessAt).getTime() : null;
    const stale = last === null || Date.now() - last > OS_CATALOG_STALE_HOURS * 3_600_000;
    if (stale) {
      await raiseAlert(OS_CATALOG_SYNC_ACTOR, MASTER_TENANT_ID, 'os_catalog.stale', {
        params: { hours: OS_CATALOG_STALE_HOURS, code: state.lastErrorCode ?? 'none' },
        navigateTo: '/updates?tab=catalog',
      });
    } else {
      await resolveAlert(OS_CATALOG_SYNC_ACTOR, MASTER_TENANT_ID, 'os_catalog.stale');
    }
  } catch (err) {
    logger.error({ err: (err as { code?: unknown })?.code }, 'os catalog: staleness not checked');
  }
}

/** One synchronization (the task mdm.os-catalog.sync). Mode off or file: nothing, no network. Never throws. */
export async function syncOsCatalog(mode: OsCatalogMode | 'invalid' = config.osCatalog.mode): Promise<OsCatalogSyncOutcome> {
  if (mode !== 'gdmf') return { status: 'skipped', mode };
  let outcome: OsCatalogSyncOutcome;
  try {
    const { json, sha256 } = await fetchGdmf({ lab: labTarget() });
    const parsed = parseGdmf(json);
    const applied = await asNone(OS_CATALOG_SYNC_ACTOR, () => applyParsed(parsed, sha256));
    outcome = { status: 'ok', ...applied };
    await notifyNewReleases(OS_CATALOG_SYNC_ACTOR, applied.newReleases);
  } catch (err) {
    // A refusal of os_catalog_apply (SQLSTATE 22023, a malformed row): a code of ours, never the database's text.
    const code = (err as { code?: unknown })?.code === '22023' ? 'gdmf.refused' : gdmfErrorCode(err);
    await recordFailure(code);
    logger.warn({ code }, 'os catalog: synchronization failed, previous catalog kept');
    outcome = { status: 'failed', code };
  }
  await checkStale();
  return outcome;
}

interface ReleaseRow {
  id: number; os_family: OsFamily; product_version: string; build: string; set_kind: OsReleaseSetKind;
  posting_date: Date | string; expiration_date: Date | string | null; supported_devices: string[] | null; withdrawn_at: Date | string | null;
}

const dateOnly = (v: Date | string | null): string | null => {
  if (v === null || v === undefined) return null;
  if (v instanceof Date) {
    // A PostgreSQL date read by node-postgres is a local midnight: its local parts are the date.
    const p = (n: number) => String(n).padStart(2, '0');
    return `${v.getFullYear()}-${p(v.getMonth() + 1)}-${p(v.getDate())}`;
  }
  return String(v).slice(0, 10);
};
const iso = (v: Date | string | null): string | null => (v === null || v === undefined ? null : new Date(v).toISOString());

function toRelease(r: ReleaseRow): OsRelease {
  return {
    id: Number(r.id), osFamily: r.os_family, productVersion: r.product_version, build: r.build, setKind: r.set_kind,
    postingDate: dateOnly(r.posting_date)!, expirationDate: dateOnly(r.expiration_date), supportedDevices: r.supported_devices ?? [],
    withdrawnAt: iso(r.withdrawn_at),
  };
}

/** The releases of a family, the latest first (withdrawn ones only on request). */
export async function listOsReleases(family: OsFamily, o: { includeWithdrawn?: boolean; conn?: Knex | Knex.Transaction } = {}): Promise<OsRelease[]> {
  const q = (o.conn ?? db)('os_releases')
    .select('id', 'os_family', 'product_version', 'build', 'set_kind', 'posting_date', 'expiration_date', 'supported_devices', 'withdrawn_at')
    .where({ os_family: family })
    .orderBy([{ column: 'version_num', order: 'desc' }, { column: 'build', order: 'desc' }, { column: 'set_kind', order: 'asc' }]);
  if (!o.includeWithdrawn) q.whereNull('withdrawn_at');
  return ((await q) as ReleaseRow[]).map(toRelease);
}

/** The state of the synchronization (never the body's fingerprint). */
export async function getCatalogState(conn: Knex | Knex.Transaction = db): Promise<OsCatalogState> {
  const r = await conn('os_catalog_state').select('last_attempt_at', 'last_success_at', 'last_error_code', 'counts').where({ id: 1 }).first() as
    { last_attempt_at: Date | null; last_success_at: Date | null; last_error_code: string | null; counts: Record<string, number> | null } | undefined;
  return {
    lastAttemptAt: iso(r?.last_attempt_at ?? null), lastSuccessAt: iso(r?.last_success_at ?? null),
    lastErrorCode: r?.last_error_code ?? null, counts: r?.counts ?? {},
  };
}

/** The latest supported version of a product type (T3 eligibility; P0-12). */
export interface LatestVersionProvider {
  /** The highest public, non withdrawn product version of `family` whose supported devices list `productName`; null otherwise. */
  latestSupportedVersion(family: OsFamily, productName: string, conn?: Knex | Knex.Transaction): Promise<string | null>;
}

export const latestVersionProvider: LatestVersionProvider = {
  async latestSupportedVersion(family, productName, conn = db) {
    if (!productName) return null;
    const r = await conn('os_releases').select('product_version')
      .where({ os_family: family, set_kind: 'public' }).whereNull('withdrawn_at')
      .whereRaw('? = ANY(supported_devices)', [productName])
      .orderBy([{ column: 'version_num', order: 'desc' }, { column: 'posting_date', order: 'desc' }])
      .first() as { product_version: string } | undefined;
    return r?.product_version ?? null;
  },
};
