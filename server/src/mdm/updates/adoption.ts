import type { Knex } from 'knex';
import {
  OS_PATCH_AGE_BUCKETS, OS_UPDATE_LIMITS,
  type OsAdoptionHistory, type OsAdoptionHistoryResult, type OsAdoptionLive, type OsAdoptionLiveRow, type OsAdoptionRow, type OsPatchAgeBucket,
} from '@obligarth/shared';

// =============================================================================
// Adoption of OS versions (P0-8 §1, §4, T3).
//   - liveAdoption: the enrolled devices of a tenant (those the caller sees), grouped by platform, major version and
//     os_version (index devices_tenant_platform_os: tenant_id, platform, os_version_num). Apple rows carry, against the
//     catalog of OS releases (the rule of latestVersionProvider, catalog.ts: the highest public, non withdrawn
//     release of the family whose SupportedDevices has the model's product_name), how many devices are on the latest
//     release their model supports, how many are behind, and the largest gap in releases. Android: per androidVersion,
//     per age of the security patch level (AMAPI security_patch_level, the bridge agent's security_patch) and per
//     systemUpdateInfo.updateStatus (software_info.systemUpdateStatus, AMAPI only).
//   - takeAdoptionSnapshot: the daily snapshot of a whole tenant (os_adoption_snapshots), idempotent: the day's rows
//     are replaced. Buckets: the version (sanitised, 'unknown' when absent) per platform, and for Android
//     patch:<age> (patch:unknown when the device reports no patch level).
//   - adoptionHistory: the snapshots of the last days for the trend. A snapshot is of the whole tenant: there is no
//     group filter on the history, and a caller who does not see every enrolled device of the tenant gets an empty
//     history with restricted: true (the counts would reveal devices outside the caller's perimeter).
// Every function runs in the caller's connection or transaction, in the tenant's context (RLS).
// =============================================================================

const APPLE_FAMILY_SQL = `CASE g.platform WHEN 'ios' THEN 'iOS' WHEN 'ipados' THEN 'iOS' WHEN 'macos' THEN 'macOS'
  WHEN 'tvos' THEN 'tvOS' WHEN 'visionos' THEN 'visionOS' END`;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const MAX_LATEST_VERSIONS = 5;

export interface LiveAdoptionOptions {
  platform?: string;
  /** The devices of this group and of its subgroups (device_group_closure). */
  groupId?: number;
  /** The devices the caller sees (permissionService.getVisibleDeviceIds), or 'all'. */
  visibleDeviceIds: number[] | 'all';
}

// ── Pure helpers (adoption.test.ts) ─────────────────────────────────────────────

/** The age bucket of a patch level `patch` (YYYY-MM-DD) on `day` (YYYY-MM-DD). A patch dated after the day is fresh. */
export function patchAgeBucket(patch: string | Date | null | undefined, day: string): OsPatchAgeBucket {
  const p = patch instanceof Date ? patch.toISOString().slice(0, 10) : patch;
  if (!p || !DAY.test(p) || !DAY.test(day)) return 'unknown';
  const age = Math.floor((Date.parse(`${day}T00:00:00Z`) - Date.parse(`${p}T00:00:00Z`)) / 86_400_000);
  if (!Number.isFinite(age)) return 'unknown';
  if (age <= 30) return OS_PATCH_AGE_BUCKETS[0];
  if (age <= 90) return OS_PATCH_AGE_BUCKETS[1];
  if (age <= 180) return OS_PATCH_AGE_BUCKETS[2];
  return OS_PATCH_AGE_BUCKETS[3];
}

/** The major version of an OS version ('17.5.1' → 17, '14' → 14); null when it does not start with a number. */
export function majorOf(version: string | null | undefined): number | null {
  const m = typeof version === 'string' ? /^\s*(\d{1,6})/.exec(version) : null;
  return m ? Number(m[1]) : null;
}

/** The bucket of a version in a snapshot (CHECK os_adoption_snapshots_bucket_check): the characters outside
 *  [0-9A-Za-z.+_-] become '_', 32 characters at most; 'unknown' when absent. */
export function versionBucket(version: string | null | undefined): string {
  const v = typeof version === 'string' ? version.trim().replace(/[^0-9A-Za-z.+_-]/g, '_').slice(0, 32) : '';
  return v || 'unknown';
}

/** The days of a history request, clamped to 1..OS_UPDATE_LIMITS.adoptionRetentionDays (90 by default). */
export function clampHistoryDays(days: unknown): number {
  const n = Number(days);
  if (!Number.isFinite(n)) return 90;
  return Math.min(OS_UPDATE_LIMITS.adoptionRetentionDays, Math.max(1, Math.trunc(n)));
}

/** The first day (YYYY-MM-DD, UTC) of a history of `days` days ending on `today`. */
export function historyStartDay(today: string, days: number): string {
  return new Date(Date.parse(`${today}T00:00:00Z`) - (days - 1) * 86_400_000).toISOString().slice(0, 10);
}

/** The first day kept by the purge of os_adoption_snapshots at `now` (YYYY-MM-DD, UTC): the snapshots of the last
 *  OS_UPDATE_LIMITS.adoptionRetentionDays days, today included (mdm/inventory/retention.ts). */
export function adoptionCutoffDay(now: Date): string {
  return historyStartDay(now.toISOString().slice(0, 10), OS_UPDATE_LIMITS.adoptionRetentionDays);
}

/** One group of devices of a platform, version and model, with its latest supported release (Apple). */
export interface AdoptionModelGroup {
  platform: string;
  osVersion: string | null;
  osVersionNum: number | null;
  devices: number;
  /** The latest public release supported by the model (null: unknown model, or not Apple). */
  latest: string | null;
  latestNum: number | null;
  /** Supported public releases newer than the version. */
  newer: number;
}

/** Folds the groups by model into the rows by platform and version (sorted by platform, then version descending). */
export function foldAdoptionRows(groups: readonly AdoptionModelGroup[]): OsAdoptionLiveRow[] {
  const rows = new Map<string, OsAdoptionLiveRow & { num: number | null; latestSet: Map<string, number> }>();
  for (const g of groups) {
    const key = `${g.platform}\u0000${g.osVersion ?? ''}`;
    let r = rows.get(key);
    if (!r) {
      r = { platform: g.platform, major: majorOf(g.osVersion), osVersion: g.osVersion, devices: 0, onLatest: 0, behind: 0, unknownModel: 0,
        maxGap: 0, latestVersions: [], num: g.osVersionNum, latestSet: new Map() };
      rows.set(key, r);
    }
    r.devices += g.devices;
    if (g.platform === 'android') continue;
    if (g.latest === null || g.latestNum === null) {
      r.unknownModel += g.devices;
      continue;
    }
    r.latestSet.set(g.latest, g.latestNum);
    if (g.osVersionNum !== null && g.osVersionNum >= g.latestNum) r.onLatest += g.devices;
    else r.behind += g.devices;
    r.maxGap = Math.max(r.maxGap, g.newer);
  }
  return [...rows.values()]
    .sort((a, b) => a.platform.localeCompare(b.platform) || (b.num ?? -1) - (a.num ?? -1) || String(a.osVersion).localeCompare(String(b.osVersion)))
    .map(({ num: _num, latestSet, ...r }) => ({
      ...r,
      latestVersions: [...latestSet.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_LATEST_VERSIONS).map(([v]) => v),
    }));
}

// ── Queries ───────────────────────────────────────────────────────────────────

type Conn = Knex | Knex.Transaction;

/** The enrolled devices of the tenant matching the options (a query builder on devices as d). */
function devicesOf(conn: Conn, tenantId: number, o: Omit<LiveAdoptionOptions, 'visibleDeviceIds'> & { visibleDeviceIds: number[] | 'all' }) {
  const q = conn('devices as d').where('d.tenant_id', tenantId).where('d.enrollment_state', 'enrolled');
  if (o.platform) q.where('d.platform', o.platform);
  if (o.visibleDeviceIds !== 'all') q.whereRaw('d.id = ANY(?::integer[])', [o.visibleDeviceIds.map(Number)]);
  if (o.groupId !== undefined) {
    q.whereExists(function inSubtree() {
      this.select(conn.raw('1')).from('device_group_closure as c')
        .whereRaw('c.descendant_id = d.group_id').where('c.ancestor_id', o.groupId as number);
    });
  }
  return q;
}

/** The groups by platform, version and model, with the latest release supported by the model (Apple). */
async function modelGroups(conn: Conn, tenantId: number, o: LiveAdoptionOptions): Promise<AdoptionModelGroup[]> {
  const base = devicesOf(conn, tenantId, o)
    .leftJoin('apple_devices as ad', function j() { this.on('ad.device_id', '=', 'd.id').andOn('ad.tenant_id', '=', 'd.tenant_id'); })
    .groupBy('d.platform', 'd.os_version', 'd.os_version_num', 'ad.product_name')
    .select('d.platform', 'd.os_version', 'd.os_version_num', 'ad.product_name', conn.raw('count(*)::integer AS n'));
  const res = await conn.raw(`
    WITH g AS (?)
    SELECT g.platform, g.os_version, g.os_version_num, g.n, lat.product_version AS latest, lat.version_num AS latest_num,
           COALESCE(gap.newer, 0)::integer AS newer
      FROM g
      LEFT JOIN LATERAL (
        SELECT r.product_version, r.version_num FROM os_releases r
         WHERE g.platform <> 'android' AND g.product_name IS NOT NULL AND r.os_family = ${APPLE_FAMILY_SQL}
           AND r.set_kind = 'public' AND r.withdrawn_at IS NULL AND g.product_name = ANY(r.supported_devices)
         ORDER BY r.version_num DESC, r.posting_date DESC LIMIT 1) lat ON true
      LEFT JOIN LATERAL (
        SELECT count(DISTINCT r.version_num) AS newer FROM os_releases r
         WHERE lat.version_num IS NOT NULL AND r.os_family = ${APPLE_FAMILY_SQL}
           AND r.set_kind = 'public' AND r.withdrawn_at IS NULL AND g.product_name = ANY(r.supported_devices)
           AND r.version_num > COALESCE(g.os_version_num, 0)) gap ON true`, [base]) as { rows: Array<Record<string, unknown>> };
  const num = (v: unknown): number | null => (v === null || v === undefined ? null : Number(v));
  return res.rows.map((r) => ({
    platform: String(r.platform), osVersion: (r.os_version as string | null) ?? null, osVersionNum: num(r.os_version_num), devices: Number(r.n),
    latest: (r.latest as string | null) ?? null, latestNum: num(r.latest_num), newer: Number(r.newer ?? 0),
  }));
}

interface AndroidGroup { osVersion: string | null; patch: OsPatchAgeBucket; status: string | null; devices: number }

/** The Android devices by version, patch age on `day` and update status. */
async function androidGroups(conn: Conn, tenantId: number, o: LiveAdoptionOptions, day: string): Promise<AndroidGroup[]> {
  if (o.platform && o.platform !== 'android') return [];
  const rows = await devicesOf(conn, tenantId, { ...o, platform: 'android' })
    .leftJoin('android_devices as am', function j() { this.on('am.device_id', '=', 'd.id').andOn('am.tenant_id', '=', 'd.tenant_id'); })
    .leftJoin('legacy_agent_devices as la', function j() { this.on('la.device_id', '=', 'd.id').andOn('la.tenant_id', '=', 'd.tenant_id'); })
    .groupByRaw('1, 2, 3')
    .select(
      'd.os_version',
      conn.raw(`CASE WHEN COALESCE(am.security_patch_level, la.security_patch) IS NULL THEN 'unknown'
        WHEN CAST(? AS date) - COALESCE(am.security_patch_level, la.security_patch) <= 30 THEN '0-30'
        WHEN CAST(? AS date) - COALESCE(am.security_patch_level, la.security_patch) <= 90 THEN '31-90'
        WHEN CAST(? AS date) - COALESCE(am.security_patch_level, la.security_patch) <= 180 THEN '91-180'
        ELSE '>180' END AS patch`, [day, day, day]),
      conn.raw(`am.software_info ->> 'systemUpdateStatus' AS status`),
      conn.raw('count(*)::integer AS n'),
    ) as Array<{ os_version: string | null; patch: OsPatchAgeBucket; status: string | null; n: number }>;
  return rows.map((r) => ({ osVersion: r.os_version ?? null, patch: r.patch, status: r.status ?? null, devices: Number(r.n) }));
}

const today = (now = new Date()): string => now.toISOString().slice(0, 10);

function sumBy<K>(items: Iterable<[K, number]>): Map<K, number> {
  const m = new Map<K, number>();
  for (const [k, n] of items) m.set(k, (m.get(k) ?? 0) + n);
  return m;
}

/** The live adoption of the tenant for the caller (GET /os-updates/adoption). */
export async function liveAdoption(conn: Conn, tenantId: number, o: LiveAdoptionOptions, now = new Date()): Promise<OsAdoptionLive> {
  const day = today(now);
  const [groups, android] = await Promise.all([modelGroups(conn, tenantId, o), androidGroups(conn, tenantId, o, day)]);
  const rows = foldAdoptionRows(groups);
  const byVersion = sumBy(android.map((a) => [a.osVersion, a.devices] as [string | null, number]));
  const byPatch = sumBy(android.map((a) => [a.patch, a.devices] as [OsPatchAgeBucket, number]));
  const byStatus = sumBy(android.map((a) => [a.status, a.devices] as [string | null, number]));
  const androidRows = rows.filter((r) => r.platform === 'android');
  return {
    generatedAt: now.toISOString(),
    total: rows.reduce((s, r) => s + r.devices, 0),
    rows,
    android: {
      // In the order of the rows (version descending).
      byVersion: androidRows.map((r) => ({ osVersion: r.osVersion, devices: byVersion.get(r.osVersion) ?? 0 })),
      byPatchAge: ([...OS_PATCH_AGE_BUCKETS, 'unknown'] as OsPatchAgeBucket[])
        .filter((b) => byPatch.has(b)).map((b) => ({ bucket: b, devices: byPatch.get(b) as number })),
      byUpdateStatus: [...byStatus.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
        .map(([status, devices]) => ({ status, devices })),
    },
  };
}

/** The buckets of the snapshot of the whole tenant on `day` (YYYY-MM-DD). */
export async function adoptionBuckets(conn: Conn, tenantId: number, day: string): Promise<OsAdoptionRow[]> {
  const all: LiveAdoptionOptions = { visibleDeviceIds: 'all' };
  const versions = await devicesOf(conn, tenantId, all).groupBy('d.platform', 'd.os_version')
    .select('d.platform', 'd.os_version', conn.raw('count(*)::integer AS n')) as Array<{ platform: string; os_version: string | null; n: number }>;
  const android = await androidGroups(conn, tenantId, all, day);
  const m = sumBy<string>([
    ...versions.map((v) => [`${v.platform}\u0000${versionBucket(v.os_version)}`, Number(v.n)] as [string, number]),
    ...android.map((a) => [`android\u0000patch:${a.patch}`, a.devices] as [string, number]),
  ]);
  return [...m.entries()].map(([k, devices]) => {
    const [platform, bucket] = k.split('\u0000');
    return { platform, bucket, devices };
  }).sort((a, b) => a.platform.localeCompare(b.platform) || a.bucket.localeCompare(b.bucket));
}

/** Writes the snapshot of the tenant for `day` (idempotent: the day's rows are replaced). Returns the rows written. */
export async function takeAdoptionSnapshot(trx: Knex.Transaction, tenantId: number, day: string): Promise<OsAdoptionRow[]> {
  if (!DAY.test(day)) throw new Error('takeAdoptionSnapshot: day must be YYYY-MM-DD');
  const rows = await adoptionBuckets(trx, tenantId, day);
  const keep = rows.map((r) => `${r.platform}|${r.bucket}`);   // '|' is allowed by neither CHECK
  // A bucket of an earlier run of the same day that no device has any more is removed.
  await trx('os_adoption_snapshots').where({ tenant_id: tenantId, day })
    .whereRaw("NOT (platform || '|' || bucket = ANY(?::text[]))", [keep]).del();
  if (rows.length) {
    await trx('os_adoption_snapshots')
      .insert(rows.map((r) => ({ tenant_id: tenantId, day, platform: r.platform, bucket: r.bucket, devices: r.devices })))
      .onConflict(['tenant_id', 'day', 'platform', 'bucket']).merge(['devices']);
  }
  return rows;
}

/** True when the caller sees every enrolled device of the tenant (the history is then given). */
export async function seesWholeTenant(conn: Conn, tenantId: number, visibleDeviceIds: number[] | 'all'): Promise<boolean> {
  if (visibleDeviceIds === 'all') return true;
  const hidden = await conn('devices').where({ tenant_id: tenantId, enrollment_state: 'enrolled' })
    .whereRaw('NOT (id = ANY(?::integer[]))', [visibleDeviceIds.map(Number)]).first('id');
  return !hidden;
}

/** The snapshots of the last `days` days (today included), per platform and day. */
export async function adoptionHistory(conn: Conn, tenantId: number, days: unknown, visibleDeviceIds: number[] | 'all',
  now = new Date()): Promise<OsAdoptionHistoryResult> {
  const n = clampHistoryDays(days);
  if (!(await seesWholeTenant(conn, tenantId, visibleDeviceIds))) return { days: n, restricted: true, history: [] };
  const rows = await conn('os_adoption_snapshots').where({ tenant_id: tenantId })
    .where('day', '>=', historyStartDay(today(now), n))
    .orderBy([{ column: 'platform' }, { column: 'day' }, { column: 'bucket' }])
    .select('platform', conn.raw(`to_char(day, 'YYYY-MM-DD') AS day`), 'bucket', 'devices') as Array<{ platform: string; day: string; bucket: string; devices: number }>;
  const byPlatform = new Map<string, Map<string, OsAdoptionRow[]>>();
  for (const r of rows) {
    const p = byPlatform.get(r.platform) ?? new Map<string, OsAdoptionRow[]>();
    byPlatform.set(r.platform, p);
    const d = p.get(r.day) ?? [];
    p.set(r.day, d);
    d.push({ platform: r.platform, bucket: r.bucket, devices: Number(r.devices) });
  }
  const history: OsAdoptionHistory[] = [...byPlatform.entries()].map(([platform, d]) => ({
    platform, days: [...d.entries()].map(([day, list]) => ({ day, rows: list })),
  }));
  return { days: n, restricted: false, history };
}
