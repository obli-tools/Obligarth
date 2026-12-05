import type { Knex } from 'knex';
import { z } from 'zod';
import {
  APPLE_APP_KINDS_MVP, APPLE_APP_OPTION_DEFAULTS, APP_INSTALL_MODES, APPLE_APP_VPN_UUID_MAX, MASTER_TENANT_ID, appArtifactKey,
  type AppCatalogEntry, type AppDetail, type AppInstallMode, type AppleAppOptions, type AppVersionView, type ApkSigningInfo,
  type IpaSigningInfo, type JsonValue,
} from '@obligarth/shared';
import { AppError } from '../../middleware/errorHandler';
import { platformsOfAsset } from '../../apple/integrations/vppRules';
import type { StoreLookupOutcome } from './storeMetadata';
import { MAX_CONFIG_BYTES, canonicalConfigValue, checkConfigValue, holdsConfigSecret } from './appConfigValues';

// =============================================================================
// The catalog of apps (docs: modele-donnees-mdm §8.1, §8.2, §8.4; lot C4):
// the apps of a tenant (Apple at the MVP: App Store and Custom Apps of Apple
// Business, licence mode 'vpp'), their metadata (refreshed by the
// synchronisation of Apps and Books: the platforms), the options of an app
// assignment (AppleAppOptionsSchema) and what the inventory shows of an app
// (GROUP BY on device_apps, never a device listed). Writes: capability
// mdm.apps.manage (routes), entries app.created, app.updated, app.archived.
// An app with assignments is not archived (appHasAssignments); an archived
// app accepts no assignment (trigger check_assignment_reference).
// =============================================================================

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
const STORE_ID_RE = /^[0-9]{1,20}$/;
const PLATFORMS = ['ios', 'ipados', 'macos', 'tvos', 'visionos'] as const;

const iso = (v: Date | string | null | undefined): string | null => (v ? new Date(v).toISOString() : null);

// ── Options of an app assignment (section 8.2) ─────────────────────────────────

export const AppleAppOptionsSchema = z.object({
  // P0-7 T3: 'available' offers the app in self-service (installed on request only, by the command InstallApplication).
  install: z.enum(APP_INSTALL_MODES).default('required'),
  removable: z.boolean().default(APPLE_APP_OPTION_DEFAULTS.removable),
  removeOnUnenroll: z.boolean().default(APPLE_APP_OPTION_DEFAULTS.removeOnUnenroll),
  preventBackup: z.boolean().default(APPLE_APP_OPTION_DEFAULTS.preventBackup),
  takeOver: z.boolean().default(APPLE_APP_OPTION_DEFAULTS.takeOver),
  config: z.record(z.string(), z.unknown()).optional(),
  // Per-app VPN (lot P0-2, tranche T7): a plain identifier, no control character, never a variable.
  vpnUuid: z.string().min(1).max(APPLE_APP_VPN_UUID_MAX)
    // eslint-disable-next-line no-control-regex
    .refine((v) => !/[\u0000-\u001f\u007f]/.test(v), 'vpnUuid: control character')
    .refine((v) => !v.includes('{{'), 'vpnUuid: no variable')
    .optional(),
}).strict();

/** The options of an app assignment, validated, defaults filled (what assignments.options stores). */
export function normalizeAppOptions(raw: unknown): AppleAppOptions & Record<string, JsonValue> {
  if (raw && typeof raw === 'object' && holdsConfigSecret((raw as Record<string, unknown>).config)) {
    throw new AppError(422, 'A managed app configuration carries no secret at this stage', 'appConfigSecretUnsupported');
  }
  const r = AppleAppOptionsSchema.safeParse(raw ?? {});
  if (!r.success) {
    const i = r.error.issues[0];
    throw new AppError(400, `options.${i?.path.join('.') || ''}: ${i?.message ?? 'invalid'}`, 'invalidRequest', { field: 'options' });
  }
  const o = r.data;
  // An app offered in self-service (P0-7 D3): the user may always remove it (removable forced to true, whatever was
  // given), and it never takes over an app the user installed (a required app's option): refused.
  if (o.install === 'available') {
    if (o.takeOver) {
      throw new AppError(400, 'options.takeOver: not allowed for an app offered in self-service', 'invalidRequest', { field: 'options.takeOver' });
    }
    o.removable = true;
  }
  if (o.config !== undefined) {
    // P0-7 T7: plist-compatible values and the typed markers $int, $real, $date, $data (appConfigValues.ts); a
    // configuration without a marker is kept as it is (the same valueHash).
    const err = checkConfigValue(o.config, 0, 'config');
    if (err) throw new AppError(400, `options.${err}`, 'invalidRequest', { field: 'options' });
    o.config = canonicalConfigValue(o.config);
    if (Buffer.byteLength(JSON.stringify(o.config), 'utf8') > MAX_CONFIG_BYTES) throw new AppError(400, 'options.config: too large', 'invalidRequest', { field: 'options' });
  }
  const out: Record<string, JsonValue> = {
    install: o.install, removable: o.removable, removeOnUnenroll: o.removeOnUnenroll, preventBackup: o.preventBackup, takeOver: o.takeOver,
  };
  if (o.config !== undefined && Object.keys(o.config).length > 0) out.config = o.config as Record<string, JsonValue>;
  // Kept only when given: the options (and so the compiled body and its hash) of an app without a per-app VPN do not change.
  if (o.vpnUuid !== undefined) out.vpnUuid = o.vpnUuid;
  return out as AppleAppOptions & Record<string, JsonValue>;
}

// ── Catalog ────────────────────────────────────────────────────────────────────

export const AppCreateBody = z.object({
  kind: z.enum(APPLE_APP_KINDS_MVP),
  storeId: z.string().regex(STORE_ID_RE),
  // P0-7 T2: optional when the lookup of storeId answers (the server fills them); required otherwise (storeLookupEmpty).
  identifier: z.string().regex(IDENTIFIER_RE).optional(),
  name: z.string().trim().min(1).max(255).optional(),
  publisher: z.string().trim().max(255).nullable().optional(),
  iconUrl: z.string().url().max(1024).refine((u) => u.startsWith('https://'), 'iconUrl must be an HTTPS URL').nullable().optional(),
  supportedPlatforms: z.array(z.enum(PLATFORMS)).max(PLATFORMS.length).optional(),
  minimumOsVersion: z.string().regex(/^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/).nullable().optional(),
  licenseMode: z.enum(['vpp', 'none']).optional(),
}).strict();

export const AppPatchBody = z.object({
  name: z.string().trim().min(1).max(255).optional(),
  publisher: z.string().trim().max(255).nullable().optional(),
  iconUrl: z.string().url().max(1024).refine((u) => u.startsWith('https://'), 'iconUrl must be an HTTPS URL').nullable().optional(),
  supportedPlatforms: z.array(z.enum(PLATFORMS)).max(PLATFORMS.length).optional(),
  minimumOsVersion: z.string().regex(/^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/).nullable().optional(),
}).strict();

interface AppRow {
  id: number; uuid: string; tenant_id: number; platform_family: 'apple' | 'android'; kind: string; identifier: string; store_id: string | null;
  name: string; publisher: string | null; icon_url: string | null; supported_platforms: string[] | null; minimum_os_version: string | null;
  license_mode: 'vpp' | 'none'; metadata?: unknown; metadata_refreshed_at: Date | null; created_at: Date; updated_at: Date; archived_at: Date | null;
}

/** metadata.overrides (P0-7 T2): the fields an administrator typed, never replaced by the refresh of the metadata. */
function overridesIn(metadata: unknown): string[] {
  let m: unknown = metadata;
  if (typeof m === 'string') { try { m = JSON.parse(m); } catch { m = null; } }
  const o = (m && typeof m === 'object' ? (m as { overrides?: unknown }).overrides : null);
  return Array.isArray(o) ? o.filter((x): x is string => typeof x === 'string') : [];
}

/** The column of a field of the API (the names metadata.overrides holds). */
const OVERRIDE_FIELD_OF_COLUMN: Readonly<Record<string, string>> = {
  name: 'name', publisher: 'publisher', icon_url: 'iconUrl', minimum_os_version: 'minimumOsVersion', supported_platforms: 'supportedPlatforms',
};

/** The kinds of an internal app, with versions (P0-7: an IPA, an APK of the bridge agent). */
const INTERNAL_KINDS: ReadonlySet<string> = new Set(['enterprise', 'apk']);

interface AppVersionRow {
  id: number; uuid: string; app_id: number; file_kind: 'ipa' | 'apk'; sha256: string; size_bytes: string | number; bundle_version: string;
  short_version: string | null; minimum_os_version: string | null; supported_platforms: string[] | null; signing: Record<string, unknown> | null;
  provisioned_udids: string[] | null; state: AppVersionView['state']; created_at: Date; published_at: Date | null; withdrawn_at: Date | null;
}

/** A version of an internal app as the console sees it (never the UDIDs of an ad hoc profile: their count). */
export function appVersionView(v: AppVersionRow): AppVersionView {
  const s = v.signing ?? {};
  const str = (k: string): string | null => (typeof s[k] === 'string' ? s[k] as string : null);
  const signing: IpaSigningInfo | ApkSigningInfo = v.file_kind === 'apk'
    ? { signerSha256: str('signerSha256') }
    : { teamId: str('teamId') ?? '', teamName: str('teamName'), profileName: str('profileName'),
        profileKind: s.profileKind === 'ad_hoc' ? 'ad_hoc' : 'enterprise', profileExpiresAt: str('profileExpiresAt'),
        certExpiresAt: str('certExpiresAt'), certSha256: str('certSha256') };
  return {
    id: Number(v.id), uuid: v.uuid, appId: Number(v.app_id), fileKind: v.file_kind, sha256: v.sha256, sizeBytes: Number(v.size_bytes),
    bundleVersion: v.bundle_version, shortVersion: v.short_version, minimumOsVersion: v.minimum_os_version,
    supportedPlatforms: v.supported_platforms ?? [], signing, provisionedDevices: v.provisioned_udids ? v.provisioned_udids.length : null,
    state: v.state, createdAt: iso(v.created_at)!, publishedAt: iso(v.published_at), withdrawnAt: iso(v.withdrawn_at),
  };
}

export function parseAppId(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) throw new AppError(404, 'App not found', 'appNotFound');
  return n;
}

async function appRow(q: Knex | Knex.Transaction, tenantId: number, id: number, lock = false): Promise<AppRow> {
  let qb = q('apps').where({ tenant_id: tenantId, id });
  if (lock) qb = qb.forUpdate();
  const r = await qb.first() as AppRow | undefined;
  if (!r) throw new AppError(404, 'App not found', 'appNotFound');
  return r;
}

async function entries(q: Knex | Knex.Transaction, tenantId: number, rows: AppRow[]): Promise<AppCatalogEntry[]> {
  if (rows.length === 0) return [];
  const ids = rows.map((r) => Number(r.id));
  const counts = new Map((await q('assignments').where({ tenant_id: tenantId, resource_type: 'app', resource_tenant_id: tenantId }).whereIn('resource_id', ids)
    .groupBy('resource_id').select('resource_id').count({ n: '*' }) as Array<{ resource_id: number; n: string | number }>)
    .map((x) => [Number(x.resource_id), Number(x.n)]));
  const storeIds = [...new Set(rows.map((r) => r.store_id).filter((s): s is string => !!s))];
  const lic = storeIds.length ? await q('vpp_assets as a')
    .join('tenant_apple_vpp_tokens as t', function on() { this.on('t.id', 'a.vpp_token_id').andOn('t.tenant_id', 'a.tenant_id'); })
    .where({ 'a.tenant_id': tenantId }).whereNot('t.state', 'removed').whereIn('a.adam_id', storeIds).groupBy('a.adam_id')
    .select('a.adam_id').sum({ total: 'a.total_count', assigned: 'a.assigned_count', available: 'a.available_count' }) as
    Array<{ adam_id: string; total: string | number; assigned: string | number; available: string | number }> : [];
  const licOf = new Map(lic.map((l) => [String(l.adam_id), { total: Number(l.total), assigned: Number(l.assigned), available: Number(l.available) }]));
  // P0-7: how the assignments install the app (Apple: options.install; Android: options.installType, BLOCKED being no
  // install), the published version of an internal app, the AppConfig specification.
  const modes = await q('assignments').where({ tenant_id: tenantId, resource_type: 'app', resource_tenant_id: tenantId }).whereIn('resource_id', ids)
    .groupBy('resource_id').select('resource_id', q.raw(`array_agg(DISTINCT CASE
        WHEN options->>'installType' = 'BLOCKED' THEN NULL
        WHEN options->>'install' = 'available' OR options->>'installType' = 'AVAILABLE' THEN 'available'
        ELSE 'required' END) AS modes`)) as Array<{ resource_id: number; modes: Array<AppInstallMode | null> | null }>;
  const modeOf = new Map(modes.map((m) => {
    const set = (m.modes ?? []).filter((x): x is AppInstallMode => x !== null);
    const mode: AppCatalogEntry['installMode'] = set.length === 0 ? null : set.length > 1 ? 'mixed' : set[0];
    return [Number(m.resource_id), mode];
  }));
  const internalIds = rows.filter((r) => INTERNAL_KINDS.has(r.kind)).map((r) => Number(r.id));
  const published = internalIds.length ? await q('app_versions').where({ tenant_id: tenantId, state: 'published' }).whereIn('app_id', internalIds)
    .select() as AppVersionRow[] : [];
  const versionOf = new Map(published.map((v) => [Number(v.app_id), appVersionView(v)]));
  const specs = new Set((await q('app_config_specs').where({ tenant_id: tenantId }).whereIn('app_id', ids).select('app_id') as Array<{ app_id: number }>)
    .map((x) => Number(x.app_id)));
  return rows.map((r) => ({
    id: Number(r.id), uuid: r.uuid, tenantId: Number(r.tenant_id), platformFamily: r.platform_family, kind: r.kind, identifier: r.identifier,
    storeId: r.store_id, name: r.name, publisher: r.publisher, iconUrl: r.icon_url, supportedPlatforms: r.supported_platforms ?? [],
    minimumOsVersion: r.minimum_os_version, licenseMode: r.license_mode, metadataRefreshedAt: iso(r.metadata_refreshed_at),
    createdAt: iso(r.created_at)!, updatedAt: iso(r.updated_at)!, archivedAt: iso(r.archived_at), assignments: counts.get(Number(r.id)) ?? 0,
    licenses: r.store_id ? licOf.get(r.store_id) ?? null : null,
    installMode: modeOf.get(Number(r.id)) ?? null,
    currentVersion: versionOf.get(Number(r.id)) ?? null,
    configSpec: specs.has(Number(r.id)),
  }));
}

export async function listApps(q: Knex | Knex.Transaction, tenantId: number, o: { archived?: boolean; q?: string } = {}): Promise<AppCatalogEntry[]> {
  let qb = q('apps').where({ tenant_id: tenantId });
  if (!o.archived) qb = qb.whereNull('archived_at');
  if (o.q && o.q.trim()) {
    const like = `%${o.q.trim().replace(/[\\%_]/g, (c) => `\\${c}`).slice(0, 100)}%`;
    qb = qb.where((w) => w.whereILike('name', like).orWhereILike('identifier', like).orWhere('store_id', o.q!.trim()));
  }
  const rows = await qb.orderBy([{ column: 'archived_at', order: 'desc', nulls: 'first' }, { column: 'name' }]).limit(2000).select() as AppRow[];
  return entries(q, tenantId, rows);
}

export async function getApp(q: Knex | Knex.Transaction, tenantId: number, id: number): Promise<AppDetail> {
  const r = await appRow(q, tenantId, id);
  const [entry] = await entries(q, tenantId, [r]);
  const inv = await q('device_apps').where({ tenant_id: tenantId, identifier: r.identifier })
    .select(q.raw('count(*)::int AS installed'), q.raw('count(*) FILTER (WHERE managed)::int AS managed'),
      q.raw("count(*) FILTER (WHERE management_status IN ('Failed', 'UserRejected'))::int AS failed")).first() as
    { installed: number; managed: number; failed: number } | undefined;
  const versions = await q('device_apps').where({ tenant_id: tenantId, identifier: r.identifier }).whereNotNull('short_version')
    .groupBy('short_version').select('short_version').count({ n: '*' }).orderBy('n', 'desc').limit(20) as Array<{ short_version: string; n: string | number }>;
  const keys = [`app:${r.identifier}`, appArtifactKey(r.identifier, true)];
  const delivery = await q('device_artifacts').where({ tenant_id: tenantId }).whereIn('artifact_key', keys).whereNot('state', 'removed')
    .groupBy('state').select('state').count({ n: '*' }) as Array<{ state: string; n: string | number }>;
  return {
    ...entry,
    installs: { installed: Number(inv?.installed ?? 0), managed: Number(inv?.managed ?? 0), failed: Number(inv?.failed ?? 0),
      versions: versions.map((v) => ({ version: v.short_version, devices: Number(v.n) })) },
    delivery: Object.fromEntries(delivery.map((d) => [d.state, Number(d.n)])),
  };
}

/**
 * « Ajouter une app » : from a licence of the tenant (the platforms of the asset) or by its App Store id. P0-7 T2: when
 * the lookup of the App Store id answered (`store`, read by the route before this transaction: prefetchStoreLookup), the
 * server fills identifier (bundle id), name, publisher (seller), icon, minimum OS and, without a licence, the platforms;
 * a field given by hand is kept and noted in metadata.overrides. Without an answer (provider off, unknown id),
 * identifier and name are required (storeLookupEmpty; storeSearchBusy while the provider asks to wait).
 */
export async function createApp(trx: Knex.Transaction, tenantId: number, userId: number | null, raw: unknown,
  o: { store?: StoreLookupOutcome | null } = {}): Promise<{ entry: AppCatalogEntry; source: 'store_lookup' | 'manual' }> {
  const r = AppCreateBody.safeParse(raw ?? {});
  if (!r.success) {
    const i = r.error.issues[0];
    throw new AppError(400, `${i?.path.join('.') || 'request'}: ${i?.message ?? 'invalid'}`, 'invalidRequest');
  }
  const b = r.data;
  if (b.licenseMode === 'none') throw new AppError(422, 'An app without a licence of Apps and Books comes in a later version', 'licenseModeUnsupported');
  const rec = o.store?.record ?? null;
  // Identifier and name: typed by hand, else the App Store's (a record without a bundle id leaves it to the hand).
  const identifier = b.identifier ?? rec?.bundleId ?? null;
  const name = b.name ?? rec?.name ?? null;
  if (!identifier || !name) {
    if (o.store?.failure === 'storeSearchBusy') {
      throw new AppError(503, 'The App Store provider is busy: try again in a moment, or type the identifier and the name', 'storeSearchBusy',
        { retryAfterSeconds: Math.max(1, Math.ceil((o.store.retryAfterMs ?? 60_000) / 1000)) });
    }
    throw new AppError(400, 'The App Store does not give this app: type its identifier and its name', 'storeLookupEmpty', { field: !identifier ? 'identifier' : 'name' });
  }
  const source: 'store_lookup' | 'manual' = rec ? 'store_lookup' : 'manual';
  // The fields typed by hand: kept by the refresh of the metadata (mdm.apps-metadata), with or without a lookup.
  const overrides = (['identifier', 'name', 'publisher', 'iconUrl', 'supportedPlatforms', 'minimumOsVersion'] as const).filter((k) => b[k] !== undefined);
  let platforms: string[] = b.supportedPlatforms ?? [];
  if (!b.supportedPlatforms) {
    const asset = await trx('vpp_assets').where({ tenant_id: tenantId, adam_id: b.storeId }).first('supported_platforms') as { supported_platforms: unknown } | undefined;
    const list = asset ? (typeof asset.supported_platforms === 'string' ? JSON.parse(asset.supported_platforms) : asset.supported_platforms) : [];
    platforms = Array.isArray(list) ? platformsOfAsset(list.filter((x: unknown): x is string => typeof x === 'string')) : [];
    // Without a licence, the platforms the App Store lists.
    if (!asset && rec) platforms = rec.supportedPlatforms.filter((p) => (PLATFORMS as readonly string[]).includes(p));
  }
  const publisher = b.publisher !== undefined ? b.publisher : rec?.seller ?? null;
  const iconUrl = b.iconUrl !== undefined ? b.iconUrl : rec?.iconUrl ?? null;
  const minimumOsVersion = b.minimumOsVersion !== undefined ? b.minimumOsVersion : rec?.minimumOsVersion ?? null;
  const metadata: Record<string, unknown> = {};
  if (overrides.length) metadata.overrides = overrides;
  try {
    const [row] = await trx('apps').insert({
      tenant_id: tenantId, platform_family: 'apple', kind: b.kind, identifier, store_id: b.storeId, name,
      publisher, icon_url: iconUrl, supported_platforms: trx.raw('?::varchar[]', [platforms]),
      minimum_os_version: minimumOsVersion, license_mode: 'vpp', created_by: userId,
      metadata: JSON.stringify(metadata), ...(rec ? { metadata_refreshed_at: trx.fn.now() } : {}),
    }).returning('*') as AppRow[];
    return { entry: (await entries(trx, tenantId, [row]))[0], source };
  } catch (err) {
    if ((err as { code?: string }).code === '23505') throw new AppError(409, 'An app of the catalog already has this identifier', 'appIdentifierExists');
    throw err;
  }
}

export async function patchApp(trx: Knex.Transaction, tenantId: number, id: number, raw: unknown): Promise<{ entry: AppCatalogEntry; fields: string[] }> {
  const r = AppPatchBody.safeParse(raw ?? {});
  if (!r.success) {
    const i = r.error.issues[0];
    throw new AppError(400, `${i?.path.join('.') || 'request'}: ${i?.message ?? 'invalid'}`, 'invalidRequest');
  }
  const cur = await appRow(trx, tenantId, id, true);
  if (cur.archived_at) throw new AppError(409, 'An archived app does not change', 'appArchived');
  // Lot AN-E: the name, author and icon of an Android app are Google's (applications.get, refreshed once a day).
  if (cur.platform_family === 'android') throw new AppError(409, 'The metadata of an Android app come from Google', 'androidAppReadOnly');
  const b = r.data;
  const set: Record<string, unknown> = {};
  if (b.name !== undefined) set.name = b.name;
  if (b.publisher !== undefined) set.publisher = b.publisher;
  if (b.iconUrl !== undefined) set.icon_url = b.iconUrl;
  if (b.minimumOsVersion !== undefined) set.minimum_os_version = b.minimumOsVersion;
  if (b.supportedPlatforms !== undefined) {
    // The platforms decide where an assigned app applies: one withdrawn removes the app from every device of that
    // platform it is assigned to (RemoveApplication), one added installs it on every device of that platform the
    // assignments target (InstallApplication, a licence each), both outside the preview, the step-up and the second
    // approver of a change of assignments. Any change of the set is refused while the app has assignments, as its
    // archiving (appPlatformsHaveAssignments); the same set (any order) changes nothing.
    const before = Array.isArray(cur.supported_platforms) ? (cur.supported_platforms as string[]) : [];
    if (platformsChanged(before, b.supportedPlatforms) && await hasAssignments(trx, tenantId, id)) {
      throw new AppError(409, 'Remove the assignments of this app before changing its platforms', 'appPlatformsHaveAssignments');
    }
    set.supported_platforms = trx.raw('?::varchar[]', [b.supportedPlatforms]);
  }
  const fields = Object.keys(set);
  if (fields.length) {
    // P0-7 T2: a field changed by hand is the administrator's from now on (the refresh of the metadata keeps it).
    const over = new Set(overridesIn(cur.metadata));
    for (const f of fields) if (OVERRIDE_FIELD_OF_COLUMN[f]) over.add(OVERRIDE_FIELD_OF_COLUMN[f]);
    await trx('apps').where({ tenant_id: tenantId, id }).update({
      ...set, updated_at: new Date(),
      metadata: trx.raw("jsonb_set(COALESCE(metadata, '{}'::jsonb), '{overrides}', ?::jsonb, true)", [JSON.stringify([...over])]),
    });
  }
  return { entry: (await entries(trx, tenantId, [await appRow(trx, tenantId, id)]))[0], fields };
}

/** Do two lists of platforms differ as sets (an added or a withdrawn platform)? Pure. */
export function platformsChanged(before: readonly string[], after: readonly string[]): boolean {
  const a = new Set(before);
  const b = new Set(after);
  return a.size !== b.size || [...a].some((p) => !b.has(p));
}

/** What a synchronisation of the catalog (Apps and Books) does with the platforms Apple lists for an app (review
 *  F011): nothing when the set is the same (or Apple lists none), written when the app has no assignment, kept (and
 *  counted in vpp.platforms_kept) when it has some, as the console refuses that change (appPlatformsHaveAssignments).
 *  `assigned` is only asked when the set changes. */
export async function syncedPlatformsOutcome(current: readonly string[], listed: readonly string[],
  assigned: () => Promise<boolean>): Promise<'unchanged' | 'write' | 'keep'> {
  if (listed.length === 0 || !platformsChanged(current, listed)) return 'unchanged';
  return (await assigned()) ? 'keep' : 'write';
}

/** Does an assignment (of any tenant: the master's library is shared) name the app? Also read by the VPP
 *  synchronisation, which keeps the platforms of an assigned app (review F011). The tenant's own assignments are read
 *  directly; for the master tenant, those of its child tenants are invisible under RLS (assignments is of class
 *  'tenant') and are asked of obligarth.app_assigned_anywhere (a boolean only). */
export async function hasAssignments(trx: Knex.Transaction, tenantId: number, id: number): Promise<boolean> {
  const n = await trx('assignments').where({ resource_type: 'app', resource_tenant_id: tenantId, resource_id: id }).count({ n: '*' }).first() as { n: string | number };
  if (Number(n?.n ?? 0) > 0) return true;
  // Only the master tenant's resources are named from another tenant (constraint assignments_resource_owner).
  if (tenantId !== MASTER_TENANT_ID) return false;
  const r = await trx.raw('SELECT obligarth.app_assigned_anywhere(?::integer, ?::integer) AS assigned', [tenantId, id]) as { rows: Array<{ assigned: boolean }> };
  return r.rows[0]?.assigned === true;
}

/** « Archiver » : refused while the app has assignments (appHasAssignments). */
export async function archiveApp(trx: Knex.Transaction, tenantId: number, id: number): Promise<AppCatalogEntry> {
  const cur = await appRow(trx, tenantId, id, true);
  if (cur.archived_at) throw new AppError(409, 'This app is archived already', 'appArchived');
  if (await hasAssignments(trx, tenantId, id)) throw new AppError(409, 'Remove the assignments of this app before archiving it', 'appHasAssignments');
  await trx('apps').where({ tenant_id: tenantId, id }).update({ archived_at: new Date(), updated_at: new Date() });
  return (await entries(trx, tenantId, [await appRow(trx, tenantId, id)]))[0];
}

/** The app an assignment names (the tenant's, or the master's library shared with it), not archived. */
export async function assignableApp(q: Knex | Knex.Transaction, tenantId: number, resourceTenantId: number, id: number):
  Promise<{ id: number; tenantId: number; identifier: string; name: string; platformFamily: 'apple' | 'android'; kind: string }> {
  const r = await q('apps').where({ id, tenant_id: resourceTenantId }).first('id', 'tenant_id', 'identifier', 'name', 'archived_at', 'platform_family', 'target_tenant_ids', 'kind') as
    (Pick<AppRow, 'id' | 'tenant_id' | 'identifier' | 'name' | 'archived_at' | 'platform_family'> & { target_tenant_ids: number[] | null; kind: string }) | undefined;
  if (!r || (resourceTenantId !== tenantId && !(r.target_tenant_ids ?? []).includes(tenantId))) throw new AppError(404, 'App not found', 'appNotFound');
  if (r.archived_at) throw new AppError(409, 'An archived app is not assigned', 'appArchived');
  // Lot AN-C1 (raccord of AN-E1): an app of the tenant's own Android catalog is assigned too (never shared from the
  // master tenant: apps_android_identifier); its options are checked by the Android module (publish.ts).
  if (r.platform_family === 'android') {
    if (resourceTenantId !== tenantId) throw new AppError(404, 'App not found', 'appNotFound');
    // An APK of the bridge agent (P0-7 T8): assigned once a version is published (the required-apps job installs the
    // published version; a withdrawn one installs nothing).
    if (r.kind === 'apk' && !(await q('app_versions').where({ tenant_id: tenantId, app_id: id, file_kind: 'apk', state: 'published' }).first('id'))) {
      throw new AppError(409, 'Publish a version of this APK before assigning it', 'appNoPublishedVersion');
    }
    return { id: Number(r.id), tenantId: Number(r.tenant_id), identifier: r.identifier, name: r.name, platformFamily: 'android', kind: r.kind };
  }
  if (r.platform_family !== 'apple') throw new AppError(422, 'Only Apple and Android apps are assigned', 'invalidRequest');
  // An internal app (P0-7 T6) is assigned once it has a version to deliver: published, or withdrawn (the last one stays
  // on the devices that have it). Never shared: its versions are its own tenant's.
  if (r.kind === 'enterprise') {
    const v = await q('app_versions').where({ tenant_id: resourceTenantId, app_id: id }).whereIn('state', ['published', 'withdrawn']).first('id');
    if (!v) throw new AppError(409, 'Publish a version of this internal app before assigning it', 'appNoPublishedVersion');
  }
  return { id: Number(r.id), tenantId: Number(r.tenant_id), identifier: r.identifier, name: r.name, platformFamily: 'apple', kind: r.kind };
}

/**
 * The options of an assignment of an APK of the bridge agent (P0-7 T8): {} or {install: 'required'} only, stored as
 * {install: 'required'} (the job installs it, nothing else applies); 400 invalidRequest otherwise.
 */
export function normalizeApkOptions(raw: unknown): { install: 'required' } {
  const o = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : null;
  const keys = o ? Object.keys(o) : [];
  if (!o || keys.some((k) => k !== 'install') || (o.install !== undefined && o.install !== 'required')) {
    throw new AppError(400, 'An APK of the bridge agent is assigned as required, without other options', 'invalidRequest', { field: 'options' });
  }
  return { install: 'required' };
}
