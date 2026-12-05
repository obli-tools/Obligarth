import type { Knex } from 'knex';
import type { AppStoreSearchResult } from '@obligarth/shared';
import { config } from '../../config';
import { db } from '../../db';
import { asNone, asTenant, type DbActor } from '../../db/context';
import { logger } from '../../utils/logger';
import { vault } from '../../vault';
import { isInstanceSecretName, registerInstanceSecretName } from '../../vault/registry';
import { appsStorefront } from '../settings';
import {
  STORE_ID_RE, STORE_LOOKUP_MAX_STORE_IDS, STOREFRONT_RE, StoreSearchEngine, StoreSearchError, createAbmMetadataProvider,
  createItunesProvider, parseAbmMetadataKey, parseProviderSetting, selectProviderName, type AbmMetadataKey,
  type AppStoreMetadataProvider, type StoreLookupQuery, type StorePlatform, type StoreProviderName, type StoreRecord,
} from './storeSearch';

// =============================================================================
// The App Store metadata of the console (P0-7 §4.1, T2): the provider in force (APP_STORE_METADATA_PROVIDER, the
// instance override app_config 'apps.metadata_provider' read with a cache of 60 s, the key of the Apps and Books
// Metadata API in the vault: apps_metadata_key), the search and the lookup of a tenant (its storefront, apps.storefront;
// its catalog and its licences added to each result), the table app_store_metadata (public data, 24 h for a lookup)
// written through obligarth.app_store_metadata_upsert, and the refresh of a tenant's App Store apps (mdm.apps-metadata,
// jobs.ts): name, publisher, icon and minimum OS of the apps whose metadata are 7 days old, never a field the
// administrator typed (apps.metadata.overrides), the platforms only through syncedPlatformsOutcome.
// The table and the providers never receive a datum of a tenant: the term, the country, App Store ids, bundle ids.
// =============================================================================

/** The vault's instance secret of the Metadata API key (JSON {keyId, issuerId, privateKey}). The name of the spec,
 *  'apps.metadata_key', is not a valid instance secret name (the registry admits [a-z0-9_] only). */
export const APPS_METADATA_KEY_SECRET = 'apps_metadata_key';
/** The instance override of the provider (app_config), same values as APP_STORE_METADATA_PROVIDER. */
export const PROVIDER_OVERRIDE_KEY = 'apps.metadata_provider';
/** The database actor of the refresh (as android's APPS_ACTOR). */
export const STORE_METADATA_ACTOR: DbActor = Object.freeze({ type: 'job', name: 'mdm.apps-metadata' }) as DbActor;
const KEY_ACTOR: DbActor = Object.freeze({ type: 'job', name: 'mdm.apps-metadata-key' }) as DbActor;

/** A lookup older than this is asked of the provider again. */
export const LOOKUP_CACHE_MS = 24 * 3600_000;
/** An App Store app whose metadata are older than this is refreshed (mdm.apps-metadata). */
export const REFRESH_AFTER_DAYS = 7;
const SETTINGS_CACHE_MS = 60_000;

export function registerStoreMetadataSecretName(): void {
  if (!isInstanceSecretName(APPS_METADATA_KEY_SECRET)) {
    registerInstanceSecretName(APPS_METADATA_KEY_SECRET, 'Key of the Apps and Books Metadata API (App Store search and lookup, JSON: keyId, issuerId, privateKey)');
  }
}

// ── The provider in force ──────────────────────────────────────────────────────

let overrideCache: { at: number; value: ReturnType<typeof parseProviderSetting> } | null = null;
let keyCache: { at: number; key: AbmMetadataKey | null } | null = null;

async function instanceOverride(): Promise<ReturnType<typeof parseProviderSetting>> {
  const now = Date.now();
  if (overrideCache && now - overrideCache.at < SETTINGS_CACHE_MS) return overrideCache.value;
  let value: ReturnType<typeof parseProviderSetting> = null;
  try {
    // app_config is a catalog: read in any context (KEY_ACTOR's none when the caller has none).
    const row = await asNone(KEY_ACTOR, () => db('app_config').where({ key: PROVIDER_OVERRIDE_KEY }).first('value')) as { value: string | null } | undefined;
    value = parseProviderSetting(row?.value ?? null);
  } catch (err) {
    logger.warn({ apps: { metadata: 'override', code: (err as { code?: string })?.code ?? 'error' } }, 'apps: provider override not read');
  }
  overrideCache = { at: now, value };
  return value;
}

async function metadataKey(): Promise<AbmMetadataKey | null> {
  const now = Date.now();
  if (keyCache && now - keyCache.at < SETTINGS_CACHE_MS) return keyCache.key;
  let key: AbmMetadataKey | null = null;
  try {
    if (isInstanceSecretName(APPS_METADATA_KEY_SECRET)) {
      key = parseAbmMetadataKey(await asNone(KEY_ACTOR, () => vault.getInstanceSecret(APPS_METADATA_KEY_SECRET)));
    }
  } catch (err) {
    logger.warn({ apps: { metadata: 'key', code: (err as { code?: string })?.code ?? 'error' } }, 'apps: Metadata API key not read');
  }
  keyCache = { at: now, key };
  return key;
}

/** The name of the provider in force, or null (off, or abm without its key). */
export async function currentProviderName(): Promise<StoreProviderName | null> {
  const env = config.apps.metadataProvider === 'invalid' ? 'off' : config.apps.metadataProvider;
  const override = await instanceOverride();
  const s = override ?? env;
  // The vault is only read when the Metadata API may be chosen.
  const keyPresent = s === 'auto' || s === 'abm' ? (await metadataKey()) !== null : false;
  return selectProviderName(env, override, keyPresent);
}

async function currentProvider(): Promise<AppStoreMetadataProvider | null> {
  const name = await currentProviderName();
  if (name === 'abm_metadata') return createAbmMetadataProvider({ loadKey: metadataKey });
  if (name === 'itunes') {
    const lab = config.stage === 'lab' && config.apps.metadataLabBaseUrl ? config.apps.metadataLabBaseUrl : null;
    return createItunesProvider({ labBaseUrl: lab });
  }
  return null;
}

/** The engine of this process: one token bucket for the instance (FND-12, a single instance), one window per user. */
export const storeEngine = new StoreSearchEngine({ provider: currentProvider });

/** Test hook: forgets the 60 s caches, the search cache and the limits. */
export function resetStoreMetadataForTests(): void {
  overrideCache = null;
  keyCache = null;
  storeEngine.reset();
}

// ── The table app_store_metadata ───────────────────────────────────────────────

/** Writes records to the cache (200 per call); a failure is logged, never thrown (the answer was already read). */
export async function cacheRecords(q: Knex | Knex.Transaction, storefront: string, records: readonly StoreRecord[]): Promise<number> {
  let n = 0;
  for (let i = 0; i < records.length; i += STORE_LOOKUP_MAX_STORE_IDS) {
    const rows = records.slice(i, i + STORE_LOOKUP_MAX_STORE_IDS).map((r) => ({
      storeId: r.storeId, storefront, bundleId: r.bundleId, name: r.name, seller: r.seller, iconUrl: r.iconUrl,
      supportedPlatforms: r.supportedPlatforms, minimumOsVersion: r.minimumOsVersion, version: r.version, free: r.free,
      provider: r.provider, raw: r.raw,
    }));
    try {
      const res = await q.raw('SELECT obligarth.app_store_metadata_upsert(?::jsonb) AS n', [JSON.stringify(rows)]) as { rows: Array<{ n: number }> };
      n += Number(res.rows[0]?.n ?? 0);
    } catch (err) {
      logger.warn({ apps: { metadata: 'cache', code: (err as { code?: string })?.code ?? 'error' } }, 'apps: App Store metadata not cached');
    }
  }
  return n;
}

interface MetadataRow {
  store_id: string; storefront: string; bundle_id: string | null; name: string; seller: string | null; icon_url: string | null;
  supported_platforms: string[] | null; minimum_os_version: string | null; version: string | null; free: boolean | null;
  provider: StoreProviderName; raw: Record<string, unknown> | null; fetched_at: Date;
}

const recordOf = (r: MetadataRow): StoreRecord => ({
  storeId: r.store_id, bundleId: r.bundle_id, name: r.name, seller: r.seller, iconUrl: r.icon_url, supportedPlatforms: r.supported_platforms ?? [],
  minimumOsVersion: r.minimum_os_version, version: r.version, free: r.free, provider: r.provider, inCatalogAppId: null, vppLicenses: null,
  raw: r.raw ?? {},
});

async function cachedRecords(q: Knex | Knex.Transaction, query: StoreLookupQuery, storefront: string): Promise<StoreRecord[]> {
  const ids = 'storeIds' in query ? query.storeIds : query.bundleIds;
  if (ids.length === 0) return [];
  const rows = await q('app_store_metadata').where({ storefront }).whereIn('storeIds' in query ? 'store_id' : 'bundle_id', ids)
    .where('fetched_at', '>', new Date(Date.now() - LOOKUP_CACHE_MS)).select() as MetadataRow[];
  return rows.map(recordOf);
}

// ── What the tenant adds to a result ───────────────────────────────────────────

/** inCatalogAppId (the tenant's app with this App Store id, a live one first) and vppLicenses (the licences
 *  available in the tenant's live content tokens, as entries() counts them; null without a licence). */
export async function withTenantFields(q: Knex | Knex.Transaction, tenantId: number, records: readonly StoreRecord[]): Promise<AppStoreSearchResult[]> {
  const ids = [...new Set(records.map((r) => r.storeId))];
  if (ids.length === 0) return [];
  const apps = await q('apps').where({ tenant_id: tenantId, platform_family: 'apple' }).whereIn('store_id', ids)
    .orderByRaw('archived_at IS NOT NULL, id').select('id', 'store_id') as Array<{ id: number; store_id: string }>;
  const appOf = new Map<string, number>();
  for (const a of apps) if (!appOf.has(String(a.store_id))) appOf.set(String(a.store_id), Number(a.id));
  const lic = await q('vpp_assets as a')
    .join('tenant_apple_vpp_tokens as t', function on() { this.on('t.id', 'a.vpp_token_id').andOn('t.tenant_id', 'a.tenant_id'); })
    .where({ 'a.tenant_id': tenantId }).whereNot('t.state', 'removed').whereIn('a.adam_id', ids).groupBy('a.adam_id')
    .select('a.adam_id').sum({ available: 'a.available_count' }) as Array<{ adam_id: string; available: string | number | null }>;
  const licOf = new Map(lic.map((l) => [String(l.adam_id), Number(l.available ?? 0)]));
  return records.map((r) => ({
    storeId: r.storeId, bundleId: r.bundleId, name: r.name, seller: r.seller, iconUrl: r.iconUrl, supportedPlatforms: [...r.supportedPlatforms],
    minimumOsVersion: r.minimumOsVersion, version: r.version, free: r.free, provider: r.provider,
    inCatalogAppId: appOf.get(r.storeId) ?? null, vppLicenses: licOf.has(r.storeId) ? licOf.get(r.storeId)! : null,
  }));
}

/** The storefront of a request: ?country= when it is two lower-case letters, else the tenant's (apps.storefront). */
export async function storefrontOf(q: Knex | Knex.Transaction, tenantId: number, country: unknown): Promise<string> {
  const c = typeof country === 'string' ? country.trim().toLowerCase() : '';
  return STOREFRONT_RE.test(c) ? c : appsStorefront(q, tenantId);
}

// ── Search and lookup of a tenant ──────────────────────────────────────────────

export async function searchStore(q: Knex | Knex.Transaction, tenantId: number, userId: number | null,
  o: { term: string; platform: StorePlatform; country?: unknown }): Promise<{ storefront: string; provider: StoreProviderName; results: AppStoreSearchResult[] }> {
  const storefront = await storefrontOf(q, tenantId, o.country);
  const { results, cached } = await storeEngine.search(userId ? `u:${userId}` : `t:${tenantId}`, o.term, storefront, o.platform);
  if (!cached) await cacheRecords(q, storefront, results);
  const provider = results[0]?.provider ?? (await currentProviderName()) ?? 'itunes';
  return { storefront, provider, results: await withTenantFields(q, tenantId, results) };
}

/** Records of the table (24 h) first, the provider for the others (cached), in the order asked. */
export async function lookupRecords(q: Knex | Knex.Transaction, query: StoreLookupQuery, storefront: string): Promise<StoreRecord[]> {
  if (!(await storeEngine.available())) throw new StoreSearchError('storeSearchUnavailable', 'no App Store metadata provider is active');
  const byStore = 'storeIds' in query;
  const wanted = [...new Set(byStore ? query.storeIds : query.bundleIds)];
  const keyOf = (r: StoreRecord): string | null => (byStore ? r.storeId : r.bundleId);
  const found = new Map<string, StoreRecord>();
  for (const r of await cachedRecords(q, byStore ? { storeIds: wanted } : { bundleIds: wanted }, storefront)) {
    const k = keyOf(r);
    if (k) found.set(k, r);
  }
  const missing = wanted.filter((k) => !found.has(k));
  if (missing.length) {
    const fresh = await storeEngine.lookup(byStore ? { storeIds: missing } : { bundleIds: missing }, storefront);
    await cacheRecords(q, storefront, fresh);
    for (const r of fresh) {
      const k = keyOf(r);
      if (k && !found.has(k)) found.set(k, r);
    }
  }
  return wanted.map((k) => found.get(k)).filter((r): r is StoreRecord => !!r);
}

export async function lookupStore(q: Knex | Knex.Transaction, tenantId: number,
  o: { storeId?: unknown; bundleId?: unknown; country?: unknown }): Promise<{ storefront: string; results: AppStoreSearchResult[] }> {
  const storeId = typeof o.storeId === 'string' ? o.storeId.trim() : '';
  const bundleId = typeof o.bundleId === 'string' ? o.bundleId.trim() : '';
  if ((storeId ? 1 : 0) + (bundleId ? 1 : 0) !== 1) throw new StoreSearchError('invalidRequest', 'give storeId or bundleId');
  const ids = (storeId || bundleId).split(',').map((s) => s.trim()).filter(Boolean);
  const query: StoreLookupQuery = storeId ? { storeIds: ids } : { bundleIds: ids };
  const storefront = await storefrontOf(q, tenantId, o.country);
  const records = await lookupRecords(q, query, storefront);
  return { storefront, results: await withTenantFields(q, tenantId, records) };
}

/** What « Ajouter une app » learns of an App Store id before its transaction (never a network call in a transaction):
 *  the record, or why there is none. */
export interface StoreLookupOutcome {
  record: StoreRecord | null;
  /** null: found; 'notFound': the provider does not know the id; otherwise the error of the provider. */
  failure: null | 'notFound' | 'storeSearchUnavailable' | 'storeSearchBusy' | 'storeSearchFailed';
  retryAfterMs: number | null;
}

export async function prefetchStoreLookup(q: Knex | Knex.Transaction, tenantId: number, raw: unknown): Promise<StoreLookupOutcome | null> {
  const b = (raw && typeof raw === 'object' ? raw : {}) as { kind?: unknown; storeId?: unknown };
  if ((b.kind !== 'app_store' && b.kind !== 'custom') || typeof b.storeId !== 'string' || !STORE_ID_RE.test(b.storeId)) return null;
  try {
    const storefront = await appsStorefront(q, tenantId);
    const [record] = await lookupRecords(q, { storeIds: [b.storeId] }, storefront);
    return record ? { record, failure: null, retryAfterMs: null } : { record: null, failure: 'notFound', retryAfterMs: null };
  } catch (err) {
    if (err instanceof StoreSearchError && err.code !== 'invalidRequest') return { record: null, failure: err.code, retryAfterMs: err.retryAfterMs };
    throw err;
  }
}

// ── Refresh of a tenant's App Store apps (mdm.apps-metadata) ──────────────────

/** The fields of the API (and of metadata.overrides) and their columns. */
export const OVERRIDABLE_COLUMNS: Readonly<Record<string, string>> = Object.freeze({
  identifier: 'identifier', name: 'name', publisher: 'publisher', iconUrl: 'icon_url', supportedPlatforms: 'supported_platforms',
  minimumOsVersion: 'minimum_os_version',
});

/** metadata.overrides of an app (the field names an administrator typed). */
export function overridesOf(metadata: unknown): string[] {
  const m = (typeof metadata === 'string' ? (() => { try { return JSON.parse(metadata); } catch { return null; } })() : metadata) as { overrides?: unknown } | null;
  return Array.isArray(m?.overrides) ? (m!.overrides as unknown[]).filter((x): x is string => typeof x === 'string') : [];
}

interface DueApp {
  id: number; store_id: string; name: string; publisher: string | null; icon_url: string | null; minimum_os_version: string | null;
  supported_platforms: string[] | null; metadata: unknown;
}

/** Does the tenant have App Store apps whose metadata are due? (read in its context) */
export async function hasDueApps(q: Knex | Knex.Transaction, tenantId: number): Promise<boolean> {
  return !!(await dueQuery(q, tenantId).first('id'));
}

function dueQuery(q: Knex | Knex.Transaction, tenantId: number): Knex.QueryBuilder {
  return q('apps').where({ tenant_id: tenantId, platform_family: 'apple', kind: 'app_store' }).whereNull('archived_at').whereNotNull('store_id')
    .where((w) => w.whereNull('metadata_refreshed_at').orWhere('metadata_refreshed_at', '<', q.raw(`now() - interval '${REFRESH_AFTER_DAYS} days'`)));
}

export interface RefreshResult {
  skipped?: 'provider_off';
  apps: number;
  updated: number;
  notFound: number;
  platformsKept: number;
  busy: boolean;
}

/** The refresh of a tenant: 1000 apps at most a run (lookups of 200), in the context of the tenant (no transaction
 *  held across a call to the provider). */
export async function refreshTenantAppMetadata(tenantId: number, actor: DbActor = STORE_METADATA_ACTOR): Promise<RefreshResult> {
  const out: RefreshResult = { apps: 0, updated: 0, notFound: 0, platformsKept: 0, busy: false };
  return asTenant(tenantId, actor, async () => {
    if (!(await storeEngine.available())) return { ...out, skipped: 'provider_off' };
    const storefront = await appsStorefront(db, tenantId);
    const due = await dueQuery(db, tenantId).orderByRaw('metadata_refreshed_at ASC NULLS FIRST, id').limit(1000)
      .select('id', 'store_id', 'name', 'publisher', 'icon_url', 'minimum_os_version', 'supported_platforms', 'metadata') as DueApp[];
    const { hasAssignments, syncedPlatformsOutcome } = await import('./appCatalogService');
    for (let i = 0; i < due.length; i += STORE_LOOKUP_MAX_STORE_IDS) {
      const batch = due.slice(i, i + STORE_LOOKUP_MAX_STORE_IDS);
      let records: StoreRecord[];
      try {
        records = await lookupRecords(db, { storeIds: [...new Set(batch.map((a) => String(a.store_id)))] }, storefront);
      } catch (err) {
        // The provider is busy or unreachable: the next run (tomorrow, or a retry of the queue) goes on.
        if (err instanceof StoreSearchError && err.code === 'storeSearchBusy') { out.busy = true; break; }
        throw err;
      }
      const recOf = new Map(records.map((r) => [r.storeId, r]));
      const licensed = new Set((await db('vpp_assets').where({ tenant_id: tenantId }).whereIn('adam_id', batch.map((a) => String(a.store_id)))
        .distinct('adam_id') as Array<{ adam_id: string }>).map((x) => String(x.adam_id)));
      let resolve = false;
      await db.transaction(async (trx) => {
        for (const app of batch) {
          out.apps += 1;
          const rec = recOf.get(String(app.store_id));
          const set: Record<string, unknown> = {};
          if (!rec) {
            out.notFound += 1;
          } else {
            const over = new Set(overridesOf(app.metadata));
            const put = (field: string, value: string | null, current: string | null) => {
              if (!over.has(field) && value !== null && value !== current) set[OVERRIDABLE_COLUMNS[field]] = value;
            };
            put('name', rec.name, app.name);
            put('publisher', rec.seller, app.publisher);
            put('iconUrl', rec.iconUrl, app.icon_url);
            put('minimumOsVersion', rec.minimumOsVersion, app.minimum_os_version);
            // The platforms: those of a licence are the synchronisation's (Apps and Books); otherwise through the rule
            // of the synchronisation (never changed while the app is assigned).
            if (!over.has('supportedPlatforms') && !licensed.has(String(app.store_id))) {
              const current = Array.isArray(app.supported_platforms) ? app.supported_platforms : [];
              const outcome = await syncedPlatformsOutcome(current, rec.supportedPlatforms, () => hasAssignments(trx, tenantId, Number(app.id)));
              if (outcome === 'write') { set.supported_platforms = trx.raw('?::varchar[]', [rec.supportedPlatforms]); resolve = true; }
              else if (outcome === 'keep') out.platformsKept += 1;
            }
          }
          const changed = Object.keys(set).length > 0;
          if (changed) out.updated += 1;
          await trx('apps').where({ tenant_id: tenantId, id: Number(app.id) }).whereNull('archived_at')
            .update({ ...set, metadata_refreshed_at: trx.fn.now(), ...(changed ? { updated_at: trx.fn.now() } : {}) });
        }
        if (resolve) {
          const { requestTenantResolution } = await import('../policies/triggers');
          await requestTenantResolution(trx, tenantId);
        }
      });
    }
    return out;
  });
}
