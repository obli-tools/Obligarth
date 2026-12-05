import { createPrivateKey, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import type { AppStoreSearchResult } from '@obligarth/shared';
import { isOutboundError, outboundGetJson, type OutboundTransport } from '../../utils/outboundHttp';

// =============================================================================
// App Store search and lookup (P0-7 §4.1, T2; decision D1, recommendation B): an abstract metadata provider, the
// interim iTunes Search API, the Apps and Books Metadata API (prerequisite E4) once its key is in the vault, and
// what protects them: an instance token bucket (20 calls a minute towards the provider), a per user window
// (30 searches a minute), an LRU cache of one hour for the searches. Pure: no database here (storeMetadata.ts reads
// the settings, the vault, the table app_store_metadata and the tenant's catalog).
// A provider is only ever sent the search term and the country (and, for a lookup, App Store ids or bundle ids):
// never a datum of a tenant. What it answers is checked field by field (zod, then bounds); an icon is kept only
// when it is HTTPS on *.mzstatic.com.
// =============================================================================

export const STORE_PLATFORMS = ['ios', 'ipados'] as const;
export type StorePlatform = typeof STORE_PLATFORMS[number];
export const STORE_SEARCH_MAX_LIMIT = 25;
export const STORE_LOOKUP_MAX_STORE_IDS = 200;
export const STORE_LOOKUP_MAX_BUNDLE_IDS = 50;
export const STORE_TERM_MIN = 2;
export const STORE_TERM_MAX = 100;
export const STOREFRONT_RE = /^[a-z]{2}$/;
export const STORE_ID_RE = /^[0-9]{1,20}$/;
const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
const OS_VERSION_RE = /^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/;
/** The icon hosts of Apple's CDN (the CHECK of app_store_metadata.icon_url says the same). */
const ICON_RE = /^https:\/\/[a-z0-9-]+\.mzstatic\.com\//;

export type StoreLookupQuery = { storeIds: string[] } | { bundleIds: string[] };
export type StoreProviderName = AppStoreSearchResult['provider'];

/** A provider's record: an AppStoreSearchResult without the tenant's fields (null until storeMetadata fills them),
 *  and the useful fields of the provider's answer (raw, stored in app_store_metadata). */
export interface StoreRecord extends AppStoreSearchResult {
  raw: Record<string, unknown>;
}

export interface AppStoreMetadataProvider {
  name: StoreProviderName;
  /** At most STORE_SEARCH_MAX_LIMIT results. */
  search(term: string, storefront: string, platform: StorePlatform, limit: number): Promise<StoreRecord[]>;
  /** At most 200 App Store ids or 50 bundle ids. */
  lookup(q: StoreLookupQuery, storefront: string): Promise<StoreRecord[]>;
}

// ── Errors ─────────────────────────────────────────────────────────────────────

export type StoreSearchErrorCode = 'storeSearchUnavailable' | 'storeSearchBusy' | 'storeSearchFailed' | 'invalidRequest';

/** A refusal of the search: unavailable (provider off or absent), busy (bucket empty, 429 of the provider, per user
 *  window: retryAfterMs), failed (the provider could not be reached or answered something unreadable). */
export class StoreSearchError extends Error {
  readonly code: StoreSearchErrorCode;
  readonly retryAfterMs: number | null;
  constructor(code: StoreSearchErrorCode, message: string, retryAfterMs: number | null = null) {
    super(message);
    this.code = code;
    this.retryAfterMs = retryAfterMs;
    this.name = 'StoreSearchError';
  }
}

export function isStoreSearchError(err: unknown): err is StoreSearchError {
  return err instanceof StoreSearchError;
}

/** A provider's own failure: rate limited (its 429, with its Retry-After) or failed. */
export class StoreProviderError extends Error {
  readonly kind: 'rateLimited' | 'failed';
  readonly retryAfterMs: number | null;
  constructor(kind: 'rateLimited' | 'failed', message: string, retryAfterMs: number | null = null) {
    super(message);
    this.kind = kind;
    this.retryAfterMs = retryAfterMs;
    this.name = 'StoreProviderError';
  }
}

// ── Checks of a provider's values ──────────────────────────────────────────────

/** A display text: control characters removed, trimmed, bounded; null when empty. */
export function cleanText(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null;
  // eslint-disable-next-line no-control-regex
  const s = v.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return s ? s.slice(0, max) : null;
}

/** An icon URL kept only when HTTPS on *.mzstatic.com (and at most 1024 characters). */
export function cleanIconUrl(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 1024) return null;
  let u: URL;
  try { u = new URL(v); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.port) return null;
  const s = u.toString();
  return ICON_RE.test(s) && /^[a-z0-9-]+\.mzstatic\.com$/.test(u.hostname) ? s : null;
}

const cleanBundleId = (v: unknown): string | null => (typeof v === 'string' && BUNDLE_ID_RE.test(v) ? v : null);
const cleanOsVersion = (v: unknown): string | null => (typeof v === 'string' && OS_VERSION_RE.test(v.trim()) ? v.trim() : null);

/** The platforms (ios, ipados) of the device names of the App Store (iPhone…, iPod…, iPad…). */
export function platformsOfDevices(devices: readonly string[] | undefined, fallback: StorePlatform | null = null): string[] {
  const out = new Set<string>();
  for (const d of devices ?? []) {
    if (/^(iPhone|iPod)/i.test(d)) out.add('ios');
    else if (/^iPad/i.test(d)) out.add('ipados');
  }
  if (out.size === 0 && fallback) out.add(fallback);
  return STORE_PLATFORMS.filter((p) => out.has(p));
}

/** A search term as the cache keys it: NFKC, lower case, inner blanks collapsed. */
export function normalizeTerm(term: string): string {
  return term.normalize('NFKC').toLowerCase().replace(/\s+/g, ' ').trim();
}

/** Is this a search term the routes accept (2 to 100 characters once trimmed)? */
export function validTerm(term: unknown): term is string {
  if (typeof term !== 'string') return false;
  const t = term.trim();
  return t.length >= STORE_TERM_MIN && t.length <= STORE_TERM_MAX;
}

function checkLookup(q: StoreLookupQuery): void {
  if ('storeIds' in q) {
    if (q.storeIds.length > STORE_LOOKUP_MAX_STORE_IDS || q.storeIds.some((s) => !STORE_ID_RE.test(s))) {
      throw new StoreSearchError('invalidRequest', `at most ${STORE_LOOKUP_MAX_STORE_IDS} App Store ids`);
    }
  } else if (q.bundleIds.length > STORE_LOOKUP_MAX_BUNDLE_IDS || q.bundleIds.some((b) => !BUNDLE_ID_RE.test(b))) {
    throw new StoreSearchError('invalidRequest', `at most ${STORE_LOOKUP_MAX_BUNDLE_IDS} bundle ids`);
  }
}

function checkStorefront(storefront: string): void {
  if (!STOREFRONT_RE.test(storefront)) throw new StoreSearchError('invalidRequest', 'invalid storefront');
}

/** A provider's call: its 429 is rateLimited, anything else that fails is failed. */
async function providerGet(url: string, o: { allowedHosts: string[]; lab: boolean; transport?: OutboundTransport; headers?: Record<string, string> }): Promise<unknown> {
  let r: Awaited<ReturnType<typeof outboundGetJson>>;
  try {
    r = await outboundGetJson(url, { allowedHosts: o.allowedHosts, lab: o.lab, transport: o.transport, headers: o.headers });
  } catch (err) {
    throw new StoreProviderError('failed', isOutboundError(err) ? `${err.kind}: ${err.message}` : 'provider call failed');
  }
  if (r.status === 429) throw new StoreProviderError('rateLimited', 'the provider asks to wait', r.retryAfterMs);
  if (r.status === 404) return null;
  if (r.status < 200 || r.status >= 300) throw new StoreProviderError('failed', `provider status ${r.status}`, r.retryAfterMs);
  return r.json;
}

// ── iTunes Search API (interim, D1 B) ──────────────────────────────────────────

export const ITUNES_HOST = 'itunes.apple.com';
const ITUNES_BASE = `https://${ITUNES_HOST}`;

/** The fields of an iTunes record that are read; anything else is ignored (never stored). */
const ItunesItem = z.object({
  wrapperType: z.string().optional(),
  kind: z.string().optional(),
  trackId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  bundleId: z.string().max(255).optional(),
  trackName: z.string().min(1).max(1024),
  sellerName: z.string().max(1024).optional(),
  artistName: z.string().max(1024).optional(),
  artworkUrl512: z.string().max(2048).optional(),
  artworkUrl100: z.string().max(2048).optional(),
  artworkUrl60: z.string().max(2048).optional(),
  supportedDevices: z.array(z.string().max(128)).max(500).optional(),
  minimumOsVersion: z.string().max(32).optional(),
  version: z.string().max(256).optional(),
  price: z.number().nonnegative().optional(),
  formattedPrice: z.string().max(64).optional(),
  currency: z.string().max(8).optional(),
});
const ItunesAnswer = z.object({ resultCount: z.number().int().nonnegative().optional(), results: z.array(z.unknown()).max(500) });

/** One iTunes record as a StoreRecord, or null when it is not a usable app (wrong shape, not software). */
export function parseItunesItem(raw: unknown, storefront: string, fallback: StorePlatform | null = null): StoreRecord | null {
  const r = ItunesItem.safeParse(raw);
  if (!r.success) return null;
  const i = r.data;
  if (i.wrapperType !== undefined && i.wrapperType !== 'software') return null;
  if (i.kind !== undefined && i.kind !== 'software') return null;
  const storeId = String(i.trackId);
  const name = cleanText(i.trackName, 255);
  if (!STORE_ID_RE.test(storeId) || !name) return null;
  const free = typeof i.price === 'number' ? i.price === 0 : null;
  const record: StoreRecord = {
    storeId,
    bundleId: cleanBundleId(i.bundleId),
    name,
    seller: cleanText(i.sellerName ?? i.artistName, 255),
    iconUrl: cleanIconUrl(i.artworkUrl512) ?? cleanIconUrl(i.artworkUrl100) ?? cleanIconUrl(i.artworkUrl60),
    supportedPlatforms: platformsOfDevices(i.supportedDevices, fallback),
    minimumOsVersion: cleanOsVersion(i.minimumOsVersion),
    version: cleanText(i.version, 64),
    free,
    provider: 'itunes',
    inCatalogAppId: null,
    vppLicenses: null,
    raw: {},
  };
  // The useful fields only (never the description, the screenshots, the reviews: 64 KiB at most once stored).
  record.raw = {
    trackId: i.trackId, bundleId: record.bundleId, trackName: record.name, sellerName: record.seller, version: record.version,
    minimumOsVersion: record.minimumOsVersion, price: i.price ?? null, currency: cleanText(i.currency, 8),
    supportedDevices: (i.supportedDevices ?? []).slice(0, 100), storefront,
  };
  return record;
}

export function parseItunesAnswer(json: unknown, storefront: string, fallback: StorePlatform | null = null): StoreRecord[] {
  if (json === null || json === undefined) return [];
  const a = ItunesAnswer.safeParse(json);
  if (!a.success) throw new StoreProviderError('failed', 'unreadable answer of the provider');
  const seen = new Set<string>();
  const out: StoreRecord[] = [];
  for (const raw of a.data.results) {
    const rec = parseItunesItem(raw, storefront, fallback);
    if (rec && !seen.has(rec.storeId)) { seen.add(rec.storeId); out.push(rec); }
  }
  return out;
}

export interface ItunesProviderOptions {
  /** Laboratory only (APP_STORE_METADATA_LAB_BASE_URL at the stage lab): the base of a local fake provider. */
  labBaseUrl?: string | null;
  transport?: OutboundTransport;
}

export function createItunesProvider(o: ItunesProviderOptions = {}): AppStoreMetadataProvider {
  const lab = !!o.labBaseUrl;
  const base = (o.labBaseUrl || ITUNES_BASE).replace(/\/+$/, '');
  const allowedHosts = [new URL(base).hostname];
  const get = (path: string, params: Record<string, string>) =>
    providerGet(`${base}${path}?${new URLSearchParams(params).toString()}`, { allowedHosts, lab, transport: o.transport });
  return {
    name: 'itunes',
    async search(term, storefront, platform, limit) {
      checkStorefront(storefront);
      const n = Math.max(1, Math.min(STORE_SEARCH_MAX_LIMIT, Math.trunc(limit) || STORE_SEARCH_MAX_LIMIT));
      // Only the term and the country leave the instance.
      const json = await get('/search', { term: term.trim(), country: storefront, entity: platform === 'ipados' ? 'iPadSoftware' : 'software', limit: String(n) });
      return parseItunesAnswer(json, storefront, platform).slice(0, n);
    },
    async lookup(q, storefront) {
      checkStorefront(storefront);
      checkLookup(q);
      const ids = 'storeIds' in q ? q.storeIds : q.bundleIds;
      if (ids.length === 0) return [];
      const json = await get('/lookup', { ['storeIds' in q ? 'id' : 'bundleId']: ids.join(','), country: storefront });
      return parseItunesAnswer(json, storefront);
    },
  };
}

// ── Apps and Books Metadata API (E4) ───────────────────────────────────────────
// Active only when the instance secret apps_metadata_key holds the key (JSON {keyId, issuerId, privateKey (PKCS#8
// PEM, EC P-256)}): a JWT ES256 of 20 minutes at most signs every call. Paths and answer shape to confirm on Apple's
// documentation (research/05 l.562) once the E4 key exists: they are constants here, and the answer is read
// defensively (a record whose shape is not the expected one is dropped). Never called by the tests.

export const ABM_METADATA_HOST = 'api.ent.apple.com';
/** To confirm on Apple's documentation: the catalog of a storefront, apps by ids or bundle ids. */
export const ABM_METADATA_LOOKUP_PATH = '/v1/catalog/{storefront}/apps';
/** To confirm on Apple's documentation: the search of a storefront (apps only). */
export const ABM_METADATA_SEARCH_PATH = '/v1/catalog/{storefront}/search';
const ABM_JWT_TTL_SECONDS = 20 * 60;

export interface AbmMetadataKey {
  keyId: string;
  issuerId: string;
  privateKey: KeyObject;
}

/** The vault's secret (JSON) as a key, or null when it is not a usable EC P-256 key. */
export function parseAbmMetadataKey(secret: string | null): AbmMetadataKey | null {
  if (!secret) return null;
  try {
    const j = JSON.parse(secret) as { keyId?: unknown; issuerId?: unknown; privateKey?: unknown };
    if (typeof j.keyId !== 'string' || !/^[A-Za-z0-9]{1,64}$/.test(j.keyId)) return null;
    if (typeof j.issuerId !== 'string' || !/^[A-Za-z0-9.-]{1,128}$/.test(j.issuerId)) return null;
    if (typeof j.privateKey !== 'string') return null;
    const privateKey = createPrivateKey({ key: j.privateKey, format: 'pem' });
    if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return null;
    return { keyId: j.keyId, issuerId: j.issuerId, privateKey };
  } catch {
    return null;
  }
}

const b64url = (b: Buffer | string): string => Buffer.from(b).toString('base64url');

/** A JWT ES256 (header kid, claims iss, iat, exp) signed with the key. */
export function signAbmJwt(key: AbmMetadataKey, nowSeconds = Math.floor(Date.now() / 1000)): string {
  const header = b64url(JSON.stringify({ alg: 'ES256', kid: key.keyId, typ: 'JWT' }));
  const claims = b64url(JSON.stringify({ iss: key.issuerId, iat: nowSeconds, exp: nowSeconds + ABM_JWT_TTL_SECONDS }));
  const sig = cryptoSign('sha256', Buffer.from(`${header}.${claims}`), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  return `${header}.${claims}.${b64url(sig)}`;
}

const AbmPlatformAttrs = z.object({
  bundleId: z.string().max(255).optional(),
  minimumOSVersion: z.string().max(32).optional(),
  artwork: z.object({ url: z.string().max(2048) }).partial().optional(),
  versionHistory: z.array(z.object({ versionDisplay: z.string().max(256).optional() })).max(1000).optional(),
}).partial();
const AbmItem = z.object({
  id: z.string().regex(STORE_ID_RE),
  attributes: z.object({
    name: z.string().min(1).max(1024),
    artistName: z.string().max(1024).optional(),
    deviceFamilies: z.array(z.string().max(64)).max(32).optional(),
    offers: z.array(z.object({ price: z.number().nonnegative().optional() }).partial()).max(16).optional(),
    platformAttributes: z.record(z.string(), AbmPlatformAttrs).optional(),
  }),
});

/** One record of the Metadata API as a StoreRecord, or null when its shape is not the expected one. */
export function parseAbmItem(raw: unknown, storefront: string): StoreRecord | null {
  const r = AbmItem.safeParse(raw);
  if (!r.success) return null;
  const a = r.data.attributes;
  const pa = a.platformAttributes?.ios ?? Object.values(a.platformAttributes ?? {})[0] ?? {};
  const name = cleanText(a.name, 255);
  if (!name) return null;
  const families = a.deviceFamilies ?? [];
  const platforms = STORE_PLATFORMS.filter((p) => (p === 'ios' ? families.some((f) => /^(iphone|ipod)$/i.test(f)) : families.some((f) => /^ipad$/i.test(f))));
  const icon = typeof pa.artwork?.url === 'string' ? pa.artwork.url.replace('{w}', '512').replace('{h}', '512').replace('{f}', 'png') : null;
  const price = a.offers?.[0]?.price;
  const rec: StoreRecord = {
    storeId: r.data.id, bundleId: cleanBundleId(pa.bundleId), name, seller: cleanText(a.artistName, 255), iconUrl: cleanIconUrl(icon),
    supportedPlatforms: platforms, minimumOsVersion: cleanOsVersion(pa.minimumOSVersion),
    version: cleanText(pa.versionHistory?.[0]?.versionDisplay, 64), free: typeof price === 'number' ? price === 0 : null,
    provider: 'abm_metadata', inCatalogAppId: null, vppLicenses: null, raw: {},
  };
  rec.raw = { id: rec.storeId, bundleId: rec.bundleId, name: rec.name, artistName: rec.seller, deviceFamilies: families.slice(0, 32),
    minimumOSVersion: rec.minimumOsVersion, version: rec.version, price: price ?? null, storefront };
  return rec;
}

const AbmAnswer = z.object({
  data: z.array(z.unknown()).max(500).optional(),
  results: z.object({ apps: z.object({ data: z.array(z.unknown()).max(500) }).partial().optional() }).partial().optional(),
});

export function parseAbmAnswer(json: unknown, storefront: string): StoreRecord[] {
  if (json === null || json === undefined) return [];
  const a = AbmAnswer.safeParse(json);
  if (!a.success) throw new StoreProviderError('failed', 'unreadable answer of the provider');
  const items = a.data.data ?? a.data.results?.apps?.data ?? [];
  const seen = new Set<string>();
  const out: StoreRecord[] = [];
  for (const raw of items) {
    const rec = parseAbmItem(raw, storefront);
    if (rec && !seen.has(rec.storeId)) { seen.add(rec.storeId); out.push(rec); }
  }
  return out;
}

export interface AbmProviderOptions {
  /** The key of the vault (apps_metadata_key), read at each call (a key removed stops the provider at once). */
  loadKey: () => Promise<AbmMetadataKey | null>;
  transport?: OutboundTransport;
}

export function createAbmMetadataProvider(o: AbmProviderOptions): AppStoreMetadataProvider {
  const base = `https://${ABM_METADATA_HOST}`;
  const call = async (path: string, params: Record<string, string>): Promise<unknown> => {
    const key = await o.loadKey();
    if (!key) throw new StoreSearchError('storeSearchUnavailable', 'the Apps and Books Metadata key is not configured');
    return providerGet(`${base}${path}?${new URLSearchParams(params).toString()}`, {
      allowedHosts: [ABM_METADATA_HOST], lab: false, transport: o.transport, headers: { authorization: `Bearer ${signAbmJwt(key)}` },
    });
  };
  const pathOf = (tpl: string, storefront: string) => tpl.replace('{storefront}', storefront);
  return {
    name: 'abm_metadata',
    async search(term, storefront, platform, limit) {
      checkStorefront(storefront);
      const n = Math.max(1, Math.min(STORE_SEARCH_MAX_LIMIT, Math.trunc(limit) || STORE_SEARCH_MAX_LIMIT));
      const json = await call(pathOf(ABM_METADATA_SEARCH_PATH, storefront),
        { term: term.trim(), types: 'apps', limit: String(n), platform: platform === 'ipados' ? 'ipad' : 'iphone' });
      return parseAbmAnswer(json, storefront).slice(0, n);
    },
    async lookup(q, storefront) {
      checkStorefront(storefront);
      checkLookup(q);
      const ids = 'storeIds' in q ? q.storeIds : q.bundleIds;
      if (ids.length === 0) return [];
      const json = await call(pathOf(ABM_METADATA_LOOKUP_PATH, storefront),
        'storeIds' in q ? { ids: ids.join(','), platform: 'iphone' } : { 'filter[bundleId]': ids.join(','), platform: 'iphone' });
      return parseAbmAnswer(json, storefront);
    },
  };
}

// ── Choice of the provider ─────────────────────────────────────────────────────

export const STORE_PROVIDER_SETTINGS = ['auto', 'itunes', 'abm', 'off'] as const;
export type StoreProviderSetting = typeof STORE_PROVIDER_SETTINGS[number];

export function parseProviderSetting(v: unknown): StoreProviderSetting | null {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return (STORE_PROVIDER_SETTINGS as readonly string[]).includes(s) ? s as StoreProviderSetting : null;
}

/**
 * The provider in force: the instance override (app_config apps.metadata_provider) when it is a valid value, else
 * APP_STORE_METADATA_PROVIDER. auto: the Metadata API when its key is in the vault, else iTunes; abm without the key:
 * none (the search answers 503 storeSearchUnavailable); off: none.
 */
export function selectProviderName(env: StoreProviderSetting, instance: StoreProviderSetting | null, abmKeyPresent: boolean): StoreProviderName | null {
  const s = instance ?? env;
  if (s === 'off') return null;
  if (s === 'itunes') return 'itunes';
  if (s === 'abm') return abmKeyPresent ? 'abm_metadata' : null;
  return abmKeyPresent ? 'abm_metadata' : 'itunes';
}

// ── Rate limits and cache ──────────────────────────────────────────────────────

/** A token bucket: `capacity` calls, refilled evenly over `periodMs`. take() answers 0 (taken) or the wait in ms. */
export class TokenBucket {
  readonly capacity: number;
  readonly periodMs: number;
  private tokens: number;
  private at: number;
  constructor(capacity: number, periodMs: number, now = Date.now()) {
    this.capacity = capacity;
    this.periodMs = periodMs;
    this.tokens = capacity;
    this.at = now;
  }
  private refill(now: number): void {
    if (now > this.at) {
      this.tokens = Math.min(this.capacity, this.tokens + ((now - this.at) * this.capacity) / this.periodMs);
      this.at = now;
    }
  }
  take(now = Date.now()): number {
    this.refill(now);
    if (this.tokens >= 1) { this.tokens -= 1; return 0; }
    return Math.max(1, Math.ceil(((1 - this.tokens) * this.periodMs) / this.capacity));
  }
  /** Empties the bucket until `until` (the provider's 429). */
  drainUntil(until: number, now = Date.now()): void {
    this.refill(now);
    // The next token comes at `until`: (1 - tokens) * periodMs / capacity = until - now.
    this.tokens = Math.min(this.tokens, 1 - ((until - now) * this.capacity) / this.periodMs);
    this.at = now;
  }
}

/** A sliding window per key: `max` hits per `windowMs`. hit() answers 0 (counted) or the wait in ms. */
export class WindowLimiter {
  readonly max: number;
  readonly windowMs: number;
  private readonly hits = new Map<string, number[]>();
  constructor(max: number, windowMs: number) {
    this.max = max;
    this.windowMs = windowMs;
  }
  hit(key: string, now = Date.now()): number {
    if (this.hits.size > 10_000) {
      for (const [k, v] of this.hits) if (!v.length || v[v.length - 1] <= now - this.windowMs) this.hits.delete(k);
    }
    const list = (this.hits.get(key) ?? []).filter((t) => t > now - this.windowMs);
    if (list.length >= this.max) {
      this.hits.set(key, list);
      return Math.max(1, list[0] + this.windowMs - now);
    }
    list.push(now);
    this.hits.set(key, list);
    return 0;
  }
}

/** An LRU cache with a time to live. */
export class LruCache<V> {
  readonly max: number;
  readonly ttlMs: number;
  private readonly map = new Map<string, { v: V; exp: number }>();
  constructor(max: number, ttlMs: number) {
    this.max = max;
    this.ttlMs = ttlMs;
  }
  get size(): number { return this.map.size; }
  get(key: string, now = Date.now()): V | undefined {
    const e = this.map.get(key);
    if (!e) return undefined;
    this.map.delete(key);
    if (e.exp <= now) return undefined;
    this.map.set(key, e);
    return e.v;
  }
  set(key: string, v: V, now = Date.now()): void {
    this.map.delete(key);
    this.map.set(key, { v, exp: now + this.ttlMs });
    while (this.map.size > this.max) {
      const oldest = this.map.keys().next().value;
      if (oldest === undefined) break;
      this.map.delete(oldest);
    }
  }
  clear(): void { this.map.clear(); }
}

export const INSTANCE_CALLS_PER_MINUTE = 20;
export const USER_SEARCHES_PER_MINUTE = 30;
export const SEARCH_CACHE_TTL_MS = 60 * 60_000;
export const SEARCH_CACHE_MAX = 500;
/** A 429 of the provider without a Retry-After: wait a minute. */
const DEFAULT_PROVIDER_WAIT_MS = 60_000;

export interface StoreSearchEngineOptions {
  /** The provider in force (null: none, off or absent). */
  provider: () => Promise<AppStoreMetadataProvider | null>;
  bucket?: TokenBucket;
  users?: WindowLimiter;
  cache?: LruCache<StoreRecord[]>;
  now?: () => number;
}

/** The search and the lookup through the provider in force, under the instance bucket, the per user window and the
 *  search cache. One per process (storeMetadata.ts); the unit tests build their own. */
export class StoreSearchEngine {
  bucket: TokenBucket;
  users: WindowLimiter;
  readonly cache: LruCache<StoreRecord[]>;
  private readonly providerOf: () => Promise<AppStoreMetadataProvider | null>;
  private readonly now: () => number;
  constructor(o: StoreSearchEngineOptions) {
    this.now = o.now ?? Date.now;
    this.providerOf = o.provider;
    this.bucket = o.bucket ?? new TokenBucket(INSTANCE_CALLS_PER_MINUTE, 60_000, this.now());
    this.users = o.users ?? new WindowLimiter(USER_SEARCHES_PER_MINUTE, 60_000);
    this.cache = o.cache ?? new LruCache<StoreRecord[]>(SEARCH_CACHE_MAX, SEARCH_CACHE_TTL_MS);
  }

  /** Empties the cache and gives the limits back their full capacity (tests). */
  reset(): void {
    this.cache.clear();
    this.bucket = new TokenBucket(this.bucket.capacity, this.bucket.periodMs, this.now());
    this.users = new WindowLimiter(this.users.max, this.users.windowMs);
  }

  async provider(): Promise<AppStoreMetadataProvider> {
    const p = await this.providerOf();
    if (!p) throw new StoreSearchError('storeSearchUnavailable', 'no App Store metadata provider is active');
    return p;
  }

  /** Is a provider active? (no call) */
  async available(): Promise<boolean> {
    return (await this.providerOf()) !== null;
  }

  private async call<T>(p: AppStoreMetadataProvider, fn: () => Promise<T>): Promise<T> {
    const wait = this.bucket.take(this.now());
    if (wait > 0) throw new StoreSearchError('storeSearchBusy', 'the App Store provider is busy', wait);
    try {
      return await fn();
    } catch (err) {
      if (err instanceof StoreProviderError) {
        if (err.kind === 'rateLimited') {
          const ms = err.retryAfterMs ?? DEFAULT_PROVIDER_WAIT_MS;
          this.bucket.drainUntil(this.now() + ms, this.now());
          throw new StoreSearchError('storeSearchBusy', `${p.name} asks to wait`, ms);
        }
        throw new StoreSearchError('storeSearchFailed', `${p.name}: ${err.message}`, err.retryAfterMs);
      }
      throw err;
    }
  }

  /** A search of `userKey` (a user: 30 a minute), from the cache when it holds the same search of the last hour. */
  async search(userKey: string, term: string, storefront: string, platform: StorePlatform, limit = STORE_SEARCH_MAX_LIMIT): Promise<{ results: StoreRecord[]; cached: boolean }> {
    if (!validTerm(term)) throw new StoreSearchError('invalidRequest', `the term has ${STORE_TERM_MIN} to ${STORE_TERM_MAX} characters`);
    checkStorefront(storefront);
    if (!(STORE_PLATFORMS as readonly string[]).includes(platform)) throw new StoreSearchError('invalidRequest', 'invalid platform');
    const p = await this.provider();
    const userWait = this.users.hit(userKey, this.now());
    if (userWait > 0) throw new StoreSearchError('storeSearchBusy', 'too many searches: wait a moment', userWait);
    const n = Math.max(1, Math.min(STORE_SEARCH_MAX_LIMIT, Math.trunc(limit) || STORE_SEARCH_MAX_LIMIT));
    const key = `${p.name}|${storefront}|${platform}|${n}|${normalizeTerm(term)}`;
    const hit = this.cache.get(key, this.now());
    if (hit) return { results: hit, cached: true };
    const results = await this.call(p, () => p.search(term, storefront, platform, n));
    this.cache.set(key, results, this.now());
    return { results, cached: false };
  }

  /** A lookup at the provider (the table app_store_metadata is read before by storeMetadata.ts). */
  async lookup(q: StoreLookupQuery, storefront: string): Promise<StoreRecord[]> {
    checkStorefront(storefront);
    checkLookup(q);
    const p = await this.provider();
    if (('storeIds' in q ? q.storeIds : q.bundleIds).length === 0) return [];
    return this.call(p, () => p.lookup(q, storefront));
  }
}
