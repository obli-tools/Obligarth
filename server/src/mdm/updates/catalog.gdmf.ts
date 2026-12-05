import { createHash, X509Certificate } from 'node:crypto';
import { z } from 'zod';
import { OS_FAMILIES, OS_RELEASE_SET_KINDS, type OsFamily, type OsReleaseSetKind } from '@obligarth/shared';
import { isOutboundError, outboundGetJson, type OutboundTransport } from '../../utils/outboundHttp';
import { APPLE_ROOT_CA_PEM, APPLE_ROOT_CA_SHA256 } from './apple-root-ca';

// =============================================================================
// The GDMF client of the catalog of Apple OS releases (P0-8 §4, T2; decision D-OSU-9).
//   - fetchGdmf: GET https://gdmf.apple.com/v2/pmv through utils/outboundHttp (allow-list gdmf.apple.com, no redirect,
//     15 s, 8 MiB at most, a circuit breaker), the TLS connection pinned to the Apple root of apple-root-ca.ts:
//     "Apple Root CA", SHA-256 B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24
//     (any other chain is refused, the default store is never consulted). The laboratory switch (OS_CATALOG_LAB_*,
//     the stage lab only) points it at a local fake with its own pinned authority.
//   - parseGdmf: pure and tolerant (the format is not contractual): PublicAssetSets (set kind 'public') and AssetSets
//     ('asset'), keyed by family (iOS, macOS, tvOS, visionOS; any other key ignored, e.g.
//     PublicBackgroundSecurityImprovements or a new family), each entry { ProductVersion, Build, PostingDate,
//     ExpirationDate?, SupportedDevices[] }. An invalid entry is ignored and counted; the copies of one release
//     (same version and build in one set, which the feed has) are merged, their devices united; SupportedDevices is
//     cut to 2 000 and a set to 5 000 entries (the bounds of os_catalog_apply).
// Errors carry a code only (obligarth.os_catalog_state.last_error_code: ^[a-z0-9_.]{1,48}$), never a text of Apple.
// =============================================================================

export const GDMF_URL = 'https://gdmf.apple.com/v2/pmv';
export const GDMF_HOST = 'gdmf.apple.com';
export const GDMF_TIMEOUT_MS = 15_000;
export const GDMF_MAX_BYTES = 8 * 1024 * 1024;
export const GDMF_MAX_DEVICES = 2_000;
export const GDMF_MAX_ENTRIES_PER_SET = 5_000;

const SET_KEYS: Record<string, OsReleaseSetKind> = { PublicAssetSets: 'public', AssetSets: 'asset' };
const VERSION_RE = /^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$/;
const BUILD_RE = /^[0-9A-Za-z]{1,32}$/;
const DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const DEVICE_RE = /^[A-Za-z0-9,._-]{1,64}$/;

export class GdmfError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.code = code;
    this.name = 'GdmfError';
  }
}

/** One release of the feed, in the shape of os_catalog_apply's rows (plus its family and set kind). */
export interface GdmfRelease {
  family: OsFamily;
  setKind: OsReleaseSetKind;
  productVersion: string;
  build: string;
  /** YYYY-MM-DD */
  postingDate: string;
  expirationDate: string | null;
  supportedDevices: string[];
}

export interface GdmfParseResult {
  releases: GdmfRelease[];
  /** Releases kept per "family:setKind". */
  counts: Record<string, number>;
  /** Entries ignored (invalid, or beyond the bound of a set). */
  rejected: number;
  /** Keys of a set that are not a known family (ignored). */
  unknownFamilies: number;
}

const isRealDate = (s: string): boolean => {
  if (!DATE_RE.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
};

const DateString = z.string().refine(isRealDate);
const Entry = z.object({
  ProductVersion: z.string().regex(VERSION_RE),
  Build: z.string().regex(BUILD_RE),
  PostingDate: DateString,
  ExpirationDate: DateString.nullish(),
  SupportedDevices: z.array(z.unknown()).nullish(),
}).passthrough();

/** Parse the body of /v2/pmv (a JSON text or an already parsed value). Throws GdmfError on a body that is not a feed. */
export function parseGdmf(body: unknown): GdmfParseResult {
  let doc: unknown = body;
  if (typeof body === 'string' || Buffer.isBuffer(body)) {
    try {
      doc = JSON.parse(body.toString());
    } catch {
      throw new GdmfError('gdmf.not_json', 'the answer is not JSON');
    }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new GdmfError('gdmf.bad_format', 'the answer is not an object');
  const root = doc as Record<string, unknown>;
  if (!Object.keys(SET_KEYS).some((k) => root[k] && typeof root[k] === 'object' && !Array.isArray(root[k]))) {
    throw new GdmfError('gdmf.bad_format', 'no asset set in the answer');
  }
  const out: GdmfRelease[] = [];
  const counts: Record<string, number> = {};
  let rejected = 0;
  let unknownFamilies = 0;
  for (const [setKey, setKind] of Object.entries(SET_KEYS)) {
    const set = root[setKey];
    if (!set || typeof set !== 'object' || Array.isArray(set)) continue;
    for (const [family, entries] of Object.entries(set as Record<string, unknown>)) {
      if (!(OS_FAMILIES as readonly string[]).includes(family)) {
        unknownFamilies++;
        continue;
      }
      if (!Array.isArray(entries)) {
        rejected++;
        continue;
      }
      const byKey = new Map<string, GdmfRelease>();
      for (const raw of entries) {
        const p = Entry.safeParse(raw);
        if (!p.success) {
          rejected++;
          continue;
        }
        const devices = (p.data.SupportedDevices ?? []).filter((d): d is string => typeof d === 'string' && DEVICE_RE.test(d));
        const key = `${p.data.ProductVersion}|${p.data.Build}`;
        const prev = byKey.get(key);
        if (prev) {
          // A copy of a release already seen: its devices united, the latest dates kept.
          const all = new Set(prev.supportedDevices);
          for (const d of devices) all.add(d);
          prev.supportedDevices = [...all].slice(0, GDMF_MAX_DEVICES);
          if (p.data.PostingDate > prev.postingDate) prev.postingDate = p.data.PostingDate;
          const exp = p.data.ExpirationDate ?? null;
          if (exp && (!prev.expirationDate || exp > prev.expirationDate)) prev.expirationDate = exp;
          continue;
        }
        if (byKey.size >= GDMF_MAX_ENTRIES_PER_SET) {
          rejected++;
          continue;
        }
        byKey.set(key, {
          family: family as OsFamily, setKind, productVersion: p.data.ProductVersion, build: p.data.Build,
          postingDate: p.data.PostingDate, expirationDate: p.data.ExpirationDate ?? null,
          supportedDevices: [...new Set(devices)].slice(0, GDMF_MAX_DEVICES),
        });
      }
      if (byKey.size) {
        counts[`${family}:${setKind}`] = byKey.size;
        out.push(...byKey.values());
      }
    }
  }
  return { releases: out, counts, rejected, unknownFamilies };
}

/** The rows of os_catalog_apply, per family and set kind (only the groups the feed has: an absent group is kept). */
export function groupForApply(releases: readonly GdmfRelease[]): Array<{ family: OsFamily; setKind: OsReleaseSetKind; rows: Array<Record<string, unknown>> }> {
  const groups = new Map<string, { family: OsFamily; setKind: OsReleaseSetKind; rows: Array<Record<string, unknown>> }>();
  for (const r of releases) {
    if (!(OS_RELEASE_SET_KINDS as readonly string[]).includes(r.setKind)) continue;
    const key = `${r.family}:${r.setKind}`;
    let g = groups.get(key);
    if (!g) groups.set(key, g = { family: r.family, setKind: r.setKind, rows: [] });
    g.rows.push({ productVersion: r.productVersion, build: r.build, postingDate: r.postingDate, expirationDate: r.expirationDate, supportedDevices: r.supportedDevices });
  }
  return [...groups.values()];
}

/** SHA-256 (hex) of a feed, over its parsed value serialized again (the stored fingerprint of the last body). */
export function gdmfSha256(json: unknown): string {
  return createHash('sha256').update(JSON.stringify(json)).digest('hex');
}

let rootChecked = false;
/** The embedded root must be the one named above: a mistaken edit of apple-root-ca.ts is refused, not trusted. */
function appleRoot(): string {
  if (!rootChecked) {
    const fp = new X509Certificate(APPLE_ROOT_CA_PEM).fingerprint256.replace(/:/g, '').toUpperCase();
    if (fp !== APPLE_ROOT_CA_SHA256) throw new GdmfError('gdmf.root_mismatch', 'the embedded Apple root is not the expected one');
    rootChecked = true;
  }
  return APPLE_ROOT_CA_PEM;
}

/** The code of an outbound failure (os_catalog_state.last_error_code). */
export function gdmfErrorCode(err: unknown): string {
  if (err instanceof GdmfError) return err.code;
  if (isOutboundError(err)) {
    if (err.kind === 'badJson') return 'gdmf.not_json';
    if (err.kind === 'network' && err.code && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME|ERR_TLS/.test(err.code)) return 'gdmf.tls_refused';
    return `gdmf.${err.kind.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)}`;
  }
  return 'gdmf.unexpected';
}

export interface FetchGdmfOptions {
  /** Laboratory (the stage lab only, config.osCatalog): a local https origin and its authority (PEM), pinned instead. */
  lab?: { baseUrl: string; ca: string } | null;
  /** Unit tests only. */
  transport?: OutboundTransport;
}

/** GET /v2/pmv under the rules above. Throws GdmfError (codes only). */
export async function fetchGdmf(o: FetchGdmfOptions = {}): Promise<{ json: unknown; sha256: string }> {
  const lab = o.lab ?? null;
  const url = lab ? `${lab.baseUrl.replace(/\/+$/, '')}/v2/pmv` : GDMF_URL;
  const hosts = lab ? [new URL(lab.baseUrl).hostname.toLowerCase()] : [GDMF_HOST];
  let res;
  try {
    res = await outboundGetJson(url, {
      allowedHosts: hosts, timeoutMs: GDMF_TIMEOUT_MS, maxBytes: GDMF_MAX_BYTES, lab: !!lab,
      ca: lab ? lab.ca : appleRoot(), circuit: { failures: 3, openMs: 30 * 60_000 }, transport: o.transport,
    });
  } catch (err) {
    throw new GdmfError(gdmfErrorCode(err), 'GDMF request failed');
  }
  if (res.status !== 200) throw new GdmfError(res.status >= 300 && res.status < 400 ? 'gdmf.redirect' : `gdmf.http_${res.status}`);
  return { json: res.json, sha256: gdmfSha256(res.json) };
}
