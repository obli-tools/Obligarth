import { createHash, createHmac } from 'node:crypto';
import { safeEqualSecret } from '../utils/safeCompare';

// The pure part of the signed download URLs (surface/tokens.ts): the form of a token of the HMAC mode, its signature
// and its verification with a given key. No database: the unit tests load it alone.

/** The instance secret of the HMAC mode (the vault only admits [a-z0-9_] names: 'apps.download_url_key' of the spec). */
export const DOWNLOAD_URL_KEY_SECRET = 'apps_download_url_key';
/** How long a signed URL is valid (beyond the 14 days of an InstallApplication). */
export const DOWNLOAD_TOKEN_TTL_SECONDS = 15 * 24 * 3600;
/** The longest token accepted (the four parts of the HMAC mode are about 100 characters). */
export const MAX_TOKEN_LENGTH = 256;

export type DownloadTokenMode = 'hmac' | 'stored';

/** What a token says, once verified. */
export interface DownloadClaims {
  deviceId: number;
  versionUuid: string;
  /** Seconds since the epoch. */
  expiresAt: number;
}

/** What the verifier expects of a token: the tenant of the URL's key, the version of its path. */
export interface DownloadExpectation {
  tenantId: number;
  versionUuid: string;
  /** Seconds since the epoch (tests). */
  now?: number;
}

/** The contract of a mode (the 'stored' mode of P0-3 implements the same). */
export interface DownloadTokenSigner {
  readonly mode: DownloadTokenMode;
  sign(c: { tenantId: number; deviceId: number; versionUuid: string; now?: number }): Promise<string>;
  verify(token: unknown, expect: DownloadExpectation): Promise<DownloadClaims | null>;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const DEC_RE = /^[1-9][0-9]{0,15}$/;

export const nowSeconds = (): number => Math.floor(Date.now() / 1000);
const b64 = (b: Buffer | string): string => Buffer.from(b).toString('base64url');
const uuidBytes = (uuid: string): Buffer => Buffer.from(uuid.replace(/-/g, ''), 'hex');
const uuidOf = (b: Buffer): string => {
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

/** The signed message: the tenant, the device, the version and the expiry. */
const message = (tenantId: number, deviceId: number, versionUuid: string, e: number): string => `${tenantId}|${deviceId}|${versionUuid}|${e}`;

function check(tenantId: number, deviceId: number, versionUuid: string): string {
  if (!Number.isSafeInteger(tenantId) || tenantId <= 0) throw new Error('download token: tenant');
  if (!Number.isSafeInteger(deviceId) || deviceId <= 0) throw new Error('download token: device');
  const v = String(versionUuid).toLowerCase();
  if (!UUID_RE.test(v)) throw new Error('download token: version');
  return v;
}

/** The token of the HMAC mode with a given key (pure: the unit tests load it). */
export function signWithKey(key: Buffer, c: { tenantId: number; deviceId: number; versionUuid: string; expiresAt: number }): string {
  const v = check(c.tenantId, c.deviceId, c.versionUuid);
  if (!Number.isSafeInteger(c.expiresAt) || c.expiresAt <= 0) throw new Error('download token: expiry');
  const s = createHmac('sha256', key).update(message(c.tenantId, c.deviceId, v, c.expiresAt), 'utf8').digest();
  return [b64(String(c.deviceId)), b64(uuidBytes(v)), b64(String(c.expiresAt)), b64(s)].join('.');
}

/**
 * Verifies a token of the HMAC mode with a given key (pure): its form, the version of the path, the expiry (not
 * passed, not beyond the validity a signature gives) and the signature over the tenant of the URL, compared in
 * constant time. null for every refusal, whatever the reason.
 */
export function verifyWithKey(key: Buffer, token: unknown, expect: DownloadExpectation): DownloadClaims | null {
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) return null;
  const parts = token.split('.');
  if (parts.length !== 4 || parts.some((p) => !B64URL_RE.test(p))) return null;
  const [dPart, vPart, ePart, sPart] = parts;
  const d = Buffer.from(dPart, 'base64url').toString('utf8');
  const vBytes = Buffer.from(vPart, 'base64url');
  const e = Buffer.from(ePart, 'base64url').toString('utf8');
  if (!DEC_RE.test(d) || !DEC_RE.test(e) || vBytes.length !== 16) return null;
  const deviceId = Number(d);
  const expiresAt = Number(e);
  const versionUuid = uuidOf(vBytes);
  if (!Number.isSafeInteger(deviceId) || !Number.isSafeInteger(expiresAt)) return null;
  // The canonical form only (one token per claims): a part encoded otherwise is refused.
  if (b64(d) !== dPart || b64(e) !== ePart || b64(vBytes) !== vPart) return null;
  const want = String(expect.versionUuid ?? '').toLowerCase();
  if (!UUID_RE.test(want) || versionUuid !== want) return null;
  if (!Number.isSafeInteger(expect.tenantId) || expect.tenantId <= 0) return null;
  const now = expect.now ?? nowSeconds();
  if (expiresAt <= now || expiresAt > now + DOWNLOAD_TOKEN_TTL_SECONDS + 300) return null;
  const s = createHmac('sha256', key).update(message(expect.tenantId, deviceId, versionUuid, expiresAt), 'utf8').digest();
  if (!safeEqualSecret(sPart, b64(s))) return null;
  return { deviceId, versionUuid, expiresAt };
}


// ── The 'stored' mode (P0-3 §4.7, T9; P03-D10) ───────────────────────────────────
// A token of 32 bytes in base64url (43 characters, no padding) whose SHA-256 alone is kept in the database, read three
// times at most within the TTL of the challenge it carries. It is derived (HMAC of the instance key over a label that
// names its holder and the moment it was prepared), not drawn at random: the declaration that names it is computed again
// at every synchronisation and must name the same URL, while the database keeps its hash only.

/** The form of a token of the stored mode. */
export const STORED_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
/** How many times the data behind a stored token is served. */
export const STORED_TOKEN_MAX_READS = 3;

/** The token of a holder (pure): HMAC-SHA256(key, label), 32 bytes in base64url. */
export function deriveStoredToken(key: Buffer, label: string): string {
  if (key.length < 32) throw new Error('stored token: key');
  if (typeof label !== 'string' || label.length === 0) throw new Error('stored token: label');
  return createHmac('sha256', key).update(`stored-token|${label}`, 'utf8').digest().toString('base64url');
}

/** What the database keeps of a token: its SHA-256 in hex; null for anything that is not a token of the stored mode. */
export function storedTokenHash(token: unknown): string | null {
  if (typeof token !== 'string' || !STORED_TOKEN_RE.test(token)) return null;
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

const UUID_LOWER_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** The label of the token of a credential asset (pure): its tenant, its issuance and when it was prepared (ms). */
export function assetTokenLabel(tenantId: number, issuanceId: string, preparedAtMs: number): string {
  const id = String(issuanceId).toLowerCase();
  if (!Number.isSafeInteger(tenantId) || tenantId <= 0) throw new Error('stored token: tenant');
  if (!UUID_LOWER_RE.test(id)) throw new Error('stored token: issuance');
  if (!Number.isSafeInteger(preparedAtMs) || preparedAtMs <= 0) throw new Error('stored token: prepared');
  return `pki-asset|${tenantId}|${id}|${preparedAtMs}`;
}
