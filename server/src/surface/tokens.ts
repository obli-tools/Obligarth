import { randomBytes } from 'node:crypto';
import { db } from '../db';
import { asNone, type DbActor } from '../db/context';
import { logger } from '../utils/logger';
import { vault } from '../vault';
import { isInstanceSecretName, registerInstanceSecretName } from '../vault/registry';
import {
  DOWNLOAD_TOKEN_TTL_SECONDS, DOWNLOAD_URL_KEY_SECRET, MAX_TOKEN_LENGTH, nowSeconds, signWithKey, verifyWithKey,
  type DownloadClaims, type DownloadExpectation, type DownloadTokenMode, type DownloadTokenSigner,
} from './tokenCodec';

export {
  DOWNLOAD_TOKEN_TTL_SECONDS, DOWNLOAD_URL_KEY_SECRET, MAX_TOKEN_LENGTH, signWithKey, verifyWithKey,
  type DownloadClaims, type DownloadExpectation, type DownloadTokenMode, type DownloadTokenSigner,
};

// =============================================================================
// The signed URLs of the device surface (P0-7 §4.3, T6; coordination C6): a token a device presents, in the query
// string, to download what the server delivers to it (the manifest and the IPA of an internal app). Two modes:
//   hmac    (here) stateless: 'd.v.e.s', four base64url parts:
//             d  the device (its internal id, decimal),
//             v  the version (the 16 bytes of its UUID),
//             e  the expiry (seconds since the epoch, decimal),
//             s  HMAC-SHA256(instance key, `${tenantId}|${deviceId}|${versionUuid}|${e}`).
//           The tenant is not in the token: it is the tenant of the key of the URL (/t/<key>/…), so the token of
//           another tenant never verifies. Valid 15 days (beyond the 14 days a command lives). The key is the vault's
//           instance secret apps_download_url_key (32 random bytes, base64), created at its first use.
//   stored  (P0-3, not here): a random token whose hash is kept in the database (revocable one by one); the same
//           sign / verify contract, DownloadTokenMode names it.
// A token is never logged: the surface logs its route template only. The comparison of the signature is in constant
// time (utils/safeCompare.ts).
// =============================================================================

const ACTOR: DbActor = Object.freeze({ type: 'job', name: 'surface.download-key' }) as DbActor;

// ── The instance key of the HMAC mode ────────────────────────────────────────────

let cachedKey: Buffer | null = null;

export function registerDownloadUrlKeySecretName(): void {
  if (!isInstanceSecretName(DOWNLOAD_URL_KEY_SECRET)) {
    registerInstanceSecretName(DOWNLOAD_URL_KEY_SECRET, 'HMAC key that signs the download URLs of the device surface (internal apps: manifest and IPA)');
  }
}

const keyOf = (b64value: string): Buffer | null => {
  const k = Buffer.from(b64value.trim(), 'base64');
  return k.length >= 32 ? k : null;
};

/**
 * The instance key, created at its first use (32 random bytes): read and created under one advisory lock, so that two
 * processes starting together never sign with two keys. Cached in memory.
 */
export async function downloadUrlKey(): Promise<Buffer> {
  if (cachedKey) return cachedKey;
  registerDownloadUrlKeySecretName();
  const key = await asNone(ACTOR, () => db.transaction(async (trx) => {
    await trx.raw('SELECT pg_advisory_xact_lock(hashtext(?))', [`instance_secret:${DOWNLOAD_URL_KEY_SECRET}`]);
    const stored = await vault.getInstanceSecret(DOWNLOAD_URL_KEY_SECRET, { trx });
    const k = stored ? keyOf(stored) : null;
    if (k) return k;
    const fresh = randomBytes(32);
    await vault.setInstanceSecret(DOWNLOAD_URL_KEY_SECRET, fresh.toString('base64'), { userId: null }, { trx });
    logger.info('download URL key created');
    return fresh;
  }));
  cachedKey = key;
  return key;
}

/** Tests only: forget the cached key. */
export function resetDownloadUrlKeyForTests(): void {
  cachedKey = null;
}

/** The HMAC mode, with the instance key. */
export const hmacDownloadSigner: DownloadTokenSigner = {
  mode: 'hmac',
  async sign(c) {
    const now = c.now ?? nowSeconds();
    return signWithKey(await downloadUrlKey(), { ...c, expiresAt: now + DOWNLOAD_TOKEN_TTL_SECONDS });
  },
  async verify(token, expect) {
    // Malformed tokens are refused before the key is read.
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LENGTH) return null;
    return verifyWithKey(await downloadUrlKey(), token, expect);
  },
};

/** The signer of a mode ('stored' comes with P0-3). */
export function downloadSigner(mode: DownloadTokenMode = 'hmac'): DownloadTokenSigner {
  if (mode === 'hmac') return hmacDownloadSigner;
  throw new Error('download token mode "stored" is not available yet (P0-3)');
}

/** A signed token for a device and a version (the HMAC mode). */
export function signDownload(c: { tenantId: number; deviceId: number; versionUuid: string; now?: number }): Promise<string> {
  return downloadSigner().sign(c);
}

/** The claims of a token, or null whatever the reason of the refusal (the HMAC mode). */
export function verifyDownload(token: unknown, expect: DownloadExpectation): Promise<DownloadClaims | null> {
  return downloadSigner().verify(token, expect);
}
