import { randomBytes } from 'node:crypto';
import type { Knex } from 'knex';
import { db } from '../db';
import { asNone, type DbActor } from '../db/context';
import { withTenantTransaction } from '../db/tenantContext';
import { logger } from '../utils/logger';
import { vault } from '../vault';
import { isInstanceSecretName, registerInstanceSecretName } from '../vault/registry';
import {
  DOWNLOAD_TOKEN_TTL_SECONDS, DOWNLOAD_URL_KEY_SECRET, MAX_TOKEN_LENGTH, STORED_TOKEN_MAX_READS, assetTokenLabel, deriveStoredToken, nowSeconds,
  signWithKey, storedTokenHash, verifyWithKey,
  type DownloadClaims, type DownloadExpectation, type DownloadTokenMode, type DownloadTokenSigner,
} from './tokenCodec';

export {
  DOWNLOAD_TOKEN_TTL_SECONDS, DOWNLOAD_URL_KEY_SECRET, MAX_TOKEN_LENGTH, STORED_TOKEN_MAX_READS, assetTokenLabel, deriveStoredToken, signWithKey,
  storedTokenHash, verifyWithKey,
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
//   stored  (P0-3 §4.7, T9; P03-D10): the token of a DDM credential asset, 32 bytes in base64url whose SHA-256 alone
//           is kept (credential_issuances.asset_token_hash), served three times at most (asset_reads) before the expiry
//           of the challenge it carries (challenge_expires_at). It is derived from the instance key and the issuance
//           (tokenCodec.ts, deriveStoredToken): the declaration naming it is computed again at every synchronisation.
//           The same sign / verify contract, versionUuid naming the issuance.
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

// ── The stored mode (credential assets) ──────────────────────────────────────────

const STORED: DbActor = Object.freeze({ type: 'job', name: 'surface.stored-token' }) as DbActor;

/** The row of an issuance whose asset token was just consumed. */
export interface ConsumedAssetToken {
  id: string;
  device_id: number;
  template_id: string;
  connector_id: string;
  challenge_enc: string | null;
  challenge_expires_at: Date;
  asset_sha256: string | null;
  asset_size: number | null;
  asset_reads: number;
}

/**
 * Consumes one read of a stored token, in the caller's tenant transaction: the issuance of the tenant whose token hash
 * matches, delivered by DDM, ready or delivering, its challenge not expired and read fewer than three times. The read is
 * counted and a ready issuance becomes delivering (the device fetched its asset). null for every refusal (malformed,
 * unknown, expired, read up), whatever the reason. The token itself is never written nor logged.
 */
export async function consumeStoredToken(trx: Knex.Transaction, tenantId: number, token: unknown, now = new Date(), expectId?: string): Promise<ConsumedAssetToken | null> {
  const hash = storedTokenHash(token);
  if (!hash) return null;
  // The expected issuance is part of the condition: a token presented for another issuance consumes no read.
  const res = await trx.raw(`
    UPDATE obligarth.credential_issuances
       SET asset_reads = asset_reads + 1,
           state = CASE WHEN state = 'ready' THEN 'delivering' ELSE state END,
           state_at = CASE WHEN state = 'ready' THEN now() ELSE state_at END
     WHERE tenant_id = ? AND asset_token_hash = ? AND delivered_via = 'ddm' AND state IN ('ready', 'delivering')
       AND asset_reads < ? AND challenge_expires_at > ?${expectId !== undefined ? ' AND id = ?' : ''}
    RETURNING id, device_id, template_id, connector_id, challenge_enc, challenge_expires_at, asset_sha256, asset_size, asset_reads`,
  [tenantId, hash, STORED_TOKEN_MAX_READS, now, ...(expectId !== undefined ? [expectId] : [])]) as { rows: ConsumedAssetToken[] };
  const r = res.rows[0];
  if (!r) return null;
  return {
    ...r, id: String(r.id).toLowerCase(), template_id: String(r.template_id).toLowerCase(), connector_id: String(r.connector_id).toLowerCase(),
    device_id: Number(r.device_id), asset_reads: Number(r.asset_reads), asset_size: r.asset_size === null ? null : Number(r.asset_size),
  };
}

/** The token of an issuance prepared for DDM (derived from the instance key; never stored). */
export async function assetTokenOf(tenantId: number, issuanceId: string, preparedAt: Date): Promise<string> {
  return deriveStoredToken(await downloadUrlKey(), assetTokenLabel(tenantId, issuanceId, preparedAt.getTime()));
}

/** The stored mode: versionUuid names the issuance (credential_issuances.id) of the device. */
export const storedDownloadSigner: DownloadTokenSigner = {
  mode: 'stored',
  async sign(c) {
    const id = String(c.versionUuid).toLowerCase();
    return withTenantTransaction(c.tenantId, STORED, async (trx) => {
      const r = await trx('credential_issuances').where({ tenant_id: c.tenantId, id, device_id: c.deviceId, delivered_via: 'ddm' }).forUpdate()
        .first('prepared_at', 'asset_token_hash') as { prepared_at: Date | null; asset_token_hash: string | null } | undefined;
      if (!r?.prepared_at) throw new Error('stored token: no prepared DDM issuance');
      const token = await assetTokenOf(c.tenantId, id, new Date(r.prepared_at));
      const hash = storedTokenHash(token)!;
      if (r.asset_token_hash !== hash) {
        await trx('credential_issuances').where({ tenant_id: c.tenantId, id }).update({ asset_token_hash: hash, asset_reads: 0 });
      }
      return token;
    });
  },
  async verify(token, expect) {
    if (storedTokenHash(token) === null) return null;
    const expectId = expect.versionUuid ? String(expect.versionUuid).toLowerCase() : undefined;
    // A malformed id would make the uuid comparison raise: refused before the base, nothing consumed.
    if (expectId !== undefined && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(expectId)) return null;
    const r = await withTenantTransaction(expect.tenantId, STORED, (trx) =>
      consumeStoredToken(trx, expect.tenantId, token, expect.now !== undefined ? new Date(expect.now * 1000) : new Date(), expectId));
    if (!r || (expectId !== undefined && r.id !== expectId)) return null;
    return { deviceId: r.device_id, versionUuid: r.id, expiresAt: Math.floor(new Date(r.challenge_expires_at).getTime() / 1000) };
  },
};

/** The signer of a mode. */
export function downloadSigner(mode: DownloadTokenMode = 'hmac'): DownloadTokenSigner {
  return mode === 'stored' ? storedDownloadSigner : hmacDownloadSigner;
}

/** A signed token for a device and a version (the HMAC mode). */
export function signDownload(c: { tenantId: number; deviceId: number; versionUuid: string; now?: number }): Promise<string> {
  return downloadSigner().sign(c);
}

/** The claims of a token, or null whatever the reason of the refusal (the HMAC mode). */
export function verifyDownload(token: unknown, expect: DownloadExpectation): Promise<DownloadClaims | null> {
  return downloadSigner().verify(token, expect);
}
