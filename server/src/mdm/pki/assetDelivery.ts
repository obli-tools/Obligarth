import type { Knex } from 'knex';
import type { JsonValue } from '@obligarth/shared';
import type { DeclarationProvider, DeclarationSpec } from '../../apple/ddm/engine';
import { config } from '../../config';
import type { DbActor } from '../../db/context';
import { withTenantTransaction } from '../../db/tenantContext';
import { assetTokenOf, consumeStoredToken, storedTokenHash } from '../../surface/tokens';
import { logger } from '../../utils/logger';
import { vault } from '../../vault';
import { loadRenderContext } from '../apple/artifacts';
import { renderVariables } from '../apple/variables';
import {
  PKI_ASSET_OWNS, PKI_PROVIDER, assetDataOf, assetPlaceholderUrl, ddmIdentifierOf, expandAssetDataUrl, pkiAssetDeclaration, pkiAssetIdentifier,
  placeholderIssuanceOf,
} from './asset';
import { loadCredentialCompileFacts } from './compileFacts';
import { emitChanged, onAssetFirstRead } from './issuance';
import { challengeLocator } from './secrets';

// =============================================================================
// The delivery of the DDM credential assets (P0-3 §4.7, T9; P03-D10):
//   - the declaration provider 'pki', owner of obg.ast.pki-<12 hex>: for each configuration of the device that cites a
//     template (its issuance prepared for DDM: ready, delivering or issued, the latest generation), the asset
//     com.apple.asset.credential.scep or .acme whose Reference names the data by a URL. Pure reads, no network. The
//     declaration computed and stored (apple_declarations) names the issuance in place of the token;
//   - the expander of the relay (expandAssetPayload, registered on the relay by modules/pki.ts): when apple-edge fetches
//     the declaration, the token is derived again from the instance key (surface/tokens.ts) and put in the DataURL. The
//     database keeps its hash only; a token whose hash no longer matches (the instance key was replaced, the issuance
//     closed) is not served;
//   - the data behind the URL (GET /t/<key>/asset/<token>, apple/enrollment/surface.ts): the token consumed (hash,
//     three reads, TTL of the challenge), the dictionary rebuilt from the template's snapshot rendered for the device and
//     the sealed challenge, checked against the size and hash announced, then forgotten (never kept in clear). Its first
//     read of an outside SCEP CA asks the device for a targeted CertificateList about ten minutes later (issuance.ts).
// =============================================================================

const ASSET_READ: DbActor = Object.freeze({ type: 'enrollment', name: 'pki-asset' }) as DbActor;

interface AssetRow {
  id: string;
  artifact_key: string;
  template_id: string;
  asset_sha256: string;
  asset_size: number;
  protocol: string;
}

export const pkiDeclarationProvider: DeclarationProvider = {
  name: PKI_PROVIDER,
  owns: PKI_ASSET_OWNS,
  async declarationsFor(trx, ctx): Promise<DeclarationSpec[]> {
    const res = await trx.raw(`
      SELECT DISTINCT ON (i.artifact_key, i.template_id)
             i.id, i.artifact_key, i.template_id, i.asset_sha256, i.asset_size, t.protocol
        FROM obligarth.credential_issuances i
        JOIN obligarth.credential_templates t ON t.tenant_id = i.tenant_id AND t.id = i.template_id
        JOIN obligarth.device_artifacts da ON da.tenant_id = i.tenant_id AND da.device_id = i.device_id AND da.artifact_key = i.artifact_key
       WHERE i.tenant_id = ? AND i.device_id = ? AND i.delivered_via = 'ddm' AND i.state IN ('ready', 'delivering', 'issued')
         AND i.asset_token_hash IS NOT NULL AND i.asset_sha256 IS NOT NULL AND i.asset_size IS NOT NULL AND i.prepared_at IS NOT NULL
         AND da.channel = 'ddm' AND da.desired_hash IS NOT NULL
       ORDER BY i.artifact_key, i.template_id, i.generation DESC`, [ctx.tenantId, ctx.deviceId]) as { rows: AssetRow[] };
    if (res.rows.length === 0) return [];
    const base = config.apple.mdmPublicBase ?? null;
    const tenant = await trx('tenants').where({ id: ctx.tenantId }).first('mdm_key') as { mdm_key: string | null } | undefined;
    if (!base || !tenant?.mdm_key) return [];
    const out: DeclarationSpec[] = [];
    for (const r of res.rows) {
      const configuration = ddmIdentifierOf(r.artifact_key);
      if (configuration === null) continue;
      out.push(pkiAssetDeclaration({
        identifier: pkiAssetIdentifier(configuration, String(r.template_id)), protocol: r.protocol === 'acme' ? 'acme' : 'scep',
        dataUrl: assetPlaceholderUrl(base, tenant.mdm_key, String(r.id)), sha256: String(r.asset_sha256).trim(), size: Number(r.asset_size),
      }));
    }
    return out;
  },
};

/**
 * The payload of a stored credential asset as served to the device: the placeholder of its DataURL replaced by the token
 * of the issuance it names (in the caller's tenant context). null when the issuance is not one of the tenant's prepared
 * for DDM and still open, or when the token derived no longer matches the hash kept: the declaration is then not served.
 */
export async function expandAssetPayload(q: Knex, tenantId: number, payload: unknown): Promise<Record<string, JsonValue> | null> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  const p = payload as Record<string, JsonValue>;
  const ref = p.Reference && typeof p.Reference === 'object' && !Array.isArray(p.Reference) ? p.Reference as Record<string, JsonValue> : null;
  const issuanceId = placeholderIssuanceOf(ref?.DataURL);
  if (!ref || !issuanceId) return null;
  const r = await q('credential_issuances').where({ tenant_id: tenantId, id: issuanceId, delivered_via: 'ddm' })
    .whereIn('state', ['ready', 'delivering', 'issued']).whereNotNull('prepared_at').first('prepared_at', 'asset_token_hash') as
    { prepared_at: Date; asset_token_hash: string | null } | undefined;
  if (!r?.asset_token_hash) return null;
  const token = await assetTokenOf(tenantId, issuanceId, new Date(r.prepared_at));
  if (storedTokenHash(token) !== String(r.asset_token_hash).trim()) return null;
  return { ...p, Reference: { ...ref, DataURL: expandAssetDataUrl(String(ref.DataURL), token) } };
}

/**
 * The data of a credential asset for the token of its URL, in the tenant of the key of the URL; null for every refusal
 * (malformed, unknown, expired, read three times already, data changed since the preparation), whatever the reason.
 */
export async function serveCredentialAsset(tenantId: number, token: unknown, now = new Date()): Promise<Buffer | null> {
  if (storedTokenHash(token) === null) return null;
  return withTenantTransaction(tenantId, ASSET_READ, async (trx) => {
    const r = await consumeStoredToken(trx, tenantId, token, now);
    if (!r) return null;
    const facts = (await loadCredentialCompileFacts(trx, tenantId, [r.template_id])).get(r.template_id);
    const render = facts ? await loadRenderContext(trx, tenantId, r.device_id) : null;
    if (!facts || !render) return null;
    let secret = '';
    if (r.challenge_enc !== null) {
      let bytes: Buffer;
      try {
        bytes = await vault.open(challengeLocator(tenantId, r.id), r.challenge_enc, { trx, requestTenantId: tenantId });
      } catch {
        return null;
      }
      secret = bytes.toString('utf8');
      bytes.fill(0);
    } else {
      const c = await trx('pki_connectors').where({ tenant_id: tenantId, id: r.connector_id }).first('kind', 'challenge_mode') as
        { kind: string; challenge_mode: string | null } | undefined;
      // Only a connector that asks for no challenge has none.
      if (!(c?.kind === 'scep_external' && c.challenge_mode === 'none')) return null;
    }
    let data: ReturnType<typeof assetDataOf>;
    try {
      data = assetDataOf(facts.protocol, renderVariables(facts.snapshot, render.vars) as Record<string, JsonValue>, secret);
    } catch {
      return null;
    }
    if (data.sha256 !== String(r.asset_sha256 ?? '').trim() || data.size !== r.asset_size) {
      // The template or the device's facts changed since the preparation: the declaration announces other data.
      logger.warn({ tenantId, issuanceId: r.id }, 'pki: asset data no longer matches its declaration');
      data.bytes.fill(0);
      return null;
    }
    if (r.asset_reads === 1) {
      emitChanged(trx, tenantId, [r.id], [r.device_id]);
      // An outside SCEP CA: its certificate is only known from the device (a targeted CertificateList, deferred).
      await onAssetFirstRead(trx, tenantId, r.device_id, String(r.connector_id));
    }
    return data.bytes;
  });
}
