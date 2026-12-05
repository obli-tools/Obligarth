import type { Knex } from 'knex';
import { vault } from '../../vault';
import { RenderError } from '../apple/variables';
import type { ArtifactCredentials } from './context';

// =============================================================================
// The challenges a profile carries when its command is written (lot P0-3, T5,
// §4.4 point 8; the profile source 'policy', mdm/apple/profileSource.ts). The
// issuance the rendered body names for each template must be 'ready', the
// device's, and its challenge not about to expire; its sealed challenge is
// opened read only (the buffer goes to the caller, who zeroes it once the
// profile is built). A connector asking for no challenge gives ''. Anything
// else: RenderError credential_pending (nothing is sent; the reconciliation
// prepares a new issuance). Never a value in an error nor a log line.
// =============================================================================

/** The locator of the sealed challenge of an issuance in the vault. */
export const challengeLocator = (tenantId: number, issuanceId: string) =>
  ({ table: 'credential_issuances', column: 'challenge_enc', pk: issuanceId, tenantId });

/** A ready challenge this close to its expiry is not put in a profile. */
const SEND_MARGIN_MS = 5 * 60_000;

export async function openCredentialSecrets(trx: Knex.Transaction, tenantId: number, deviceId: number, templateIds: readonly string[],
  credentials: ArtifactCredentials, buffers: Buffer[], now = new Date()): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  for (const templateId of templateIds) {
    const cited = credentials[templateId];
    if (!cited || cited.state !== 'ready') throw new RenderError('credential_pending', templateId);
    const r = await trx('credential_issuances as i')
      .join('pki_connectors as c', function joinConnector() { this.on('c.id', '=', 'i.connector_id').andOn('c.tenant_id', '=', 'i.tenant_id'); })
      .where({ 'i.tenant_id': tenantId, 'i.id': cited.issuanceId, 'i.device_id': deviceId, 'i.template_id': templateId, 'i.state': 'ready' })
      .first('i.challenge_enc', 'i.challenge_expires_at', 'c.kind', 'c.challenge_mode') as
      { challenge_enc: string | null; challenge_expires_at: Date | null; kind: string; challenge_mode: string } | undefined;
    if (!r) throw new RenderError('credential_pending', templateId);
    if (r.challenge_expires_at && new Date(r.challenge_expires_at).getTime() - now.getTime() < SEND_MARGIN_MS) {
      throw new RenderError('credential_pending', templateId);
    }
    if (r.challenge_enc === null) {
      // Only a connector that asks for no challenge has none; a lost one (the vault emptied it) is prepared again.
      if (r.kind === 'scep_external' && r.challenge_mode === 'none') { out.set(templateId, ''); continue; }
      throw new RenderError('credential_pending', templateId);
    }
    let bytes: Buffer;
    try {
      bytes = await vault.open(challengeLocator(tenantId, cited.issuanceId), r.challenge_enc, { trx, requestTenantId: tenantId });
    } catch {
      throw new RenderError('credential_pending', templateId);
    }
    buffers.push(bytes);
    out.set(templateId, bytes.toString('utf8'));
  }
  return out;
}
