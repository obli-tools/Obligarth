import type { Knex } from 'knex';
import { z } from 'zod';
import type { CredentialRevokeReason } from '@obligarth/shared';
import { defaultRuntime, type JobHandle } from '../../jobs';
import { logger } from '../../utils/logger';
import { REVOKE_BATCH } from './revocationRules';

// =============================================================================
// The queue pki.revoke (lot P0-3, T6), apart from its handler (mdm/pki/revocation.ts) so that the issuance cycle
// (issuance.ts) and the hooks can send to it without an import cycle. registerPkiRevocation sets the handle.
// =============================================================================

export const REVOKE_QUEUE = 'pki.revoke';

export const RevokePayload = z.object({
  tenantId: z.number().int().positive(),
  issuanceIds: z.array(z.string().uuid()).min(1).max(REVOKE_BATCH),
  reason: z.enum(['superseded', 'cessationOfOperation', 'keyCompromise']),
}).strict();
export type RevokePayloadT = z.infer<typeof RevokePayload>;

let handle: JobHandle<RevokePayloadT> | null = null;
export function setRevokeJob(h: JobHandle<RevokePayloadT> | null): void { handle = h; }

/**
 * Sends the revocation of issuances (in trx when given), in batches, after `delaySeconds` (0: at once). Nothing when
 * the job runtime is not started (a unit test). Returns the number of jobs sent.
 */
export async function scheduleRevocation(trx: Knex.Transaction | null, tenantId: number, issuanceIds: readonly string[],
  reason: CredentialRevokeReason, delaySeconds = 0): Promise<number> {
  const ids = [...new Set(issuanceIds.map((x) => String(x).toLowerCase()))];
  if (!ids.length || !handle || !defaultRuntime.isStarted()) return 0;
  let sent = 0;
  for (let i = 0; i < ids.length; i += REVOKE_BATCH) {
    const batch = ids.slice(i, i + REVOKE_BATCH);
    const opts = { tenantId, ...(delaySeconds > 0 ? { startAfter: delaySeconds } : {}) };
    try {
      if (trx) await handle.sendInTx(trx, { tenantId, issuanceIds: batch, reason }, opts);
      else await handle.send({ tenantId, issuanceIds: batch, reason }, opts);
      sent++;
    } catch (err) {
      if (trx) throw err;
      logger.warn({ tenantId, count: batch.length, err: { message: (err as Error)?.message } }, 'pki: revocation not sent');
    }
  }
  return sent;
}
