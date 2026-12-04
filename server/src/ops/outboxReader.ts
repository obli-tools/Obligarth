import { MASTER_TENANT_ID, type OpsOutboxReaderDto } from '@obligarth/shared';
import { asNone, type DbActor } from '../db/context';
import { lastOutboxReaderExposure, readOutboxReaderExposure, recordOutboxReaderExposure, type OutboxReaderExposure } from '../db/outboxReader';
import { withTenantTransaction } from '../db/tenantContext';
import { raiseInTx, resolveInTx } from '../apple/alerts/service';
import { safeErr } from '../jobs/errors';
import type { JobContext } from '../jobs/types';
import { logger } from '../utils/logger';

// =============================================================================
// The platform alert outbox.reader_membership (INT-B1-R9, lot FIX, FIX-6): the runtime role can read the outbox of
// apple-edge of every tenant (db/outboxReader.ts). Never blocks the start nor the readiness:
//   boot task   'ops.outbox-reader' (modules/ops.ts): from what the boot guard read (read again when it could not),
//               raises the critical alert of the master tenant, or resolves it;
//   ops.watch   the check 'outbox_reader': read again on every run; raised while exposed (the engine keeps one open
//               alert per key), resolved on the first run that finds it no longer exposed;
//   status      GET /api/admin/ops/status (outboxReader), read afresh.
// =============================================================================

const KIND = 'outbox.reader_membership' as const;

/** What this process last wrote: true raised, false resolved, null nothing yet (the first pass always writes). */
let alerted: boolean | null = null;

/** Raises or resolves the alert in the master tenant; throws when the write fails. */
async function syncAlert(actor: DbActor, e: OutboxReaderExposure): Promise<void> {
  if (e.exposed) {
    await withTenantTransaction(MASTER_TENANT_ID, actor, (trx) => raiseInTx(trx, MASTER_TENANT_ID, KIND));
    alerted = true;
  } else if (alerted !== false) {
    await withTenantTransaction(MASTER_TENANT_ID, actor, (trx) => resolveInTx(trx, MASTER_TENANT_ID, KIND));
    alerted = false;
  }
}

/** The boot task: never throws (the start goes on). */
export async function bootOutboxReader(actor: DbActor = { type: 'job', name: 'ops.outbox-reader' }): Promise<void> {
  try {
    let e = lastOutboxReaderExposure();
    if (!e) {
      e = await asNone(actor, () => readOutboxReaderExposure());
      recordOutboxReaderExposure(e);
    }
    await syncAlert(actor, e);
  } catch (err) {
    logger.error({ err: safeErr(err), alert: KIND }, 'ops: the alert of the apple-edge outbox access was not updated at start (ops.watch retries)');
  }
}

/** The check 'outbox_reader' of ops.watch: a failure fails the check (the run). */
export async function watchOutboxReader(ctx: JobContext<unknown>): Promise<Record<string, string | number | boolean | null>> {
  const e = await asNone(ctx.dbActor, () => readOutboxReaderExposure());
  recordOutboxReaderExposure(e, { quietWhenUnchanged: true });
  await syncAlert(ctx.dbActor, e);
  return { exposed: e.exposed };
}

/** For GET /api/admin/ops/status: read afresh; the last read of this process when the catalogs cannot be read. */
export async function outboxReaderStatus(actor: DbActor): Promise<OpsOutboxReaderDto> {
  let e: OutboxReaderExposure | null;
  try {
    e = await asNone(actor, () => readOutboxReaderExposure());
  } catch (err) {
    logger.warn({ err: safeErr(err) }, 'ops status: access of the runtime role to the apple-edge outbox not read');
    e = lastOutboxReaderExposure();
  }
  if (!e) return { state: 'unknown', member: false, tablePrivilege: false, checkedAt: null };
  return {
    state: e.exposed ? 'exposed' : 'isolated',
    member: e.member || e.memberViaReader,
    tablePrivilege: e.canSelect || e.canUpdate,
    checkedAt: e.checkedAt.toISOString(),
  };
}

/** Tests only. */
export function resetOutboxReaderAlertForTests(): void {
  alerted = null;
}
