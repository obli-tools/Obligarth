import type { Knex } from 'knex';
import { z } from 'zod';
import { config } from '../../config';
import { db } from '../../db';
import { retryOnDeadlock } from '../../db/deadlock';
import { forEachTenant } from '../../db/tenantContext';
import { JobError, registerJob, type JobContext, type JobResult } from '../../jobs';
import { realtime } from '../realtime';
import { CERTIFIED_GRACE_MS } from '../../mdm/registry/authenticateRules';
import { endSession } from './flow';

// =============================================================================
// enrollment.sessions-expire (docs: integration-apple-edge §10.3 step 5,
// annex B): every 5 minutes, the sessions not enrolled after their lifetime
// (one hour for OTA) expire and give the use of their link back. A session
// whose device got its identity (certificate_issued) is left one hour more:
// its Authenticate may still be waiting in the outbox (an expired session
// revived by an Authenticate that occurred before its expiry takes its use
// again, refused when the use served another device: devices/lifecycle.ts).
// Sessions that reached a device (authenticated) never expire here.
//
// Locks (lot FIX, FIX-2: a 40P01 between this sweep and the outbox consumer,
// seen once in 148-revue-c1 V5). The consumer applies a batch of events in one
// transaction: each Authenticate locks its session (findSessionForAuthenticate,
// FOR UPDATE) then takes its link's use again (UPDATE enrollment_tokens), so
// that a batch holds several sessions and links, in the order of its events.
// The sweep used to end up to 500 sessions in one transaction (session A, its
// link T, session B...): holding A and T while waiting for B held by the
// consumer, which waited for T or A. Now each session ends in its own short
// transaction that never waits for a row lock: the session, then its link,
// both taken with SKIP LOCKED (the order of the consumer and of endSession). A
// session or a link another transaction holds is left for a later round of
// this pass, then for the next pass (5 minutes), or is authenticated
// meanwhile. A transaction that waits for nothing is never part of a
// deadlock cycle; retryOnDeadlock stays as a last guard.
// =============================================================================

const EXPIRABLE = ['started', 'acknowledged', 'profile_issued'] as const;
// The grace of a certified session is the one findSessionForAuthenticate honours (review of lot C1, INT-C1-R1).
/** Sessions read due per tenant and per pass: as many short transactions at most (plus the rounds of the skipped). */
const SLICE = 500;
/** Rounds of a pass on the sessions skipped because another transaction held them (their first try included). */
const SKIPPED_ROUNDS = 3;
/** Pause before a round on the skipped sessions (ms, times the round). */
const SKIPPED_PAUSE_MS = 50;

type DueFilter = { now: number };

/** The sessions due at `now`: open (EXPIRABLE) past their expiry, or certified past their expiry and the grace. */
function whereDue(q: Knex.QueryBuilder, f: DueFilter): Knex.QueryBuilder {
  return q.where((w) => {
    w.where((a) => a.whereIn('state', EXPIRABLE as unknown as string[]).where('expires_at', '<=', new Date(f.now)))
      .orWhere((b) => b.where('state', 'certificate_issued').where('expires_at', '<=', new Date(f.now - CERTIFIED_GRACE_MS)));
  });
}

/** What the short transaction of one session gave. */
type EndOutcome = 'expired' | 'skipped' | 'gone';

/**
 * One session, in its own transaction, without waiting for any row lock: the session read again with the filters of
 * the pass (FOR UPDATE SKIP LOCKED: held by the consumer, it is skipped), then its link (FOR NO KEY UPDATE SKIP LOCKED,
 * the lock its UPDATE takes: a link held by another transaction skips the session too), then endSession. The state
 * read under the lock is the one the session may leave: a session found due before its identity was issued, and
 * certified since (scep.certificate_issued consumed meanwhile), keeps its grace (second review of lot C1, INT-C1-R6).
 */
async function expireOne(tenantId: number, id: string, f: DueFilter): Promise<EndOutcome> {
  return retryOnDeadlock(() => db.transaction(async (trx): Promise<EndOutcome> => {
    const s = await whereDue(trx('enrollment_sessions').where({ tenant_id: tenantId, id }), f)
      .forUpdate().skipLocked().first('id', 'state', 'token_id') as { id: string; state: string; token_id: string | null } | undefined;
    if (!s) {
      // Held by another transaction, or no longer due (authenticated, ended, certified within its grace).
      const still = await whereDue(trx('enrollment_sessions').where({ tenant_id: tenantId, id }), f).first('id');
      return still ? 'skipped' : 'gone';
    }
    if (s.token_id) {
      const t = await trx('enrollment_tokens').where({ tenant_id: tenantId, id: s.token_id })
        .forNoKeyUpdate().skipLocked().first('id');
      if (!t && await trx('enrollment_tokens').where({ tenant_id: tenantId, id: s.token_id }).first('id')) return 'skipped';
    }
    const from = s.state === 'certificate_issued' ? ['certificate_issued'] : EXPIRABLE;
    return await endSession(trx, tenantId, s.id, 'expired', null, from) ? 'expired' : 'gone';
  }));
}

async function expireSessions(ctx: JobContext<Record<string, never>>): Promise<JobResult> {
  let expired = 0;
  /** Sessions held by another transaction at their first try in this pass (taken by a later round or not). */
  let deferred = 0;
  /** Sessions still held after the last round: left for the next pass. */
  let skipped = 0;
  const { failed } = await forEachTenant(ctx.dbActor, async (tenantId) => {
    ctx.throwIfAborted();
    const f: DueFilter = { now: Date.now() };
    let pending = (await whereDue(db('enrollment_sessions').where({ tenant_id: tenantId }), f)
      .orderBy('expires_at').limit(SLICE).pluck('id') as string[]).map(String);
    const ended: string[] = [];
    try {
      for (let round = 1; pending.length > 0 && round <= SKIPPED_ROUNDS; round++) {
        if (round > 1) await new Promise((r) => setTimeout(r, SKIPPED_PAUSE_MS * round));
        const held: string[] = [];
        for (const id of pending) {
          ctx.throwIfAborted();
          const o = await expireOne(tenantId, id, f);
          if (o === 'expired') ended.push(id);
          else if (o === 'skipped') held.push(id);
        }
        if (round === 1) deferred += held.length;
        pending = held;
      }
      skipped += pending.length;
    } finally {
      // What committed is announced even when a later session of the tenant failed.
      expired += ended.length;
      if (ended.length) realtime.sessionChanged(tenantId, ...ended);
    }
  });
  if (failed > 0) throw new JobError('partial_failure', `${failed} tenant(s) failed`);
  return { output: { expired, ...(deferred ? { deferred } : {}), ...(skipped ? { skipped } : {}) } };
}

let registered = false;

export function registerEnrollmentJobs(): void {
  if (registered) return;
  registered = true;
  registerJob({
    name: 'enrollment.sessions-expire',
    scope: 'platform',
    description: 'Every 5 minutes: the enrollment sessions not enrolled in time expire and give their link\'s use back',
    payload: z.object({}).strict(),
    policy: 'exclusive',
    // APPLE_EDGE_MODE=off: no session is opened (the device surface answers 404), the sweep is not scheduled.
    ...(config.apple.mode === 'on' ? { schedule: { cron: '*/5 * * * *' } } : {}),
    retry: { limit: 0, delaySeconds: 0, backoff: false },
    timeoutSeconds: 240,
    pollSeconds: 120,
    deadLetter: false, trackStatus: 'queue', manualRun: true, keepFinishedSeconds: 172_800, keepPendingSeconds: 86_400,
    handler: expireSessions,
  });
}
