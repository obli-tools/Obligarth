import { setTimeout as sleep } from 'node:timers/promises';

// =============================================================================
// Deadlocks (40P01): PostgreSQL cancels one transaction of the cycle; the
// victim is played again a few times, with a short growing pause. The policy
// resolution (mdm/policies/jobs.ts), the evaluation of dynamic groups and the
// expiry of the enrollment sessions (apple/enrollment/jobs.ts) use it.
// =============================================================================

/** Attempts of a transaction PostgreSQL chooses as the victim of a deadlock. */
export const DEADLOCK_ATTEMPTS = 5;

/** Was err a deadlock that PostgreSQL broke by cancelling this transaction (SQLSTATE 40P01)? */
export const isDeadlock = (err: unknown): boolean => (err as { code?: unknown })?.code === '40P01';

/** fn again when PostgreSQL cancels it to break a deadlock (40P01), a few times, with a short growing pause. */
export async function retryOnDeadlock<T>(fn: () => Promise<T>, attempts = DEADLOCK_ATTEMPTS): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (!isDeadlock(err) || attempt >= attempts) throw err;
      await sleep(50 * attempt + Math.floor(Math.random() * 50));
    }
  }
}
