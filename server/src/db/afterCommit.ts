import type { Knex } from 'knex';

// =============================================================================
// An effect outside the database (a metric, a notice) once the transaction of
// the caller commits, never when it rolls back: a transaction played again
// after a deadlock (db/deadlock.ts, lot FIX, FIX-2) counts its effects once.
// =============================================================================

type Nested = Knex.Transaction & { parentTransaction?: Knex.Transaction; executionPromise?: Promise<unknown> };

/** The promise of the outermost transaction of `trx` (a savepoint ends before its outer transaction commits). */
function outermostExecution(trx: Knex.Transaction): Promise<unknown> | null {
  let t = trx as Nested;
  for (let depth = 0; depth < 16 && t.parentTransaction; depth++) t = t.parentTransaction as Nested;
  const p = t.executionPromise;
  return p && typeof p.then === 'function' ? p : null;
}

/** Runs fn once the outermost transaction of `trx` commits (never when it rolls back); fn never throws out. Without
 *  a transaction promise (a test double), fn runs at once. */
export function afterCommit(trx: Knex.Transaction, fn: () => void): void {
  const done = outermostExecution(trx);
  const run = (): void => { try { fn(); } catch { /* best effort */ } };
  if (!done) { run(); return; }
  done.then(run, () => { /* rolled back: nothing happened */ });
}
