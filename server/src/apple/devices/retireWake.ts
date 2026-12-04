// =============================================================================
// The wake of a verified retirement (finding INT-INTC-R6), on its own and with
// no import: the outbox handlers (handlers.mdm.ts) call it after the commit of
// a batch, and retire.ts plugs its wakeRetirement in when it registers its
// job. retire.ts is not imported by the handlers: its imports reach the
// routers, which import retire.ts again (a cycle that would load it half-way).
// =============================================================================

type Waker = (tenantId: number, deviceId: number) => Promise<unknown>;

let waker: Waker | null = null;

/** retire.ts (registerRetireJob): the function that wakes the waiting step 1 of a device's retirements. */
export function setRetirementWaker(fn: Waker): void {
  waker = fn;
}

/** Wakes the waiting step 1 of the device's verified retirements, if the job is registered (else nothing). */
export async function wakeRetirementOf(tenantId: number, deviceId: number): Promise<void> {
  if (waker) await waker(tenantId, deviceId);
}
