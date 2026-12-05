// =============================================================================
// Membership of an OS update campaign (P0-8 §4, T4). PURE: no database, no clock (the caller gives `now`).
//
//   - The rings are resolved by increasing position; the first ring that reaches a device wins.
//   - The explicit targets of a ring (group subtree, dynamic group, device) bring their devices whatever their
//     eligibility (an ineligible device is recorded with its reason); 'remainder' (last ring only) brings every
//     ELIGIBLE device of the tenant not yet in a ring.
//   - A device already a member keeps its ring (D-OSU-5: leaving the target groups has no effect; it leaves the
//     campaign by "exclude" only).
//
// Deadlines are local date-times WITHOUT a time zone ('YYYY-MM-DDTHH:MM:SS'): it is the semantics of
// TargetLocalDateTime of the declaration, read by the device in ITS OWN time zone (a deadline at 18:00 is 18:00 where
// the device is). The calendar day of a ring's start is taken in UTC (the server knows no device time zone).
// =============================================================================

export interface MembershipRing {
  id: number;
  position: number;
  /** The ring has the target 'remainder' (accepted on the last ring only). */
  remainder: boolean;
}

/**
 * Assignment device → ring id.
 * @param rings          the rings of the campaign (any order: sorted here by position)
 * @param devicesByRing  the devices each ring's explicit targets reach (ring id → device ids)
 * @param eligible       the eligible devices of the tenant (for 'remainder')
 * @param alreadyMember  the devices already in the campaign (device id → ring id): kept as they are
 */
export function resolveMembership(rings: readonly MembershipRing[], devicesByRing: ReadonlyMap<number, Iterable<number>>,
  eligible: Iterable<number>, alreadyMember: ReadonlyMap<number, number> = new Map()): Map<number, number> {
  const sorted = [...rings].sort((a, b) => a.position - b.position);
  const out = new Map<number, number>(alreadyMember);
  for (const ring of sorted) {
    for (const deviceId of devicesByRing.get(ring.id) ?? []) {
      if (!out.has(deviceId)) out.set(deviceId, ring.id);
    }
  }
  const last = sorted[sorted.length - 1];
  if (last?.remainder) {
    for (const deviceId of [...eligible].sort((a, b) => a - b)) {
      if (!out.has(deviceId)) out.set(deviceId, last.id);
    }
  }
  return out;
}

const pad = (n: number): string => String(n).padStart(2, '0');

/** 'HH:MM' or 'HH:MM:SS' → 'HH:MM:SS' (a value out of range as 18:00:00, the default of the column). */
export function normalizeTime(t: string): string {
  const m = /^([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?$/.exec(t);
  return m ? `${m[1]}:${m[2]}:${m[3] ?? '00'}` : '18:00:00';
}

/** The UTC calendar day of a date plus `days`, as YYYY-MM-DD. */
export function dayPlus(date: Date, days: number): string {
  const d = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + days));
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

/** The deadline of a ring: the (UTC) day of its start (started_at, or start_at) plus deadline_offset_days, at
 *  deadline_time, as a local date-time without a time zone (TargetLocalDateTime). */
export function ringDeadlineLocal(start: Date, deadlineOffsetDays: number, deadlineTime: string): string {
  return `${dayPlus(start, deadlineOffsetDays)}T${normalizeTime(deadlineTime)}`;
}

/**
 * The deadline of one device of an active ring. A device that joined when the ring started (joinedAt at or before
 * startedAt) takes the ring's deadline; a latecomer the later of the ring's deadline and today + minGraceDays at the
 * ring's time of day. Local date-times compare as strings (same fixed format).
 */
export function deadlineFor(ring: { deadlineLocal: string; startedAt: Date | null }, joinedAt: Date, now: Date, minGraceDays: number): string {
  if (ring.startedAt && joinedAt.getTime() <= ring.startedAt.getTime()) return ring.deadlineLocal;
  const time = ring.deadlineLocal.slice(11) || '18:00:00';
  const grace = `${dayPlus(now, Math.max(0, minGraceDays))}T${normalizeTime(time)}`;
  return grace > ring.deadlineLocal ? grace : ring.deadlineLocal;
}
