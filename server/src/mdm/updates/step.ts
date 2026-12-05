import {
  OS_UPDATE_LIMITS,
  type OsCampaignDeviceState, type OsCampaignState, type OsRingStartMode, type OsRingState,
} from '@obligarth/shared';

// =============================================================================
// The decision of one step of an OS update campaign (P0-8 §4, T6), PURE: no database, no clock (the caller gives
// `now`). stepRun.ts reads the campaign, applies what this decides, and writes the effects.
//
//   - frozen tenant (tenantFrozen 'apple_mdm'): nothing at all.
//   - scheduled: start (running, ring 1) once ring 1's start_at is reached (or it has none).
//   - overdue: the active rows past their deadline by OS_UPDATE_LIMITS.overdueAfterHours, in a state still on the
//     way (scheduled, acknowledged, downloading, prepared, installing); never while the enforcement is withdrawn
//     (an emergency stop serves no declaration, so no deadline). A failed device stays failed (its code says more).
//     The deadline is a local date-time without a time zone (TargetLocalDateTime); it is compared here as UTC.
//   - paused: overdue only (a pause freezes the progression, not the facts).
//   - running, the active ring:
//       auto pause    failed / members > pause_failure_ratio, with at least minDevicesForAutoPause members
//                     (members: the ring's rows minus ineligible, excluded and left);
//       auto advance  auto_advance, the NEXT ring's soak_days elapsed since the active ring started, updated / members >=
//                     advance_success_ratio, failed / members < pause_failure_ratio, the next ring in start_mode
//                     auto (and its start_at, if any, reached). An empty ring counts as fully updated.
//       completion    the last ring done (no member still open: every one updated, excluded, left or ineligible)
//                     → the ring completed, and the campaign completed when every ring is completed or skipped.
//                     A failed or overdue device keeps the campaign open until it is updated or excluded.
// =============================================================================

export interface StepCampaign {
  state: OsCampaignState;
  enforcementWithdrawn: boolean;
  autoAdvance: boolean;
  advanceSuccessRatio: number;
  pauseFailureRatio: number;
}

export interface StepRing {
  position: number;
  state: OsRingState;
  startMode: OsRingStartMode;
  startAt: string | null;
  soakDays: number;
  startedAt: string | null;
}

export interface StepDevice {
  deviceId: number;
  ringPosition: number;
  state: OsCampaignDeviceState;
  /** 'YYYY-MM-DDTHH:MM:SS', no time zone. */
  deadlineLocal: string | null;
  active: boolean;
}

export interface RingCounts { members: number; updated: number; failed: number; open: number }

export interface StepDecision {
  start: boolean;
  overdue: number[];
  autoPause: { position: number; failed: number; members: number } | null;
  advanceTo: number | null;
  completeRing: number | null;
  complete: boolean;
}

/** The states a device may become overdue from. */
export const OVERDUE_FROM: ReadonlySet<OsCampaignDeviceState> = new Set(['scheduled', 'acknowledged', 'downloading', 'prepared', 'installing']);
const NOT_MEMBERS: ReadonlySet<OsCampaignDeviceState> = new Set(['ineligible', 'excluded', 'left']);
const CLOSED: ReadonlySet<OsCampaignDeviceState> = new Set(['updated', 'ineligible', 'excluded', 'left']);
const DAY_MS = 86_400_000;

const nothing = (): StepDecision => ({ start: false, overdue: [], autoPause: null, advanceTo: null, completeRing: null, complete: false });

/** Is a deadline (local date-time, read as UTC) passed by overdueAfterHours at `now`? */
export function isOverdue(deadlineLocal: string | null, now: Date): boolean {
  if (!deadlineLocal || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(deadlineLocal)) return false;
  const at = Date.parse(`${deadlineLocal.length === 16 ? `${deadlineLocal}:00` : deadlineLocal}Z`);
  return Number.isFinite(at) && now.getTime() > at + OS_UPDATE_LIMITS.overdueAfterHours * 3_600_000;
}

/** The counts of one ring. */
export function ringCounts(devices: readonly StepDevice[], position: number): RingCounts {
  const out: RingCounts = { members: 0, updated: 0, failed: 0, open: 0 };
  for (const d of devices) {
    if (d.ringPosition !== position || NOT_MEMBERS.has(d.state)) continue;
    out.members++;
    if (d.state === 'updated') out.updated++;
    if (d.state === 'failed') out.failed++;
    if (!CLOSED.has(d.state)) out.open++;
  }
  return out;
}

const reached = (at: string | null, now: Date): boolean => at === null || new Date(at).getTime() <= now.getTime();

export function decideStep(campaign: StepCampaign, rings: readonly StepRing[], devices: readonly StepDevice[], now: Date,
  frozen = false): StepDecision {
  const out = nothing();
  if (frozen) return out;
  const sorted = [...rings].sort((a, b) => a.position - b.position);
  if (campaign.state === 'scheduled') {
    const first = sorted[0];
    out.start = !!first && first.state === 'pending' && reached(first.startAt, now);
    return out;
  }
  if (campaign.state !== 'running' && campaign.state !== 'paused') return out;
  if (!campaign.enforcementWithdrawn) {
    out.overdue = devices.filter((d) => d.active && OVERDUE_FROM.has(d.state) && isOverdue(d.deadlineLocal, now)).map((d) => d.deviceId)
      .sort((a, b) => a - b);
  }
  if (campaign.state === 'paused') return out;
  // The overdue devices of this step count as overdue below.
  const overdue = new Set(out.overdue);
  const view = devices.map((d) => (overdue.has(d.deviceId) ? { ...d, state: 'overdue' as const } : d));
  const active = sorted.find((r) => r.state === 'active');
  // A failed or overdue device of ANY ring (an earlier ring completes when the next one starts) keeps the campaign
  // open: completing it would deactivate its row, withdraw its declaration and clear its os_update_overdue.
  const anyOpen = view.some((d) => d.active && !CLOSED.has(d.state));
  if (!active) {
    out.complete = !anyOpen && sorted.length > 0 && sorted.every((r) => r.state === 'completed' || r.state === 'skipped');
    return out;
  }
  const c = ringCounts(view, active.position);
  const failedRatio = c.members ? c.failed / c.members : 0;
  if (c.members >= OS_UPDATE_LIMITS.minDevicesForAutoPause && failedRatio > campaign.pauseFailureRatio) {
    out.autoPause = { position: active.position, failed: c.failed, members: c.members };
    return out;
  }
  const next = sorted.find((r) => r.position === active.position + 1);
  if (!next) {
    if (c.open === 0) {
      out.completeRing = active.position;
      out.complete = !anyOpen && sorted.every((r) => r.position === active.position || r.state === 'completed' || r.state === 'skipped');
    }
    return out;
  }
  // soak_days of a ring: its observation delay after the previous ring started (D-OSU-4: Broad, 2 days after the pilot).
  const soaked = !!active.startedAt && now.getTime() >= new Date(active.startedAt).getTime() + next.soakDays * DAY_MS;
  const updatedRatio = c.members ? c.updated / c.members : 1;
  if (campaign.autoAdvance && next.state === 'pending' && next.startMode === 'auto' && reached(next.startAt, now) && soaked
    && updatedRatio >= campaign.advanceSuccessRatio && failedRatio < campaign.pauseFailureRatio) {
    out.advanceTo = next.position;
  }
  return out;
}

// ── The ScheduleOSUpdate fallback (T9, D-OSU-3) ─────────────────────────────────
// A member delivered by command (deliveryModeOf 'command': supervised, iOS 15 or 16) receives no declaration. While
// the campaign runs (never paused, halted or frozen), its active row receives, once each (idempotence: a command of
// origin 'campaign' with the key of the row and the phase exists):
//   download  ScheduleOSUpdate DownloadOnly when it enters the ring (state scheduled, deadline not reached);
//   install   ScheduleOSUpdate InstallForceRestart once its deadline is reached (deadline_local read as UTC, the
//             tolerance admitted for the overdue marking), from a state still on the way or overdue.

export type OsUpdateCommandPhase = 'download' | 'install';
const COMMAND_FROM: ReadonlySet<OsCampaignDeviceState> = new Set([...OVERDUE_FROM, 'overdue']);

export interface CommandStepRow {
  deviceId: number;
  state: OsCampaignDeviceState;
  active: boolean;
  deadlineLocal: string | null;
  deliveryMode: 'ddm' | 'command';
  /** The phases already enqueued for the row. */
  sent: ReadonlySet<OsUpdateCommandPhase>;
}

/** Is a deadline (local date-time, read as UTC) reached at `now`? */
export function deadlineReached(deadlineLocal: string | null, now: Date): boolean {
  if (!deadlineLocal || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/.test(deadlineLocal)) return false;
  const at = Date.parse(`${deadlineLocal.length === 16 ? `${deadlineLocal}:00` : deadlineLocal}Z`);
  return Number.isFinite(at) && now.getTime() >= at;
}

/** The ScheduleOSUpdate commands one step enqueues. */
export function commandsDue(campaign: { state: OsCampaignState; enforcementWithdrawn: boolean }, rows: readonly CommandStepRow[], now: Date):
  Array<{ deviceId: number; phase: OsUpdateCommandPhase }> {
  if (campaign.state !== 'running' || campaign.enforcementWithdrawn) return [];
  const out: Array<{ deviceId: number; phase: OsUpdateCommandPhase }> = [];
  for (const r of rows) {
    if (!r.active || r.deliveryMode !== 'command' || !COMMAND_FROM.has(r.state) || !r.deadlineLocal) continue;
    if (deadlineReached(r.deadlineLocal, now)) {
      if (!r.sent.has('install')) out.push({ deviceId: r.deviceId, phase: 'install' });
    } else if (r.state === 'scheduled' && !r.sent.has('download') && !r.sent.has('install')) {
      out.push({ deviceId: r.deviceId, phase: 'download' });
    }
  }
  return out;
}
