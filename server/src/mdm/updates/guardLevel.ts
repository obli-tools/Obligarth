import { createHash } from 'crypto';
import { PUBLISH_APPROVAL_THRESHOLDS, type OsCampaign, type OsCampaignRing } from '@obligarth/shared';

// =============================================================================
// The level the launch of an OS update campaign or the start of one of its rings needs (P0-8 §4, T5; D-OSU-8), pure.
//   - launch: strictest(matrix level of mdm.os_update_campaign, thresholds): 'restricted' (a second approver) when
//     the devices touched reach PUBLISH_APPROVAL_THRESHOLDS.devicesTouched, or their share of the fleet reaches
//     fleetShare (with at least the tenant's floor of devices, as impact.ts); 'sensitive' (a step-up) otherwise.
//   - start of a ring: a step-up; a new approval only when the ring is larger than the size of the plan approved at
//     the launch beyond recheckTolerance AND its size is beyond the thresholds (or the matrix says 'restricted').
// =============================================================================

export type GuardLevel = 'none' | 'sensitive' | 'restricted';
const RANK: Record<GuardLevel, number> = { none: 0, sensitive: 1, restricted: 2 };
const strictest = (a: GuardLevel, b: GuardLevel): GuardLevel => (RANK[a] >= RANK[b] ? a : b);
const T = PUBLISH_APPROVAL_THRESHOLDS;

/** Do `touched` devices of a fleet of `fleet` reach the thresholds of a second approver? */
export function beyondThresholds(touched: number, fleet: number, floor: number = T.fleetShareFloorDefault): boolean {
  return touched >= T.devicesTouched || (touched >= floor && fleet > 0 && touched >= T.fleetShare * fleet);
}

/** The level of a launch: never below a step-up. */
export function launchLevel(matrix: GuardLevel, touched: number, fleet: number, floor?: number): GuardLevel {
  return strictest(strictest(matrix, 'sensitive'), beyondThresholds(touched, fleet, floor) ? 'restricted' : 'sensitive');
}

/** Is `now` larger than `approved` beyond the tolerance (DM23)? */
export function grewBeyond(approved: number, now: number, tolerance: number = T.recheckTolerance): boolean {
  return now > approved && now > approved * (1 + tolerance);
}

/** The level of the start of a ring of `size` devices whose plan approved `planned`. */
export function ringStartLevel(matrix: GuardLevel, size: number, planned: number, fleet: number, floor?: number): GuardLevel {
  if (!grewBeyond(planned, size)) return 'sensitive';
  return matrix === 'restricted' || beyondThresholds(size, fleet, floor) ? 'restricted' : 'sensitive';
}

/**
 * A digest of what a second approver approves at the launch: the version, the thresholds and every ring's schedule
 * and targets (ids of the rows excluded: a PATCH rewrites the rings). Compared at the execution (contentChanged).
 */
export function planContentHash(campaign: Pick<OsCampaign, 'targetVersion' | 'targetBuild' | 'detailsUrl' | 'autoAdvance'
  | 'advanceSuccessRatio' | 'pauseFailureRatio' | 'minGraceDays'>, rings: ReadonlyArray<{ position: number; ring: OsCampaignRing }>): string {
  const content = {
    targetVersion: campaign.targetVersion, targetBuild: campaign.targetBuild ?? null, detailsUrl: campaign.detailsUrl ?? null,
    autoAdvance: Boolean(campaign.autoAdvance), advanceSuccessRatio: Number(campaign.advanceSuccessRatio),
    pauseFailureRatio: Number(campaign.pauseFailureRatio), minGraceDays: Number(campaign.minGraceDays),
    rings: [...rings].sort((a, b) => a.position - b.position).map((r) => ({
      position: r.position, name: r.ring.name, startMode: r.ring.startMode, startAt: r.ring.startAt ?? null, soakDays: Number(r.ring.soakDays),
      deadlineOffsetDays: Number(r.ring.deadlineOffsetDays), deadlineTime: r.ring.deadlineTime ?? null,
      targets: r.ring.targets.map((t) => `${t.scope}:${t.groupId ?? ''}:${t.smartGroupId ?? ''}:${t.deviceId ?? ''}`).sort(),
    })),
  };
  return createHash('sha256').update(JSON.stringify(content)).digest('hex');
}

