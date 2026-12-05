import { versionNum, type OsFamily, type OsIneligibleReason } from '@obligarth/shared';

// =============================================================================
// Eligibility of a device for an OS update campaign (P0-8 §4, T4). PURE: no database, no clock (the caller gives the
// facts and the date of the deadline). The service reads the facts in bulk (service.ts) and calls this per device.
//
// Order of the checks (stable, the first that applies wins; documented because the preview counts by reason):
//   1. platform          the device is not of the campaign's family (iOS: platform ios or ipados; P0 targets iOS only)
//   2. user_enrollment   User Enrollment: the enforcement is not offered
//   3. 'updated'         the device already runs the target version (same version number; the build is not compared)
//      downgrade         the device runs a later version than the target
//      (before the OS and DDM checks: a device already on the target is up to date whatever its channel)
//   4. os_below_17       the version is unknown or below 17 (the declarative enforcement needs iOS 17), unless the
//                        ScheduleOSUpdate fallback applies (T9, D-OSU-3): a supervised device on iOS 15 or 16 skips
//                        checks 5 and 6 and is delivered by command (deliveryModeOf: 'command'); checks 7 to 10 apply
//                        to it as to the others. Unsupervised, or below 15: os_below_17.
//   5. ddm_inactive      declarative management not active, or no capabilities reported yet
//   6. type_unsupported  the reported capabilities lack com.apple.configuration.softwareupdate.enforcement.specific
//   7. model_unsupported the model (apple_devices.product_name) is absent from the target release's supported devices
//                        (or the release is no longer in the catalog)
//   8. release_expired   the target release expires before the deadline of the device's ring
//   9. other_campaign    the device is in another active campaign
//  10. policy_enforcement a policy already delivers an enforcement.specific declaration to the device
// =============================================================================

export const ENFORCEMENT_DECLARATION_TYPE = 'com.apple.configuration.softwareupdate.enforcement.specific';
/** The artifact key prefix of an enforcement declared by a policy (device_artifacts.artifact_key). */
export const POLICY_ENFORCEMENT_ARTIFACT_PREFIX = 'ddm:obg.cfg.pol-softwareupdate.enforcement.specific';

/** The facts of a device the eligibility reads. */
export interface EligibilityDevice {
  platform: string;
  /** devices.management_mode ('user_enrollment' for User Enrollment). */
  managementMode: string | null;
  osVersion: string | null;
  ddmEnabled: boolean;
  /** The configuration types the device reported (declarationTypesOf), null until it did. */
  declarationTypes: string[] | null;
  /** apple_devices.product_name (iPhone16,1 ...). */
  productName: string | null;
  /** devices.supervised; absent or null: not supervised (no ScheduleOSUpdate fallback). */
  supervised?: boolean | null;
}

export interface EligibilityCampaign {
  osFamily: OsFamily;
  targetVersion: string;
}

/** The target release as the catalog knows it (rows of os_releases not withdrawn for the version, and the build when
 *  the campaign sets one); null when the catalog no longer has it. */
export interface EligibilityRelease {
  supportedDevices: ReadonlySet<string>;
  /** YYYY-MM-DD; null: no expiration. */
  expirationDate: string | null;
}

export interface EligibilityContext {
  /** YYYY-MM-DD of the deadline of the device's ring (null: not known, no expiration check). */
  deadlineDate: string | null;
  /** The device is in another active campaign. */
  otherCampaign: boolean;
  /** A policy delivers an enforcement.specific declaration to the device (artifact not removing nor removed). */
  policyEnforcement: boolean;
}

export type Eligibility = 'eligible' | 'updated' | { ineligible: OsIneligibleReason };

const FAMILY_PLATFORMS: Record<OsFamily, readonly string[]> = {
  iOS: ['ios', 'ipados'],
  macOS: ['macos'],
  tvOS: ['tvos'],
  visionOS: ['visionos'],
};

/** The minimum version of the declarative enforcement (iOS 17). */
export const MIN_ENFORCEMENT_VERSION = 17_000_000;
/** The minimum version of the ScheduleOSUpdate fallback (iOS 15). */
export const MIN_COMMAND_FALLBACK_VERSION = 15_000_000;

/** D-OSU-3: the ScheduleOSUpdate fallback for supervised iOS 15 and 16 devices (T9). Apple removed the command in the
 *  27 OSes; it only serves devices that cannot run the declarative enforcement. To drop it if the real fleet has no
 *  supervised device below iOS 17: set to false (such devices become os_below_17 again; nothing else depends on it). */
export const SCHEDULE_OS_UPDATE_FALLBACK = true;

/** How a campaign reaches a device, from its version at the time of the step (computed, never stored): 'ddm' (the
 *  declaration enforcement.specific, iOS 17 and later) or 'command' (ScheduleOSUpdate, iOS 15 and 16). An unknown
 *  version is 'ddm' (such a device is never eligible anyway). */
export type DeliveryMode = 'ddm' | 'command';
export function deliveryModeOf(osVersion: string | null): DeliveryMode {
  const v = versionNum(osVersion);
  return SCHEDULE_OS_UPDATE_FALLBACK && v !== null && v >= MIN_COMMAND_FALLBACK_VERSION && v < MIN_ENFORCEMENT_VERSION ? 'command' : 'ddm';
}

const no = (reason: OsIneligibleReason): Eligibility => ({ ineligible: reason });

export function eligibilityOf(device: EligibilityDevice, campaign: EligibilityCampaign, release: EligibilityRelease | null,
  ctx: EligibilityContext): Eligibility {
  // P0: iOS campaigns only (iOS and iPadOS share the family 'iOS').
  if (campaign.osFamily !== 'iOS' || !FAMILY_PLATFORMS[campaign.osFamily].includes(device.platform)) return no('platform');
  if (device.managementMode === 'user_enrollment') return no('user_enrollment');
  const current = versionNum(device.osVersion);
  const target = versionNum(campaign.targetVersion);
  if (current !== null && target !== null) {
    if (current === target) return 'updated';
    if (current > target) return no('downgrade');
  }
  if (current === null || current < MIN_ENFORCEMENT_VERSION) {
    if (device.supervised !== true || deliveryModeOf(device.osVersion) !== 'command') return no('os_below_17');
  } else {
    if (!device.ddmEnabled || device.declarationTypes === null) return no('ddm_inactive');
    if (!device.declarationTypes.includes(ENFORCEMENT_DECLARATION_TYPE)) return no('type_unsupported');
  }
  if (!release || !device.productName || !release.supportedDevices.has(device.productName)) return no('model_unsupported');
  if (release.expirationDate && ctx.deadlineDate && release.expirationDate < ctx.deadlineDate) return no('release_expired');
  if (ctx.otherCampaign) return no('other_campaign');
  if (ctx.policyEnforcement) return no('policy_enforcement');
  return 'eligible';
}

/** The code of an eligibility, as counted by the preview and stored in os_update_campaign_devices.reason. */
export function eligibilityCode(e: Eligibility): 'eligible' | 'updated' | OsIneligibleReason {
  return typeof e === 'string' ? e : e.ineligible;
}
