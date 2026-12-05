// OS update campaigns (P0-8 §3, §5): the catalog of Apple OS releases, the campaigns in rings that push a target
// version through the declarative software update enforcement, the state of each device in a campaign, and the
// adoption of OS versions per tenant. Mirrors the CHECKs of the migrations 20261206100000 to 20261206100200.

/** Apple OS families of the catalog (os_releases_os_family_check). Campaigns target iOS in P0. */
export const OS_FAMILIES = ['iOS', 'macOS', 'tvOS', 'visionOS'] as const;
export type OsFamily = typeof OS_FAMILIES[number];

/** The asset set of a release: 'public' (offered to everyone) or 'asset' (the asset set, for enforcement). */
export const OS_RELEASE_SET_KINDS = ['public', 'asset'] as const;
export type OsReleaseSetKind = typeof OS_RELEASE_SET_KINDS[number];

/** One release of the catalog (obligarth.os_releases), common to the whole instance. */
export interface OsRelease {
  id: number;
  osFamily: OsFamily;
  productVersion: string;
  build: string;
  setKind: OsReleaseSetKind;
  /** YYYY-MM-DD */
  postingDate: string;
  /** YYYY-MM-DD; null when Apple gives none. */
  expirationDate: string | null;
  /** Device product types (iPhone15,2 ...), 2 000 at most. */
  supportedDevices: string[];
  /** Set when the release is absent from the last feed. */
  withdrawnAt: string | null;
}

/** The state of the catalog synchronization (obligarth.os_catalog_state, a single row). */
export interface OsCatalogState {
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  /** A code only (never a text of the provider). */
  lastErrorCode: string | null;
  /** Rows per family and set kind, as last written: { "iOS:public": 42, ... }. */
  counts: Record<string, number>;
}

export const OS_CAMPAIGN_STATES = ['draft', 'scheduled', 'running', 'paused', 'completed', 'cancelled'] as const;
export type OsCampaignState = typeof OS_CAMPAIGN_STATES[number];

export const OS_CAMPAIGN_PAUSE_REASONS = ['manual', 'failure_threshold', 'tenant_frozen'] as const;
export type OsCampaignPauseReason = typeof OS_CAMPAIGN_PAUSE_REASONS[number];

export const OS_RING_STATES = ['pending', 'active', 'completed', 'skipped'] as const;
export type OsRingState = typeof OS_RING_STATES[number];

export const OS_RING_START_MODES = ['manual', 'auto'] as const;
export type OsRingStartMode = typeof OS_RING_START_MODES[number];

/** What a ring targets; 'remainder' (every device of the tenant not yet in a ring) on the last ring only. */
export const OS_RING_TARGET_SCOPES = ['group', 'smart_group', 'device', 'remainder'] as const;
export type OsRingTargetScope = typeof OS_RING_TARGET_SCOPES[number];

export const OS_CAMPAIGN_DEVICE_STATES = [
  'waiting', 'ineligible', 'excluded', 'scheduled', 'acknowledged', 'downloading', 'prepared', 'installing',
  'failed', 'updated', 'overdue', 'left',
] as const;
export type OsCampaignDeviceState = typeof OS_CAMPAIGN_DEVICE_STATES[number];

/** Why a device cannot take part in a campaign (a code only, never a text of the device). */
export const OS_INELIGIBLE_REASONS = [
  'platform',            // not an Apple device of the campaign's family
  'user_enrollment',     // User Enrollment: no enforcement
  'os_below_17',         // the declarative enforcement needs iOS 17
  'ddm_inactive',        // declarative management not active on the device
  'type_unsupported',    // the device type cannot take the update (Apple TV through another family ...)
  'model_unsupported',   // the model is absent from the release's supported devices
  'downgrade',           // the device runs the target version or a later one
  'release_expired',     // the target release is past its expiration date
  'other_campaign',      // the device is in another active campaign
  'policy_enforcement',  // a published policy already enforces a software update on the device
] as const;
export type OsIneligibleReason = typeof OS_INELIGIBLE_REASONS[number];

/** A campaign of the tenant (obligarth.os_update_campaigns). */
export interface OsCampaign {
  uuid: string;
  name: string;
  osFamily: OsFamily;
  targetVersion: string;
  targetBuild: string | null;
  detailsUrl: string | null;
  state: OsCampaignState;
  enforcementWithdrawn: boolean;
  pauseReason: OsCampaignPauseReason | null;
  currentRing: number | null;
  autoAdvance: boolean;
  advanceSuccessRatio: number;
  pauseFailureRatio: number;
  minGraceDays: number;
  approvalId: number | null;
  createdBy: number | null;
  updatedBy: number | null;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  completedAt: string | null;
  cancelledAt: string | null;
  rings: OsCampaignRing[];
}

/** A ring of a campaign (obligarth.os_update_campaign_rings). */
export interface OsCampaignRing {
  id: number;
  position: number;
  name: string;
  startMode: OsRingStartMode;
  startAt: string | null;
  soakDays: number;
  deadlineOffsetDays: number;
  /** HH:MM, local time of the device. */
  deadlineTime: string;
  /** YYYY-MM-DDTHH:MM:SS without a time zone (TargetLocalDateTime); computed when the ring starts. */
  deadlineLocal: string | null;
  state: OsRingState;
  startedAt: string | null;
  completedAt: string | null;
  targets: OsRingTarget[];
  /** Devices of the ring per state (filled by the service). */
  counts?: Partial<Record<OsCampaignDeviceState, number>>;
}

/** A target of a ring (obligarth.os_update_ring_targets): exactly the id of its scope, none for 'remainder'. */
export interface OsRingTarget {
  scope: OsRingTargetScope;
  groupId: number | null;
  smartGroupId: number | null;
  deviceId: number | null;
  /** Display name resolved by the service. */
  label?: string | null;
}

/** A device in a campaign (obligarth.os_update_campaign_devices). */
export interface OsCampaignDevice {
  deviceId: number;
  deviceUuid?: string;
  label?: string | null;
  ringId: number;
  ringPosition?: number;
  state: OsCampaignDeviceState;
  reason: OsIneligibleReason | string | null;
  deadlineLocal: string | null;
  osVersionAtJoin: string | null;
  joinedAt: string;
  offeredAt: string | null;
  updatedAtDevice: string | null;
  lastStatusAt: string | null;
  stateAt: string;
  active: boolean;
}

/** One bucket of the adoption of a day (obligarth.os_adoption_snapshots). */
export interface OsAdoptionRow {
  platform: string;
  /** A version x.y.z, or patch:<0-30|31-90|91-180|>180> for Android. */
  bucket: string;
  devices: number;
}

/** The adoption over time: one entry per day (YYYY-MM-DD). */
export interface OsAdoptionHistory {
  platform: string;
  days: { day: string; rows: OsAdoptionRow[] }[];
}

/** GET /os-updates/adoption/history: the daily snapshots of the whole tenant (no group filter: a snapshot is taken for
 *  the tenant only). restricted: the caller does not see every device of the tenant, so no history is given. */
export interface OsAdoptionHistoryResult {
  days: number;
  restricted: boolean;
  history: OsAdoptionHistory[];
}

/** Age of the security patch level of an Android device, in days since the patch date ('unknown': not reported). */
export const OS_PATCH_AGE_BUCKETS = ['0-30', '31-90', '91-180', '>180'] as const;
export type OsPatchAgeBucket = typeof OS_PATCH_AGE_BUCKETS[number] | 'unknown';

/** One live row of the adoption: the enrolled devices of a platform on one OS version. */
export interface OsAdoptionLiveRow {
  platform: string;
  /** The major version (first number of osVersion); null when the version is unknown. */
  major: number | null;
  osVersion: string | null;
  devices: number;
  /** Apple: devices of the row whose version is the latest public release their model supports (catalog). */
  onLatest: number;
  /** Apple: devices of the row below the latest public release their model supports. */
  behind: number;
  /** Apple: devices of the row whose model the catalog does not know (no latest release). */
  unknownModel: number;
  /** Apple: the largest number of supported public releases newer than this version, among the row's models. */
  maxGap: number;
  /** Apple: the latest supported versions of the row's models (5 at most, highest first). */
  latestVersions: string[];
}

/** GET /os-updates/adoption: live counts of the enrolled devices the caller sees. */
export interface OsAdoptionLive {
  generatedAt: string;
  total: number;
  rows: OsAdoptionLiveRow[];
  android: {
    byVersion: { osVersion: string | null; devices: number }[];
    byPatchAge: { bucket: OsPatchAgeBucket; devices: number }[];
    /** systemUpdateInfo.updateStatus of AMAPI (null: not reported, the bridge agent included). */
    byUpdateStatus: { status: string | null; devices: number }[];
  };
}

/** The preview of a campaign before its launch, per ring (the counts are those of the whole plan; the sample holds
 *  only devices the caller sees). */
export interface OsCampaignPreview {
  rings: {
    position: number;
    name: string;
    eligible: number;
    /** Devices of the ring already on the target version. */
    updated: number;
    ineligible: Partial<Record<OsIneligibleReason, number>>;
    /** 20 devices at most, eligible first. */
    sample: { deviceId: number; label: string | null; osVersion: string | null; eligibility: 'eligible' | 'updated' | OsIneligibleReason }[];
  }[];
  total: { eligible: number; updated: number; ineligible: number };
  /** Devices the launch would touch (the eligible ones of every ring), the enrolled devices of the tenant and the
   *  share of the fleet (input of the guard: PUBLISH_APPROVAL_THRESHOLDS). */
  devicesTouched: number;
  fleet: number;
  fleetShare: number;
}

/** A campaign in the list: no rings, its devices counted per state (only those the caller sees for a non-admin). */
export type OsCampaignSummary = Omit<OsCampaign, 'rings'> & {
  ringCount: number;
  counts: Partial<Record<OsCampaignDeviceState, number>>;
  devices: number;
};

/** A ring as written by POST / PATCH /os-updates/campaigns (targets: { scope, id }; no id for 'remainder'). */
export interface OsCampaignRingInput {
  name: string;
  startMode?: OsRingStartMode;
  startAt?: string | null;
  soakDays?: number;
  deadlineOffsetDays: number;
  /** HH:MM */
  deadlineTime?: string;
  targets: { scope: OsRingTargetScope; id?: number | null }[];
}

/** The fields of POST (name and targetVersion required) and PATCH (all optional) of a draft. */
export interface OsCampaignDraftInput {
  name?: string;
  targetVersion?: string;
  targetBuild?: string | null;
  detailsUrl?: string | null;
  autoAdvance?: boolean;
  advanceSuccessRatio?: number;
  pauseFailureRatio?: number;
  minGraceDays?: number;
  rings?: OsCampaignRingInput[];
}

export const OS_UPDATE_LIMITS = {
  maxRings: 5,
  maxNameLength: 200,
  ringNameMax: 64,
  soakDaysMax: 30,
  deadlineOffsetMaxDays: 90,
  defaultDeadlineTime: '18:00',
  advanceSuccessRatio: 0.9,
  pauseFailureRatio: 0.1,
  minGraceDays: 2,
  /** No automatic pause below this many devices in a ring (a single failure would be 33 %). */
  minDevicesForAutoPause: 3,
  /** A device past its deadline by this long without the target version becomes overdue. */
  overdueAfterHours: 24,
  adoptionRetentionDays: 400,
  supportedDevicesMax: 2000,
  /** Targets of one ring at most. */
  ringTargetsMax: 200,
  /** Devices of the sample of a preview, per ring. */
  previewSample: 20,
} as const;

/** A default ring of a new campaign (D-OSU-4). */
export interface OsDefaultRing {
  name: string;
  startMode: OsRingStartMode;
  soakDays: number;
  deadlineOffsetDays: number;
  deadlineTime: string;
}

/** D-OSU-4: the pilot starts at once (auto, no observation: at the launch) with a deadline at D+3 18:00; the broad ring after 2 days of observation, deadline
 *  D+7 18:00, advanced automatically (auto_advance of the campaign, at advanceSuccessRatio and below pauseFailureRatio). */
export const OS_UPDATE_DEFAULT_RINGS: readonly OsDefaultRing[] = [
  { name: 'Pilot', startMode: 'auto', soakDays: 0, deadlineOffsetDays: 3, deadlineTime: '18:00' },
  { name: 'Broad', startMode: 'auto', soakDays: 2, deadlineOffsetDays: 7, deadlineTime: '18:00' },
];

/** The guard engine action of a campaign (launch, ring start, pause, resume, cancel, emergency stop). */
export const OS_UPDATE_CAMPAIGN_ACTION = 'mdm.os_update_campaign';
/** The tenant capability to manage campaigns; reading needs none. */
export const OS_UPDATE_CAPABILITY = 'mdm.updates.manage';

/** The payload of SocketEvents.OS_UPDATE_CHANGED. */
export interface OsUpdateChangedEvent {
  campaignUuids: string[];
}
