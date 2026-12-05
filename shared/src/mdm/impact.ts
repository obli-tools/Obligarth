// =============================================================================
// Impact preview of a change of the effective configuration (docs:
// modele-donnees-mdm §7.11, §7.12, PLT-18): the devices it touches, the keys
// and artifacts it adds, changes and removes, the conflicts it would create,
// and whether a second approver is required (DM23).
// =============================================================================
import type { SourceScope } from './effective';

/** cumulative: the thresholds are reached by this change together with those written without a second approver in
 *  the tenant over the last hour (PUBLISH_APPROVAL_THRESHOLDS.cumulativeWindowMinutes). */
/** wipe_settings: an Android setting that can wipe a device is added, removed or changed (android-amapi §22.4). */
/** network_critical: a global HTTP proxy, or an encrypted DNS the user cannot turn off (ProhibitDisablement), is added
 *  or changed (lot P0-2, tranche T7; D-P02-9): in `thresholds` for information only, never an approval. */
export type ImpactApprovalReason = 'devices_threshold' | 'fleet_share' | 'removal_threshold' | 'restriction' | 'cumulative' | 'wipe_settings'
  | 'network_critical';

export interface PolicyConflict {
  settingKey: string;
  target: { scope: SourceScope; id: number | null };
  priority: number;
  resources: Array<{ type: 'policy' | 'app'; id: number; name: string }>;
  /** A conflict between targets that meet on devices (P0-5 T6: a dynamic group and the static group the devices are
   *  directly in, or another dynamic group, at the same rank): every target involved (`target` is one of them)… */
  targets?: Array<{ scope: SourceScope; id: number | null }>;
  /** …and the devices of their intersection the change would put in this conflict. */
  devices?: number;
}

export interface PolicyImpact {
  computedAt: string;
  devicesInScope: number;
  devicesTouched: number;          // at least one effective key changes
  devicesAdded: number;            // the resource starts applying
  devicesRemoved: number;          // the resource stops applying
  keys: Array<{ settingKey: string; added: number; changed: number; removed: number; notApplicable: number }>;
  artifacts: { installs: number; removals: number; kioskLockChanges: number; appRemovals: number };
  /** Device certificates the change issues again (lot P0-3, T6): one per credential template of every artifact installed
   *  or changed (a single-use challenge each). Absent: none. */
  certificatesReissued?: number;
  conflicts: PolicyConflict[];
  sample: Array<{ deviceId: number; label: string; added: string[]; changed: string[]; removed: string[] }>;  // 50 devices max
  fleetSize: number;
  /** A second approver is required only when the tenant put the action at the restricted level in its restriction
   *  matrix (reason 'restriction'): decision of the owner of 28/11/2026, the thresholds no longer impose one. */
  approval: { required: boolean; reasons: ImpactApprovalReason[] };
  /** For information only (never a second approver since 28/11/2026): the thresholds this change reaches (devices
   *  touched, share of the fleet, removals, cumulative over the window) and a wipe-capable setting changed. */
  thresholds?: ImpactApprovalReason[];
  /** Devices with at least one removal (artifact, kiosk lock, app): the measure of the removal threshold. */
  removalDevices?: number;
  /** What the changes written without a second approver touched in the tenant over the window, this one included
   *  (distinct devices): the measure of the reason 'cumulative'. */
  cumulative?: { windowMinutes: number; devicesTouched: number; removalDevices: number };
  /** The floor of the share of the fleet in this tenant (devices touched before 10 % counts). */
  fleetShareFloor?: number;
  /** Signed token of the full list of touched devices (GET /api/mdm/impact/:token/devices), 15 minutes. */
  devicesToken?: string | null;
}

/** A page of GET /api/mdm/impact/:token/devices (the caller's scopes apply). */
export interface ImpactDevicesPage {
  total: number;
  page: number;
  pageSize: number;
  devices: Array<{ deviceId: number; label: string; added: string[]; changed: string[]; removed: string[] }>;
}

/**
 * The kinds of change a request of the type mdm_policy_publish carries (its payload's `kind`), each executed by its
 * own executor (server: publish.ts, registerPublishKind): a version, a batch of assignments, the tree of groups, a move
 * of devices; then the governed changes of the dynamic groups (P0-5 T7): the rule of a group an assignment targets, its
 * deletion, the release of a held group, the facts of a device that make it enter or leave such a group (D11).
 * Appended at the end only (coordination §3.2).
 */
export const POLICY_PUBLISH_KINDS = [
  'version', 'assignments', 'group_move', 'group_delete', 'device_move',
  'smart_group_rule', 'smart_group_delete', 'smart_group_release', 'device_facts',
  // P0-8: the launch of an OS update campaign and the start of a ring go through the governed change (request type
  // mdm_policy_publish) instead of a request type of their own (coordination P0 §2).
  'os_campaign_launch', 'os_campaign_ring_start',
] as const;
export type PolicyPublishKind = typeof POLICY_PUBLISH_KINDS[number];
