// =============================================================================
// Capabilities — the one vocabulary of the permission model
// =============================================================================
//
// Two stores, one list each:
//   - tenant capabilities: WHAT a member may do in a tenant. The member's
//     tenant role (user_tenants.role) is a permission set slug, and the set's
//     capabilities (permission_sets.capabilities) are checked by the server's
//     requireTenantCapability. A tenant administrator holds them all.
//   - device capabilities: held per team permission row (team_permissions: a
//     group, a device or the ungrouped devices), on the devices the row
//     covers (the server's permissionService.canUseCapability).
//
// A stored list may hold values outside this vocabulary (features removed
// since, older installs): readers keep only the known ones, so such a value
// is never an error and never grants anything. A removed key is never reused
// for a new capability, as stored lists may still carry it.

/** Tenant capabilities, in the order of the permission set matrix. */
export const TENANT_CAPABILITIES = [
  'supervision:read',
  'agent_config:keys',
  'agent_config:approval',
  'devices.manage',
  'groups.manage',
  'reports',
  'settings',
  'users.manage',
  // Read the tenant's audit log (audit-durci §9.1): the admin set shows it, the
  // client sets approver and auditor (the DPO) hold it.
  'audit.read',
  // Review the approval requests of the tenant (audit-durci §10.4, lot A7).
  'approvals.review',
  // Write the policies and their assignments (modele-donnees-mdm §10.7, lot B5b); reading them needs none.
  'mdm.policies.manage',
  // Manage the enrollment profiles, links, invitations and sessions (integration-apple-edge §10.9, lot C1).
  'mdm.enrollment.manage',
  // Connect and renew the Apple integrations: push certificate, ADE servers, deadlines (integration-apple-edge §11.6,
  // lot C3); reading them needs 'settings' or this one.
  'mdm.integrations.manage',
  // Manage the catalog of apps and their assignments (modele-donnees-mdm §8, §10.7, lot C4); reading needs none.
  'mdm.apps.manage',
  // Request the changes of the privacy profiles and of the retention (each one approved by another person), write the
  // settings of the notice (P0-13: CNF-02, CNF-04, USR-01); reading them needs settings, audit.read or this one.
  'mdm.privacy.manage',
  // Create and use personal access keys for the MCP server (an AI agent acting as the user); default off. Every key
  // stays within the rights of its owner, re-checked at each call (server/src/mcp).
  'mcp.access_keys',
  // Bench stations (lot BANC §3.7): the history of the provisionings of the tenant, the stations that target it (no
  // token, no address), suspend or remove a target of the tenant; held by the sets that hold mdm.enrollment.manage.
  'mdm.bench.manage',
  // Open a bench session for a station that targets the tenant; checked again at each enrollment token the station
  // asks for under the session (lot BANC §3.3 bis).
  'mdm.bench.operate',
  // Manage OS update campaigns (P0-8: create, launch, pause, cancel, emergency stop); reading needs none.
  'mdm.updates.manage',
  // Manage the certificate authorities, the credential templates and the issued certificates (P0-3: connectors, SCEP
  // and ACME templates, renewal, revocation); reading them needs settings or this one.
  'mdm.certificates.manage',
] as const;

export type TenantCapability = typeof TENANT_CAPABILITIES[number];

/** English labels of the permission set matrix (the client translates them). */
export const TENANT_CAPABILITY_LABELS: Record<TenantCapability, string> = {
  'supervision:read':      'Supervision · Reports',
  'agent_config:keys':     'Agent config · API keys',
  'agent_config:approval': 'Agent config · Approve / refuse agents',
  'devices.manage':        'Device Management',
  'groups.manage':         'Group Management',
  'reports':               'Reports',
  'settings':              'Settings',
  'users.manage':          'User Management',
  'audit.read':            "Audit · Read the tenant's log",
  'approvals.review':      'Approvals · Review requests',
  'mdm.policies.manage':   'Policies · Edit, assign and publish',
  'mdm.enrollment.manage': 'Enrollment · Profiles, links and invitations',
  'mdm.integrations.manage': 'Apple integrations · Push certificate, ADE servers, Apps and Books',
  'mdm.apps.manage':       'Apps · Catalog and assignments',
  'mdm.privacy.manage':    'Privacy · Profiles, notice and retention',
  'mcp.access_keys':       'MCP · Personal access keys for AI agents',
  'mdm.bench.manage':      'Enrollment · Bench stations and provisioning history',
  'mdm.bench.operate':     'Enrollment · Bench operation (unused: no bench session since 28/11/2026)',
  'mdm.updates.manage':    'MDM · OS update campaigns',
  'mdm.certificates.manage': 'MDM · Certificate authorities and dynamic certificates',
};

/** Device capabilities. 'monitor' is the baseline every team permission row
 *  holds (the row's RO / RW level decides read or write access; it covers the
 *  record, the command queue and the timeline of a device). The MDM actions
 *  (integration-apple-edge §8.11) each need their own, on a row with write
 *  access: none is part of the defaults, so a team gets no MDM action
 *  without a decision of an administrator. */
export const DEVICE_CAPABILITIES = [
  'monitor',
  'mdm:inventory',
  'mdm:profiles',
  'mdm:apps',
  'mdm:restart',
  'mdm:lock',
  'mdm:lost_mode',
  'mdm:passcode',
  'mdm:wipe',
  'mdm:remove',
  // P0-15 (remote assistance, §0.1 rule 4: the rights of Obliance): granted through a team, and held by the
  // administrators of the tenant and of the platform (canUseCapability, server/src/remote/guard.ts); no cooldown, no
  // link with mdm:wipe. mdm:remote_control includes the view.
  'mdm:remote_view',
  'mdm:remote_control',
] as const;

export type DeviceCapability = typeof DEVICE_CAPABILITIES[number];

/** English labels of the team permission editor (the client translates them: capabilities.device.<key>). */
export const DEVICE_CAPABILITY_LABELS: Record<DeviceCapability, string> = {
  'monitor':       'Monitor',
  'mdm:inventory': 'MDM · Refresh the inventory',
  'mdm:profiles':  'MDM · Profiles and settings',
  'mdm:apps':      'MDM · Install and remove apps',
  'mdm:restart':   'MDM · Restart and shut down',
  'mdm:lock':      'MDM · Lock',
  'mdm:lost_mode': 'MDM · Lost mode',
  'mdm:passcode':  'MDM · Clear the passcode',
  'mdm:wipe':      'MDM · Erase',
  'mdm:remove':    'MDM · Remove from management',
  'mdm:remote_view':    'MDM · View the screen',
  'mdm:remote_control': 'MDM · Take control',
};

/** Capabilities of a new team permission row, and of a row stored without any. */
export const DEFAULT_DEVICE_CAPABILITIES: readonly DeviceCapability[] = ['monitor'];

const TENANT_CAPABILITY_SET: ReadonlySet<string> = new Set<string>(TENANT_CAPABILITIES);
const DEVICE_CAPABILITY_SET: ReadonlySet<string> = new Set<string>(DEVICE_CAPABILITIES);

export function isTenantCapability(value: unknown): value is TenantCapability {
  return typeof value === 'string' && TENANT_CAPABILITY_SET.has(value);
}

export function isDeviceCapability(value: unknown): value is DeviceCapability {
  return typeof value === 'string' && DEVICE_CAPABILITY_SET.has(value);
}

/** A stored capability list (a jsonb array, or its JSON text) as an array;
 *  anything else, unreadable JSON included, is an empty list. */
function storedList(stored: unknown): unknown[] {
  let value = stored;
  if (typeof value === 'string') {
    try { value = JSON.parse(value); } catch { return []; }
  }
  return Array.isArray(value) ? value : [];
}

/** The tenant capabilities of a stored list, in order, without duplicates:
 *  any other value is dropped. */
export function knownTenantCapabilities(stored: unknown): TenantCapability[] {
  return [...new Set(storedList(stored).filter(isTenantCapability))];
}

/** The device capabilities of a stored list, in order, without duplicates:
 *  any other value is dropped. */
export function knownDeviceCapabilities(stored: unknown): DeviceCapability[] {
  return [...new Set(storedList(stored).filter(isDeviceCapability))];
}
