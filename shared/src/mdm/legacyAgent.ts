// =============================================================================
// Android bridge agent, channel 'legacy_agent' (docs: agent-pont-android §4,
// §5, §7): the vocabulary of the frozen contract between the agent and the
// server, and the views of the console. No import but types: the client and
// the unit tests load it as is.
// =============================================================================

import type { AgentPolicyReportItem, AgentPolicyReportState } from './legacyAgentPolicy';

/** Command types of v0 (§5.1). agent.retire is v1 (§15.4). remote.open (P0-15 §4.3): the request of a remote
 *  assistance session, enqueued by server/src/remote only (origin 'remote'), never by a console request. app.pull
 *  (agent 1.2.0): the APK of an installed app sent back to the server by chunks (POST /agent/v1/pull/<commandId>),
 *  stored as a package of the tenant. */
export const LEGACY_AGENT_COMMAND_TYPES = [
  'inventory.refresh', 'device.message', 'device.lock', 'device.wipe', 'device.reboot',
  'app.install', 'app.uninstall', 'agent.update', 'remote.open', 'app.pull',
  // Agent 1.3.0 (lot PONT-POL): the kiosk suspended for some minutes; the policy applied again from a full configuration.
  'kiosk.suspend', 'policy.reapply',
  // Agent 1.4.0 (lot BANC §3.8, D15): the device given back (owner, then administrator, removed); part of the
  // revocation of a device the agent owns, never a console command of its own; refused to an older agent.
  'agent.release',
] as const;
export type LegacyAgentCommandType = typeof LEGACY_AGENT_COMMAND_TYPES[number];

/** The command types an agent older than 1.4.0 does not know (lot BANC): refused at the enqueue (agentTooOld). */
export const LEGACY_AGENT_OWNER_COMMAND_TYPES = ['agent.release'] as const;

/** The command types an agent older than 1.3.0 does not know (the console greys them: agentTooOld). */
export const LEGACY_AGENT_POLICY_COMMAND_TYPES = ['kiosk.suspend', 'policy.reapply'] as const;

/** The types the guard engine alone enqueues (§5.2, I24). */
export const LEGACY_AGENT_GUARDED_TYPES = ['device.wipe', 'device.lock'] as const;

/** The types a console request enqueues directly (each behind its restriction, §5.4). */
export const LEGACY_AGENT_CONSOLE_TYPES = [
  'inventory.refresh', 'device.message', 'device.reboot', 'app.install', 'app.uninstall', 'agent.update', 'app.pull',
  'kiosk.suspend', 'policy.reapply',
] as const;
export type LegacyAgentConsoleType = typeof LEGACY_AGENT_CONSOLE_TYPES[number];

/** States of a row of legacy_agent_commands (§3.2): a state never goes back (rank). */
export const LEGACY_AGENT_COMMAND_STATES = ['pending', 'sent', 'acknowledged', 'error', 'rejected', 'expired', 'cancelled'] as const;
export type LegacyAgentCommandState = typeof LEGACY_AGENT_COMMAND_STATES[number];

/** Result codes of the agent (§5.3). The remote.open of a remote assistance session (P0-15 §4.3, §0.1; agent 1.1.0):
 *  projection_denied (the system dialog of the screen capture refused or left 60 s unanswered), remote_injection_unavailable
 *  (the session taken in view, the control asked but no injection), session_gone (the server closed the session: its
 *  refusal of /accept), agent_busy (another session runs on the device). */
export const LEGACY_AGENT_RESULT_CODES = [
  'done', 'wipe_started', 'reboot_started', 'lock_done', 'installed', 'uninstalled', 'update_installed', 'message_shown',
  'admin_inactive', 'knox_required', 'knox_error', 'download_failed', 'hash_mismatch', 'signer_mismatch', 'package_mismatch',
  'version_not_higher', 'install_failed', 'user_declined', 'user_timeout', 'forbidden_package', 'unsupported',
  'expired_on_device', 'bad_params', 'internal',
  'projection_denied', 'remote_injection_unavailable', 'session_gone', 'agent_busy',
  'pulled', 'not_installed', 'upload_failed',
  // Agent 1.3.0 (lot PONT-POL): kiosk.suspend.
  'kiosk_suspended', 'kiosk_inactive',
] as const;
export type LegacyAgentResultCode = typeof LEGACY_AGENT_RESULT_CODES[number];

/** Events an interrogation carries (§4.5). */
export const LEGACY_AGENT_EVENT_TYPES = [
  'boot', 'admin_enabled', 'admin_disabled', 'admin_disable_requested', 'knox_license', 'config_imported', 'update_installed',
  'clock_corrected',
  // Agent 1.3.0 (lot PONT-POL), sent only to a server that delivers policies: the kiosk left (detail {via, minutes}),
  // the PIN locked out after failures (detail {failures}), the undo of a revoked policy left unfinished (detail {done, left}).
  'kiosk_exit', 'kiosk_pin_lockout', 'policy_revoke_undo',
  // Agent 1.4.0 (lot BANC §3.4), sent only to a server that announces the feature device_owner_v1: the agent became the
  // owner of the device, lost that role, or gave the device back (agent.release).
  'device_owner_gained', 'device_owner_lost', 'device_owner_released',
  // The bench window opened by the shell (prepare_owner: the Knox lock of the administrator lifted for 30 minutes),
  // detail {phase, uid}: an audit entry of its own (protective).
  'bench_window_opened',
] as const;
export type LegacyAgentEventType = typeof LEGACY_AGENT_EVENT_TYPES[number];

/** Error codes of the agent surface (§4.8). The routes of the remote assistance (P0-15 §4.3, /agent/v1/remote/<id>/accept
 *  and /end): remoteSessionState (the session cannot take it in its state, or its deadline passed: it is closed),
 *  consentExceedsRequest (a control taken on a view request: the session closed), remoteUnavailable (a condition of the
 *  session lost: the session closed). */
export const LEGACY_AGENT_ERROR_CODES = [
  'badRequest', 'badKey', 'badSignature', 'unknownAgent', 'clockSkew', 'tokenInvalid', 'agentRevoked', 'notFound', 'seqReplay',
  'tooLarge', 'unsupportedMediaType', 'agentTooOld', 'rateLimited', 'unavailable',
  'remoteSessionState', 'consentExceedsRequest', 'remoteUnavailable',
] as const;
export type LegacyAgentErrorCode = typeof LEGACY_AGENT_ERROR_CODES[number];

export const LEGACY_AGENT_KNOX_STATES = ['absent', 'present', 'licensed', 'license_error'] as const;
export type LegacyAgentKnoxState = typeof LEGACY_AGENT_KNOX_STATES[number];

export const LEGACY_AGENT_KEY_STORAGES = ['hardware', 'software', 'unknown'] as const;
export type LegacyAgentKeyStorage = typeof LEGACY_AGENT_KEY_STORAGES[number];

/** Package name of the agent (§4.4): an app.install / app.uninstall of it is refused. */
export const LEGACY_AGENT_PACKAGE = 'tools.obli.obligarth.agent';

/** MobiControl lines of the device administrator (lot ADM, seen on a real device on 27/10): the Lockdown of
 *  MobiControl keeps the ACTIVATE button of the Android screen from activating the administrator. `_adminmode on`
 *  suspends the Lockdown (the phone is out of it until `_adminmode off`; the launcher of the client and the profile
 *  stay intact), `_adminmode off` restores it and is sent on its own, once the console shows the administrator
 *  active. */
export const LEGACY_AGENT_MOBICONTROL_ADMIN_MODE_ON = '_adminmode on';
export const LEGACY_AGENT_MOBICONTROL_ADMIN_MODE_OFF = '_adminmode off';

/** The enrollment script of a token (§4.9): the Lockdown suspended, then the configuration on both lines. An app
 *  never launched is in the stopped state and may miss the broadcast, whereas the activity started by the last line
 *  always runs and imports it too (SetupActivity.importFromIntent). A second import of the same configuration is
 *  idempotent, and refused once enrolled. base64url ([A-Za-z0-9_-]) needs no escaping in an intent URI nor between
 *  the double quotes. */
export function legacyAgentEnrollmentScript(encodedConfig: string): string {
  const pkg = LEGACY_AGENT_PACKAGE;
  const extra = `S.config=${encodedConfig}`;
  return [
    LEGACY_AGENT_MOBICONTROL_ADMIN_MODE_ON,
    `sendintent -b "intent:#Intent;action=${pkg}.action.CONFIGURE;package=${pkg};${extra};end"`,
    `sendintent -a "intent:#Intent;action=${pkg}.action.ACTIVATE_ADMIN;package=${pkg};${extra};end"`,
  ].join('\n');
}

/** The activation script of a device already enrolled whose administrator is off: the Lockdown suspended, then the
 *  agent's screen (its launcher activity), whose ACTIVATE button now works. No token, no configuration. */
export const LEGACY_AGENT_ACTIVATE_SCRIPT = [
  LEGACY_AGENT_MOBICONTROL_ADMIN_MODE_ON,
  `sendintent -a "intent:#Intent;action=android.intent.action.MAIN;category=android.intent.category.LAUNCHER;component=${LEGACY_AGENT_PACKAGE}/.SetupActivity;end"`,
].join('\n');

/** The return script: the Lockdown restored, sent on its own once the administrator is active. */
export const LEGACY_AGENT_ADMIN_OFF_SCRIPT = LEGACY_AGENT_MOBICONTROL_ADMIN_MODE_OFF;

/** Prefix of an enrollment token: OLE1.<publicId 22>.<secret 43> (§4.4). */
export const LEGACY_AGENT_TOKEN_RE = /^OLE1\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/;

/** Bounds of a token (§3.2, §7). */
export const LEGACY_AGENT_TOKEN_BOUNDS = { maxUsesMax: 2000, maxUsesDefault: 50, daysMax: 30, daysDefault: 7 } as const;

/** The text of an enrollment QR code (lot P1-QR §3.1): this prefix, then the configuration v1 in base64url, exactly the
 *  one of POST /tokens (no new secret, no new format: the agent reads what follows with AgentConfig.parse). */
export const LEGACY_AGENT_QR_PREFIX = 'OLQ1:';
export const legacyAgentQrText = (encodedConfig: string): string => `${LEGACY_AGENT_QR_PREFIX}${encodedConfig}`;

/** The public link of the agent's APK, under the public base of the instance (legacyAgent/publicDownload.ts). */
export const LEGACY_AGENT_PUBLIC_APK_PATH = '/api/legacy-agent/public/agent.apk';

/** Android's QR code provisioning of a new phone (agent 1.5.7): the first version of the agent that declares the
 *  screens the setup wizard needs (GET_PROVISIONING_MODE, ADMIN_POLICY_COMPLIANCE) and reads the admin extras. The APK
 *  a provisioning QR code names is never older. */
export const LEGACY_AGENT_PROVISIONING_MIN_VERSION_CODE = 10507;
/** The device admin receiver of the agent, as PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME wants it (AgentAdminReceiver). */
export const LEGACY_AGENT_ADMIN_COMPONENT = `${LEGACY_AGENT_PACKAGE}/.AgentAdminReceiver`;
/** The key of PROVISIONING_ADMIN_EXTRAS_BUNDLE holding the configuration v1 in base64url, the text behind OLQ1: in an
 *  enrollment QR code (the agent: core/Provisioning.kt EXTRA_CONFIG). */
export const LEGACY_AGENT_PROVISIONING_CONFIG_EXTRA = 'obligarth_config';

/** Poll interval bounds and default, seconds (PB10; 120 by default since agent 1.2.0). */
export const LEGACY_AGENT_POLL_BOUNDS = { min: 60, max: 3600, default: 120 } as const;

/** app.pull (agent 1.2.0): the APK travels in base64 chunks of at most this many raw bytes, each one a signed request. */
export const LEGACY_AGENT_PULL_CHUNK_BYTES = 1_048_576;

/** Automatic update of the fleet to the latest version of the agent (lot AGENT-RU): devices per hour, instance-wide. */
export const LEGACY_AGENT_AUTO_UPDATE_BOUNDS = { min: 1, max: 5000, default: 500 } as const;

/** Where a version of the agent comes from: uploaded by a platform administrator, or embedded in the server image. */
export const LEGACY_AGENT_RELEASE_ORIGINS = ['upload', 'bundled'] as const;
export type LegacyAgentReleaseOrigin = typeof LEGACY_AGENT_RELEASE_ORIGINS[number];

/** Why the version embedded in the server image was not registered (lot AGENT-RU). */
export const LEGACY_AGENT_BUNDLE_REFUSALS = ['manifestInvalid', 'apkMissing', 'apkTooLarge', 'signerNotAdmitted', 'sha256Mismatch', 'notAnApk',
  'signerMismatch', 'versionConflict'] as const;
export type LegacyAgentBundleRefusal = typeof LEGACY_AGENT_BUNDLE_REFUSALS[number];

// ── Views of the console ─────────────────────────────────────────────────────

export interface LegacyAgentDeviceView {
  deviceId: number;
  deviceUuid: string;
  agentId: string;
  name: string | null;
  model: string | null;
  modelName: string | null;
  osVersion: string | null;
  apiLevel: number | null;
  securityPatch: string | null;
  serialNumber: string | null;
  agentVersionCode: number;
  agentVersionName: string;
  adminActive: boolean;
  knoxState: LegacyAgentKnoxState;
  keyStorage: LegacyAgentKeyStorage;
  identityConflict: boolean;
  enrollmentState: string;
  lastPollAt: string | null;
  lastInventoryAt: string | null;
  batteryLevel: number | null;
  unknownSources: boolean | null;
  revokedAt: string | null;
  revokeReason: string | null;
  enrolledAt: string;
  groupId: number | null;
  /** The state of the agent policy (lot PONT-POL): the agent's last report, too_old when a policy is desired for an
   *  agent older than 1.3.0, null when no policy is desired. */
  policyState?: AgentPolicyReportState | 'too_old' | null;
  /** The custom fields of the device (string values): the per-device values of the agent's templates. */
  customFields?: Record<string, string>;
  /** Lot BANC: the role of the agent on the device (owner, administrator, or neither). */
  role?: LegacyAgentRole;
  /** The owner of the device declared by a bench station for an agent older than 1.4.0 (exception D3): only a warning
   *  of the console, never the management mode; the agent cannot give the device back. */
  benchOwnerDeclared?: boolean;
  /** The identity of a device enrolled by a bench station (pairs of serial numbers), null otherwise. */
  identityState?: 'confirmed' | 'unconfirmed' | 'mismatch' | null;
  /** ADB enabled on the device (agent 1.4.0), null when unknown. */
  adbEnabled?: boolean | null;
  /** The bench station that enrolled the device, and when. */
  enrolledByStation?: { id: string; name: string | null } | null;
}

/** The role of the bridge agent on its device (lot BANC §3.4). */
export const LEGACY_AGENT_ROLES = ['device_owner', 'device_admin', 'inactive'] as const;
export type LegacyAgentRole = typeof LEGACY_AGENT_ROLES[number];

export interface LegacyAgentDeviceDetail extends LegacyAgentDeviceView {
  androidId: string | null;
  claimedSerial: string | null;
  samsungSerial: string | null;
  imeis: string[];
  hints: Record<string, unknown> | null;
  knoxInfo: Record<string, unknown> | null;
  pollSeconds: number | null;
  clockOffsetSeconds: number | null;
  status: Array<{ item: string; value: unknown; observedAt: string }>;
  apps: Array<{ packageName: string; label: string | null; versionName: string | null; versionCode: string | null; managed: boolean; system?: boolean }>;
}

/** One entry of GET /api/legacy-agent/devices/:id/actions: the menu of a bridge agent's device. */
export interface LegacyAgentDeviceAction {
  /** remote.view, remote.control (P0-15 §4.2): a remote assistance session, opened through /api/remote-sessions, never
   *  a command of the queue. */
  type: 'device.lock' | 'device.wipe' | 'device.message' | 'device.reboot' | 'inventory.refresh' | 'remote.view' | 'remote.control'
    | 'kiosk.suspend' | 'policy.reapply';
  /** The guarded action (legacy_agent.device_lock, legacy_agent.erase_device) or the restriction key of the type. */
  actionKey: string;
  guarded: boolean;
  available: boolean;
  /** capabilityMissing; revoked (the agent's key withdrawn); notEnrolled; adminInactive (the device administrator is
   *  off: lock and erase fail on the device); knoxRequired (reboot needs a licensed Knox); frozen. The remote
   *  assistance (P0-15, REMOTE_UNAVAILABLE_REASONS of ./remote): privacyDisabled, personalDevice, agentTooOld,
   *  sessionOpen, injectUnavailable, platformUnsupported. */
  unavailable: 'capabilityMissing' | 'revoked' | 'notEnrolled' | 'adminInactive' | 'knoxRequired' | 'frozen'
    | 'privacyDisabled' | 'personalDevice' | 'agentTooOld' | 'sessionOpen' | 'injectUnavailable' | 'platformUnsupported' | null;
}

export interface LegacyAgentCommandView {
  id: string;
  batchId: string;
  deviceId: number;
  type: LegacyAgentCommandType;
  params: Record<string, unknown>;
  origin: string;
  state: LegacyAgentCommandState;
  holdReason: string | null;
  deliveryCount: number;
  createdAt: string;
  notBefore: string | null;
  expiresAt: string;
  deliveredAt: string | null;
  completedAt: string | null;
  resultCode: string | null;
  resultDetail: Record<string, unknown> | null;
  requestedBy: number | null;
  reason: string | null;
  guardActionUuid: string | null;
}

export interface LegacyAgentTokenView {
  id: string;
  publicId: string;
  label: string;
  groupId: number | null;
  maxUses: number;
  uses: number;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
  lastUsedAt: string | null;
  state: 'active' | 'expired' | 'revoked' | 'used_up';
  /** console: created in the console; bench: a single-use token of a bench station (lot BANC §3.1 f). */
  origin?: 'console' | 'bench';
  /** The site its devices are attached to at their enrollment (lot P1-QR §3.2), or none. */
  siteId?: string | null;
  /** The enrollment sheet of its site ("Enroll a phone"): the next sheet of the site revokes it. */
  siteSheet?: boolean;
}

/** The creation answer: the token's value, the encoded configuration and the MobiControl script, shown once; with
 *  the two scripts that hold no secret (lot ADM): the activation of a device already enrolled, and the return
 *  (`_adminmode off`) sent on its own once the administrator is active; and its enrollment QR code (lot P1-QR §3.1),
 *  its text and its image (a PNG data URL the server draws: never a third-party service), shown once as well. */
export interface LegacyAgentTokenCreated extends LegacyAgentTokenView {
  token: string;
  config: string;
  configJson: string;
  script: string;
  activateScript: string;
  adminOffScript: string;
  qrText: string;
  qrPng: string;
}

export interface LegacyAgentPackageView {
  id: string;
  packageName: string;
  versionCode: string;
  versionName: string | null;
  sha256: string;
  sizeBytes: number;
  signerSha256: string | null;
  label: string | null;
  createdAt: string;
  /** Review F028: a package sent back by a device (app.pull, the harvest) is "to confirm" (null) until a holder of
   *  mdm.apps.manage confirms it (POST /api/legacy-agent/packages/:id/confirm); an upload is confirmed at once, and the
   *  packages that existed before the change are confirmed (grandfathered). An app.install of an unconfirmed package
   *  is refused (422 packageNotConfirmed). */
  confirmedAt: string | null;
  confirmedBy: number | null;
  /** The device the APK came from (an app.pull), null for an upload. */
  sourceDeviceId: number | null;
}

/** Review F115 (decision of the owners): the commands of the bridge agent that the per-tenant guard setting
 *  legacyAgentCommandsSensitive (GET/PUT /api/guard/settings, off by default) makes 'sensitive' (a second factor) on
 *  every path (a device's record, a batch, the MCP server). The automatic flows (the harvest of the APKs, the
 *  automatic update to the bundled release) never read it. */
export const LEGACY_AGENT_SENSITIVE_COMMAND_TYPES = ['app.install', 'app.uninstall', 'agent.update', 'device.reboot', 'kiosk.suspend'] as const;
/** The restrictable action those commands go through while the setting is on (floor 'sensitive'; a tenant may raise
 *  it to 'restricted' in its matrix). Off, they go through their own key as before. */
export const LEGACY_AGENT_COMMANDS_SENSITIVE_ACTION = 'legacy_agent.commands_sensitive';

export interface LegacyAgentReleaseView {
  id: string;
  versionCode: number;
  versionName: string;
  sha256: string;
  sizeBytes: number;
  signerSha256: string;
  notes: string | null;
  createdAt: string;
  withdrawnAt: string | null;
  origin: LegacyAgentReleaseOrigin;
  /** Version of the server image that first brought a bundled release; null for an upload. */
  bundledIn: string | null;
  /** The version served to the bench stations (lot BANC §3.1 h): one at most, chosen by a platform administrator. */
  benchServed?: boolean;
}

export interface LegacyAgentServerKeyView {
  keyId: string;
  spki: string;
  spkiSha256: string;
  createdAt: string | null;
  exportedAt: string | null;
  missing: boolean;
}

export interface LegacyAgentInstanceSettings {
  pollSeconds: number;
  minVersionCode: number;
  inventorySeconds: number;
  signers: string[];
  publicBase: string | null;
  /** Automatic update of the enrolled agents to the latest version not withdrawn (lot AGENT-RU). */
  autoUpdate: boolean;
  autoUpdatePerHour: number;
  /** The version embedded in this server's image, as its start found it; null before the start task ran. */
  bundle: LegacyAgentBundleStatus | null;
}

/**
 * The version of the agent embedded in the server image (/app/server/agent-release), as the start task of this
 * server found it: absent; registered now; present already; withdrawn (never brought back); refused (reason);
 * storeError (the copy to the store of the APKs failed: full or read-only volume, rights); error (the database
 * failed). A failure is tried again at the next start.
 */
export interface LegacyAgentBundleStatus {
  state: 'absent' | 'registered' | 'present' | 'withdrawn' | 'refused' | 'storeError' | 'error';
  reason: LegacyAgentBundleRefusal | null;
  versionCode: number | null;
  versionName: string | null;
  imageVersion: string;
  checkedAt: string;
}

// ── Import of device names (an export of MobiControl, of Omnissa Workspace ONE, or any CSV) ─────

/** The rows one import takes at most; the IMEI is 14 to 16 digits, the name 120 characters at most. */
export const LEGACY_AGENT_NAME_IMPORT_MAX_ROWS = 2000;
export const LEGACY_AGENT_NAME_MAX = 120;

/** The formats of the import: presets of the columns of the console (the matching is the same for all). */
export const LEGACY_AGENT_NAME_IMPORT_FORMATS = ['mobicontrol', 'omnissa', 'csv'] as const;
export type LegacyAgentNameImportFormat = typeof LEGACY_AGENT_NAME_IMPORT_FORMATS[number];

/**
 * What became of a row: `rename` (preview) / `renamed` (applied), `same` (the device already has the name), `notFound`
 * (no agent of the tenant the caller sees reports this IMEI or serial number), `ambiguous` (several report it), `duplicate` (the IMEI, or
 * the device, is already taken by an earlier row of the file), `invalid` (neither a valid IMEI nor a serial number, or no name), `forbidden` (the
 * caller cannot write on the device), `governed` (the new name would make the device enter or leave a dynamic group
 * an assignment targets: renamed only through the governed change of its record, PATCH /api/mdm/devices/:id, never
 * by the import; review F030), or a rename the tenant's restriction sites.device_values governs (its level on the device
 * for the new display name is not 'none': review F116).
 */
export type LegacyAgentNameImportStatus =
  'rename' | 'renamed' | 'same' | 'notFound' | 'ambiguous' | 'duplicate' | 'invalid' | 'forbidden' | 'governed';

export interface LegacyAgentNameImportRow {
  imei: string;
  serial: string;
  /** The key the row was matched by: its IMEI when valid, else its serial number. */
  matchedBy: 'imei' | 'serial' | null;
  name: string;
  status: LegacyAgentNameImportStatus;
  deviceId: number | null;
  currentName: string | null;
}

export interface LegacyAgentNameImportResult {
  rows: LegacyAgentNameImportRow[];
  applied: number;
}

// ── Agent policies (lot PONT-POL): the file store, the state of a device, the import of per-device values ─────

export const LEGACY_AGENT_FILE_KINDS = ['file', 'image', 'certificate'] as const;
export type LegacyAgentFileKind = typeof LEGACY_AGENT_FILE_KINDS[number];

/** A file of the tenant's store (deposit files, kiosk images, CAs), by content. */
export interface LegacyAgentFileView {
  id: string;
  sha256: string;
  sizeBytes: number;
  name: string;
  contentType: string;
  kind: LegacyAgentFileKind;
  origin: 'upload' | 'import';
  note: string | null;
  /** Policy versions (draft, submitted, published) and desired artifacts that reference it. */
  usedBy: number;
  createdAt: string;
  createdBy: number | null;
}

/** GET /api/legacy-agent/devices/:id/policy. */
export interface LegacyAgentPolicyStatusView {
  /** The agent reads policies (1.3.0 and later). */
  supported: boolean;
  agentVersionCode: number;
  desiredHash: string | null;
  deliveredHash: string | null;
  artifactState: string | null;
  reasons: string[];
  /** Items the compilation dropped (path conflict, inline budget…), shown before the agent reports them. */
  dropped: Array<{ key: string; code: string }>;
  /** Keys the freeze held back from the last delivery. */
  withheld: string[];
  report: {
    hash: string | null;
    state: AgentPolicyReportState;
    reportedAt: string;
    appliedAt: string | null;
    knoxState: string | null;
    counts: { compliant: number; nonCompliant: number; pending: number; pendingLicence: number; unsupported: number; errors: number };
    items: AgentPolicyReportItem[];
  } | null;
}

export const LEGACY_AGENT_DEVICE_VALUES_LIMITS = { rows: 2000, batch: 500, valuesPerRow: 16, valueMax: 1000, nameRegexMax: 200 } as const;

/**
 * The pattern that extracts a store code from a device name (§12.1), in a restricted form only, so that no pattern
 * can backtrack on the server's event loop: an optional `^`, a literal prefix, ONE digit group `(\d…)` or `([0-9]…)`
 * with `+`, `{n}`, `{n,}` or `{n,m}` (n, m ≤ 24), a literal suffix, an optional `$`. Literals are plain characters or
 * a backslash-escaped punctuation character. Example: `^C01(\d{5})`. Returns null for any other form.
 */
export function deviceCodePattern(src: string): RegExp | null {
  if (typeof src !== 'string' || !src || src.length > LEGACY_AGENT_DEVICE_VALUES_LIMITS.nameRegexMax) return null;
  const literal = String.raw`(?:[^\\^$.|?*+()[\]{}]|\\[^A-Za-z0-9])*`;
  const shape = new RegExp(String.raw`^(\^?)(${literal})\((?:\\d|\[0-9\])(\+|\{(\d{1,2})(?:,(\d{1,2})?)?\})\)(${literal})(\$?)$`);
  const m = shape.exec(src);
  if (!m) return null;
  const n = m[4] !== undefined ? Number(m[4]) : 1;
  const max = m[5] !== undefined ? Number(m[5]) : null;
  if (n > 24 || (max !== null && (max > 24 || max < n)) || (m[4] !== undefined && n < 1)) return null;
  try { return new RegExp(src); } catch { return null; }
}

/** One row of the import of per-device values (a device key and its values). */
export interface LegacyAgentDeviceValuesImportRow {
  deviceKey: string;
  values: Record<string, string>;
  source?: string;
}

export type LegacyAgentDeviceValuesMatch = 'exact' | 'code' | 'unmatched' | 'conflict';

export interface LegacyAgentDeviceValuesPreviewRow {
  index: number;
  deviceKey: string;
  match: LegacyAgentDeviceValuesMatch;
  devices: Array<{ deviceId: number; name: string; changes: Array<{ key: string; from: string | null; to: string }>;
    status: 'change' | 'unchanged' | 'governed' | 'outOfScope' | 'conflict' }>;
}

export interface LegacyAgentDeviceValuesImportResult {
  applied: boolean;
  rows: LegacyAgentDeviceValuesPreviewRow[];
  updated: number;
  unchanged: number;
  skipped: { unmatched: number; conflict: number; governed: number; outOfScope: number };
  /** Devices whose agent policy would change (a changed key is read by a template of a published policy). */
  policyImpact: number;
}

// ── The apps of the fleet a device lacks (GET /api/legacy-agent/devices/:id/fleet-apps) ──────────────────────────────

/** The peers the comparison needs at least before it widens to the parent group. */
export const LEGACY_AGENT_FLEET_APPS_MIN_PEERS = 5;
/** The share of the peers an app is listed from (the console checks it by default from LEGACY_AGENT_FLEET_APPS_CHECKED_SHARE). */
export const LEGACY_AGENT_FLEET_APPS_MIN_SHARE = 0.2;
export const LEGACY_AGENT_FLEET_APPS_CHECKED_SHARE = 0.5;

/** One app the device's peers carry and the device does not. */
export interface LegacyAgentFleetAppView {
  packageName: string;
  /** The label the peers report most often. */
  label: string | null;
  peersWith: number;
  /** peersWith / peers, from 0 to 1. */
  share: number;
  /** The version most of the peers run. */
  commonVersion: { versionCode: string; versionName: string | null } | null;
  /** The confirmed package of the tenant's store an install would send, null when the store holds none. */
  package: { id: string; versionCode: string; versionName: string | null; label: string | null; sizeBytes: number } | null;
  /** An install of this app is already open on the device. */
  queued: boolean;
}

export interface LegacyAgentFleetAppsView {
  deviceId: number;
  evaluatedAt: string;
  /** The group the peers were taken from (its sub-groups included); null: the whole tenant. */
  scope: { groupId: number | null; groupName: string | null; peers: number };
  items: LegacyAgentFleetAppView[];
}
