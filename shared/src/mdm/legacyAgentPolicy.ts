// =============================================================================
// Policies of the Android bridge agent (lot PONT-POL, agent 1.3.0): the section
// legacyAgent of a policy version, its setting keys (agent:*), the rules of its
// file paths, SSIDs, intents and Knox package lists, the device-administrator
// and Knox catalogues, and the vocabulary of the agent's compliance report.
// Pure, no import outside shared: the client, the server and the unit tests
// load it as is; the agent mirrors the rules (PathRules.kt, KioskModel.kt).
// =============================================================================

import type { JsonValue } from './policyContent';
import type { LegacyAgentCommandState } from './legacyAgent';

/** The first agent that reads a policy (1.3.0): an older one never gets the key `policy` of its configuration. */
export const LEGACY_AGENT_POLICY_MIN_VERSION_CODE = 10300;
export const LEGACY_AGENT_POLICY_ARTIFACT_KEY = 'agent:policy';
/** The first agent that applies the managed configuration of apps (family appconfig, 1.4.2, lot P1-QR §6 ter): an
 *  older one is never sent appConfigs, the resolution marks the setting agent_too_old. */
export const LEGACY_AGENT_APPCONFIG_MIN_VERSION_CODE = 10402;
/** The first agent that sets the screen lock PIN (agent:screenLock, 1.5.3, owner of the device only): an older one is never
 *  sent screenLock, the resolution marks the setting agent_too_old. */
export const LEGACY_AGENT_SCREENLOCK_MIN_VERSION_CODE = 10503;
/** The first agent that applies the runtime permission grants of the owner (agent:grant[<package>/<permission>], 1.4.0):
 *  an older one is never sent permissionGrants, the resolution marks the setting agent_too_old. */
export const LEGACY_AGENT_GRANT_MIN_VERSION_CODE = 10400;
/** policy.v on the wire. */
export const LEGACY_AGENT_POLICY_FORMAT = 1;
export const LEGACY_AGENT_SETTING_PREFIX = 'agent:';
export const LEGACY_AGENT_RESERVED_PACKAGE = 'tools.obli.obligarth.agent';
/** The pseudo item of the section in the issues and the sites of the secrets. */
export const LEGACY_AGENT_SECTION_ITEM = 'legacyAgent';
/** Seconds between two full reports of an agent that saw no change. */
export const LEGACY_AGENT_POLICY_REPORT_SECONDS = 21_600;

export const LEGACY_AGENT_POLICY_LIMITS = {
  files: 64, pathsPerFile: 4, wifi: 16, wifiRemove: 16, preferOver: 8, tiles: 48, certs: 8, knoxListItems: 64,
  pathMax: 240, pathSegments: 8, idRe: /^[a-z0-9][a-z0-9_-]{0,47}$/,
  /** The template text, and each file it renders for a device. */
  templateBytes: 32 * 1024,
  /** All the inline (rendered) files of one device. */
  inlineTotalBytes: 192 * 1024,
  pemBytes: 8 * 1024,
  storeFileBytes: 64 * 1024 * 1024,
  storeTenantBytes: 2 * 1024 * 1024 * 1024,
  /** Tile and logo images. */
  imageBytes: 256 * 1024,
  imagePixelsMax: 4096 * 4096,
  /** The canonical JSON of the compiled body of one device. */
  compiledBodyBytes: 384 * 1024,
  labelMax: 40, titleMax: 60, ssidMaxBytes: 32, pskMin: 8, pskMax: 63, eapFieldMax: 128,
  /** D15: 8 digits at least. */
  pinRe: /^[0-9]{8,12}$/,
  suspendMinutesMax: 240,
  reportItems: 200, reportDetail: 160, reportKeyMax: 160,
  pinIterations: 20_000,
  /** The custom fields of a device read by the templates ({{device.custom.<name>}}). */
  customKeyRe: /^[A-Za-z0-9_-]{1,64}$/,
  /** The managed configuration of apps (§6 ter): instances (the agent reads 64 at most), entries of one instance, the
   *  key of an entry (the agent's APP_CONFIG_KEY_RE), the characters of a template and of its rendered value. */
  appConfigs: 64, appConfigEntries: 50, appConfigKeyRe: /^[A-Za-z][A-Za-z0-9_.]{0,63}$/, appConfigValueChars: 4096,
  /** All the rendered managed configurations of one device (the UTF-8 bytes of the JSON of their values): with the inline
   *  files (192 KiB, 256 KiB once in base64) the body stays below compiledBodyBytes. */
  appConfigTotalBytes: 64 * 1024,
  /** The required apps of a section (server-side only, installed by the job legacy-agent.required-apps). */
  requiredApps: 32,
  /** The apps to remove of a section (server-side only: package names, uninstalled by the job legacy-agent.required-apps
   *  and by the bench station). */
  removedApps: 64,
  /** The screen lock PIN (agent:screenLock, agent 1.5.3): the characters of its template (digits and {{variables}}
   *  only) and the PIN it renders for a device. */
  screenLockTemplateMax: 64,
  screenLockPinRe: /^[0-9]{4,16}$/,
  /** The runtime permission grants (agent:grant[<package>/<permission>]): the agent reads 64 at most (Policy.MAX_GRANTS),
   *  a permission name as the agent checks it (Policy.PERMISSION_RE, 200 characters at most). */
  permissionGrants: 64,
  permissionRe: /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/,
  permissionMax: 200,
} as const;

// ── Setting keys (one per inheritable unit) ──────────────────────────────────

export type AgentKeyFamily = 'file' | 'wifi' | 'wifi.remove' | 'kiosk' | 'dpm' | 'knox' | 'cert' | 'appconfig' | 'requiredApp' | 'removedApp' | 'screenLock' | 'grant';

export const agentFileKey = (id: string): string => `agent:file[${id}]`;
export const agentWifiKey = (ssid: string): string => `agent:wifi[${ssid}]`;
export const agentWifiRemoveKey = (ssid: string): string => `agent:wifi.remove[${ssid}]`;
export const AGENT_KIOSK_KEY = 'agent:kiosk';
/** The screen lock PIN of the device (agent 1.5.3, owner of the device only): one setting for the whole section. */
export const AGENT_SCREEN_LOCK_KEY = 'agent:screenLock';
export const agentDpmKey = (field: string): string => `agent:dpm.${field}`;
export const agentKnoxKey = (field: string): string => `agent:knox.${field}`;
export const agentCertKey = (id: string): string => `agent:cert[${id}]`;
export const AGENT_WIPE_KEY = 'agent:dpm.maxFailedPasswordsForWipe';
/** The prefix of the managed configuration of one app (§6 ter, contract with the agent: agent:appconfig:<id>). */
export const AGENT_APPCONFIG_KEY_PREFIX = 'agent:appconfig:';
export const agentAppConfigKey = (id: string): string => `${AGENT_APPCONFIG_KEY_PREFIX}${id}`;
/** The prefix of a required app (agent:requiredApp[<package>]): resolved like the others, never sent to the agent. */
export const AGENT_REQUIRED_APP_KEY_PREFIX = 'agent:requiredApp[';
export const agentRequiredAppKey = (pkg: string): string => `agent:requiredApp[${pkg}]`;
/** The prefix of an app to remove (agent:removedApp[<package>], its value true): resolved like the others, never sent to
 *  the agent; the server queues app.uninstall where the inventory shows it (legacyAgent/removedApps.ts). */
export const AGENT_REMOVED_APP_KEY_PREFIX = 'agent:removedApp[';
export const agentRemovedAppKey = (pkg: string): string => `agent:removedApp[${pkg}]`;
/** A runtime permission grant (agent 1.4.0, owner of the device; the bench station applies it by ADB in any mode). */
export const AGENT_GRANT_KEY_PREFIX = 'agent:grant[';
export const agentGrantKey = (pkg: string, permission: string): string => `agent:grant[${pkg}/${permission}]`;
/** The package and the permission of the instance of a key agent:grant[<package>/<permission>]; null otherwise. */
export function agentGrantInstance(instance: string | undefined): { package: string; permission: string } | null {
  if (typeof instance !== 'string') return null;
  const i = instance.indexOf('/');
  return i > 0 && i < instance.length - 1 ? { package: instance.slice(0, i), permission: instance.slice(i + 1) } : null;
}

/** The family and the instance (or field) of an agent setting key; null when it is not one. */
export function parseAgentKey(key: string): { family: AgentKeyFamily; instance?: string; field?: string } | null {
  if (typeof key !== 'string' || !key.startsWith(LEGACY_AGENT_SETTING_PREFIX)) return null;
  const rest = key.slice(LEGACY_AGENT_SETTING_PREFIX.length);
  if (rest === 'kiosk') return { family: 'kiosk' };
  if (rest === 'screenLock') return { family: 'screenLock' };
  const app = /^appconfig:(.+)$/s.exec(rest);
  if (app) return { family: 'appconfig', instance: app[1] };
  const inst = /^(file|wifi\.remove|wifi|cert|requiredApp|removedApp|grant)\[(.+)\]$/s.exec(rest);
  if (inst) return { family: inst[1] as AgentKeyFamily, instance: inst[2] };
  const fld = /^(dpm|knox)\.([A-Za-z][A-Za-z0-9]{0,63})$/.exec(rest);
  if (fld) return { family: fld[1] as AgentKeyFamily, field: fld[2] };
  return null;
}

/**
 * The families resolved like the others (inheritance, priorities, exclusions, impact preview) but never compiled into
 * agent:policy: the server acts on them itself (the required apps, installed by the job legacy-agent.required-apps; the
 * apps to remove, uninstalled by the same job).
 */
export const AGENT_SERVER_ONLY_FAMILIES: readonly AgentKeyFamily[] = ['requiredApp', 'removedApp'];
export const isServerOnlyAgentKey = (key: string): boolean => {
  const p = parseAgentKey(key);
  return !!p && AGENT_SERVER_ONLY_FAMILIES.includes(p.family);
};

// ── Packages ─────────────────────────────────────────────────────────────────

const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;

export const isAgentPackageName = (s: unknown): s is string => typeof s === 'string' && s.length <= 255 && PACKAGE_RE.test(s);

/** The agent's own package (or one of its sub-names). */
export const isOwnAgentPackage = (pkg: string): boolean =>
  pkg.toLowerCase() === LEGACY_AGENT_RESERVED_PACKAGE || pkg.toLowerCase().startsWith(`${LEGACY_AGENT_RESERVED_PACKAGE}.`);

/**
 * A package a Knox list of the section must not name (B9): the agent, the system ('android'), Knox itself, the
 * Settings app unless the section's kiosk is enabled (the kiosk's admin panel opens it), and, for disabledApps, the
 * packages the kiosk tiles launch.
 */
export function isReservedKnoxListPackage(pkg: string,
  ctx: { kioskEnabled: boolean; tilePackages: readonly string[]; list?: 'disabledApps' | 'uninstallBlocked' }): boolean {
  const p = pkg.toLowerCase();
  if (isOwnAgentPackage(p) || p === 'android') return true;
  if (p.startsWith('com.sec.enterprise.knox') || p.startsWith('com.samsung.android.knox')) return true;
  if (p === 'com.android.settings' && !ctx.kioskEnabled) return true;
  if ((ctx.list ?? 'disabledApps') === 'disabledApps' && ctx.tilePackages.some((t) => t.toLowerCase() === p)) return true;
  return false;
}

/** The packages the tiles of a kiosk launch (a tile of type app, the browser a tile of type url names). */
export function kioskTilePackages(kiosk: unknown): string[] {
  const out: string[] = [];
  const tiles = kiosk && typeof kiosk === 'object' ? (kiosk as { tiles?: unknown }).tiles : null;
  if (!Array.isArray(tiles)) return out;
  for (const t of tiles) {
    const a = t && typeof t === 'object' ? (t as { action?: unknown }).action : null;
    const pkg = a && typeof a === 'object' ? (a as { package?: unknown }).package : null;
    if (typeof pkg === 'string') out.push(pkg);
  }
  return out;
}

/**
 * A package the list removedApps must not name, and that the server never uninstalls for it (the rule of the Knox list
 * disabledApps, isReservedKnoxListPackage): the agent, the system ('android'), Knox itself, the Settings app (always: a
 * removal is not undone by leaving the kiosk), and the packages the tiles of an ENABLED kiosk launch.
 */
export function isReservedRemovedAppPackage(pkg: string, ctx: { kioskEnabled: boolean; tilePackages: readonly string[] }): boolean {
  return isReservedKnoxListPackage(pkg, { kioskEnabled: false, tilePackages: ctx.kioskEnabled ? ctx.tilePackages : [], list: 'disabledApps' });
}

// ── File paths (§4.3; mirrored by the agent's PathRules.kt) ──────────────────

const SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,79}$/;

/**
 * A target path of a deposited file, relative to the external storage: '/' separators, 1 to 8 segments, 240
 * characters at most, each segment a plain name (never '.', '..', empty, nor a variable). Under Android/: the agent's
 * own data folder always; another app's data folder (Android/data/<package>/files/…) only with allowAppDataDir (D16);
 * anything else under Android/ (obb, media, another folder) is refused.
 */
export function isAgentFilePath(p: unknown, o: { allowAppDataDir?: boolean } = {}): boolean {
  if (typeof p !== 'string' || p.length === 0 || p.length > LEGACY_AGENT_POLICY_LIMITS.pathMax) return false;
  const segs = p.split('/');
  if (segs.length > LEGACY_AGENT_POLICY_LIMITS.pathSegments) return false;
  if (!segs.every((s) => SEGMENT_RE.test(s) && s !== '.' && s !== '..' && !s.endsWith('.') && !s.endsWith(' '))) return false;
  if (segs[0].toLowerCase() !== 'android') return true;
  // Android/ itself and anything but Android/data/<package>/… : refused (obb above all).
  if (segs.length < 2 || segs[1].toLowerCase() !== 'data') return false;
  const pkg = segs[2];
  if (pkg === undefined || !isAgentPackageName(pkg)) return false;
  if (isOwnAgentPackage(pkg)) return segs.length >= 4;
  return o.allowAppDataDir === true && segs.length >= 5 && segs[3] === 'files';
}

/** The key two paths collide on (the storage is case-insensitive). */
export const agentPathKey = (p: string): string => p.toLowerCase();

// ── SSIDs ────────────────────────────────────────────────────────────────────

function utf8Length(s: string): number {
  let n = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

/** An SSID: 1 to 32 UTF-8 bytes, printable, no square bracket (it is the instance of a setting key). */
export function isValidSsid(s: unknown): s is string {
  if (typeof s !== 'string' || s.length === 0) return false;
  const n = utf8Length(s);
  if (n < 1 || n > LEGACY_AGENT_POLICY_LIMITS.ssidMaxBytes) return false;
  return !/[\u0000-\u001f\u007f-\u009f[\]]/.test(s);
}

// ── Kiosk tiles: intents and URLs (B1; mirrored by the agent's KioskModel.kt) ──

/** An intent URI with its scheme prefix in lower case ('Intent://' → 'intent://'); null when it is not one. */
export function normalizeIntentUri(uri: unknown): string | null {
  if (typeof uri !== 'string' || uri.length === 0 || uri.length > 2048) return null;
  const m = /^intent:/i.exec(uri);
  if (!m) return null;
  return `intent:${uri.slice(m[0].length)}`;
}

/** A well-formed intent URI: intent:…#Intent;…;end. */
export function isIntentUriWellFormed(uri: unknown): boolean {
  const n = normalizeIntentUri(uri);
  return n !== null && n.includes('#Intent;') && n.endsWith(';end') && !/[\u0000-\u001f\u007f]/.test(n);
}

/**
 * Does an intent URI reach what a kiosk tile must never reach (case-insensitive)? The agent's package named anywhere
 * (component=, package=, a selector…), a selector at all (SEL;), launch flags (set by the agent only), a browser
 * fallback URL, and a file or content data scheme (in the scheme= extra or as the data before '#').
 * Android (Intent.parseUri) decodes the %XX sequences of names and values, so every check runs on the raw text and on
 * each percent-decoded form of it ('tools.obli.obligarth%2Eagent', 'scheme=%66ile' are caught).
 */
export function isUnsafeIntentUri(uri: string): boolean {
  let u = uri.toLowerCase();
  for (let i = 0; i < 4; i++) {
    if (isUnsafeIntentText(u)) return true;
    const d = percentDecodeAscii(u);
    if (d === u) return false;
    u = d.toLowerCase();
  }
  // Still changing after four decodings: nothing a legitimate tile needs.
  return true;
}

/** Decodes every %XX sequence into the character of that byte (enough for the ASCII checks of isUnsafeIntentText). */
function percentDecodeAscii(s: string): string {
  return s.replace(/%([0-9a-f]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
}

function isUnsafeIntentText(u: string): boolean {
  if (u.includes(LEGACY_AGENT_RESERVED_PACKAGE)) return true;
  if (u.includes(';sel;') || u.includes('#intent;sel;')) return true;
  if (u.includes('launchflags=')) return true;
  if (u.includes('s.browser_fallback_url=')) return true;
  if (/[;#]scheme=(file|content)(;|$)/.test(u)) return true;
  const data = u.replace(/^intent:/, '').split('#')[0];
  if (/^(\/\/)?(file|content):/.test(data)) return true;
  return false;
}

/** A tile URL: http or https, at most 2048 characters. */
export function isAgentTileUrl(url: unknown): boolean {
  if (typeof url !== 'string' || url.length === 0 || url.length > 2048 || /[\u0000- \u007f]/.test(url)) return false;
  return /^https?:\/\/[^/\s]+/i.test(url);
}

// ── Catalogues ───────────────────────────────────────────────────────────────

export const AGENT_PASSWORD_QUALITIES = ['unspecified', 'something', 'numeric', 'numeric_complex', 'alphabetic', 'alphanumeric', 'complex'] as const;
export type AgentPasswordQuality = typeof AGENT_PASSWORD_QUALITIES[number];
export const AGENT_KEYGUARD_FEATURES = ['camera', 'notifications', 'unredacted_notifications', 'trust_agents', 'fingerprint'] as const;

export interface AgentDpmFieldSpec {
  field: string;
  type: 'bool' | 'int' | 'enum' | 'flags';
  min?: number;
  max?: number;
  values?: readonly string[];
  /** The value the agent restores when the key leaves the policy; null: nothing to restore (a check or a prompt). */
  undo: JsonValue;
  /** A setting that can erase the device: a second approver at publication, corporate devices only. */
  wipe?: true;
  corporateOnly?: true;
  /** Checked only, never set (requireEncryption). */
  complianceOnly?: true;
}

/** Device-administrator settings (API 24), §2.4. */
export const AGENT_DPM_FIELDS: readonly AgentDpmFieldSpec[] = [
  { field: 'cameraDisabled', type: 'bool', undo: false },
  { field: 'passwordQuality', type: 'enum', values: AGENT_PASSWORD_QUALITIES, undo: 'unspecified' },
  { field: 'passwordMinLength', type: 'int', min: 0, max: 16, undo: 0 },
  { field: 'passwordMinLetters', type: 'int', min: 0, max: 16, undo: 0 },
  { field: 'passwordMinNumeric', type: 'int', min: 0, max: 16, undo: 0 },
  { field: 'passwordMinSymbols', type: 'int', min: 0, max: 16, undo: 0 },
  { field: 'passwordHistoryLength', type: 'int', min: 0, max: 50, undo: 0 },
  { field: 'passwordExpirationDays', type: 'int', min: 0, max: 730, undo: 0 },
  { field: 'keyguardDisabledFeatures', type: 'flags', values: AGENT_KEYGUARD_FEATURES, undo: [] },
  { field: 'maxTimeToLockSeconds', type: 'int', min: 0, max: 3600, undo: 0 },
  { field: 'maxFailedPasswordsForWipe', type: 'int', min: 0, max: 30, undo: 0, wipe: true, corporateOnly: true },
  { field: 'requireEncryption', type: 'bool', undo: null, complianceOnly: true },
  { field: 'promptPasswordChange', type: 'bool', undo: null },
];
export type AgentDpmField = string;

export interface AgentKnoxFieldSpec { field: string; type: 'bool' | 'packages'; undo: JsonValue }

const KNOX_BOOLS = [
  'camera', 'microphone', 'bluetooth', 'nfc', 'cellularData', 'smsIncoming', 'smsOutgoing', 'mms', 'tethering', 'unknownSources',
  'clipboard', 'screenCapture', 'usbDebugging', 'usbMediaPlayer', 'mockLocation', 'factoryReset', 'airplaneMode', 'safeMode',
  'statusBarExpansion', 'settingsChanges', 'multiWindow', 'sdCard', 'otaUpgrade', 'wifiUserProfiles', 'appUninstall',
] as const;

/** Knox restrictions (licensed devices only), §2.5: true means allowed; the lists name packages. */
export const AGENT_KNOX_FIELDS: readonly AgentKnoxFieldSpec[] = [
  ...KNOX_BOOLS.map((field) => ({ field, type: 'bool' as const, undo: true })),
  { field: 'disabledApps', type: 'packages', undo: [] },
  { field: 'uninstallBlocked', type: 'packages', undo: [] },
];
export type AgentKnoxField = string;

export const agentDpmSpec = (field: string): AgentDpmFieldSpec | undefined => AGENT_DPM_FIELDS.find((f) => f.field === field);
export const agentKnoxSpec = (field: string): AgentKnoxFieldSpec | undefined => AGENT_KNOX_FIELDS.find((f) => f.field === field);

// ── The section (policy_versions.content.sections.legacyAgent) ──────────────

export type SecretSlot = { $secret: string } | { $secretValue: string };

export interface AgentImageRef { sha256: string; size: number; name: string }

export interface AgentFileItem {
  id: string;
  /** 1 to 4 target paths, the same content deposited to each (C8). */
  paths: string[];
  /** Default false: admits Android/data/<package>/files/… (C8, D16). */
  allowAppDataDir?: boolean;
  source:
    | { kind: 'store'; sha256: string; size: number; name: string }
    | { kind: 'template'; text: string; encoding: 'text' | 'json' };
  /** Default always (drift corrected). */
  overwrite?: 'always' | 'if_absent';
  /** Default keep. */
  onRemove?: 'keep' | 'delete';
  /** Default true. */
  mediaScan?: boolean;
}

export interface AgentWifiEap {
  identity: string;
  anonymousIdentity?: string | null;
  password: SecretSlot;
  phase2: 'mschapv2';
  caPem?: string | null;
  /** A store row of kind certificate, inlined when the policy is delivered. */
  caFile?: AgentImageRef | null;
  domainSuffixMatch?: string | null;
  /** Default false: a network without a CA only when this is set (not recommended, D6). */
  allowNoCa?: boolean;
}

export interface AgentWifiItem {
  ssid: string;
  hidden?: boolean;
  /** 0 to 100, default 40. */
  priority?: number;
  /** Default true. */
  autoConnect?: boolean;
  /** SSIDs (8 at most): switch to this network when connected to one of them (C2). */
  preferOver?: string[];
  security: 'wpa2_psk' | 'wpa2_eap_peap';
  psk?: SecretSlot;
  eap?: AgentWifiEap;
}

export type AgentTileAction =
  | { type: 'app'; package: string }
  | { type: 'url'; url: string; package?: string | null }
  | { type: 'intent'; uri: string };

export interface AgentTile {
  id: string;
  label: string;
  image?: AgentImageRef | null;
  launchOnStart?: boolean;
  action: AgentTileAction;
}

export interface AgentKioskHard {
  hideSystemBar?: boolean;
  disableStatusBarExpansion?: boolean;
  disableTaskManager?: boolean;
  blockKeys?: Array<'home' | 'recent' | 'back' | 'menu' | 'search'>;
  disableSettingsChanges?: boolean;
}

export interface AgentKiosk {
  enabled: boolean;
  title?: string | null;
  showDeviceName?: boolean;
  /** 2 to 5, default 3. */
  columns?: number;
  logo?: AgentImageRef | null;
  tiles: AgentTile[];
  /** Purpose policy.kiosk_pin. */
  exitPin: SecretSlot;
  hard?: AgentKioskHard;
}

export const AGENT_KIOSK_BLOCK_KEYS = ['home', 'recent', 'back', 'menu', 'search'] as const;

export interface AgentCertItem { id: string; name: string; pem: string }

/** One value of the managed configuration of an app: its key and its template (strings only in v1, §6 ter). */
export interface AgentAppConfigEntry { key: string; template: string }

/** The managed configuration of one app (agent:appconfig:<id>, §6 ter): the owner of the device sets it with
 *  DevicePolicyManager.setApplicationRestrictions, each template rendered per device by the server. */
export interface AgentAppConfigItem { id: string; package: string; entries: AgentAppConfigEntry[] }

/** The screen lock PIN of the section (agent:screenLock): its template, digits and {{variables}} only. */
export interface AgentScreenLock { pinTemplate: string }

/** A runtime permission grant (agent:grant[<package>/<permission>]): the owner of the device sets its state
 *  (setPermissionGrantState, agent 1.4.0); the bench station applies granted/denied by ADB (pm grant/revoke) whatever the
 *  role, so a device the agent only administers gets it at the bench. */
export interface AgentPermissionGrant { package: string; permission: string; state: AgentPermissionGrantState }

/** How a required app is enforced: installed when absent, or also when its versionCode is below the package's. */
export const AGENT_REQUIRED_APP_MODES = ['install', 'minVersion'] as const;
export type AgentRequiredAppMode = typeof AGENT_REQUIRED_APP_MODES[number];

/** A required app: a package of the tenant's APK store (legacy_agent_packages, confirmed, F028) and its mode. */
export interface AgentRequiredApp {
  packageName: string;
  /** The uuid of the legacy_agent_packages row (lower case). */
  packageId: string;
  mode: AgentRequiredAppMode;
}

export interface LegacyAgentPolicySection {
  files?: AgentFileItem[];
  wifi?: AgentWifiItem[];
  /** SSIDs to remove (Knox only). */
  wifiRemove?: string[];
  kiosk?: AgentKiosk | null;
  dpm?: Record<AgentDpmField, JsonValue>;
  knox?: Record<AgentKnoxField, JsonValue>;
  certs?: AgentCertItem[];
  /** The managed configuration of apps (agent 1.4.2, owner of the device only, §6 ter). */
  appConfigs?: AgentAppConfigItem[];
  /** The screen lock PIN (agent:screenLock, agent 1.5.3, owner of the device only): a template rendered per device by
   *  the server (4 to 16 digits once rendered), set only on a device without a secure lock; a lock already there is
   *  never replaced. */
  screenLock?: AgentScreenLock;
  /** The runtime permission grants (agent:grant[<package>/<permission>]): applied by the bench station by ADB in any
   *  mode, then kept by the agent on a device it owns (agent 1.4.0); never sent to a device the agent only administers. */
  permissionGrants?: AgentPermissionGrant[];
  /** Lot BANC (D16): the explicit confirmation a restriction that cuts ADB needs (Knox usbDebugging=false): the device
   *  can no longer go back to a bench station without a bench window or a reset. */
  confirmBenchLockout?: true;
  /** The required apps: server-side only (agent:requiredApp[<package>]), never sent to the agent; the job
   *  legacy-agent.required-apps queues app.install where they are missing. */
  requiredApps?: AgentRequiredApp[];
  /** The apps to remove (package names): server-side only (agent:removedApp[<package>]), never sent to the agent; the
   *  job legacy-agent.required-apps queues app.uninstall where the inventory shows one that is not a system app, and the
   *  bench station removes them by ADB before it installs. A package a device must also have (agent:requiredApp[…], from
   *  another policy or the catalog) is never removed: required wins. */
  removedApps?: string[];
}

/** The purposes of the vault secrets of the section. */
export const AGENT_SECRET_PURPOSES = { wifi: 'policy.wifi_password', kioskPin: 'policy.kiosk_pin' } as const;

// ── The compliance report (§2.6, §8.4) ──────────────────────────────────────

export const AGENT_POLICY_ITEM_STATES = ['compliant', 'non_compliant', 'pending', 'pending_licence', 'unsupported', 'error'] as const;
export type AgentPolicyItemState = typeof AGENT_POLICY_ITEM_STATES[number];
export const AGENT_POLICY_REPORT_STATES = ['applied', 'partial', 'pending', 'error', 'none'] as const;
export type AgentPolicyReportState = typeof AGENT_POLICY_REPORT_STATES[number];

export const AGENT_POLICY_ITEM_CODES = [
  'ok', 'unchanged', 'applied', 'undone',
  'file_written', 'file_unchanged', 'file_present', 'file_deleted', 'permission_missing', 'path_forbidden',
  'download_failed', 'download_limited', 'hash_mismatch', 'storage_unavailable', 'io_error',
  'wifi_added', 'wifi_updated', 'wifi_disabled', 'wifi_foreign_profile', 'wifi_add_failed', 'wifi_removed', 'wifi_preferred',
  'admin_inactive', 'admin_policy_missing', 'password_insufficient', 'encryption_missing',
  'knox_required', 'knox_error', 'knox_refused', 'knox_method_missing', 'blocked_by_order',
  'home_not_default', 'kiosk_foreign_lockdown', 'kiosk_active', 'kiosk_suspended', 'kiosk_disabled', 'image_unreadable',
  'app_missing', 'intent_invalid',
  'cert_installed', 'policy_version_unsupported', 'invalid_item', 'undeliverable', 'internal',
  // Compile-time drops (body.dropped), reported by the agent as error/<code>; wipe_withheld as pending.
  'path_conflict', 'inline_too_large', 'template_too_large', 'invalid_json', 'wipe_without_password',
  'foreign_tenant_resource', 'wipe_withheld',
  // Agent 1.4.0 (lot BANC §7.3): an item of the owner on a device the agent only administers (pending), an API level too
  // low for it (unsupported), a permission grant without effect (an app targeting an API below 23).
  'pending_owner', 'unsupported_api', 'not_applicable',
  // Agent 1.4.0: a policy network already added by someone else (the user, in the shops): joined (compliant), unverified
  // (pending), disabled for a wrong password (non-compliant).
  'wifi_user_profile', 'wifi_foreign_unverified', 'wifi_foreign_auth_failed',
  // Agent 1.4.2 (lot P1-QR §6 ter): the managed configuration of an app set (compliant), refused to an agent that only
  // administers the device (non-compliant), failed (error); app_missing (pending) until the app is installed.
  'appconfig_applied', 'appconfig_not_owner', 'appconfig_failed',
  // Agent 1.5.3, owner of the device only (agent:screenLock): the PIN set on a device that had no secure lock (set), a
  // lock already there never replaced (kept), the PIN refused or not set (failed). pin_invalid: the compile-time drop of
  // a PIN rendered outside 4 to 16 digits (body.dropped), reported by the agent as error/pin_invalid.
  'screen_lock_set', 'screen_lock_kept', 'screen_lock_failed', 'pin_invalid',
] as const;
export type AgentPolicyItemCode = typeof AGENT_POLICY_ITEM_CODES[number];

/**
 * Item codes that only warn: the item neither fails the policy nor holds it in delivery. A network added by the user
 * works without the agent: unverified (1.4.0) or, from an agent before 1.4.0, simply not changeable by it.
 */
export const AGENT_POLICY_WARNING_CODES: readonly AgentPolicyItemCode[] = ['wifi_foreign_profile', 'wifi_foreign_unverified'];
export const isAgentPolicyWarning = (i: { state: string; code: string }): boolean =>
  (i.state === 'non_compliant' || i.state === 'pending') && (AGENT_POLICY_WARNING_CODES as readonly string[]).includes(i.code);

/**
 * The user restrictions of the owner of the device (agent 1.4.0, lot BANC §7.3), mirror of the agent's
 * Policy.OWNER_FIELDS (test T385 of the agent checks the parity): the field of the compiled item
 * (`owner: [{key: 'agent:owner.<field>', field, value}]`, value true = restriction set), the UserManager key, the first
 * API level, and `dangerous` for a restriction that cuts ADB (so the bench): the item carries confirmBenchLockout: true,
 * or the agent refuses it. The validation of the server and the policy editor do not offer them yet ([J+]).
 */
export const AGENT_OWNER_FIELDS = [
  { field: 'factoryReset', restriction: 'no_factory_reset', minSdk: 21 },
  { field: 'safeBoot', restriction: 'no_safe_boot', minSdk: 23 },
  { field: 'addUser', restriction: 'no_add_user', minSdk: 21 },
  { field: 'installUnknownSources', restriction: 'no_install_unknown_sources', minSdk: 21 },
  { field: 'uninstallApps', restriction: 'no_uninstall_apps', minSdk: 21 },
  { field: 'usbFileTransfer', restriction: 'no_usb_file_transfer', minSdk: 21 },
  { field: 'mountPhysicalMedia', restriction: 'no_physical_media', minSdk: 21 },
  { field: 'configWifi', restriction: 'no_config_wifi', minSdk: 21 },
  { field: 'configBluetooth', restriction: 'no_config_bluetooth', minSdk: 21 },
  { field: 'bluetooth', restriction: 'no_bluetooth', minSdk: 26 },
  { field: 'sms', restriction: 'no_sms', minSdk: 21 },
  { field: 'outgoingCalls', restriction: 'no_outgoing_calls', minSdk: 21 },
  { field: 'configDateTime', restriction: 'no_config_date_time', minSdk: 28 },
  { field: 'modifyAccounts', restriction: 'no_modify_accounts', minSdk: 21 },
  { field: 'shareLocation', restriction: 'no_share_location', minSdk: 21 },
  { field: 'debuggingFeatures', restriction: 'no_debugging_features', minSdk: 21, dangerous: true },
] as const;
export type AgentOwnerField = typeof AGENT_OWNER_FIELDS[number]['field'];

/** The states of a permission grant of the owner (`permissionGrants: [{key: 'agent:grant[<package>/<permission>]', …}]`). */
export const AGENT_PERMISSION_GRANT_STATES = ['granted', 'denied', 'default'] as const;
export type AgentPermissionGrantState = typeof AGENT_PERMISSION_GRANT_STATES[number];
/** The types of the system update policy of the owner (`systemUpdate: {key: 'agent:systemUpdate', type, windowStartMin,
 *  windowEndMin}`, minutes of the day 0..1439 for a window). */
export const AGENT_SYSTEM_UPDATE_TYPES = ['automatic', 'windowed', 'postpone'] as const;
/** Any code the server stores (robustness: a future agent's code is shown as is). */
export const AGENT_POLICY_CODE_RE = /^[a-z_]{1,48}$/;

/** The drops of the compilation: the item leaves the body, the artifact stays deliverable. */
export const AGENT_POLICY_DROP_CODES = ['path_conflict', 'inline_too_large', 'template_too_large', 'invalid_json', 'wipe_without_password',
  'foreign_tenant_resource', 'package_conflict', 'appconfig_too_large', 'pin_invalid'] as const;
export type AgentPolicyDropCode = typeof AGENT_POLICY_DROP_CODES[number];

export interface AgentPolicyReportItem { key: string; state: AgentPolicyItemState; code: string; detail?: string }

/** The state of an agent's report from its items (the agent computes the same). */
export function agentReportStateOf(items: ReadonlyArray<Pick<AgentPolicyReportItem, 'state'>>, hasPolicy: boolean): AgentPolicyReportState {
  if (!hasPolicy) return 'none';
  if (items.some((i) => i.state === 'error')) return 'error';
  if (items.some((i) => i.state === 'non_compliant')) return 'partial';
  if (items.some((i) => i.state === 'pending')) return 'pending';
  return 'applied';
}

/** The human family of a key for the console ('file', 'wifi'…) and its instance, or the key itself. */
export function agentKeyLabelParts(key: string): { family: AgentKeyFamily | 'policy' | null; name: string } {
  if (key === LEGACY_AGENT_POLICY_ARTIFACT_KEY) return { family: 'policy', name: '' };
  const k = parseAgentKey(key);
  if (!k) return { family: null, name: key };
  return { family: k.family, name: k.instance ?? k.field ?? '' };
}

// ── Required apps: the console views (server-side state, computed on read) ──

export const LEGACY_AGENT_REQUIRED_APP_STATES = ['installed', 'queued', 'awaiting_inventory', 'due', 'backoff', 'failed', 'skipped'] as const;
export type LegacyAgentRequiredAppState = typeof LEGACY_AGENT_REQUIRED_APP_STATES[number];
export const LEGACY_AGENT_REQUIRED_APP_REASONS = ['package_unavailable', 'package_not_confirmed', 'no_inventory', 'inventory_limited', 'frozen',
  'restricted', 'admin_inactive', 'no_contact', 'low_storage', 'not_applicable', 'stale_inventory', 'storage_unknown', 'package_failing'] as const;
export type LegacyAgentRequiredAppReason = typeof LEGACY_AGENT_REQUIRED_APP_REASONS[number];

/** What of the tenant sets every required app aside (shown at the head of the editor's tab): the privacy profile that
 *  limits the inventory to the managed apps, the restrictions matrix on legacy_agent.apps. */
export interface LegacyAgentRequiredAppsTenantView {
  appsLimited: boolean;
  restriction: { level: 'none' | 'sensitive' | 'restricted'; scope: 'all' | 'partial' | null };
}

/** A package of the tenant's store a policy author can choose. */
export interface LegacyAgentRequiredAppPackageView {
  id: string;
  packageName: string;
  versionCode: string;
  versionName: string | null;
  label: string | null;
  sizeBytes: number;
  createdAt: string;
  confirmed: boolean;
}

/** The state of one required app on one device. */
export interface LegacyAgentRequiredAppView {
  packageName: string;
  mode: AgentRequiredAppMode;
  packageId: string;
  package: { versionCode: string; versionName: string | null; label: string | null; sizeBytes: number; confirmed: boolean } | null;
  policy: { id: number; name: string; version: number } | null;
  installed: { versionCode: string | null; versionName: string | null } | null;
  state: LegacyAgentRequiredAppState;
  reason: LegacyAgentRequiredAppReason | null;
  /** The unavailable reason of the resolution (state skipped, reason not_applicable). */
  detail: string | null;
  /** The failed installs of the job for this package. */
  attempts: number;
  maxAttempts: number;
  lastAttempt: { commandId: string; state: LegacyAgentCommandState; resultCode: string | null; at: string } | null;
  openCommandId: string | null;
  nextAttemptAt: string | null;
  /** P0-7 T8: the source is an app of the catalog (kind apk, its published version) rather than a policy (policy null). */
  app?: { id: number; name: string } | null;
}

// ── Apps to remove: the console view (server-side state, computed on read) ──

export const LEGACY_AGENT_REMOVED_APP_STATES = ['absent', 'queued', 'awaiting_inventory', 'due', 'backoff', 'failed', 'skipped'] as const;
export type LegacyAgentRemovedAppState = typeof LEGACY_AGENT_REMOVED_APP_STATES[number];
/** Why an app to remove is set aside: required too (required wins), a system app (the agent cannot uninstall it: Knox
 *  disabledApps or the bench), a package the server never removes, one the device's Knox list uninstallBlocked holds, an
 *  install of it open, an inventory limited to the managed apps that does not show it (its absence proves nothing), and
 *  the reasons of the installs. */
export const LEGACY_AGENT_REMOVED_APP_REASONS = ['required', 'system_app', 'protected', 'uninstall_blocked', 'install_open', 'no_inventory',
  'inventory_limited', 'frozen', 'restricted', 'admin_inactive', 'no_contact', 'stale_inventory', 'not_applicable'] as const;
export type LegacyAgentRemovedAppReason = typeof LEGACY_AGENT_REMOVED_APP_REASONS[number];

/** The state of one app to remove on one device. */
export interface LegacyAgentRemovedAppView {
  packageName: string;
  policy: { id: number; name: string; version: number } | null;
  /** The app in the last inventory (null: not there). */
  installed: { versionCode: string | null; versionName: string | null; label: string | null; system: boolean } | null;
  state: LegacyAgentRemovedAppState;
  reason: LegacyAgentRemovedAppReason | null;
  /** The unavailable reason of the resolution (state skipped, reason not_applicable). */
  detail: string | null;
  /** The failed uninstalls of the job for this package. */
  attempts: number;
  maxAttempts: number;
  lastAttempt: { commandId: string; state: LegacyAgentCommandState; resultCode: string | null; at: string } | null;
  openCommandId: string | null;
  nextAttemptAt: string | null;
}

export interface LegacyAgentRequiredAppsView {
  deviceId: number;
  evaluatedAt: string;
  /** The installs the job queues at most per tenant and per window. */
  perRunLimit: number;
  items: LegacyAgentRequiredAppView[];
  /** The apps to remove of the device's policies and their state (absent from a server before removedApps). */
  removed?: LegacyAgentRemovedAppView[];
}
