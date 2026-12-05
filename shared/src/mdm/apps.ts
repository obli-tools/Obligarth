// The catalog of apps and Apps and Books as the console sees them (docs: modele-donnees-mdm §8;
// integration-apple-edge §11.3; lot C4): the apps of a tenant, the options of an app assignment, the content
// tokens of Apps and Books, their licences (assets) and the asynchronous operations. No secret ever: a content
// token is sealed in the brain's vault and never leaves it.

import type { JsonValue } from './policyContent';

/** Kinds of an Apple app of the catalog (P0-7): App Store and Custom Apps of Apple Business, and 'enterprise', an
 *  internal app (an IPA of the client's Enterprise programme or ad hoc, hosted by the server with its manifest). */
export const APPLE_APP_KINDS = ['app_store', 'custom', 'enterprise'] as const;
export type AppleAppKind = typeof APPLE_APP_KINDS[number];

/** @deprecated Use APPLE_APP_KINDS. The kinds created by the form « add an app » by its App Store id, kept while the
 *  client moves to the tabs of P0-7 (an 'enterprise' app is created from an uploaded IPA, never by this form). */
export const APPLE_APP_KINDS_MVP = ['app_store', 'custom'] as const;
/** @deprecated Use AppleAppKind. */
export type AppleAppKindMvp = typeof APPLE_APP_KINDS_MVP[number];

/** The kind of an app of the bridge agent's catalog (P0-7 T8): an APK out of Play, family android. */
export const ANDROID_BRIDGE_APP_KIND = 'apk' as const;

/** How an assignment installs an app (P0-7 §1): 'required', installed and kept; 'available', offered in self-service
 *  (installed on request, by the user or by the support). */
export const APP_INSTALL_MODES = ['required', 'available'] as const;
export type AppInstallMode = typeof APP_INSTALL_MODES[number];

/** The options of an app assignment (section 8.2), validated by the server (AppleAppOptionsSchema). */
export interface AppleAppOptions {
  /** 'required': installed and kept. 'available': offered in self-service, installed on request (P0-7; removable
   *  forced to true, D3). */
  install: AppInstallMode;
  /** Attributes.Removable (iOS 14+); false keeps the user from deleting the app. Forced to true on a personal device. */
  removable: boolean;
  /** ManagementFlags bit 1: the app goes away with the MDM profile. */
  removeOnUnenroll: boolean;
  /** ManagementFlags bit 4: no backup of the app's data. */
  preventBackup: boolean;
  /** ChangeManagementState 'Managed': take over an app the user installed (never in User Enrollment). */
  takeOver: boolean;
  /** Managed app configuration (APP-03): plist-compatible values, variables allowed, no secret at the MVP. */
  config?: Record<string, JsonValue>;
  /** Per-app VPN (lot P0-2, tranche T7): the VPNUUID of a com.apple.vpn.managed.applayer payload of the tenant's
   *  policies, given to the app as Attributes.VPNUUID. Absent: no per-app VPN (the compiled body does not change). */
  vpnUuid?: string;
}

/** The longest per-app VPN identifier (AppleAppOptions.vpnUuid). */
export const APPLE_APP_VPN_UUID_MAX = 128;

export const APPLE_APP_OPTION_DEFAULTS: Readonly<AppleAppOptions> = Object.freeze({
  install: 'required', removable: false, removeOnUnenroll: true, preventBackup: false, takeOver: false,
});

/** An app of the catalog. */
export interface AppCatalogEntry {
  id: number;
  uuid: string;
  tenantId: number;
  platformFamily: 'apple' | 'android';
  kind: string;
  identifier: string;
  storeId: string | null;
  name: string;
  publisher: string | null;
  iconUrl: string | null;
  supportedPlatforms: string[];
  minimumOsVersion: string | null;
  licenseMode: 'vpp' | 'none';
  /** How the assignments of the tenant install the app (P0-7): every one 'required', every one 'available', both
   *  ('mixed'), or null without an assignment. */
  installMode: AppInstallMode | 'mixed' | null;
  /** The published version of an internal app ('enterprise', 'apk'); null otherwise or before a publication. */
  currentVersion: AppVersionView | null;
  /** The app has an AppConfig specification (app_config_specs). */
  configSpec: boolean;
  metadataRefreshedAt: string | null;
  createdAt: string;
  updatedAt: string;
  archivedAt: string | null;
  /** Assignments of the app in the tenant. */
  assignments: number;
  /** Licences of the tenant for the app (every live content token): total, assigned, available. */
  licenses: { total: number; assigned: number; available: number } | null;
}

/** The page of an app: the catalog entry and what the inventory shows (section 8.4). */
export interface AppDetail extends AppCatalogEntry {
  installs: {
    installed: number;
    managed: number;
    failed: number;
    versions: Array<{ version: string; devices: number }>;
  };
  /** The delivery of the app to the devices it is assigned to, by state of their artifact. */
  delivery: Record<string, number>;
}

/** States of a content token (tenant_apple_vpp_tokens.state). */
export const VPP_TOKEN_STATES = ['active', 'foreign_mdm', 'expired', 'invalid', 'removed'] as const;
export type VppTokenState = typeof VPP_TOKEN_STATES[number];

export interface VppTokenView {
  id: string;
  label: string;
  state: VppTokenState;
  stateAt: string;
  orgName: string | null;
  locationName: string | null;
  expDate: string;
  lastSyncAt: string | null;
  testNotificationAt: string | null;
  lastNotificationAt: string | null;
  consecutiveErrors: number;
  lastErrorCode: string | null;
  appleAccountHint: string | null;
  createdAt: string;
  /** Licences mirrored for the token. */
  assets: number;
  /** Operations not finished yet. */
  pendingOperations: number;
}

/** A licence of a content token (vpp_assets). */
export interface VppAssetView {
  id: number;
  tokenId: string;
  adamId: string;
  pricingParam: string;
  productType: string;
  deviceAssignable: boolean;
  revocable: boolean;
  supportedPlatforms: string[];
  totalCount: number;
  assignedCount: number;
  availableCount: number;
  retiredCount: number;
  updatedAt: string;
  /** The app of the catalog with this App Store id, when there is one. */
  appId: number | null;
}

export const VPP_OPERATION_KINDS = ['associate', 'disassociate', 'revoke', 'users_create', 'users_update', 'users_retire'] as const;
export type VppOperationKind = typeof VPP_OPERATION_KINDS[number];
export const VPP_OPERATION_STATES = ['requested', 'pending', 'complete', 'failed', 'abandoned'] as const;
export type VppOperationState = typeof VPP_OPERATION_STATES[number];

/** An asynchronous operation, as the console lists it (counts only: never a serial number nor a user). */
export interface VppOperationListItem {
  id: string;
  tokenId: string;
  kind: VppOperationKind;
  state: VppOperationState;
  assets: number;
  serialNumbers: number;
  clientUserIds: number;
  eventId: string | null;
  requestedByRef: string | null;
  createdAt: string;
  completedAt: string | null;
  failures: number;
}

/** Bounds of the Apps and Books files and fields (§11.3). */
export const VPP_LIMITS = Object.freeze({
  /** A .vpptoken file. */
  tokenFileBytes: 16 * 1024,
  label: 100,
  /** A notification body. */
  notificationBytes: 1024 * 1024,
});

// ── Internal apps (P0-7 §3 M3, §5) ──────────────────────────────────────────────

/** The signing of an IPA, as read from its embedded provisioning profile and certificate (D8). */
export interface IpaSigningInfo {
  teamId: string;
  teamName: string | null;
  profileName: string | null;
  /** 'enterprise': in-house distribution; 'ad_hoc': the devices listed by the profile only (development refused). */
  profileKind: 'enterprise' | 'ad_hoc';
  profileExpiresAt: string | null;
  certExpiresAt: string | null;
  certSha256: string | null;
}

/** The signing of an APK of the bridge agent (declared, D9: the agent checks it). */
export interface ApkSigningInfo {
  signerSha256: string | null;
}

export const APP_VERSION_STATES = ['uploaded', 'published', 'withdrawn'] as const;
export type AppVersionState = typeof APP_VERSION_STATES[number];

/** A version of an internal app (app_versions). */
export interface AppVersionView {
  id: number;
  uuid: string;
  appId: number;
  fileKind: 'ipa' | 'apk';
  sha256: string;
  sizeBytes: number;
  bundleVersion: string;
  shortVersion: string | null;
  minimumOsVersion: string | null;
  supportedPlatforms: string[];
  signing: IpaSigningInfo | ApkSigningInfo;
  /** The devices of an ad hoc profile (their count, never the UDIDs); null for an Enterprise profile or an APK. */
  provisionedDevices: number | null;
  state: AppVersionState;
  createdAt: string;
  publishedAt: string | null;
  withdrawnAt: string | null;
}

/** What the server read from an uploaded file (first step of the two-step upload, T4). */
export interface InternalAppUploadResult {
  sha256: string;
  size: number;
  fileKind: 'ipa' | 'apk';
  parsed: {
    identifier: string;
    name: string;
    bundleVersion: string;
    shortVersion: string | null;
    minimumOsVersion: string | null;
    supportedPlatforms: string[];
    signing: IpaSigningInfo | ApkSigningInfo;
    provisionedDevices: number | null;
    /** The app of the catalog with this identifier, when there is one (the file becomes a new version of it). */
    existingAppId: number | null;
  };
}

/** Bounds of the internal apps and of the AppConfig files (D6: modifiable by the platform administrator). */
export const APP_INTERNAL_LIMITS = Object.freeze({
  /** An IPA file. */
  ipaMaxBytes: 2 * 1024 * 1024 * 1024,
  /** The internal app files of a tenant (D6). */
  tenantQuotaBytes: 20 * 1024 * 1024 * 1024,
  /** A plist imported into the AppConfig editor. */
  plistImportBytes: 256 * 1024,
  /** An AppConfig specification (app_config_specs.spec). */
  configSpecBytes: 256 * 1024,
});

// ── App Store search (P0-7 §4.1, T1) ───────────────────────────────────────────

/** A result of a search or a lookup of the App Store (app_store_metadata), with what the tenant has of it. */
export interface AppStoreSearchResult {
  storeId: string;
  bundleId: string | null;
  name: string;
  seller: string | null;
  iconUrl: string | null;
  supportedPlatforms: string[];
  minimumOsVersion: string | null;
  version: string | null;
  free: boolean | null;
  provider: 'itunes' | 'abm_metadata';
  /** The app of the tenant's catalog with this App Store id, when there is one. */
  inCatalogAppId: number | null;
  /** Licences of the tenant (Apps and Books) available for the app; null without a licence. */
  vppLicenses: number | null;
}

// ── Self-service (P0-7 §4, T2, T3) ─────────────────────────────────────────────

export const SELF_SERVICE_ITEM_STATES = ['offered', 'requested', 'installing', 'installed', 'failed'] as const;
export type SelfServiceItemState = typeof SELF_SERVICE_ITEM_STATES[number];

/** An app offered to a device (an assignment 'available' that applies to it). */
export interface SelfServiceCatalogItem {
  appId: number;
  appUuid: string;
  appTenantId: number;
  identifier: string;
  name: string;
  iconUrl: string | null;
  platformFamily: 'apple' | 'android';
  state: SelfServiceItemState;
  /** 'request': ask for the install; 'open_play': an Android app offered by managed Google Play (installed from the
   *  Play Store of the device); null: nothing to do (requested, installing, installed). */
  action: 'request' | 'open_play' | null;
  requestUuid: string | null;
  requestedAt: string | null;
}

export const APP_INSTALL_REQUEST_STATES = ['active', 'removed_by_user', 'withdrawn', 'cancelled'] as const;
export type AppInstallRequestState = typeof APP_INSTALL_REQUEST_STATES[number];

/** A self-service install request (app_install_requests). */
export interface SelfServiceRequestView {
  uuid: string;
  deviceId: number;
  appId: number;
  requestedVia: 'portal' | 'console';
  state: AppInstallRequestState;
  stateAt: string;
  createdAt: string;
}
