import type { AppleFormGroup, AppleFormPreset, SchemaEntry, SchemaKey, UiHint } from '@obligarth/shared';
import type { TypeOverlay } from './overlay';

// =============================================================================
// The overlay of the forms of the Apple types (lot P0-2 §4.3), versioned with
// the code, beside the overlay of the resolution (overlay.ts) and without any
// effect on it (nothing here enters the catalog's fingerprint): the group of
// intention of each type in the picker of the editor, the display hints of
// its keys (by the dotted path of the schema, array elements by their
// subkey's name), the presets offered at the addition of an item (public
// values only, never a customer's: their titles are translated by the
// console under policies.presets.<id>).
// What is derived, never written here (formHints):
//   - the instance key of a collection comes first (order 0);
//   - a key holding a secret (secretKeys of overlay.ts) gets the widget
//     'secret';
//   - a data key gets the widget 'file' (its size bounded by dataMaxBytes of
//     overlay.ts when there is one);
//   - a key holding a reference to another item (payloadRefs of overlay.ts;
//     lot P0-2, tranche T8) gets the widget 'payloadRef'.
// =============================================================================

export interface FormTypeOverlay {
  group: AppleFormGroup;
  ui?: Record<string, UiHint>;
  presets?: AppleFormPreset[];
  /** The type can cut a device from the network (global proxy, encrypted DNS; lot P0-2, tranche T7, D-P02-9): the
   *  impact preview says so (threshold network_critical, for information), no level of publication beyond the usual. */
  networkCritical?: boolean;
}

/** Certificates: what a certificate file may be. */
const CERT_FILE: UiHint = { accept: '.cer,.crt,.pem,.der', maxBytes: 64 * 1024 };

/** The accounts (EAS, Mail): their references to a certificate payload (S/MIME) are picked among the items of the
 *  version (widget payloadRef, derived from payloadRefs of overlay.ts; lot P0-2, tranche T8); their per-app VPN (T7)
 *  among the VPNUUIDs of the tenant's applayer payloads (GET /api/mdm/policies/vpn-uuids), or typed in. */
const ACCOUNT_REFS: Record<string, UiHint> = { VPNUUID: { widget: 'vpnUuid' } };

/** The names of the EAP methods of a Wi-Fi network (AcceptEAPTypes: the values Apple enumerates). */
const EAP_TYPES: UiHint['choices'] = [
  { value: 13, label: 'EAP-TLS' }, { value: 21, label: 'EAP-TTLS' }, { value: 25, label: 'PEAP' }, { value: 43, label: 'EAP-FAST' },
  { value: 17, label: 'LEAP' }, { value: 18, label: 'EAP-SIM' }, { value: 23, label: 'EAP-AKA' },
];

/** The URL keys of a VPN, the same paths in the per-app VPN (its keys are inherited). */
const VPN_UI: Record<string, UiHint> = { 'DNS.ServerURL': { widget: 'url' }, 'Proxies.ProxyAutoConfigURLString': { widget: 'url' } };

/** The offered types (OFFERED_TYPES of overlay.ts). */
export const FORM_OVERLAY: Record<string, FormTypeOverlay> = {
  'com.apple.configuration.passcode.settings': { group: 'security' },
  'com.apple.configuration.softwareupdate.enforcement.specific': { group: 'updates', ui: { DetailsURL: { widget: 'url' } } },
  'com.apple.configuration.softwareupdate.settings': { group: 'updates' },
  // The restrictions: the groups of their keys (RESTRICTION_KEY_GROUPS) refine the form.
  'com.apple.applicationaccess': { group: 'security' },
  // Lot P0-2, tranche T8: the enterprise Wi-Fi. The EAP settings (a group of their own, EAPClientConfiguration): the
  // methods, the names of the trusted servers, the trust anchors and the identity (references to the certificates of the
  // policy, payloadRef), the user name (variables suggested), the password (a secret, overlay.ts).
  'com.apple.wifi.managed': { group: 'network', ui: {
    ProxyPACURL: { widget: 'url' },
    'EAPClientConfiguration.AcceptEAPTypes': { choices: EAP_TYPES, order: 1 },
    'EAPClientConfiguration.TLSTrustedServerNames': { order: 2 },
    'EAPClientConfiguration.PayloadCertificateAnchorUUID': { order: 3 },
    'EAPClientConfiguration.UserName': { suggestedVariables: ['user.email', 'device.serial_number'], order: 4 },
    'EAPClientConfiguration.UserPassword': { order: 5 },
    'EAPClientConfiguration.OuterIdentity': { order: 6 },
  } },
  'com.apple.app.lock': { group: 'apps', ui: { 'App.Identifier': { widget: 'appPicker', order: 0 } } },
  'com.apple.homescreenlayout': { group: 'device', ui: {
    'Dock.IconItem.BundleID': { widget: 'appPicker' }, 'Pages.PagesItem.IconItem.BundleID': { widget: 'appPicker' },
    'Dock.IconItem.URL': { widget: 'url' }, 'Pages.PagesItem.IconItem.URL': { widget: 'url' },
  } },
  'com.apple.shareddeviceconfiguration': { group: 'device', ui: {
    LockScreenFootnote: { widget: 'multiline' }, IfLostReturnToMessage: { widget: 'multiline' },
  } },
  'com.apple.security.root': { group: 'certificates', ui: { PayloadContent: { widget: 'file', ...CERT_FILE } } },
  'com.apple.security.pkcs1': { group: 'certificates', ui: { PayloadContent: { widget: 'file', ...CERT_FILE } } },
  // The identity is a secret (overlay.ts): typed in from a file, moved to the vault.
  'com.apple.security.pkcs12': { group: 'certificates', ui: { PayloadContent: { accept: '.p12,.pfx', maxBytes: 64 * 1024 } } },
  'com.apple.webcontent-filter': { group: 'web', ui: {
    'PermittedURLs.PermittedURLItems': { widget: 'url' }, 'DenyListURLs.DenyListURLItems': { widget: 'url' },
    'AllowListBookmarks.AllowListBookmarksItem.URL': { widget: 'url' },
    'URLFilterParameters.PIRServerURL': { widget: 'url' }, 'URLFilterParameters.PIRPrivacyPassIssuerURL': { widget: 'url' },
  } },
  'com.apple.vpn.managed': { group: 'network', ui: VPN_UI },
  // Lot P0-2, tranche T4: the declarations superseding the restrictions of Apple Intelligence, Siri and the keyboard.
  'com.apple.configuration.intelligence.settings': { group: 'intelligence' },
  'com.apple.configuration.external-intelligence.settings': { group: 'intelligence' },
  'com.apple.configuration.siri.settings': { group: 'intelligence' },
  'com.apple.configuration.keyboard.settings': { group: 'intelligence' },
  // Lot P0-2, tranche T5: the accounts. The instance is named in the editor (item.instance). The references to a
  // certificate payload (identity, S/MIME) are picked among the items of the version (T8), the per-app VPN (T7).
  'com.apple.eas.account': { group: 'accounts', ui: {
    EmailAddress: { suggestedVariables: ['user.email'] }, UserName: { suggestedVariables: ['user.email'] },
    // The identity is a secret (overlay.ts): a PKCS #12 typed in from a file, moved to the vault.
    Certificate: { accept: '.p12,.pfx', maxBytes: 64 * 1024 },
    OAuthSignInURL: { widget: 'url' }, OAuthTokenRequestURL: { widget: 'url' },
    ...ACCOUNT_REFS,
  }, presets: [
    // Microsoft's public host of Exchange Online and Apple's keys only: never a customer's value.
    { id: 'exchange_online_oauth', values: { Host: 'outlook.office365.com', SSL: true, OAuth: true } },
  ] },
  'com.apple.mail.managed': { group: 'accounts', ui: {
    EmailAddress: { suggestedVariables: ['user.email'] }, EmailAccountName: { suggestedVariables: ['user.display_name'] },
    IncomingMailServerUsername: { suggestedVariables: ['user.email'] }, OutgoingMailServerUsername: { suggestedVariables: ['user.email'] },
    ...ACCOUNT_REFS,
  } },
  // Lot P0-2, tranche T6. The extensible single sign-on: the variant (Redirect, Credential, Kerberos) is chosen at the
  // head of the form; the presets carry the public identifiers of the vendors only (D-P02-14), never a customer's.
  'com.apple.extensiblesso': { group: 'sso', ui: {
    'URLs.URL': { widget: 'url' }, 'ExtensionData.pwChangeURL': { widget: 'url' },
    'DeniedBundleIdentifiers.bundleIdentifier': { widget: 'appPicker' },
    'ExtensionData.credentialBundleIdACL.credentialBundleIdACLItem': { widget: 'appPicker' },
  }, presets: [
    // Microsoft Enterprise SSO plug-in (Microsoft Authenticator on iOS and iPadOS): the extension identifier and the
    // sign-in URLs Microsoft publishes for MDMs other than Intune (learn.microsoft.com, apple-sso-plugin, "Manual
    // configuration for other MDM services"), the Apple Team ID of Microsoft's iOS apps. iOS ignores TeamIdentifier
    // (Apple's schema: macOS only; Microsoft: "not needed for iOS"), kept for the MDMs that ask for it.
    { id: 'microsoft_enterprise_sso', values: {
      ExtensionIdentifier: 'com.microsoft.azureauthenticator.ssoextension', TeamIdentifier: 'SGGM6D27TK', Type: 'Redirect',
      URLs: [
        'https://login.microsoftonline.com', 'https://login.microsoft.com', 'https://sts.windows.net',
        'https://login.partner.microsoftonline.cn', 'https://login.chinacloudapi.cn', 'https://login.microsoftonline.us',
        'https://login-us.microsoftonline.com',
      ],
    } },
    // Apple's Kerberos extension: its fixed values (the variant), a fictitious realm to replace.
    { id: 'kerberos', variant: 'kerberos', values: {
      ExtensionIdentifier: 'com.apple.AppSSOKerberos.KerberosExtension', TeamIdentifier: 'apple', Type: 'Credential', Realm: 'EXAMPLE.COM',
    } },
  ] },
  'com.apple.domains': { group: 'web' },
  // Lot P0-2, tranche T7. The encrypted DNS (instance named in the editor): network-critical when the user cannot turn
  // it off (ProhibitDisablement); its client identity is a reference to a PKCS #12 of the version (T8).
  'com.apple.dnsSettings.managed': { group: 'network', networkCritical: true, ui: {
    'DNSSettings.ServerURL': { widget: 'url' },
    ProhibitDisablement: { networkCritical: true },
    'OnDemandRules.OnDemandRulesElement.URLStringProbe': { widget: 'url' },
  } },
  // The global HTTP proxy: every device's traffic goes through it (network-critical); the password in the vault.
  'com.apple.proxy.http.global': { group: 'network', networkCritical: true, ui: {
    ProxyServer: { networkCritical: true }, ProxyPACURL: { widget: 'url', networkCritical: true },
  } },
  // The per-app VPN: VPNUUID names the instance (first), the identifier the apps, EAS and Mail are given.
  'com.apple.vpn.managed.applayer': { group: 'network', ui: VPN_UI },
  // The notifications of each app (atomic: one payload per device, D-P02-7): the app picked in the catalog, or typed in.
  'com.apple.notificationsettings': { group: 'notifications', ui: {
    'NotificationSettings.NotificationSettingsItem.BundleIdentifier': { widget: 'appPicker', order: 0 },
  } },
  // Lot P0-3, tranche T9: the identity declaration; its credential (a credential.identity item of the policy, payloadRef)
  // is delivered as a DDM asset.
  'com.apple.configuration.security.identity': { group: 'certificates' },
  // The Web Clips: the URL names the instance (first, 128 characters at most), the icon a PNG of 64 KiB at most.
  'com.apple.webClip.managed': { group: 'web', ui: {
    URL: { widget: 'url' }, Icon: { widget: 'file', accept: 'image/png', maxBytes: 65536 },
    TargetApplicationBundleIdentifier: { widget: 'appPicker' },
  } },
};

/** The keys of the restrictions (com.apple.applicationaccess) by group of intention (lot P0-2, tranche T4): every key
 *  of the type at the pinned commit, each in one group (appleForm.test.ts lists the keys left out: none). */
const RESTRICTION_GROUP_KEYS: Record<string, readonly string[]> = {
  restrictions_apps_store: [
    'allowAppInstallation', 'allowUIAppInstallation', 'allowMarketplaceAppInstallation', 'allowWebDistributionAppInstallation',
    'allowAutomaticAppDownloads', 'allowAppRemoval', 'allowSystemAppRemoval', 'allowAppClips', 'allowAppsToBeHidden',
    'allowAppsToBeLocked', 'allowInAppPurchases', 'allowEnterpriseAppTrust', 'allowListedAppBundleIDs', 'blockedAppBundleIDs',
    'whitelistedAppBundleIDs', 'blacklistedAppBundleIDs', 'autonomousSingleAppModePermittedAppIDs',
    'allowDefaultBrowserModification', 'allowDefaultCallingAppModification', 'allowDefaultMessagingAppModification',
    'forceITunesStorePasswordEntry', 'allowiTunes',
  ],
  restrictions_icloud: [
    'allowCloudBackup', 'allowCloudDocumentSync', 'allowCloudKeychainSync', 'allowCloudPhotoLibrary', 'allowCloudAddressBook',
    'allowCloudBookmarks', 'allowCloudCalendar', 'allowCloudDesktopAndDocuments', 'allowCloudFreeform', 'allowCloudMail',
    'allowCloudNotes', 'allowCloudReminders', 'allowManagedAppsCloudSync', 'allowPhotoStream', 'allowSharedStream',
    'allowEnterpriseBookBackup', 'allowEnterpriseBookMetadataSync', 'allowFindMyDevice', 'allowFindMyFriends',
    'allowFindMyFriendsModification',
  ],
  restrictions_sharing: [
    'allowAirDrop', 'forceAirDropUnmanaged', 'allowActivityContinuation', 'allowOpenFromManagedToUnmanaged',
    'allowOpenFromUnmanagedToManaged', 'allowManagedToWriteUnmanagedContacts', 'allowUnmanagedToReadManagedContacts',
    'requireManagedPasteboard', 'allowAirPlayIncomingRequests', 'forceAirPlayIncomingRequestsPairingPassword',
    'forceAirPlayOutgoingRequestsPairingPassword', 'allowAirPrint', 'allowAirPrintCredentialsStorage',
    'allowAirPrintiBeaconDiscovery', 'forceAirPrintTrustedTLSRequirement', 'allowiPhoneMirroring', 'allowiPhoneWidgetsOnMac',
    'allowUniversalControl', 'allowRemoteScreenObservation', 'forceBypassScreenCaptureAlert', 'allowRemoteAppPairing',
    'forceClassroomAutomaticallyJoinClasses', 'forceClassroomRequestPermissionToLeaveClasses',
    'forceClassroomUnpromptedAppAndDeviceLock', 'forceClassroomUnpromptedScreenObservation', 'allowFileSharingModification',
    'allowMediaSharingModification', 'allowPrinterSharingModification', 'allowRemoteAppleEventsModification',
    'allowARDRemoteManagementModification', 'allowBluetoothSharingModification', 'allowInternetSharingModification',
    'allowiTunesFileSharing', 'allowFilesNetworkDriveAccess', 'allowFilesUSBDriveAccess',
  ],
  restrictions_accounts: [
    'allowAccountModification', 'allowPasswordAutoFill', 'forceAuthenticationBeforeAutoFill', 'allowPasswordProximityRequests',
    'allowPasswordSharing', 'allowLocalUserCreation', 'allowSharedDeviceTemporarySession', 'allowAddingGameCenterFriends',
    'allowMailPrivacyProtection',
  ],
  restrictions_network: [
    'allowAppCellularDataModification', 'allowCellularPlanModification', 'allowESIMModification', 'allowESIMOutgoingTransfers',
    'forcePreserveESIMOnErase', 'allowPersonalHotspotModification', 'allowGlobalBackgroundFetchWhenRoaming', 'allowVPNCreation',
    'forceWiFiPowerOn', 'forceWiFiToAllowedNetworksOnly', 'forceWiFiWhitelisting', 'allowBluetoothModification', 'allowNFC',
    'allowSatelliteConnection', 'allowCloudPrivateRelay', 'allowChat', 'allowRCSMessaging', 'deniedICCIDsForiMessageFaceTime',
    'deniedICCIDsForRCS', 'allowVideoConferencing', 'allowVideoConferencingRemoteControl', 'allowCallRecording',
    'allowLiveVoicemail', 'allowVoiceDialing',
  ],
  restrictions_safari: [
    'allowSafari', 'safariAllowAutoFill', 'safariAllowJavaScript', 'safariAllowPopups', 'safariAcceptCookies',
    'safariForceFraudWarning', 'allowSafariHistoryClearing', 'allowSafariPrivateBrowsing',
  ],
  restrictions_intelligence: [
    'allowAppleIntelligenceReport', 'allowGenmoji', 'allowImagePlayground', 'allowImageWand', 'allowWritingTools',
    'allowPersonalizedHandwritingResults', 'allowVisualIntelligenceSummary', 'allowMailSmartReplies', 'allowMailSummary',
    'allowNotesTranscription', 'allowNotesTranscriptionSummary', 'allowSafariSummary', 'forceOnDeviceOnlyDictation',
    'forceOnDeviceOnlyTranslation', 'allowExternalIntelligenceIntegrations', 'allowExternalIntelligenceIntegrationsSignIn',
    'allowedExternalIntelligenceWorkspaceIDs',
  ],
  restrictions_siri: [
    'allowAssistant', 'allowAssistantWhileLocked', 'allowAssistantUserGeneratedContent', 'forceAssistantProfanityFilter',
    'allowSiriAI', 'allowSpotlightInternetResults',
  ],
  restrictions_media: [
    'allowBookstore', 'allowBookstoreErotica', 'allowExplicitContent', 'allowMusicService', 'allowRadioService', 'allowNews',
    'allowPodcasts', 'allowGameCenter', 'allowMultiplayerGaming', 'ratingRegion', 'ratingApps', 'ratingAppsExemptedBundleIDs',
    'ratingMovies', 'ratingTVShows',
  ],
  restrictions_device: [
    'allowCamera', 'allowedCameraRestrictionBundleIDs', 'allowScreenShot', 'allowDeviceNameModification',
    'allowWallpaperModification', 'allowNotificationsModification', 'allowLockScreenControlCenter',
    'allowLockScreenNotificationsView', 'allowLockScreenTodayView', 'allowPassbookWhileLocked', 'allowAutoDim',
    'allowAutomaticScreenSaver', 'allowDeviceSleep', 'forceAutomaticDateAndTime', 'allowPairedWatch', 'forceWatchWristDetection',
    'allowProximitySetupToNewDevice', 'allowEnablingRestrictions', 'allowDiagnosticSubmission',
    'allowDiagnosticSubmissionModification', 'allowContentCaching', 'allowStartupDiskModification', 'allowTimeMachineBackup',
    'allowRosettaUsageAwareness', 'allowAutoCorrection', 'allowContinuousPathKeyboard', 'allowDefinitionLookup', 'allowDictation',
    'allowKeyboardShortcuts', 'allowPredictiveKeyboard', 'allowSpellCheck', 'forceDelayedSoftwareUpdates',
    'forceDelayedAppSoftwareUpdates', 'forceDelayedMajorSoftwareUpdates', 'enforcedSoftwareUpdateDelay',
    'enforcedSoftwareUpdateMajorOSDeferredInstallDelay', 'enforcedSoftwareUpdateMinorOSDeferredInstallDelay',
    'enforcedSoftwareUpdateNonOSDeferredInstallDelay',
  ],
  restrictions_security: [
    'allowPasscodeModification', 'allowFingerprintForUnlock', 'allowFingerprintModification', 'enforcedFingerprintTimeout',
    'allowAutoUnlock', 'allowEraseContentAndSettings', 'allowUIConfigurationProfileInstallation', 'allowHostPairing',
    'allowUSBRestrictedMode', 'allowUnpairedExternalBootToRecovery', 'allowUntrustedTLSPrompt', 'allowOTAPKIUpdates',
    'allowRapidSecurityResponseInstallation', 'allowRapidSecurityResponseRemoval', 'forceEncryptedBackup',
    'forceLimitAdTracking', 'allowApplePersonalizedAdvertising',
  ],
};

/** The group of each key of the restrictions, by key name (the first group naming it; the test proves there is one). */
export const RESTRICTION_KEY_GROUPS: Readonly<Record<string, AppleFormGroup>> = Object.freeze(Object.fromEntries(
  Object.entries(RESTRICTION_GROUP_KEYS).flatMap(([group, keys]) => keys.map((k) => [k, group as AppleFormGroup])).reverse(),
));

/** The restrictions a declaration supersedes (lot P0-2, tranche T4; D-P02-13): the key of the restrictions and the
 *  declaration type now carrying it. The version shown is the key's deprecation in the schema (iOS first), else 26.4. */
export const SUPERSEDED_RESTRICTIONS: Readonly<Record<string, string>> = Object.freeze({
  ...Object.fromEntries([
    'allowAppleIntelligenceReport', 'allowGenmoji', 'allowImagePlayground', 'allowImageWand', 'allowWritingTools',
    'allowPersonalizedHandwritingResults', 'allowVisualIntelligenceSummary', 'allowMailSmartReplies', 'allowMailSummary',
    'allowNotesTranscription', 'allowNotesTranscriptionSummary', 'allowSafariSummary', 'forceOnDeviceOnlyDictation',
    'forceOnDeviceOnlyTranslation',
  ].map((k) => [k, 'com.apple.configuration.intelligence.settings'])),
  ...Object.fromEntries([
    'allowExternalIntelligenceIntegrations', 'allowExternalIntelligenceIntegrationsSignIn', 'allowedExternalIntelligenceWorkspaceIDs',
  ].map((k) => [k, 'com.apple.configuration.external-intelligence.settings'])),
  ...Object.fromEntries([
    'allowAssistant', 'allowAssistantWhileLocked', 'allowAssistantUserGeneratedContent', 'forceAssistantProfanityFilter', 'allowSiriAI',
  ].map((k) => [k, 'com.apple.configuration.siri.settings'])),
  ...Object.fromEntries([
    'allowAutoCorrection', 'allowContinuousPathKeyboard', 'allowDefinitionLookup', 'allowDictation', 'allowKeyboardShortcuts',
    'allowPredictiveKeyboard', 'allowSpellCheck',
  ].map((k) => [k, 'com.apple.configuration.keyboard.settings'])),
});

/** The version from which a declaration supersedes a key: its deprecation in the schema (iOS, then any OS), else 26.4. */
const SUPERSEDED_FROM = '26.4';
function supersededFrom(key: SchemaKey | undefined): string {
  const os = key?.os ?? {};
  const ios = os.iOS?.deprecated;
  if (ios) return ios;
  for (const s of Object.values(os)) if (s?.deprecated) return s.deprecated;
  return SUPERSEDED_FROM;
}

const RESTRICTIONS = 'com.apple.applicationaccess';

/** The group of a type's family name (the segment after com.apple.configuration. or com.apple.). */
const FAMILY_GROUPS: ReadonlyArray<[RegExp, AppleFormGroup]> = [
  [/^(passcode|security\.passkey|screensharing|lockdown|systempolicy|firewall)/i, 'security'],
  [/^(security|asset\.credential|pkcs|ADCertificate)/i, 'certificates'],
  [/^(wifi|vpn|network|dns|proxy|domains|cellular|globalethernet|firstactiveethernet|relay|airplay|airprint|ethernet)/i, 'network'],
  [/^(account|eas|mail|ldap|caldav|carddav|subscribedcalendar|google|exchange|mobilemail|ews)/i, 'accounts'],
  [/^(extensible-?sso|sso|kerberos|AppSSO)/i, 'sso'],
  [/^(safari|webclip|webcontent|web)/i, 'web'],
  [/^(app|package|managed|desktop|dock|homescreen)/i, 'apps'],
  [/^notification/i, 'notifications'],
  [/^(intelligence|external-intelligence|siri|keyboard|assistant)/i, 'intelligence'],
  [/^softwareupdate/i, 'updates'],
];

/** The group of a type the form overlay does not list: from its name (com.apple.configuration.<family>…, com.apple.
 *  <family>…, setting.<Item>), else 'other'. */
export function defaultGroupOf(type: string): AppleFormGroup {
  if (type.startsWith('setting.')) return 'settings';
  const m = /^com\.apple\.(?:configuration\.)?(.+)$/.exec(type);
  if (!m) return 'other';
  for (const [re, group] of FAMILY_GROUPS) if (re.test(m[1])) return group;
  return 'other';
}

/** The group of a type. */
export function groupOf(type: string): AppleFormGroup {
  return Object.prototype.hasOwnProperty.call(FORM_OVERLAY, type) ? FORM_OVERLAY[type].group : defaultGroupOf(type);
}

/** Can the type cut a device from the network (the impact preview says so)? */
export function networkCriticalOf(type: string): boolean {
  return Object.prototype.hasOwnProperty.call(FORM_OVERLAY, type) && FORM_OVERLAY[type].networkCritical === true;
}

/** The presets of a type. */
export function presetsOf(type: string): AppleFormPreset[] {
  return Object.prototype.hasOwnProperty.call(FORM_OVERLAY, type) ? FORM_OVERLAY[type].presets ?? [] : [];
}

/** The data keys of a list of keys (dotted schema paths), its variants' included by the caller. */
function dataPaths(keys: readonly SchemaKey[], prefix: string, out: Set<string>, depth = 0): void {
  if (depth > 32) return;
  for (const k of keys) {
    const path = prefix ? `${prefix}.${k.name}` : k.name;
    if (k.type === 'data') out.add(path);
    if (k.subkeys?.length) dataPaths(k.subkeys, path, out, depth + 1);
  }
}

/** The display hints of a type's keys: the written ones (FORM_OVERLAY, RESTRICTION_KEY_GROUPS) completed by the derived
 *  ones (instance key first, secrets, data keys); a written hint wins over a derived one, field by field. */
export function formHints(type: string, entry: SchemaEntry, overlay: TypeOverlay): Record<string, UiHint> {
  const out: Record<string, UiHint> = {};
  const add = (path: string, hint: UiHint): void => { out[path] = { ...hint, ...(out[path] ?? {}) }; };
  const written = Object.prototype.hasOwnProperty.call(FORM_OVERLAY, type) ? FORM_OVERLAY[type].ui ?? {} : {};
  for (const [path, hint] of Object.entries(written)) out[path] = { ...hint };
  if (type === RESTRICTIONS) {
    for (const [key, group] of Object.entries(RESTRICTION_KEY_GROUPS)) add(key, { group });
    for (const [key, by] of Object.entries(SUPERSEDED_RESTRICTIONS)) {
      add(key, { supersededBy: { type: by, from: supersededFrom(entry.keys.find((k) => k.name === key)) } });
    }
  }
  if (overlay.instanceKey) add(overlay.instanceKey, { order: 0 });
  for (const path of Object.keys(overlay.secretKeys ?? {})) add(path, { widget: 'secret' });
  const data = new Set<string>();
  dataPaths(entry.keys, '', data);
  for (const v of entry.variants ?? []) dataPaths(v.keys, '', data);
  for (const path of [...data].sort()) {
    const max = overlay.dataMaxBytes && Object.prototype.hasOwnProperty.call(overlay.dataMaxBytes, path) ? overlay.dataMaxBytes[path] : undefined;
    add(path, { widget: 'file', ...(max !== undefined ? { maxBytes: max } : {}) });
  }
  for (const path of Object.keys(overlay.payloadRefs ?? {})) add(path, { widget: 'payloadRef' });
  // A secret stays a secret, whatever else is written or derived.
  for (const path of Object.keys(overlay.secretKeys ?? {})) out[path] = { ...out[path], widget: 'secret' };
  return out;
}
