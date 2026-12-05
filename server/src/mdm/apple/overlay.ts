import { CREDENTIAL_ITEM_TYPE, type Ownership, type PayloadRefSpec } from '@obligarth/shared';

// =============================================================================
// Local overlay of the Apple schema (docs: modele-donnees-mdm §7.3), versioned
// with the code: what the schema does not say. The merge of a type whose keys
// Apple combines (restrictions: Obligarth delivers ONE resolved payload), the
// key naming the instance of a collection, the keys holding secrets (stored
// as references to the tenant's vault, purposes policy.*), the product rules,
// and the types offered at the MVP (the pilot's: the others stay visible and
// greyed, refused by the validation, until they are qualified).
// =============================================================================

export interface TypeOverlay {
  merge?: 'keyed' | 'collection' | 'atomic';
  /** Collection types: key whose value names the instance. */
  instanceKey?: string;
  /** Keys holding secrets (dotted path of the schema: dictionary keys, array elements by their subkey's
   *  name), with the tenant_secrets purpose. */
  secretKeys?: Record<string, string>;
  /** Product rule on top of Apple's: ownerships for which the type is never delivered. */
  forbiddenOwnerships?: Ownership[];
  /** Not offered at the MVP (editor hides it, validation refuses it). */
  disabled?: boolean;
  /** Keys holding a reference to another item of the same version ({"$payloadRef"}; dotted schema path), with the
   *  types they accept (lot P0-2, tranche T8). */
  payloadRefs?: Record<string, PayloadRefSpec>;
  /** The largest value of a data key ({"$data"}; dotted schema path), in bytes (lot P0-2, tranche T6). */
  dataMaxBytes?: Record<string, number>;
}

const VPN_SECRET = 'policy.vpn_shared_secret';

// The references between payloads (lot P0-2, tranche T8; D-P02-6): a key naming the PayloadUUID of another payload of
// the profile holds {"$payloadRef": "<item id>"}, an item of the same version; the referenced payload is embedded in
// the same profile (a companion, compile.ts) and the marker becomes its PayloadUUID at the rendering (render.ts). A
// PKCS #12 referenced this way is no longer delivered alone (no second copy of its private key); a root or a PKCS #1
// still is. Lot P0-3 (T4): an identity key may also name a credential.identity item (a template of dynamic
// certificates): the compilation embeds its SCEP or ACME payload as the companion. An anchor key may name it too, for
// the anchors of its template (the CA of the connector, the extra anchor), each a root companion.
const PKCS12 = 'com.apple.security.pkcs12';
const IDENTITY_REF: PayloadRefSpec = { accepts: [PKCS12] };
const CREDENTIAL_IDENTITY_REF: PayloadRefSpec = { accepts: [PKCS12, CREDENTIAL_ITEM_TYPE] };
const ANCHOR_REFS: PayloadRefSpec = { accepts: ['com.apple.security.root', 'com.apple.security.pkcs1', CREDENTIAL_ITEM_TYPE], many: true };
const SMIME_REFS: Record<string, PayloadRefSpec> = { SMIMESigningCertificateUUID: IDENTITY_REF, SMIMEEncryptionCertificateUUID: IDENTITY_REF };

/** The keys of a VPN holding secrets, at the same paths in the per-app VPN (com.apple.vpn.managed.applayer), whose
 *  schema inherits every key of com.apple.vpn.managed (lot P0-2, tranche T7). */
const VPN_SECRET_KEYS: Record<string, string> = {
  'VPN.AuthPassword': VPN_SECRET, 'IPSec.SharedSecret': VPN_SECRET, 'IPSec.XAuthPassword': VPN_SECRET,
  'PPP.AuthPassword': VPN_SECRET, 'IKEv2.Password': VPN_SECRET, 'IKEv2.AuthPassword': VPN_SECRET,
  'IKEv2.SharedSecret': VPN_SECRET, 'IKEv2.PPK': VPN_SECRET, 'TransparentProxy.Password': VPN_SECRET,
  'Proxies.HTTPProxyPassword': 'policy.proxy_password',
};

export const APPLE_OVERLAY: Record<string, TypeOverlay> = {
  'com.apple.applicationaccess': { merge: 'keyed' },
  'com.apple.wifi.managed': { instanceKey: 'SSID_STR',
    secretKeys: { Password: 'policy.wifi_password', 'EAPClientConfiguration.UserPassword': 'policy.eap_password',
      ProxyPassword: 'policy.proxy_password' },
    payloadRefs: {
      PayloadCertificateUUID: CREDENTIAL_IDENTITY_REF,
      'EAPClientConfiguration.PayloadCertificateAnchorUUID': ANCHOR_REFS,
    } },
  'com.apple.vpn.managed': { instanceKey: 'UserDefinedName', secretKeys: VPN_SECRET_KEYS,
    payloadRefs: { 'VPN.PayloadCertificateUUID': CREDENTIAL_IDENTITY_REF, 'IKEv2.PayloadCertificateUUID': CREDENTIAL_IDENTITY_REF,
      'IPSec.PayloadCertificateUUID': CREDENTIAL_IDENTITY_REF } },
  'com.apple.security.pkcs12': { instanceKey: 'PayloadCertificateFileName',
    secretKeys: { Password: 'policy.pkcs12_password', PayloadContent: 'policy.pkcs12_identity' } },
  'com.apple.security.root': { instanceKey: 'PayloadCertificateFileName' },
  'com.apple.security.pkcs1': { instanceKey: 'PayloadCertificateFileName' },
  'com.apple.webcontent-filter': { instanceKey: 'UserDefinedName',
    secretKeys: { Password: 'policy.webfilter_password', 'URLFilterParameters.PIRAuthenticationToken': 'policy.webfilter_password' } },
  'com.apple.configuration.softwareupdate.enforcement.specific': { instanceKey: 'TargetOSVersion' },
  // Lot P0-2, tranche T5: the accounts. No key of theirs names an instance well (the e-mail address usually holds a
  // variable, and an instance is never a variable: isInstanceValue): collections whose instance the editor names
  // (item.instance). The identity (Certificate, a PKCS #12 as data) and the passwords are secrets.
  'com.apple.eas.account': { merge: 'collection',
    secretKeys: { Password: 'policy.eas_password', Certificate: 'policy.eas_identity', CertificatePassword: 'policy.eas_identity_password' },
    payloadRefs: { PayloadCertificateUUID: CREDENTIAL_IDENTITY_REF, ...SMIME_REFS } },
  'com.apple.mail.managed': { merge: 'collection',
    secretKeys: { IncomingPassword: 'policy.mail_password', OutgoingPassword: 'policy.mail_password' },
    payloadRefs: SMIME_REFS },
  // A declaration never carries a secret at the MVP (secret_requires_asset): the beta programme tokens.
  // Lot P0-2, tranche T6. The extensible single sign-on: one payload per extension (its identifier names the instance;
  // the Kerberos variant is told by its fixed values, validate.ts). RegistrationToken (Platform SSO) is macOS only:
  // greyed by its badge on iOS, a secret all the same.
  'com.apple.extensiblesso': { merge: 'collection', instanceKey: 'ExtensionIdentifier',
    secretKeys: { RegistrationToken: 'policy.sso_secret' } },
  // The Web Clips: one per URL (an instance value is 128 characters at most, POLICY_INSTANCE_VALUE_MAX: a longer URL
  // gives invalid_instance), the icon inline (D-P02-11: a PNG of 64 KiB at most, no table of media).
  'com.apple.webClip.managed': { merge: 'collection', instanceKey: 'URL', dataMaxBytes: { Icon: 65536 } },
  // The managed domains (D-P02-8): merged key by key of the top level, like the restrictions.
  'com.apple.domains': { merge: 'keyed' },
  // Lot P0-2, tranche T7. The encrypted DNS: several payloads per profile (multiple), none of whose keys names one (the
  // server URL or name depends on the protocol): a collection whose instance the editor names (item.instance).
  'com.apple.dnsSettings.managed': { merge: 'collection', payloadRefs: { 'DNSSettings.PayloadCertificateUUID': CREDENTIAL_IDENTITY_REF } },
  // The global HTTP proxy (one per device, atomic by its schema: multiple false): its password in the vault.
  'com.apple.proxy.http.global': { secretKeys: { ProxyPassword: 'policy.proxy_password' } },
  // The per-app VPN: one per VPNUUID (the identifier the apps name: AppleAppOptions.vpnUuid → Attributes.VPNUUID), the
  // secrets of the VPN at the same paths (its keys are inherited from com.apple.vpn.managed).
  'com.apple.vpn.managed.applayer': { merge: 'collection', instanceKey: 'VPNUUID', secretKeys: VPN_SECRET_KEYS },
  // The notifications (D-P02-7): atomic, two policies carrying the type are in conflict (a merge by app may come later).
  'com.apple.notificationsettings': { merge: 'atomic' },
  'com.apple.configuration.softwareupdate.settings': {
    secretKeys: { 'Beta.OfferPrograms.Program.Token': 'policy.raw_secret', 'Beta.RequireProgram.Token': 'policy.raw_secret' } },
  // Lot P0-3 (T4): the identity of a template of dynamic certificates (synthetic, catalog.ts), one per template, named
  // by it. Referenced, it is the companion of the payload naming it; alone, a profile that carries only the identity.
  [CREDENTIAL_ITEM_TYPE]: { merge: 'collection', instanceKey: 'templateId' },
  // Lot P0-3 (T9): the identity of a declaration names a credential.identity item; the compilation puts the identifier of
  // its DDM asset (obg.ast.pki-…, served by the provider pki) in place of the reference. Several per device (the editor
  // names the instance). The Exchange and Mail account declarations stay greyed (not offered): their accounts would also
  // need user-password assets.
  'com.apple.configuration.security.identity': { merge: 'collection', payloadRefs: { CredentialAssetReference: { accepts: [CREDENTIAL_ITEM_TYPE] } } },
  // Settings items left for their qualification (CFG-08): per-app items (one artifact per item, not per app),
  // Shared iPad (v2), macOS only, superseded by a declaration, options of the activation lock.
  'setting.ApplicationAttributes': { disabled: true },
  'setting.ApplicationConfiguration': { disabled: true },
  'setting.DefaultApplications': { disabled: true },
  'setting.HostName': { disabled: true },
  'setting.MDMOptions': { disabled: true },
  'setting.MaximumResidentUsers': { disabled: true },
  'setting.PasscodeLockGracePeriod': { disabled: true },
  'setting.SharedDeviceConfiguration': { disabled: true },
  'setting.SoftwareUpdateSettings': { disabled: true },
  'setting.VoiceRoaming': { disabled: true },
};

/** The types offered (the pilot's grid, D12; lot P0-2 adds its own tranche by tranche), with the items of the Settings
 *  command (CFG-08) not disabled above. Any other type of the catalog (macOS only, assets, not qualified yet) stays
 *  greyed, refused by the validation. */
export const OFFERED_TYPES: ReadonlySet<string> = new Set([
  'com.apple.configuration.passcode.settings',
  // D-OSU-2 (lot P0-8, T6): com.apple.configuration.softwareupdate.enforcement.specific is no longer offered: an enforced
  // update goes through an OS update campaign (mdm/updates). A new draft that adds it is refused (type_disabled); the
  // published versions that carry it still compile (its overlay above stays), and a device holding one is
  // ineligible / policy_enforcement for the campaigns.
  'com.apple.configuration.softwareupdate.settings',
  'com.apple.applicationaccess',
  'com.apple.wifi.managed',
  'com.apple.app.lock',
  'com.apple.homescreenlayout',
  'com.apple.shareddeviceconfiguration',
  'com.apple.security.root',
  'com.apple.security.pkcs1',
  'com.apple.security.pkcs12',
  'com.apple.webcontent-filter',
  'com.apple.vpn.managed',
  // Lot P0-2, tranche T4 (D-P02-13): Apple Intelligence, Siri and the keyboard as declarations (26.4 and later,
  // supervised; apply combined, so merged keyed by descriptorOf: no overlay entry), beside the restrictions they
  // supersede.
  'com.apple.configuration.intelligence.settings',
  'com.apple.configuration.external-intelligence.settings',
  'com.apple.configuration.siri.settings',
  'com.apple.configuration.keyboard.settings',
  // Lot P0-2, tranche T5: the Exchange ActiveSync and Mail accounts (instance named in the editor, secrets in the vault).
  'com.apple.eas.account',
  'com.apple.mail.managed',
  // Lot P0-2, tranche T6: the extensible single sign-on (Redirect, Credential, the Kerberos variant), the managed
  // domains, the Web Clips.
  'com.apple.extensiblesso',
  'com.apple.domains',
  'com.apple.webClip.managed',
  // Lot P0-2, tranche T7: the network (encrypted DNS, global HTTP proxy, per-app VPN) and the notifications.
  'com.apple.dnsSettings.managed',
  'com.apple.proxy.http.global',
  'com.apple.vpn.managed.applayer',
  'com.apple.notificationsettings',
  // Lot P0-3, tranche T9: the identity declaration, its credential delivered as a DDM asset (iOS 17 and later).
  'com.apple.configuration.security.identity',
]);
