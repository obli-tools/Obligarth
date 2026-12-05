// Dynamic certificates (P0-3 §3.1, §5): the certificate authorities a tenant issues from (connectors), the templates of
// the device certificates (SCEP, ACME) and their issuances. Mirrors the CHECKs of the migration 20261207100000. The
// views never carry a secret: a connector says only whether it holds one (hasSecret).

/** Kinds of connector (pki_connectors_kind_check). */
export const PKI_CONNECTOR_KINDS = ['internal', 'scep_external', 'est'] as const;
export type PkiConnectorKind = typeof PKI_CONNECTOR_KINDS[number];

/** States of a connector (pki_connectors_state_check). */
export const PKI_CONNECTOR_STATES = ['provisioning', 'active', 'error', 'disabled', 'retired'] as const;
export type PkiConnectorState = typeof PKI_CONNECTOR_STATES[number];

/** How an outside SCEP server gets its challenge (pki_connectors_challenge_mode_check). */
export const PKI_CHALLENGE_MODES = ['none', 'static', 'ndes'] as const;
export type PkiChallengeMode = typeof PKI_CHALLENGE_MODES[number];

/** Protocols of a template (credential_templates_protocol_check). */
export const CREDENTIAL_PROTOCOLS = ['scep', 'acme'] as const;
export type CredentialProtocol = typeof CREDENTIAL_PROTOCOLS[number];

/** Platforms a template may name (credential_templates_platforms_check); android is refused until P0-9. */
export const CREDENTIAL_PLATFORMS = ['apple', 'android'] as const;
export type CredentialPlatform = typeof CREDENTIAL_PLATFORMS[number];

/** Key types (credential_templates_key_type_check): EC for ACME only. */
export const CREDENTIAL_KEY_TYPES = ['RSA', 'ECSECPrimeRandom'] as const;
export type CredentialKeyType = typeof CREDENTIAL_KEY_TYPES[number];

/** States of a template (credential_templates_state_check). */
export const CREDENTIAL_TEMPLATE_STATES = ['active', 'retired'] as const;
export type CredentialTemplateState = typeof CREDENTIAL_TEMPLATE_STATES[number];

/** States of an issuance (credential_issuances_state_check). */
export const CREDENTIAL_ISSUANCE_STATES = ['preparing', 'ready', 'delivering', 'issued', 'failed', 'superseded', 'revoking',
  'revoked', 'revocation_manual', 'expired'] as const;
export type CredentialIssuanceState = typeof CREDENTIAL_ISSUANCE_STATES[number];

/** The live states of an issuance (credential_issuances_live). */
export const CREDENTIAL_LIVE_STATES: readonly CredentialIssuanceState[] = ['preparing', 'ready', 'delivering', 'revoking'];

/** How a certificate reached the device (credential_issuances_delivered_via_check). */
export const CREDENTIAL_DELIVERY_CHANNELS = ['profile', 'ddm'] as const;
export type CredentialDeliveryChannel = typeof CREDENTIAL_DELIVERY_CHANNELS[number];

/** Reasons of a revocation asked by the console (credential_issuances_revoke_reason_check). */
export const CREDENTIAL_REVOKE_REASONS = ['superseded', 'cessationOfOperation', 'keyCompromise'] as const;
export type CredentialRevokeReason = typeof CREDENTIAL_REVOKE_REASONS[number];

/** The names of a subject alternative name (Apple SubjectAltName). */
export const CREDENTIAL_SAN_KEYS = ['rfc822Name', 'dNSName', 'uniformResourceIdentifier', 'ntPrincipalName'] as const;
export type CredentialSanKey = typeof CREDENTIAL_SAN_KEYS[number];

/** Type of the synthetic policy item that carries a certificate identity: values {templateId: uuid}. The keys that take
 *  an identity reference it by {"$payloadRef": "<item id>"} (P0-2 companions, coordination C7). */
export const CREDENTIAL_ITEM_TYPE = 'credential.identity';

/** A subject: RDNs, each a list of [attribute, value] pairs (Apple Subject: [[["CN", "{{device.serial_number}}"]]]). */
export type CredentialSubject = Array<Array<[string, string]>>;
/** The subject alternative names: one string per name, the policy variables allowed. */
export type CredentialSan = Partial<Record<CredentialSanKey, string>>;

/** Bounds of the templates (the CHECKs and the service). */
export const PKI_LIMITS = {
  labelMax: 100,
  urlMax: 500,
  usernameMax: 256,
  secretMax: 4096,
  /** The PKCS#12 of an EST RA identity, base64 (64 KiB of DER at most). */
  raPkcs12Max: 87400,
  pemMax: 65536,
  subjectRdnMax: 16,
  subjectValueMax: 256,
  sanValueMax: 256,
  ekuMax: 16,
  validityDaysMin: 1,
  validityDaysMax: 3650,
  renewBeforeDaysMin: 1,
  renewBeforeDaysMax: 365,
  rsaKeySizes: [2048, 3072, 4096] as readonly number[],
  ecKeySizes: [256, 384] as readonly number[],
  keyUsages: [1, 4, 5] as readonly number[],
  revokeBatchMax: 500,
} as const;

/** The default extended key usage of a template: client authentication. */
export const CREDENTIAL_DEFAULT_EKU = '1.3.6.1.5.5.7.3.2';

/** The keys of the Apple payloads that take a certificate identity or an anchor: what the console may point at a
 *  credential.identity item (the overlay of §4.4.1). */
export const CREDENTIAL_KEYS_HINT: Readonly<Record<string, { identity: readonly string[]; anchors: readonly string[] }>> = {
  'com.apple.wifi.managed': { identity: ['PayloadCertificateUUID'], anchors: ['EAPClientConfiguration.PayloadCertificateAnchorUUID'] },
  'com.apple.vpn.managed': { identity: ['VPN.PayloadCertificateUUID', 'IKEv2.PayloadCertificateUUID', 'IPSec.PayloadCertificateUUID'], anchors: [] },
  'com.apple.eas.account': { identity: ['PayloadCertificateUUID'], anchors: [] },
  'com.apple.dnsSettings.managed': { identity: ['DNSSettings.PayloadCertificateUUID'], anchors: [] },
};

// ── Views (never a secret) ───────────────────────────────────────────────────────────────

export interface PkiConnectorView {
  id: string;
  kind: PkiConnectorKind;
  label: string;
  state: PkiConnectorState;
  stateAt: string;
  lastErrorCode: string | null;
  challengeMode: PkiChallengeMode;
  scepUrl: string | null;
  ndesAdminUrl: string | null;
  ndesUsername: string | null;
  /** EST (T10): the base URL of the EST server (…/.well-known/est). */
  estUrl?: string | null;
  /** A secret is sealed (NDES password, static challenge, EST RA identity); never its value. */
  hasSecret: boolean;
  caSha256: string | null;
  caNotAfter: string | null;
  /** Active templates that name this connector. */
  templateCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface CredentialTemplateView {
  id: string;
  connectorId: string;
  connectorLabel?: string;
  label: string;
  protocol: CredentialProtocol;
  platforms: CredentialPlatform[];
  subject: CredentialSubject;
  san: CredentialSan;
  keyType: CredentialKeyType;
  keySize: number;
  keyUsage: number;
  eku: string[];
  validityDays: number;
  renewBeforeDays: number;
  hardwareBound: boolean;
  attest: boolean;
  keyExtractable: boolean;
  allowAllAppsAccess: boolean;
  includeCaAnchor: boolean;
  hasExtraAnchor: boolean;
  state: CredentialTemplateState;
  /** Published policies that cite this template. */
  policyCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface CredentialIssuanceView {
  id: string;
  deviceId: number;
  deviceName?: string | null;
  templateId: string;
  templateLabel?: string;
  connectorId: string;
  artifactKey: string;
  generation: number;
  state: CredentialIssuanceState;
  stateAt: string;
  deliveredVia: CredentialDeliveryChannel | null;
  certSha256: string | null;
  serialHex: string | null;
  issuer: string | null;
  subject: string | null;
  notBefore: string | null;
  notAfter: string | null;
  supersededBy: string | null;
  revokeReason: CredentialRevokeReason | null;
  revokedAt: string | null;
  failureCode: string | null;
  attempts: number;
  createdAt: string;
}

// ── Inputs (checked by the server's zod schemas, server/src/mdm/pki/schemas.ts) ─────────────

export interface PkiConnectorCreateInput {
  kind: PkiConnectorKind;
  label: string;
  scepUrl?: string | null;
  challengeMode?: PkiChallengeMode;
  ndesAdminUrl?: string | null;
  ndesUsername?: string | null;
  /** Written once, never read back (NDES password, static challenge). */
  secret?: string | null;
  /** EST (T10): the base URL of the EST server, https (…/.well-known/est with an optional label). */
  estUrl?: string | null;
  /** EST: the anchors of the client PKI (PEM CA certificates); they become the connector's chain. */
  anchorPem?: string | null;
  /** EST: the RA identity, PKCS#12 in base64, with its password. Relayed once to apple-edge, which seals the key; the
   *  brain keeps neither (secret_enc stays NULL for an EST connector). */
  raPkcs12?: string | null;
  raPassword?: string | null;
}

export type PkiConnectorUpdateInput = Partial<Omit<PkiConnectorCreateInput, 'kind'>> & { state?: 'active' | 'disabled' };

export interface CredentialTemplateCreateInput {
  connectorId: string;
  label: string;
  protocol: CredentialProtocol;
  platforms?: CredentialPlatform[];
  subject: CredentialSubject;
  san?: CredentialSan;
  keyType?: CredentialKeyType;
  keySize?: number;
  keyUsage?: number;
  eku?: string[];
  validityDays?: number;
  renewBeforeDays?: number;
  hardwareBound?: boolean;
  attest?: boolean;
  keyExtractable?: boolean;
  allowAllAppsAccess?: boolean;
  includeCaAnchor?: boolean;
  extraAnchorPem?: string | null;
}

export type CredentialTemplateUpdateInput = Partial<Omit<CredentialTemplateCreateInput, 'connectorId' | 'protocol'>>;

export interface CredentialRevokeInput {
  issuanceIds: string[];
  reason: CredentialRevokeReason;
}
