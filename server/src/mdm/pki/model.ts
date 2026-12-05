import {
  CREDENTIAL_ISSUANCE_STATES, CREDENTIAL_PLATFORMS, CREDENTIAL_SAN_KEYS, PKI_LIMITS, isPolicyVariable,
  type CredentialIssuanceState, type CredentialKeyType, type CredentialPlatform, type CredentialProtocol,
  type CredentialSan, type CredentialSubject, type JsonValue, type PkiConnectorKind,
} from '@obligarth/shared';
import { renderVariables, type VariableValues } from '../apple/variables';

// =============================================================================
// Dynamic certificates, the pure model (P0-3 §4.3 model.ts): the checks of a credential template, the rendering of
// its subject and SAN for a device (the policy variables, renderVariables), the renewal rule, the state machine of
// the issuances and the snapshots a profile carries (§4.4.3). No I/O, no secret: the unit tests load it (test:mdm).
// =============================================================================

/** A template as the service checks it (a creation, or a stored row with a change applied). */
export interface TemplateDraft {
  label: string;
  protocol: CredentialProtocol;
  platforms: CredentialPlatform[];
  subject: unknown;
  san: unknown;
  keyType: CredentialKeyType;
  keySize: number;
  keyUsage: number;
  eku: string[];
  validityDays: number;
  renewBeforeDays: number;
  hardwareBound: boolean;
  attest: boolean;
  extraAnchorPem: string | null;
}

/** What the connector of a template brings to its checks and its snapshot. */
export interface ConnectorFacts {
  kind: PkiConnectorKind;
  label: string;
  state: string;
  scepUrl: string | null;
  /** Lowercase hex SHA-256 of the issuing CA (CAFingerprint). */
  caSha256: string | null;
}

export type TemplateIssueCode = 'required' | 'out_of_range' | 'invalid_value' | 'unknown_variable' | 'ec_requires_acme'
  | 'acme_only' | 'acme_requires_internal' | 'renew_window' | 'platform_not_supported' | 'connector_unavailable';

export interface TemplateIssue {
  /** The field ('subject.0.0', 'san.dNSName', 'keySize'…). */
  path: string;
  code: TemplateIssueCode;
}

const CONTROL_RE = /[\x00-\x1f\x7f]/;
const OID_RE = /^[0-2](\.[0-9]{1,10}){1,20}$/;
const RDN_ATTR_RE = /^(?:[A-Za-z][A-Za-z0-9-]{0,31}|[0-2](\.[0-9]{1,10}){1,20})$/;
const TOKEN_RE = /\{\{([^{}]*)\}\}/g;
const PEM_RE = /^-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/;
const SAN_KEYS: ReadonlySet<string> = new Set(CREDENTIAL_SAN_KEYS);
/** Platforms a template may be delivered to today: android waits for P0-9. */
const SUPPORTED_PLATFORMS: ReadonlySet<CredentialPlatform> = new Set(['apple']);

/** The unknown variables of a string ({{x}} that is not a policy variable). */
function unknownVariables(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(TOKEN_RE)) if (!isPolicyVariable(m[1].trim())) out.push(m[1].trim());
  return out;
}

function checkText(value: unknown, path: string, max: number, issues: TemplateIssue[]): void {
  if (typeof value !== 'string' || value.trim() === '') { issues.push({ path, code: 'required' }); return; }
  if (value.length > max || CONTROL_RE.test(value)) { issues.push({ path, code: 'invalid_value' }); return; }
  if (unknownVariables(value).length > 0) issues.push({ path, code: 'unknown_variable' });
}

/** The shape of a subject: 1 to 16 RDNs, each 1 to 8 [attribute, value] pairs. */
export function isCredentialSubject(value: unknown): value is CredentialSubject {
  return Array.isArray(value) && value.length >= 1 && value.length <= PKI_LIMITS.subjectRdnMax
    && value.every((rdn) => Array.isArray(rdn) && rdn.length >= 1 && rdn.length <= 8
      && rdn.every((pair) => Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && typeof pair[1] === 'string'));
}

/** Checks a template against the bounds of the CHECKs and the rules of the service (EC for ACME only, ACME from the
 *  internal CA only, Android not delivered yet). An empty list: the template can be stored. */
export function validateTemplate(t: TemplateDraft, connector: ConnectorFacts | null): TemplateIssue[] {
  const issues: TemplateIssue[] = [];
  // The label is a plain name: no variable is rendered in it.
  if (typeof t.label !== 'string' || t.label.trim() === '') issues.push({ path: 'label', code: 'required' });
  else if (t.label.length > PKI_LIMITS.labelMax || CONTROL_RE.test(t.label)) issues.push({ path: 'label', code: 'invalid_value' });
  if (!connector || connector.state === 'retired' || connector.state === 'disabled') {
    issues.push({ path: 'connectorId', code: 'connector_unavailable' });
  }
  if (t.protocol === 'acme' && connector && connector.kind !== 'internal') issues.push({ path: 'protocol', code: 'acme_requires_internal' });

  // Platforms: a non-empty subset of {apple, android}; android is refused until P0-9 is delivered.
  if (!Array.isArray(t.platforms) || t.platforms.length === 0) issues.push({ path: 'platforms', code: 'required' });
  else {
    t.platforms.forEach((p, i) => {
      if (!(CREDENTIAL_PLATFORMS as readonly string[]).includes(p)) issues.push({ path: `platforms.${i}`, code: 'invalid_value' });
      else if (!SUPPORTED_PLATFORMS.has(p)) issues.push({ path: `platforms.${i}`, code: 'platform_not_supported' });
    });
    if (new Set(t.platforms).size !== t.platforms.length) issues.push({ path: 'platforms', code: 'invalid_value' });
  }

  // Subject: RDNs of known attributes (a name or an OID), values with the policy variables only.
  if (!isCredentialSubject(t.subject)) issues.push({ path: 'subject', code: 'invalid_value' });
  else {
    t.subject.forEach((rdn, i) => rdn.forEach(([attr, value], j) => {
      if (!RDN_ATTR_RE.test(attr)) issues.push({ path: `subject.${i}.${j}`, code: 'invalid_value' });
      else checkText(value, `subject.${i}.${j}`, PKI_LIMITS.subjectValueMax, issues);
    }));
  }

  // SAN: an object of the four Apple names, each a string.
  if (t.san === null || typeof t.san !== 'object' || Array.isArray(t.san)) issues.push({ path: 'san', code: 'invalid_value' });
  else {
    for (const [k, v] of Object.entries(t.san as Record<string, unknown>)) {
      if (!SAN_KEYS.has(k)) issues.push({ path: `san.${k}`, code: 'invalid_value' });
      else checkText(v, `san.${k}`, PKI_LIMITS.sanValueMax, issues);
    }
  }

  // Key: RSA 2048 to 4096; EC P-256 or P-384, for ACME only.
  if (t.keyType === 'ECSECPrimeRandom') {
    if (t.protocol !== 'acme') issues.push({ path: 'keyType', code: 'ec_requires_acme' });
    if (!PKI_LIMITS.ecKeySizes.includes(t.keySize)) issues.push({ path: 'keySize', code: 'out_of_range' });
  } else if (t.keyType === 'RSA') {
    if (!PKI_LIMITS.rsaKeySizes.includes(t.keySize)) issues.push({ path: 'keySize', code: 'out_of_range' });
  } else issues.push({ path: 'keyType', code: 'invalid_value' });
  if (!PKI_LIMITS.keyUsages.includes(t.keyUsage)) issues.push({ path: 'keyUsage', code: 'out_of_range' });

  if (!Array.isArray(t.eku) || t.eku.length > PKI_LIMITS.ekuMax) issues.push({ path: 'eku', code: 'out_of_range' });
  else t.eku.forEach((oid, i) => { if (typeof oid !== 'string' || !OID_RE.test(oid)) issues.push({ path: `eku.${i}`, code: 'invalid_value' }); });

  // Validity and renewal window.
  const intIn = (v: number, lo: number, hi: number) => Number.isInteger(v) && v >= lo && v <= hi;
  const validityOk = intIn(t.validityDays, PKI_LIMITS.validityDaysMin, PKI_LIMITS.validityDaysMax);
  if (!validityOk) issues.push({ path: 'validityDays', code: 'out_of_range' });
  if (!intIn(t.renewBeforeDays, PKI_LIMITS.renewBeforeDaysMin, PKI_LIMITS.renewBeforeDaysMax)) issues.push({ path: 'renewBeforeDays', code: 'out_of_range' });
  else if (validityOk && t.renewBeforeDays >= t.validityDays) issues.push({ path: 'renewBeforeDays', code: 'renew_window' });

  // Hardware binding and attestation: ACME only; attestation needs a hardware-bound key.
  if (t.protocol !== 'acme') {
    if (t.hardwareBound) issues.push({ path: 'hardwareBound', code: 'acme_only' });
    if (t.attest) issues.push({ path: 'attest', code: 'acme_only' });
  } else if (t.attest && !t.hardwareBound) issues.push({ path: 'attest', code: 'invalid_value' });

  if (t.extraAnchorPem !== null && t.extraAnchorPem !== undefined) {
    if (typeof t.extraAnchorPem !== 'string' || t.extraAnchorPem.length > PKI_LIMITS.pemMax || !PEM_RE.test(t.extraAnchorPem)) {
      issues.push({ path: 'extraAnchorPem', code: 'invalid_value' });
    }
  }
  return issues;
}

// ── Rendering for a device ──────────────────────────────────────────────────────────────

/** The subject of a template for a device; throws RenderError('variable_unresolved') for a variable without a value. */
export function renderSubject(subject: CredentialSubject, vars: VariableValues): CredentialSubject {
  return renderVariables(subject as unknown as JsonValue, vars) as unknown as CredentialSubject;
}

/** The subject alternative names of a template for a device (same rules as renderSubject). */
export function renderSan(san: CredentialSan, vars: VariableValues): CredentialSan {
  const out: CredentialSan = {};
  for (const k of CREDENTIAL_SAN_KEYS) {
    const v = san[k];
    if (typeof v === 'string' && v !== '') out[k] = renderVariables(v, vars) as string;
  }
  return out;
}

// ── Renewal ─────────────────────────────────────────────────────────────────────────────

const DAY_MS = 86_400_000;

/** When an issued certificate is due for renewal: the earlier of (not_after − renew_before_days) and
 *  (not_before + 80 % of the validity). */
export function renewDueAt(notBefore: Date, notAfter: Date, renewBeforeDays: number): Date {
  const span = notAfter.getTime() - notBefore.getTime();
  const byWindow = notAfter.getTime() - renewBeforeDays * DAY_MS;
  const byRatio = notBefore.getTime() + Math.floor(span * 0.8);
  return new Date(Math.min(byWindow, byRatio));
}

/** Whether an issued certificate is due for renewal at `now`. */
export function isRenewalDue(notBefore: Date, notAfter: Date, renewBeforeDays: number, now: Date): boolean {
  return now.getTime() >= renewDueAt(notBefore, notAfter, renewBeforeDays).getTime();
}

// ── State machine of the issuances ──────────────────────────────────────────────────────

const TRANSITIONS: Readonly<Record<CredentialIssuanceState, readonly CredentialIssuanceState[]>> = {
  // A challenge lost by the vault sends a ready issuance back to preparing (§3.1, onLoss).
  preparing: ['ready', 'failed', 'superseded'],
  ready: ['preparing', 'delivering', 'failed', 'superseded'],
  // A delivery may have issued a certificate the brain has not seen yet: it can be revoked.
  delivering: ['issued', 'failed', 'superseded', 'revoking'],
  issued: ['superseded', 'revoking', 'revocation_manual', 'expired'],
  failed: [],
  superseded: ['revoking', 'revocation_manual', 'expired'],
  revoking: ['revoked', 'revocation_manual'],
  // An outside CA: the operator confirms the revocation done by hand.
  revocation_manual: ['revoked', 'expired'],
  revoked: [],
  expired: [],
};

/** Whether an issuance may move from one state to another (same state: no). */
export function canTransition(from: CredentialIssuanceState, to: CredentialIssuanceState): boolean {
  return (TRANSITIONS[from] ?? []).includes(to);
}

/** The states with no way out. */
export function isTerminalIssuanceState(state: CredentialIssuanceState): boolean {
  return CREDENTIAL_ISSUANCE_STATES.includes(state) && TRANSITIONS[state].length === 0;
}

// ── Snapshots carried by a profile (§4.4.3): never a secret ─────────────────────────────

/** The template fields a snapshot reads. */
export interface SnapshotTemplate {
  id: string;
  protocol: CredentialProtocol;
  subject: CredentialSubject;
  san: CredentialSan;
  keyType: CredentialKeyType;
  keySize: number;
  keyUsage: number;
  eku: string[];
  hardwareBound: boolean;
  attest: boolean;
  keyExtractable: boolean;
  allowAllAppsAccess: boolean;
}

/** Endpoints of apple-edge for a connector of the instance (internal, est): its SCEP address, its ACME directory. */
export interface EdgeEndpoints {
  scepUrl?: string | null;
  acmeDirectoryUrl?: string | null;
}

export class SnapshotError extends Error {
  readonly code: 'connector_url_missing' | 'protocol_mismatch';
  constructor(code: 'connector_url_missing' | 'protocol_mismatch') {
    super(code);
    this.name = 'SnapshotError';
    this.code = code;
  }
}

export const SCEP_RETRIES = 3;
export const SCEP_RETRY_DELAY_SECONDS = 10;

function sanOrNull(san: CredentialSan): CredentialSan | null {
  return Object.keys(san).length > 0 ? { ...san } : null;
}

/** The CA fingerprint as typed JSON data ({"$data": base64}), or null. */
function fingerprint(caSha256: string | null): { $data: string } | null {
  return caSha256 && /^[0-9a-f]{64}$/.test(caSha256) ? { $data: Buffer.from(caSha256, 'hex').toString('base64') } : null;
}

/** The SCEP snapshot: what the com.apple.security.scep payload carries, without the Challenge (injected at delivery). */
export function buildScepSnapshot(template: SnapshotTemplate, connector: ConnectorFacts, edge: EdgeEndpoints = {}): Record<string, JsonValue> {
  if (template.protocol !== 'scep') throw new SnapshotError('protocol_mismatch');
  const url = connector.kind === 'scep_external' ? connector.scepUrl : edge.scepUrl ?? null;
  if (!url) throw new SnapshotError('connector_url_missing');
  const snap: Record<string, JsonValue> = {
    URL: url,
    Name: connector.label,
    Subject: template.subject as unknown as JsonValue,
    Keysize: template.keySize,
    'Key Type': template.keyType,
    'Key Usage': template.keyUsage,
    Retries: SCEP_RETRIES,
    RetryDelay: SCEP_RETRY_DELAY_SECONDS,
    KeyIsExtractable: template.keyExtractable,
    AllowAllAppsAccess: template.allowAllAppsAccess,
  };
  const san = sanOrNull(template.san);
  if (san) snap.SubjectAltName = san as JsonValue;
  const fp = fingerprint(connector.caSha256);
  if (fp) snap.CAFingerprint = fp;
  return snap;
}

/** The ACME snapshot: what the com.apple.security.acme payload carries, without the ClientIdentifier. */
export function buildAcmeSnapshot(template: SnapshotTemplate, connector: ConnectorFacts, edge: EdgeEndpoints = {}): Record<string, JsonValue> {
  if (template.protocol !== 'acme') throw new SnapshotError('protocol_mismatch');
  const directory = connector.kind === 'internal' ? edge.acmeDirectoryUrl ?? null : null;
  if (!directory) throw new SnapshotError('connector_url_missing');
  const snap: Record<string, JsonValue> = {
    DirectoryURL: directory,
    Subject: template.subject as unknown as JsonValue,
    KeySize: template.keySize,
    KeyType: template.keyType,
    HardwareBound: template.hardwareBound,
    Attest: template.attest,
    UsageFlags: template.keyUsage,
    ExtendedKeyUsage: [...template.eku],
    KeyIsExtractable: template.keyExtractable,
    AllowAllAppsAccess: template.allowAllAppsAccess,
  };
  const san = sanOrNull(template.san);
  if (san) snap.SubjectAltName = san as JsonValue;
  return snap;
}
