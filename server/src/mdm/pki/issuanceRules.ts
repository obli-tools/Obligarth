import type { CredentialSan, CredentialSubject } from '@obligarth/shared';

// =============================================================================
// The rules of the issuance cycle (lot P0-3, T5, §4.4 points 6 to 9, §4.6),
// pure: the unit tests load them without a database.
// =============================================================================

/** Failed issuances of one template for one profile of a device within 24 hours after which the profile is in error
 *  (credential_failed) instead of a new preparation. */
export const MAX_FAILURES_PER_DAY = 3;
export const FAILURE_WINDOW_MS = 24 * 3600_000;
/** Preparations per minute and per tenant (§4.6): beyond, the preparation is put off. */
export const PREPARATIONS_PER_MINUTE = 500;
/** A connector whose challenge lives less than 24 hours (NDES) prepares only for a device seen this recently. */
export const PRESENCE_WINDOW_MS = 10 * 60_000;
/** How long a preparation waits for an absent device before it gives up (device_absent; prepared again later). */
export const PRESENCE_GIVE_UP_MS = 7 * 24 * 3600_000;
/** The challenge of the internal CA: 72 hours (apple-edge's default and the spec's). */
export const INTERNAL_CHALLENGE_TTL_SECONDS = 72 * 3600;
/** An NDES challenge expires on its server (60 minutes by default): the brain takes it as such. */
export const NDES_CHALLENGE_TTL_MS = 60 * 60_000;
/** A ready challenge closer than this to its expiry is not sent: a new issuance is prepared. */
export const CHALLENGE_SEND_MARGIN_MS = 5 * 60_000;
/** A certificate's notBefore may precede the sending of its profile by this much (CAs backdate it: AD CS by 10 min). */
export const NOT_BEFORE_SKEW_MS = 15 * 60_000;
/** Delay before a preparation put off is tried again. */
export const RATE_DEFER_SECONDS = 60;
export const PRESENCE_DEFER_SECONDS = 10 * 60;

/** Does a connector's challenge need the device present (a challenge living less than 24 hours)? */
export const needsPresence = (c: { kind: string; challenge_mode: string }): boolean => c.kind === 'scep_external' && c.challenge_mode === 'ndes';

/** Was the device seen within the presence window? */
export function devicePresent(lastCheckinAt: Date | null, now: Date): boolean {
  return !!lastCheckinAt && now.getTime() - new Date(lastCheckinAt).getTime() <= PRESENCE_WINDOW_MS;
}

/** After a failure: prepare again, or give up (the profile in error, credential_failed). `failures` counts the
 *  failures of the window, the last one included. */
export const afterFailure = (failures: number): 'prepare_again' | 'give_up' => (failures >= MAX_FAILURES_PER_DAY ? 'give_up' : 'prepare_again');

/** The code of a failure the device answered: the first '<ErrorDomain>:<ErrorCode>' of its ErrorChain, 64 characters. */
export function deviceFailureCode(codes: readonly string[]): string {
  const c = codes.find((x) => /^[A-Za-z0-9._-]{1,48}:-?[0-9]{1,12}$/.test(x));
  return (c ?? 'install_error').slice(0, 64);
}

/** A failure code of a preparation (letters, digits, underscores, colons; 64 characters). */
export function preparationFailureCode(code: unknown): string {
  const s = String(code ?? '');
  return /^[a-z][a-z0-9_:]{0,63}$/.test(s) ? s : 'preparation_failed';
}

/** The SAN of a template rendered for the device, as apple-edge reads it (empty names dropped). */
export function sanRecord(san: CredentialSan): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(san)) if (typeof v === 'string' && v !== '') out[k] = v;
  return out;
}

// ── Matching a certificate the device reports (CertificateList) to an issuance ──────────

const ATTR_ALIASES: Record<string, string> = {
  COMMONNAME: 'CN', ORGANIZATIONNAME: 'O', ORGANIZATIONALUNITNAME: 'OU', COUNTRYNAME: 'C', LOCALITYNAME: 'L',
  STATEORPROVINCENAME: 'ST', EMAILADDRESS: 'EMAILADDRESS', E: 'EMAILADDRESS', DOMAINCOMPONENT: 'DC', SERIALNUMBER: 'SERIALNUMBER',
  '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.5': 'SERIALNUMBER',
  '1.2.840.113549.1.9.1': 'EMAILADDRESS', '0.9.2342.19200300.100.1.25': 'DC',
};
const attr = (a: string): string => {
  const u = a.trim().toUpperCase();
  return ATTR_ALIASES[u] ?? u;
};

/** The attribute=value pairs of a subject as node:crypto writes it (one per line), sorted: an order-free comparison. */
export function subjectPairsOfText(text: string): string[] {
  const out: string[] = [];
  for (const line of String(text ?? '').split('\n')) {
    const i = line.indexOf('=');
    if (i <= 0) continue;
    // A multi-valued RDN is written 'A=x+B=y' on one line.
    for (const part of line.split('+')) {
      const j = part.indexOf('=');
      if (j > 0) out.push(`${attr(part.slice(0, j))}=${part.slice(j + 1).trim()}`);
    }
  }
  return out.sort();
}

/** The attribute=value pairs of a rendered template subject, sorted. */
export function subjectPairsOf(subject: CredentialSubject): string[] {
  const out: string[] = [];
  for (const rdn of subject) for (const [a, v] of rdn) out.push(`${attr(a)}=${String(v).trim()}`);
  return out.sort();
}

export interface ReportedCertificate {
  sha256: string;
  subject: string;
  issuer: string;
  serialHex: string;
  notBefore: Date;
  notAfter: Date;
  isIdentity: boolean;
}

export interface IssuanceExpectation {
  /** The subjects of the CAs of the connector (node:crypto's text form). */
  caSubjects: string[];
  subject: CredentialSubject;
  /** When the profile was sent (the issuance went to delivering). */
  sentAt: Date;
}

/** Does a certificate the device reports come from this issuance: an identity, issued by the connector's CA, with the
 *  subject rendered for the device, not older than the sending of the profile (minus the skew of the CAs)? */
export function certificateMatches(c: ReportedCertificate, e: IssuanceExpectation): boolean {
  if (!c.isIdentity) return false;
  const issuer = subjectPairsOfText(c.issuer).join('\n');
  if (!e.caSubjects.some((s) => subjectPairsOfText(s).join('\n') === issuer)) return false;
  if (subjectPairsOfText(c.subject).join('\n') !== subjectPairsOf(e.subject).join('\n')) return false;
  return c.notBefore.getTime() >= e.sentAt.getTime() - NOT_BEFORE_SKEW_MS;
}
