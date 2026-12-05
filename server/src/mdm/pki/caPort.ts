import type { DbActor } from '../../db/context';

// =============================================================================
// The door of the PKI module to the internal certificate authority (P0-3 §4.1, P03-D1, D3: the key lives in apple-edge,
// one CA per internal connector, named by the connector's edge_ca_ref). The module stays platform neutral: the Apple
// part (apple/pki/index.ts) sets the implementation over the apple-edge client; the unit tests set a double. The
// implementation turns every failure into a PkiCaError (a code, never a secret nor a PEM of key).
// =============================================================================

export class PkiCaError extends Error {
  /** A code of letters, digits and underscores ('unavailable', 'ca_not_found', 'edge_timeout'…). */
  readonly code: string;
  /** The HTTP status apple-edge answered, or null (transport, timeout, disabled). */
  readonly status: number | null;
  readonly retryable: boolean;
  constructor(code: string, message: string, status: number | null = null, retryable = false) {
    super(message);
    this.code = /^[a-z][a-z0-9_]{0,63}$/.test(code) ? code : 'edge_error';
    this.status = status;
    this.retryable = retryable;
    this.name = 'PkiCaError';
  }
}

export function isPkiCaError(err: unknown): err is PkiCaError {
  return err instanceof PkiCaError;
}

/** A CA as the brain keeps it: its certificate (PEM), the chain the devices and the RADIUS servers trust (the active CA
 *  first, then the CAs rotated out that still sign their CRL), its fingerprint and its expiry. */
export interface InternalCaFacts {
  certPem: string;
  chainPem: string;
  sha256: string;
  notAfter: Date;
}

export interface InternalCaPort {
  /** Creates the CA of a connector (idempotent on caRef). */
  create(tenantId: number, caRef: string, actor: DbActor): Promise<InternalCaFacts & { created: boolean }>;
  /** EST (T10): creates (or updates, idempotently on caRef) the "CA" of an EST connector at apple-edge: the URL of the
   *  EST server and the anchors of the client PKI (the facts returned are those of the first anchor). */
  createEst(tenantId: number, caRef: string, est: { estUrl: string; anchorPem: string }, actor: DbActor): Promise<InternalCaFacts & { created: boolean }>;
  /** EST: relays the RA identity (PKCS#12 and its password) to apple-edge, which seals its key; nothing is kept here. */
  setRaIdentity(tenantId: number, caRef: string, ra: { pkcs12: Buffer; password: string }, actor: DbActor): Promise<{ raSha256: string; raNotAfter: Date }>;
  /** A new CA; the previous one goes to verify_only. */
  rotate(tenantId: number, caRef: string, actor: DbActor): Promise<InternalCaFacts>;
  /** Revokes everything, publishes the final CRL, destroys the key. */
  retire(tenantId: number, caRef: string, actor: DbActor): Promise<{ revoked: number }>;
  /** The DER CRL of the active CA. */
  crl(tenantId: number, caRef: string, actor: DbActor): Promise<Buffer>;
  /** A single-use challenge for one issuance (T5): the clear value is returned once, never stored nor logged. */
  challenge(tenantId: number, caRef: string, req: InternalChallengeRequest, actor: DbActor): Promise<InternalChallenge>;
  /** Revokes one certificate of the tenant by its fingerprint, with an RFC 5280 reason; the CA regenerates its CRL (T6).
   *  revoked false: apple-edge had it revoked already. PkiCaError 'not_found' (status 404): apple-edge never signed it. */
  revoke(tenantId: number, sha256: string, reason: 'superseded' | 'cessationOfOperation' | 'keyCompromise', actor: DbActor): Promise<{ revoked: boolean }>;
}

/** What the internal CA imposes on the certificate of one issuance (nothing but the public key comes from the CSR). */
export interface InternalChallengeRequest {
  issuanceRef: string;
  enrollmentId: string;
  /** RDNs of [attribute, value] pairs, in order, rendered for the device. */
  subject: Array<Array<[string, string]>>;
  san: Record<string, string>;
  eku: string[];
  keyUsage: number;
  validityDays: number;
  /** Minimum RSA key size (2048, 3072 or 4096); an EC template of ACME sends none (apple-edge: 2048 for RSA keys). */
  keySize?: number;
  ttlSeconds: number;
  /** 'acme' (T8): the challenge is the ClientIdentifier of a com.apple.security.acme payload; 'scep' by default. */
  kind?: 'scep' | 'acme';
}

export interface InternalChallenge {
  challenge: string;
  challengeId: string;
  expiresAt: Date;
}

let port: InternalCaPort | null = null;

export function setInternalCaPort(p: InternalCaPort | null): void {
  port = p;
}

/** The port; PkiCaError 'disabled' when no platform provides an internal CA (the Apple module not registered). */
export function internalCaPort(): InternalCaPort {
  if (!port) throw new PkiCaError('disabled', 'no internal certificate authority on this instance');
  return port;
}

/** A chain of PEM certificates bounded by the CHECK of ca_chain_pem (64 KiB): the active CA always, then as many of the
 *  others as fit. */
export function boundedChain(active: string, others: readonly string[], max = 65536): string {
  let chain = active.trim();
  for (const o of others) {
    const next = `${chain}\n${o.trim()}`;
    if (next.length > max) break;
    chain = next;
  }
  return `${chain}\n`;
}
