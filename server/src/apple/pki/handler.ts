import { X509Certificate } from 'node:crypto';
import type { Knex } from 'knex';
import type { AuditEntryInput } from '../../audit/types';
import { firstTimeFor } from '../outbox/once';
import type { PayloadOf } from '../outbox/schemas';

// =============================================================================
// Handler of the outbox event pki.certificate_issued (P0-3 §4.3): apple-edge signed a device certificate from a
// credential challenge (internal/pki/signer.go). The issuance is found by its id (issuance_ref) in the event's tenant
// (the consumer set its context), locked, and checked against its connector (the CA named by ca_ref must be the
// connector's edge_ca_ref). An issuance waiting for its certificate ('ready': the device was faster than the
// acknowledgement of the profile; 'delivering') becomes 'issued' with the facts of the certificate, its challenge erased;
// the entry pki.certificate_issued (pki.certificate_renewed from the second generation) is written once per event
// (job_once marker, once.ts) and the console is told after the commit (pki.issuance_changed, ids only).
// Idempotent: a replay finds the issuance issued with the same fingerprint and does nothing. An issuance that is gone,
// another tenant's, or already closed is left as it is (logged without the payload). Pure of I/O but the transaction:
// the unit tests drive it with a double of the transaction.
// =============================================================================

export type CertificateIssuedPayload = PayloadOf<'pki.certificate_issued'>;

export interface IssuedHandlerContext {
  trx: Knex.Transaction;
  tenantId: number;
  eventId: string;
  payload: CertificateIssuedPayload;
  audit(entry: AuditEntryInput): void;
  afterCommit(fn: () => void | Promise<void>): void;
  log: { warn(o: Record<string, unknown>, msg: string): void; info?(o: Record<string, unknown>, msg: string): void };
  /** The emission to the console (Socket.io), after the commit. */
  emit(tenantId: number, change: { issuanceIds: string[]; deviceIds: number[] }): void;
}

export type IssuedOutcome = 'issued' | 'replayed' | 'unknown' | 'ca_mismatch' | 'closed';

interface IssuanceFacts {
  id: string;
  device_id: number;
  state: string;
  generation: number;
  cert_sha256: string | null;
  edge_ca_ref: string | null;
  ca_chain_pem: string | null;
}

const CONTROL_RE = /[\x00-\x1f\x7f]+/g;
/** A name of a certificate as the column holds it: one line, 1 024 characters at most. */
export const oneLine = (s: string | null | undefined): string | null => {
  const v = String(s ?? '').replace(CONTROL_RE, ', ').replace(/(, )+/g, ', ').replace(/^, |, $/g, '').trim();
  return v ? v.slice(0, 1024) : null;
};

/** The subject of the first certificate of a PEM chain (the issuing CA), or null. */
export function issuerOf(chainPem: string | null): string | null {
  if (!chainPem) return null;
  const m = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(chainPem);
  if (!m) return null;
  try {
    return oneLine(new X509Certificate(m[0]).subject);
  } catch {
    return null;
  }
}

/** Waiting for its certificate: the states a certificate may land in. */
const WAITING = new Set(['ready', 'delivering']);

export async function applyCertificateIssued(ctx: IssuedHandlerContext): Promise<IssuedOutcome> {
  const { trx, tenantId, payload: p } = ctx;
  const issuanceId = p.issuance_ref.toLowerCase();
  const res = await trx.raw(`
    SELECT i.id, i.device_id, i.state, i.generation, i.cert_sha256, c.edge_ca_ref, c.ca_chain_pem
      FROM obligarth.credential_issuances i
      JOIN obligarth.pki_connectors c ON c.tenant_id = i.tenant_id AND c.id = i.connector_id
     WHERE i.tenant_id = ? AND i.id = ?
       FOR UPDATE OF i`, [tenantId, issuanceId]) as { rows: IssuanceFacts[] };
  const row = res.rows[0];
  if (!row) {
    ctx.log.warn({ issuanceId }, 'pki.certificate_issued: unknown issuance (deleted device, or another tenant)');
    return 'unknown';
  }
  if (!row.edge_ca_ref || row.edge_ca_ref.toLowerCase() !== p.ca_ref.toLowerCase()) {
    ctx.log.warn({ issuanceId }, 'pki.certificate_issued: the CA of the event is not the connector\'s');
    return 'ca_mismatch';
  }
  const sha = p.cert_sha256.toLowerCase();
  if (row.state === 'issued' && row.cert_sha256 === sha) return 'replayed';
  if (!WAITING.has(row.state)) {
    ctx.log.warn({ issuanceId, state: row.state }, 'pki.certificate_issued: the issuance no longer waits for a certificate');
    return 'closed';
  }
  const notBefore = new Date(p.not_before);
  const notAfter = new Date(p.not_after);
  await trx.raw(`
    UPDATE obligarth.credential_issuances
       SET state = 'issued', state_at = now(), cert_sha256 = ?, serial_hex = ?, issuer = ?, subject = ?, not_before = ?, not_after = ?,
           challenge_enc = NULL, challenge_expires_at = NULL, failure_code = NULL
     WHERE tenant_id = ? AND id = ?`,
  [sha, p.serial_hex.toLowerCase(), issuerOf(row.ca_chain_pem), oneLine(p.subject), notBefore, notAfter, tenantId, issuanceId]);
  const generation = Number(row.generation);
  const action = generation > 1 ? 'pki.certificate_renewed' : 'pki.certificate_issued';
  if (await firstTimeFor(trx, ctx.eventId, action)) {
    ctx.audit({
      tenantId, action, target: { type: 'credential_issuance', id: issuanceId, device: Number(row.device_id) },
      details: { generation, certSha256: sha, serialHex: p.serial_hex.toLowerCase(), notAfter: notAfter.toISOString(), source: 'apple-edge' },
    });
  }
  const deviceId = Number(row.device_id);
  ctx.afterCommit(() => ctx.emit(tenantId, { issuanceIds: [issuanceId], deviceIds: [deviceId] }));
  return 'issued';
}
