import { X509Certificate } from 'node:crypto';
import type { Knex } from 'knex';
import { scheduleRevocation } from '../../mdm/pki/revokeQueue';
import { SocketEvents } from '@obligarth/shared';
import { asTenant, type DbActor } from '../../db/context';
import { registerOutboxHandler } from '../../jobs';
import { AppError } from '../../middleware/errorHandler';
import { getIO } from '../../socket';
import { boundedChain, PkiCaError, setInternalCaPort, type InternalCaFacts, type InternalCaPort } from '../../mdm/pki/caPort';
import { edgeActorOf } from '../actors';
import { appleEdge } from '../edge/instance';
import { isAppleEdgeError } from '../edge/errors';
import type { EdgeCredentialCa } from '../edge/wire';
import { P } from '../outbox/schemas';
import { appleTenants } from '../tenants/registry';
import { supersedeEarlier } from '../../mdm/pki/issuance';
import { applyCertificateIssued } from './handler';

// =============================================================================
// The Apple part of the dynamic certificates (P0-3 §4.3), registered by registerPkiModule:
//   - the internal CA of the PKI module over apple-edge (credential-cas of the internal API: create, rotate, retire,
//     CRL), its failures turned into PkiCaError (the code of apple-edge, never its message);
//   - the handler of the outbox event pki.certificate_issued (handler.ts).
// =============================================================================

/** A failure of apple-edge (or a tenant without key) as the PKI module reads it. */
function caError(err: unknown): unknown {
  if (isAppleEdgeError(err)) {
    const code = String(err.code);
    const transport = code === 'transport' || code === 'timeout' || code === 'unavailable';
    return new PkiCaError(transport ? (code === 'unavailable' ? 'unavailable' : `edge_${code}`) : code, 'apple-edge refused or did not answer',
      err.status ?? null, err.retryable || transport);
  }
  if (err instanceof AppError && err.code === 'appleTenantNotProvisioned') {
    return new PkiCaError('tenant_not_provisioned', 'the tenant is not provisioned at apple-edge yet', null, true);
  }
  return err;
}

const notAfterOf = (ca: EdgeCredentialCa): Date => {
  const d = new Date(ca.not_after);
  if (!Number.isNaN(d.getTime())) return d;
  try { return new Date(new X509Certificate(ca.cert_pem).validTo); } catch { return d; }
};

function facts(ca: EdgeCredentialCa, others: readonly EdgeCredentialCa[] = []): InternalCaFacts {
  return { certPem: ca.cert_pem, chainPem: boundedChain(ca.cert_pem, others.map((o) => o.cert_pem)), sha256: ca.sha256.toLowerCase(), notAfter: notAfterOf(ca) };
}

async function keyOf(tenantId: number, actor: DbActor): Promise<string> {
  return asTenant(tenantId, actor, () => appleTenants.keyOf(tenantId));
}

export const appleInternalCaPort: InternalCaPort = {
  async create(tenantId, caRef, actor) {
    try {
      const r = await appleEdge.createCredentialCa(await keyOf(tenantId, actor), caRef, { actor: edgeActorOf(actor) });
      return { ...facts(r.ca), created: r.created };
    } catch (err) { throw caError(err); }
  },
  async createEst(tenantId, caRef, est, actor) {
    try {
      const r = await appleEdge.createEstCredentialCa(await keyOf(tenantId, actor), caRef, est, { actor: edgeActorOf(actor) });
      return { ...facts(r.ca), created: r.created };
    } catch (err) { throw caError(err); }
  },
  async setRaIdentity(tenantId, caRef, ra, actor) {
    try {
      const r = await appleEdge.putRaIdentity(await keyOf(tenantId, actor), caRef,
        { pkcs12: ra.pkcs12.toString('base64'), password: ra.password }, { actor: edgeActorOf(actor) });
      return { raSha256: r.ra_sha256.toLowerCase(), raNotAfter: new Date(r.ra_not_after) };
    } catch (err) { throw caError(err); }
  },
  async rotate(tenantId, caRef, actor) {
    try {
      const r = await appleEdge.rotateCredentialCa(await keyOf(tenantId, actor), caRef, { actor: edgeActorOf(actor) });
      return facts(r.ca, r.verify_only);
    } catch (err) { throw caError(err); }
  },
  async retire(tenantId, caRef, actor) {
    try {
      const r = await appleEdge.retireCredentialCa(await keyOf(tenantId, actor), caRef, { actor: edgeActorOf(actor) });
      return { revoked: r.revoked_certificates };
    } catch (err) { throw caError(err); }
  },
  async crl(tenantId, caRef, actor) {
    try {
      return await appleEdge.fetchCredentialCrl(await keyOf(tenantId, actor), caRef, null, { actor: edgeActorOf(actor) });
    } catch (err) { throw caError(err); }
  },
  async challenge(tenantId, caRef, req, actor) {
    try {
      const r = await appleEdge.createCredentialChallenge(await keyOf(tenantId, actor), caRef, {
        issuance_ref: req.issuanceRef, enrollment_id: req.enrollmentId, subject: req.subject,
        ...(Object.keys(req.san).length ? { san: req.san } : {}), eku: req.eku, key_usage: req.keyUsage,
        validity_days: req.validityDays, ...(req.keySize !== undefined ? { key_size: req.keySize } : {}), ttl_seconds: req.ttlSeconds,
        ...(req.kind === 'acme' ? { kind: 'acme' as const } : {}),
      }, { actor: edgeActorOf(actor) });
      const expiresAt = new Date(r.expires_at);
      return {
        challenge: r.challenge, challengeId: r.challenge_id,
        expiresAt: Number.isNaN(expiresAt.getTime()) ? new Date(Date.now() + req.ttlSeconds * 1000) : expiresAt,
      };
    } catch (err) { throw caError(err); }
  },
  async revoke(tenantId, sha256, reason, actor) {
    try {
      const r = await appleEdge.revokeCertificate(await keyOf(tenantId, actor), sha256.toLowerCase(), reason, { actor: edgeActorOf(actor) });
      return { revoked: r.revoked };
    } catch (err) { throw caError(err); }
  },
};

function emitIssuanceChanged(tenantId: number, change: { issuanceIds: string[]; deviceIds: number[] }): void {
  try { getIO().to(`tenant:${tenantId}`).emit(SocketEvents.PKI_ISSUANCE_CHANGED, change); } catch { /* no Socket.io in this process */ }
}

/** The closed states a late certificate may land in (no certificate recorded yet): recorded, then revoked. */
export const LATE_CLOSED_STATES = ['superseded', 'failed', 'revoked', 'expired'] as const;

export async function revokeLateCertificate(trx: Knex.Transaction, tenantId: number,
  p: { issuance_ref: string; cert_sha256: string; serial_hex: string; not_before: string; not_after: string }): Promise<void> {
  const notBefore = new Date(p.not_before);
  const notAfter = new Date(p.not_after);
  if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime()) || notAfter <= notBefore) return;
  // Every closed state without a certificate: superseded, but also failed (its apple-edge challenge may still be
  // used), revoked and expired. The certificate is recorded and its revocation started at once ('revoking').
  const n = await trx('credential_issuances')
    .where({ tenant_id: tenantId, id: p.issuance_ref.toLowerCase() }).whereIn('state', [...LATE_CLOSED_STATES]).whereNull('cert_sha256')
    .update({
      state: 'revoking', state_at: new Date(), revoke_reason: 'superseded', challenge_enc: null, challenge_expires_at: null,
      cert_sha256: p.cert_sha256.toLowerCase(), serial_hex: p.serial_hex.toLowerCase(), not_before: notBefore, not_after: notAfter,
    });
  if (Number(n)) await scheduleRevocation(trx, tenantId, [p.issuance_ref.toLowerCase()], 'superseded');
}

let registered = false;

export function registerApplePki(): void {
  if (registered) return;
  registered = true;
  setInternalCaPort(appleInternalCaPort);
  registerOutboxHandler({
    type: 'pki.certificate_issued', scope: 'tenant', module: 'apple', payload: P['pki.certificate_issued'],
    handle: async (ctx) => {
      const outcome = await applyCertificateIssued({
        trx: ctx.trx, tenantId: ctx.tenantId as number, eventId: ctx.event.eventId, payload: ctx.event.payload,
        audit: (e) => ctx.audit(e), afterCommit: (fn) => ctx.afterCommit(fn), log: ctx.log, emit: emitIssuanceChanged,
      });
      // The issuances this certificate replaces (earlier generations of the same template and profile, T5).
      if (outcome === 'issued') await supersedeEarlier(ctx.trx, ctx.tenantId as number, ctx.event.payload.issuance_ref.toLowerCase());
      // A certificate signed for an issuance closed meanwhile (superseded by a newer profile version, a removal, a
      // departure; or failed, revoked, expired while its challenge was still usable at apple-edge):
      // the device may hold it, so it is recorded and revoked at once (T6).
      if (outcome === 'closed') await revokeLateCertificate(ctx.trx, ctx.tenantId as number, ctx.event.payload);
    },
  });
}
