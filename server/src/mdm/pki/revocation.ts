import type { Knex } from 'knex';
import { z } from 'zod';
import { SocketEvents, type CredentialIssuanceView, type CredentialRevokeReason } from '@obligarth/shared';
import { raiseInTx, resolveInTx } from '../../apple/alerts/service';
import { audit } from '../../audit';
import { db } from '../../db';
import { afterCommit } from '../../db/afterCommit';
import type { DbActor } from '../../db/context';
import { forEachTenant, withTenantTransaction } from '../../db/tenantContext';
import { JobError, registerJob, type JobContext, type JobHandle, type JobResult } from '../../jobs';
import { AppError } from '../../middleware/errorHandler';
import { getIO } from '../../socket';
import { logger } from '../../utils/logger';
import { registerProfileRemovedHook } from '../apple/reconcile';
import { internalCaPort, isPkiCaError } from './caPort';
import { createPreparing } from './issuance';
import {
  CSV_MAX_ROWS, RENEWAL_BATCH, STALE_REVOKING_MS, decodeCursor, encodeCursor, manualRevocationCsv, renewalIsDue, revocationStep,
} from './revocationRules';
import { REVOKE_QUEUE, RevokePayload, scheduleRevocation, setRevokeJob, type RevokePayloadT } from './revokeQueue';

// =============================================================================
// Renewal and revocation of the device certificates (lot P0-3, T6, §4.5, P03-D7, D9):
//   pki.renewals-scan    platform, every day at 04:30 UTC: the tenants holding an issued certificate are each sent
//                        pki.renewals-tenant (the model of integrations.deadlines-all);
//   pki.renewals-tenant  an issued certificate arrived at its renewal date (renew_before_days, or 80 % of a short
//                        validity) gets an issuance of the next generation 'preparing' for the profile version the
//                        device holds: the path of the issuance cycle (issuance.ts). Once the new certificate is seen,
//                        the old one is superseded and revoked 24 hours later (supersedeEarlier). An issued
//                        certificate past its not_after becomes 'expired', never revoked. A revocation left
//                        'revoking' for an hour is sent again;
//   pki.revoke           internal CA: apple-edge revokes the certificate (its CRL regenerated), the issuance
//                        'revoked' (pki.certificate_revoked); an outside CA: 'revocation_manual'
//                        (pki.revocation_manual_required) and the alert pki.external_revocation_pending, the operator
//                        revokes it by hand from the CSV export, then confirms;
//   hooks                the departure of a device (onUnenrollCleanup, registered by modules/pki.ts) and a profile of
//                        the policies leaving it (registerProfileRemovedHook, mdm/apple/reconcile.ts) revoke their
//                        certificates at once (cessationOfOperation).
// Every transition tells the console (pki.issuance_changed, ids only). Never a challenge nor a key in an entry.
// =============================================================================

export const RENEWALS_ALL_QUEUE = 'pki.renewals-scan';
export const RENEWALS_TENANT_QUEUE = 'pki.renewals-tenant';
const lower = (s: unknown): string => String(s).toLowerCase();

function emitChanged(trx: Knex.Transaction | null, tenantId: number, issuanceIds: string[], deviceIds: number[]): void {
  if (!issuanceIds.length) return;
  const run = (): void => {
    try { getIO().to(`tenant:${tenantId}`).emit(SocketEvents.PKI_ISSUANCE_CHANGED, { issuanceIds, deviceIds: [...new Set(deviceIds)] }); } catch { /* no Socket.io here */ }
  };
  if (trx) afterCommit(trx, run); else run();
}

// ── Revocation (the job pki.revoke) ─────────────────────────────────────────────────────

export interface RevokeOutcome { revoked: number; manual: number; closed: number; skipped: number; failed: number }

interface RevokeRow {
  id: string;
  device_id: number;
  state: string;
  cert_sha256: string | null;
  revoke_reason: string | null;
  connector_id: string;
  kind: string;
}

/** pki.external_revocation_pending of a connector: raised while certificates of it wait to be revoked by hand. */
export async function evaluateManualAlert(trx: Knex.Transaction, tenantId: number, connectorId: string): Promise<void> {
  const r = await trx('credential_issuances').where({ tenant_id: tenantId, connector_id: connectorId, state: 'revocation_manual' })
    .first(trx.raw('count(*)::int AS n')) as { n: number } | undefined;
  const count = Number(r?.n ?? 0);
  try {
    if (count > 0) {
      const c = await trx('pki_connectors').where({ tenant_id: tenantId, id: connectorId }).first('label') as { label: string } | undefined;
      await raiseInTx(trx, tenantId, 'pki.external_revocation_pending', { discriminant: connectorId, params: { label: c?.label ?? '', count } });
    } else {
      await resolveInTx(trx, tenantId, 'pki.external_revocation_pending', connectorId);
    }
  } catch (err) {
    logger.warn({ tenantId, connectorId, err: { message: (err as Error)?.message } }, 'pki: alert pki.external_revocation_pending not evaluated');
  }
}

/**
 * Revokes issuances (the body of pki.revoke; exported for the bench). Three steps: under a lock, each issuance is
 * closed (never delivered), put 'revoking' (internal CA) or 'revocation_manual' (outside CA); then apple-edge revokes
 * the internal ones (outside any transaction); then they become 'revoked'. A CA that did not answer is a JobError the
 * job retries (the issuances stay 'revoking' and are taken again), unless `lastAttempt`: then the daily scan sends
 * them again an hour later.
 */
export async function revokeIssuances(tenantId: number, issuanceIds: readonly string[], reason: CredentialRevokeReason, actor: DbActor,
  o: { lastAttempt?: boolean } = {}): Promise<RevokeOutcome> {
  const out: RevokeOutcome = { revoked: 0, manual: 0, closed: 0, skipped: 0, failed: 0 };
  const ids = [...new Set(issuanceIds.map(lower))];
  if (!ids.length) return out;
  const auditCtx = await audit.fromDbActor(actor, tenantId);
  const internal = await withTenantTransaction(tenantId, actor, async (trx) => {
    const rows = await trx('credential_issuances as i')
      .join('pki_connectors as c', function joinConnector() { this.on('c.id', '=', 'i.connector_id').andOn('c.tenant_id', '=', 'i.tenant_id'); })
      .where('i.tenant_id', tenantId).whereIn('i.id', ids).orderBy('i.id').forUpdate('i')
      .select('i.id', 'i.device_id', 'i.state', 'i.cert_sha256', 'i.revoke_reason', 'i.connector_id', 'c.kind') as RevokeRow[];
    const now = new Date();
    const touched: string[] = [];
    const devices: number[] = [];
    const manualConnectors = new Set<string>();
    const toRevoke: Array<{ id: string; deviceId: number; sha256: string; reason: CredentialRevokeReason }> = [];
    out.skipped += ids.length - rows.length;
    for (const r of rows) {
      const id = lower(r.id);
      const step = revocationStep(r.state, !!r.cert_sha256, r.kind);
      if (step === 'skip') { out.skipped++; continue; }
      touched.push(id);
      devices.push(Number(r.device_id));
      if (step === 'close') {
        await trx('credential_issuances').where({ tenant_id: tenantId, id })
          .update({ state: 'superseded', state_at: now, challenge_enc: null, challenge_expires_at: null });
        out.closed++;
        continue;
      }
      // A revocation already started keeps its reason (a retry, or a second request).
      const why = (r.state === 'revoking' && r.revoke_reason ? r.revoke_reason : reason) as CredentialRevokeReason;
      if (step === 'manual') {
        await trx('credential_issuances').where({ tenant_id: tenantId, id })
          .update({ state: 'revocation_manual', state_at: now, revoke_reason: why, challenge_enc: null, challenge_expires_at: null });
        await audit.appendInTx(trx, {
          tenantId, action: 'pki.revocation_manual_required', target: { type: 'credential_issuance', id, device: Number(r.device_id) },
          details: { reason: why, certSha256: r.cert_sha256, connectorId: lower(r.connector_id) },
        }, auditCtx);
        manualConnectors.add(lower(r.connector_id));
        out.manual++;
        continue;
      }
      if (r.state !== 'revoking') {
        await trx('credential_issuances').where({ tenant_id: tenantId, id })
          .update({ state: 'revoking', state_at: now, revoke_reason: why, challenge_enc: null, challenge_expires_at: null });
      }
      toRevoke.push({ id, deviceId: Number(r.device_id), sha256: lower(r.cert_sha256), reason: why });
    }
    for (const c of manualConnectors) await evaluateManualAlert(trx, tenantId, c);
    emitChanged(trx, tenantId, touched, devices);
    return toRevoke;
  });
  if (!internal.length) return out;
  const done: Array<{ id: string; deviceId: number; reason: CredentialRevokeReason; sha256: string; known: boolean }> = [];
  let retry: JobError | null = null;
  for (const x of internal) {
    try {
      await internalCaPort().revoke(tenantId, x.sha256, x.reason, actor);
      done.push({ ...x, known: true });
    } catch (err) {
      if (isPkiCaError(err) && err.status === 404) {
        // apple-edge never signed it: nothing to put in a CRL.
        logger.warn({ tenantId, issuanceId: x.id }, 'pki.revoke: the certificate is unknown to the internal CA');
        done.push({ ...x, known: false });
        continue;
      }
      out.failed++;
      if (isPkiCaError(err) && err.retryable) { retry ??= new JobError(err.code, 'the internal CA did not answer'); continue; }
      if (isPkiCaError(err)) {
        logger.warn({ tenantId, issuanceId: x.id, code: err.code }, 'pki.revoke: refused by the internal CA');
        continue;
      }
      throw err;
    }
  }
  if (done.length) {
    await withTenantTransaction(tenantId, actor, async (trx) => {
      const at = new Date();
      const ok: string[] = [];
      for (const x of done) {
        const n = await trx('credential_issuances').where({ tenant_id: tenantId, id: x.id, state: 'revoking' })
          .update({ state: 'revoked', state_at: at, revoked_at: at, failure_code: x.known ? null : 'unknown_to_ca' });
        if (!Number(n)) continue;
        ok.push(x.id);
        await audit.appendInTx(trx, {
          tenantId, action: 'pki.certificate_revoked', target: { type: 'credential_issuance', id: x.id, device: x.deviceId },
          details: { reason: x.reason, certSha256: x.sha256, ...(x.known ? {} : { unknownToCa: true }) },
        }, auditCtx);
      }
      out.revoked += ok.length;
      emitChanged(trx, tenantId, ok, done.map((x) => x.deviceId));
    });
  }
  if (retry && !o.lastAttempt) throw retry;
  return out;
}

async function runRevoke(ctx: JobContext<RevokePayloadT>): Promise<JobResult> {
  const p = ctx.payload;
  const out = await revokeIssuances(ctx.tenantId as number, p.issuanceIds, p.reason, ctx.dbActor, { lastAttempt: ctx.isLastAttempt });
  return { output: { ...out } };
}

// ── Hooks: departure of a device, a profile leaving it ───────────────────────────────────

/** The issuances a departure or a removal revokes or closes: everything not closed yet. */
const OPEN_FOR_REVOCATION = ['preparing', 'ready', 'delivering', 'issued', 'superseded', 'revoking'] as const;

async function revokeWhere(trx: Knex.Transaction, tenantId: number, where: Record<string, unknown>): Promise<number> {
  const rows = await trx('credential_issuances').where({ tenant_id: tenantId, ...where }).whereIn('state', [...OPEN_FOR_REVOCATION])
    .where((q) => q.whereNot('state', 'superseded').orWhereNotNull('cert_sha256')).select('id') as Array<{ id: string }>;
  if (!rows.length) return 0;
  await scheduleRevocation(trx, tenantId, rows.map((r) => lower(r.id)), 'cessationOfOperation');
  return rows.length;
}

/** onUnenrollCleanup: every certificate of the device revoked (apple-edge's release revokes by enrollment too). */
export async function revokeDeviceCredentials(trx: Knex.Transaction, tenantId: number, deviceId: number): Promise<number> {
  return revokeWhere(trx, tenantId, { device_id: deviceId });
}

/** registerProfileRemovedHook: the certificates of the profile that left the device. */
export async function revokeProfileCredentials(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string): Promise<number> {
  return revokeWhere(trx, tenantId, { device_id: deviceId, artifact_key: artifactKey });
}

// ── Renewal (pki.renewals-scan, pki.renewals-tenant) ────────────────────────────────────

export interface RenewOutcome { renewed: number; expired: number; resent: number; more: boolean }

interface DueRow {
  id: string;
  device_id: number;
  template_id: string;
  artifact_key: string;
  not_before: Date | null;
  not_after: Date;
  renew_before_days: number;
  desired_hash: string;
}

/** A renewal of one issued certificate: the next generation 'preparing' for the profile version the device holds.
 *  null: nothing to renew (the template retired, the profile no longer desired or no longer citing it). */
async function renewOne(trx: Knex.Transaction, tenantId: number, r: Pick<DueRow, 'device_id' | 'template_id' | 'artifact_key' | 'desired_hash'>):
  Promise<string | null> {
  return createPreparing(trx, tenantId, Number(r.device_id), lower(r.template_id), r.artifact_key, String(r.desired_hash).trim());
}

/** The issued certificates of a tenant due for renewal at `now` whose profile is still desired and still cites the
 *  template, without a newer generation on its way. */
async function dueRows(trx: Knex.Transaction, tenantId: number, now: Date, issuanceId: string | null): Promise<DueRow[]> {
  const res = await trx.raw(`
    SELECT i.id, i.device_id, i.template_id, i.artifact_key, i.not_before, i.not_after, t.renew_before_days, btrim(da.desired_hash) AS desired_hash
      FROM obligarth.credential_issuances i
      JOIN obligarth.credential_templates t ON t.tenant_id = i.tenant_id AND t.id = i.template_id AND t.state = 'active'
      JOIN obligarth.device_artifacts da ON da.tenant_id = i.tenant_id AND da.device_id = i.device_id AND da.artifact_key = i.artifact_key
      JOIN obligarth.mdm_artifacts ma ON ma.tenant_id = da.tenant_id AND ma.hash = da.desired_hash
     WHERE i.tenant_id = ? AND i.state = 'issued' AND i.not_after > ?
       AND (?::uuid IS NULL OR i.id = ?::uuid)
       AND (?::boolean OR i.not_after - make_interval(days => t.renew_before_days) <= ?
            OR (i.not_before IS NOT NULL AND i.not_before + (i.not_after - i.not_before) * 0.8 <= ?))
       AND da.desired_hash IS NOT NULL AND i.template_id = ANY (ma.credential_refs)
       AND NOT EXISTS (SELECT 1 FROM obligarth.credential_issuances n
                        WHERE n.tenant_id = i.tenant_id AND n.device_id = i.device_id AND n.template_id = i.template_id
                          AND n.artifact_key = i.artifact_key AND n.generation > i.generation
                          AND n.state IN ('preparing', 'ready', 'delivering', 'issued'))
     ORDER BY i.not_after, i.id
     LIMIT ?`, [tenantId, now, issuanceId, issuanceId, issuanceId !== null, now, now, RENEWAL_BATCH + 1]) as { rows: DueRow[] };
  return res.rows;
}

/** The renewals, the expiries and the stale revocations of a tenant (the body of pki.renewals-tenant). */
export async function renewTenant(tenantId: number, actor: DbActor, now = new Date()): Promise<RenewOutcome> {
  return withTenantTransaction(tenantId, actor, async (trx) => {
    const out: RenewOutcome = { renewed: 0, expired: 0, resent: 0, more: false };
    // Expired: never revoked (a CRL lists what is still valid).
    const expired = await trx('credential_issuances').where({ tenant_id: tenantId }).whereIn('state', ['issued', 'superseded'])
      .where('not_after', '<=', now).update({ state: 'expired', state_at: now }).returning(['id', 'device_id']) as Array<{ id: string; device_id: number }>;
    out.expired = expired.length;
    emitChanged(trx, tenantId, expired.map((r) => lower(r.id)), expired.map((r) => Number(r.device_id)));
    const rows = (await dueRows(trx, tenantId, now, null))
      .filter((r) => renewalIsDue(r.not_before ? new Date(r.not_before) : null, new Date(r.not_after), Number(r.renew_before_days), now));
    out.more = rows.length > RENEWAL_BATCH;
    for (const r of rows.slice(0, RENEWAL_BATCH)) if (await renewOne(trx, tenantId, r)) out.renewed++;
    // Revocations left 'revoking' (the CA did not answer at the last attempt): sent again with their reason.
    const stale = await trx('credential_issuances').where({ tenant_id: tenantId, state: 'revoking' })
      .where('state_at', '<', new Date(now.getTime() - STALE_REVOKING_MS)).select('id', 'revoke_reason') as Array<{ id: string; revoke_reason: string | null }>;
    for (const reason of ['superseded', 'cessationOfOperation', 'keyCompromise'] as const) {
      const ids = stale.filter((s) => (s.revoke_reason ?? 'cessationOfOperation') === reason).map((s) => lower(s.id));
      if (ids.length) { await scheduleRevocation(trx, tenantId, ids, reason); out.resent += ids.length; }
    }
    return out;
  });
}

const TenantPayload = z.object({ tenantId: z.number().int().positive() }).strict();
let tenantJob: JobHandle<z.infer<typeof TenantPayload>> | null = null;

async function runRenewalsTenant(ctx: JobContext<z.infer<typeof TenantPayload>>): Promise<JobResult> {
  const tenantId = ctx.tenantId as number;
  const out = await renewTenant(tenantId, ctx.dbActor);
  // A large tenant: the next batch at once.
  if (out.more && tenantJob) await tenantJob.send({ tenantId }, { tenantId, startAfter: 60 });
  return { output: { ...out } };
}

async function runRenewalsAll(ctx: JobContext<Record<string, never>>): Promise<JobResult> {
  let tenants = 0;
  const { failed } = await forEachTenant(ctx.dbActor, async (tenantId) => {
    ctx.throwIfAborted();
    const any = await db('credential_issuances').where({ tenant_id: tenantId }).whereIn('state', ['issued', 'superseded', 'revoking']).first('id');
    if (!any) return;
    await (tenantJob as JobHandle<z.infer<typeof TenantPayload>>).send({ tenantId }, { singletonKey: `t:${tenantId}`, tenantId });
    tenants++;
  });
  if (failed > 0) throw new JobError('partial_failure', `${failed} tenant(s) failed`);
  return { output: { tenants } };
}

// ── Console: renewal now, list, manual revocations ───────────────────────────────────────

/** A renewal asked from the console (POST /issuances/:id/renew): the issuance must be issued and its profile still
 *  desired and citing the template; 409 otherwise. */
export async function renewNow(tenantId: number, issuanceId: string, actor: DbActor): Promise<{ issuanceId: string; deviceId: number }> {
  return withTenantTransaction(tenantId, actor, async (trx) => {
    const cur = await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId }).forUpdate().first('state', 'device_id') as
      { state: string; device_id: number } | undefined;
    if (!cur) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
    if (cur.state !== 'issued') throw new AppError(409, 'Only an issued certificate can be renewed', 'issuanceNotIssued');
    const [row] = await dueRows(trx, tenantId, new Date(), issuanceId);
    if (!row) throw new AppError(409, 'This certificate cannot be renewed now (its profile is no longer delivered, or a renewal is on its way)', 'issuanceNotRenewable');
    const id = await renewOne(trx, tenantId, row);
    if (!id) throw new AppError(409, 'The credential template is not active', 'issuanceNotRenewable');
    return { issuanceId: id, deviceId: Number(cur.device_id) };
  });
}

/** The operator revoked a certificate by hand at the outside CA (revocation_manual → revoked). */
export async function confirmManualRevocation(trx: Knex.Transaction, tenantId: number, issuanceId: string): Promise<{ deviceId: number; connectorId: string }> {
  const cur = await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId }).forUpdate()
    .first('state', 'device_id', 'connector_id') as { state: string; device_id: number; connector_id: string } | undefined;
  if (!cur) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
  if (cur.state !== 'revocation_manual') throw new AppError(409, 'This certificate does not wait for a revocation by hand', 'issuanceNotManual');
  const at = new Date();
  await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId }).update({ state: 'revoked', state_at: at, revoked_at: at });
  await evaluateManualAlert(trx, tenantId, lower(cur.connector_id));
  emitChanged(trx, tenantId, [issuanceId], [Number(cur.device_id)]);
  return { deviceId: Number(cur.device_id), connectorId: lower(cur.connector_id) };
}

export interface IssuanceFilter { templateId?: string; state?: string; deviceId?: number; cursor?: string; limit?: number }

const iso = (d: unknown): string | null => (d ? new Date(d as string).toISOString() : null);

function view(r: Record<string, any>): CredentialIssuanceView {
  return {
    id: lower(r.id), deviceId: Number(r.device_id), deviceName: r.device_name ?? null, templateId: lower(r.template_id),
    templateLabel: r.template_label ?? undefined, connectorId: lower(r.connector_id), artifactKey: r.artifact_key,
    generation: Number(r.generation), state: r.state, stateAt: iso(r.state_at) as string, deliveredVia: r.delivered_via ?? null,
    certSha256: r.cert_sha256 ?? null, serialHex: r.serial_hex ?? null, issuer: r.issuer ?? null, subject: r.subject ?? null,
    notBefore: iso(r.not_before), notAfter: iso(r.not_after), supersededBy: r.superseded_by ? lower(r.superseded_by) : null,
    revokeReason: r.revoke_reason ?? null, revokedAt: iso(r.revoked_at), failureCode: r.failure_code ?? null,
    attempts: Number(r.attempts ?? 0), createdAt: iso(r.created_at) as string,
  };
}

function issuanceQuery(q: Knex | Knex.Transaction, tenantId: number, f: IssuanceFilter) {
  const query = q('credential_issuances as i')
    .join('credential_templates as t', function joinTemplate() { this.on('t.id', '=', 'i.template_id').andOn('t.tenant_id', '=', 'i.tenant_id'); })
    .join('devices as d', function joinDevice() { this.on('d.id', '=', 'i.device_id').andOn('d.tenant_id', '=', 'i.tenant_id'); })
    .where('i.tenant_id', tenantId);
  if (f.templateId) query.where('i.template_id', f.templateId);
  if (f.state) query.where('i.state', f.state);
  if (f.deviceId) query.where('i.device_id', f.deviceId);
  return query;
}

/** A page of the issuances of a tenant, newest first (no secret: challenge_enc is never read). */
export async function listIssuances(tenantId: number, f: IssuanceFilter): Promise<{ items: CredentialIssuanceView[]; nextCursor: string | null }> {
  const limit = Math.min(Math.max(f.limit ?? 100, 1), 500);
  const query = issuanceQuery(db, tenantId, f);
  const c = decodeCursor(f.cursor);
  if (f.cursor && !c) throw new AppError(400, 'Invalid cursor', 'pkiInvalidRequest');
  if (c) query.whereRaw('(i.created_at, i.id) < (?::timestamptz, ?::uuid)', [c.createdAt, c.id]);
  const rows = await query.orderBy([{ column: 'i.created_at', order: 'desc' }, { column: 'i.id', order: 'desc' }]).limit(limit + 1)
    .select('i.id', 'i.device_id', 'i.template_id', 'i.connector_id', 'i.artifact_key', 'i.generation', 'i.state', 'i.state_at',
      'i.delivered_via', 'i.cert_sha256', 'i.serial_hex', 'i.issuer', 'i.subject', 'i.not_before', 'i.not_after', 'i.superseded_by',
      'i.revoke_reason', 'i.revoked_at', 'i.failure_code', 'i.attempts', 'i.created_at', 't.label as template_label',
      db.raw('COALESCE(d.display_name, d.device_name) AS device_name')) as Array<Record<string, any>>;
  const page = rows.slice(0, limit);
  const last = page[page.length - 1];
  return { items: page.map(view), nextCursor: rows.length > limit && last ? encodeCursor(new Date(last.created_at), lower(last.id)) : null };
}

/** The CSV of the certificates waiting to be revoked by hand at an outside CA (P03-D7). */
export async function manualRevocationsCsv(tenantId: number, f: IssuanceFilter): Promise<string> {
  const rows = await issuanceQuery(db, tenantId, { ...f, state: 'revocation_manual' })
    .orderBy([{ column: 'i.state_at', order: 'asc' }, { column: 'i.id', order: 'asc' }]).limit(CSV_MAX_ROWS)
    .select('i.issuer', 'i.subject', 'i.serial_hex', 'i.cert_sha256', 'i.not_after', 'i.revoke_reason', 'd.serial_number',
      db.raw('COALESCE(d.display_name, d.device_name) AS device_name')) as Array<Record<string, any>>;
  return manualRevocationCsv(rows.map((r) => ({
    deviceName: r.device_name ?? null, serialNumber: r.serial_number ?? null, issuer: r.issuer ?? null, subject: r.subject ?? null,
    serialHex: r.serial_hex ?? null, certSha256: r.cert_sha256 ?? null, notAfter: r.not_after ? new Date(r.not_after) : null, revokeReason: r.revoke_reason ?? null,
  })));
}

/** The devices of issuances of a tenant (the guarded revocation's targets); throws 404 when one is unknown. */
export async function devicesOfIssuances(tenantId: number, issuanceIds: readonly string[]): Promise<number[]> {
  const ids = [...new Set(issuanceIds.map(lower))];
  const rows = await db('credential_issuances').where({ tenant_id: tenantId }).whereIn('id', ids).select('id', 'device_id') as Array<{ id: string; device_id: number }>;
  if (rows.length !== ids.length) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
  return [...new Set(rows.map((r) => Number(r.device_id)))].sort((a, b) => a - b);
}

// ── Registration ─────────────────────────────────────────────────────────────────────────

let registered = false;

/** The jobs and the hook of the renewal and the revocation (registerPkiModule). No I/O. */
export function registerPkiRevocation(): void {
  if (registered) return;
  registered = true;
  setRevokeJob(registerJob({
    name: REVOKE_QUEUE,
    scope: 'tenant',
    description: 'Revoke device certificates: at the internal CA (its CRL regenerated), or marked to revoke by hand at an outside CA',
    payload: RevokePayload,
    policy: 'standard',
    retry: { limit: 5, delaySeconds: 60, backoff: true, maxDelaySeconds: 1800 },
    timeoutSeconds: 300,
    notify: true,
    handler: runRevoke,
  }));
  tenantJob = registerJob({
    name: RENEWALS_TENANT_QUEUE,
    scope: 'tenant',
    description: 'The device certificates of a tenant: renewals due, expiries, revocations to send again',
    payload: TenantPayload,
    policy: 'exclusive',
    retry: { limit: 2, delaySeconds: 300, backoff: true },
    timeoutSeconds: 600,
    handler: runRenewalsTenant,
  });
  registerJob({
    name: RENEWALS_ALL_QUEUE,
    scope: 'platform',
    description: 'Every day at 04:30 UTC: the renewals and the expiries of the device certificates of every tenant',
    payload: z.object({}).strict(),
    policy: 'exclusive',
    schedule: { cron: '30 4 * * *' },
    retry: { limit: 2, delaySeconds: 600, backoff: true },
    timeoutSeconds: 900,
    deadLetter: false, trackStatus: 'queue', manualRun: true, keepFinishedSeconds: 172_800, keepPendingSeconds: 86_400,
    handler: runRenewalsAll,
  });
  registerProfileRemovedHook(async (trx, tenantId, deviceId, artifactKey) => { await revokeProfileCredentials(trx, tenantId, deviceId, artifactKey); });
}
