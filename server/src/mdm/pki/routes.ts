import { Router, type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { audit } from '../../audit';
import { db } from '../../db';
import { userActor } from '../../db/context';
import { AppError } from '../../middleware/errorHandler';
import { requireAnyTenantCapability, requireTenantCapability } from '../../middleware/rbac';
import { applyRestriction } from '../../services/restriction.service';
import {
  checkConnectorRetirable, checkRotatable, connectorCaPem, connectorCrl, connectorId, createConnector, getConnector, listConnectors,
  retirementNeedsApproval, testConnector, updateConnector,
} from './connectors';
import { auditedRetirement, auditedRotation, PKI_APPROVAL_TYPE, PKI_CA_ACTION } from './guards';
import { connectorCreateSchema, connectorUpdateSchema, templateCreateSchema, templateUpdateSchema } from './schemas';
import { createTemplate, getTemplate, listTemplates, retireTemplate, templateId, updateTemplate } from './templates';
import { CREDENTIAL_ISSUANCE_STATES } from '@obligarth/shared';
import { withTenantTransaction } from '../../db/tenantContext';
import { guard, GuardStepUpError } from '../../guard';
import { asAppError } from '../../guard/approvals';
import { resolveRequestDevice } from '../../services/deviceScope.service';
import { sendStepUpFailure } from '../../services/deviceKey/stepUpProof';
import { permissionService } from '../../services/permission.service';
import { confirmManualRevocation, devicesOfIssuances, listIssuances, manualRevocationsCsv, renewNow } from './revocation';
import { REVOKE_CREDENTIALS_ACTION, RevokeCredentialsParams } from './revokeAction';

// =============================================================================
// Console API of the certificate authorities and the certificate templates (P0-3 §4.3), mounted at /api/mdm/pki behind
// the session and the tenant (routes/index.ts).
//   GET    /connectors, /connectors/:id, /templates, /templates/:id      settings or mdm.certificates.manage
//   POST   /connectors; PATCH, DELETE /connectors/:id; POST /connectors/:id/test         mdm.certificates.manage
//   POST   /connectors/:id/rotate; DELETE of an active internal connector: restrictable action mdm.pki_ca (recommended
//          'sensitive'), an approval request of type 'pki' at 'restricted' (202 pending_approval)
//   GET    /connectors/:id/ca.pem, /connectors/:id/crl                   the downloads (read access)
//   POST   /templates; PATCH, DELETE /templates/:id                      mdm.certificates.manage
//   GET    /issuances?templateId&state&deviceId&cursor[&format=csv]     read access; the CSV lists the certificates to
//          revoke by hand (state=revocation_manual): device, serial number, issuer, subject, not_after, no secret (T6)
//   POST   /issuances/revoke {issuanceIds, reason, justification, confirm}  the guarded action mdm.revoke_credentials
//   POST   /issuances/:id/renew                                           mdm.certificates.manage + mdm:profiles written
//   POST   /issuances/:id/confirm-revoked                                 revoked by hand at the outside CA
// Audit: pki.connector_* and pki.ca_rotated critical, pki.template_* standard; the details hold identifiers, kinds,
// states, field names and fingerprints, never a secret, a challenge nor a PEM of key. The secret of a connector is
// written once and never returned (hasSecret).
// =============================================================================

const read = requireAnyTenantCapability('settings', 'mdm.certificates.manage');
const manage = requireTenantCapability('mdm.certificates.manage');

type Handler = (req: Request, res: Response) => Promise<void>;
function h(fn: Handler) {
  return (req: Request, res: Response, next: NextFunction): void => { fn(req, res).catch(next); };
}

function parse<S extends z.ZodTypeAny>(schema: S, body: unknown): z.infer<S> {
  const r = schema.safeParse(body ?? {});
  if (!r.success) {
    throw new AppError(400, 'Invalid request', 'pkiInvalidRequest', {
      issues: r.error.issues.slice(0, 20).map((i) => ({ path: i.path.join('.'), code: i.code })),
    });
  }
  return r.data;
}

const actorOf = (req: Request) => userActor(req.session.userId!);

function attachment(res: Response, filename: string, type: string): void {
  res.setHeader('Content-Type', type);
  res.setHeader('Content-Disposition', `attachment; filename="${filename.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80)}"`);
  res.setHeader('Cache-Control', 'no-store');
}

export function createPkiRouter(): Router {
  const router = Router();

  // ── Connectors ──────────────────────────────────────────────────────────────
  router.get('/connectors', read, h(async (req, res) => {
    res.json({ data: await listConnectors(req.tenantId!) });
  }));

  router.get('/connectors/:id', read, h(async (req, res) => {
    res.json({ data: await getConnector(req.tenantId!, connectorId(req.params.id)) });
  }));

  router.post('/connectors', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const body = parse(connectorCreateSchema, req.body);
    const view = await audit.withIntent({
      tenantId, action: 'pki.connector_created', target: { type: 'pki_connector', id: 'new' },
      details: { kind: body.kind, label: body.label, challengeMode: body.challengeMode ?? 'none', hasSecret: !!body.secret,
        ...(body.kind === 'est' ? { estUrl: body.estUrl ?? null, hasRaIdentity: !!body.raPkcs12 } : {}) },
    }, await audit.fromRequest(req, tenantId), () => createConnector(tenantId, body, actorOf(req)),
    { resultDetails: (v) => ({ connectorId: v.id, state: v.state, lastErrorCode: v.lastErrorCode, caSha256: v.caSha256 }) });
    res.status(201).json({ data: view });
  }));

  router.patch('/connectors/:id', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = connectorId(req.params.id);
    const body = parse(connectorUpdateSchema, req.body);
    await getConnector(tenantId, id);                                  // another tenant's: 404 first
    const out = await audit.withIntent({
      tenantId, action: 'pki.connector_updated', target: { type: 'pki_connector', id },
      details: { fields: Object.keys(body).filter((k) => (body as Record<string, unknown>)[k] !== undefined) },
    }, await audit.fromRequest(req, tenantId), () => updateConnector(tenantId, id, body, actorOf(req)),
    { resultDetails: (o) => ({ changed: o.changed, state: o.view.state }) });
    res.json({ data: out.view });
  }));

  router.post('/connectors/:id/test', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = connectorId(req.params.id);
    const out = await testConnector(tenantId, id, actorOf(req));
    res.json({ data: { ok: out.ok, code: out.code, connector: out.view } });
  }));

  router.post('/connectors/:id/rotate', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = connectorId(req.params.id);
    const r = await checkRotatable(db, tenantId, id);
    const ok = await applyRestriction(res, {
      req, actionKey: PKI_CA_ACTION, approvalRequestType: PKI_APPROVAL_TYPE,
      approvalDescription: `Rotate the internal certificate authority ${r.label}: the RADIUS servers and the other relying parties must trust the new CA`,
      approvalPayload: { action: PKI_APPROVAL_TYPE, op: 'ca_rotate', connectorId: id, label: r.label },
    });
    if (!ok) return;
    res.json({ data: await auditedRotation(tenantId, req.session.userId!, id, null) });
  }));

  router.delete('/connectors/:id', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = connectorId(req.params.id);
    const r = await checkConnectorRetirable(db, tenantId, id);
    if (retirementNeedsApproval(r)) {
      const ok = await applyRestriction(res, {
        req, actionKey: PKI_CA_ACTION, approvalRequestType: PKI_APPROVAL_TYPE,
        approvalDescription: `Retire the internal certificate authority ${r.label}: every certificate it issued is revoked`,
        approvalPayload: { action: PKI_APPROVAL_TYPE, op: 'connector_retire', connectorId: id, label: r.label },
      });
      if (!ok) return;
    }
    const out = await auditedRetirement(tenantId, req.session.userId!, id, null);
    res.json({ data: { id, state: 'retired', revokedCertificates: out.revokedCertificates } });
  }));

  router.get('/connectors/:id/ca.pem', read, h(async (req, res) => {
    const out = await connectorCaPem(req.tenantId!, connectorId(req.params.id));
    attachment(res, `${out.label}-ca.pem`, 'application/x-pem-file');
    res.send(out.pem);
  }));

  router.get('/connectors/:id/crl', read, h(async (req, res) => {
    const out = await connectorCrl(req.tenantId!, connectorId(req.params.id), actorOf(req));
    attachment(res, `${out.label}.crl`, 'application/pkix-crl');
    res.send(out.der);
  }));

  // ── Templates ───────────────────────────────────────────────────────────────
  router.get('/templates', read, h(async (req, res) => {
    res.json({ data: await listTemplates(req.tenantId!) });
  }));

  router.get('/templates/:id', read, h(async (req, res) => {
    res.json({ data: await getTemplate(req.tenantId!, templateId(req.params.id)) });
  }));

  router.post('/templates', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const body = parse(templateCreateSchema, req.body);
    const view = await audit.withIntent({
      tenantId, action: 'pki.template_created', target: { type: 'credential_template', id: 'new' },
      details: { connectorId: body.connectorId.toLowerCase(), label: body.label, protocol: body.protocol, platforms: body.platforms ?? ['apple'] },
    }, await audit.fromRequest(req, tenantId), () => createTemplate(tenantId, body, actorOf(req)),
    { resultDetails: (v) => ({ templateId: v.id }) });
    res.status(201).json({ data: view });
  }));

  router.patch('/templates/:id', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = templateId(req.params.id);
    const body = parse(templateUpdateSchema, req.body);
    await getTemplate(tenantId, id);
    const out = await audit.withIntent({
      tenantId, action: 'pki.template_updated', target: { type: 'credential_template', id },
      details: { fields: Object.keys(body).filter((k) => (body as Record<string, unknown>)[k] !== undefined) },
    }, await audit.fromRequest(req, tenantId), () => updateTemplate(tenantId, id, body, actorOf(req)),
    { resultDetails: (o) => ({ changed: o.changed }) });
    res.json({ data: out.view });
  }));

  router.delete('/templates/:id', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = templateId(req.params.id);
    await getTemplate(tenantId, id);
    await audit.withIntent({
      tenantId, action: 'pki.template_retired', target: { type: 'credential_template', id }, details: {},
    }, await audit.fromRequest(req, tenantId), () => retireTemplate(tenantId, id, actorOf(req)), { resultDetails: (o) => ({ label: o.label }) });
    res.json({ data: { id, state: 'retired' } });
  }));

  // ── Issuances (T6) ──────────────────────────────────────────────────────────
  router.get('/issuances', read, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const f = parse(issuanceListSchema, req.query);
    if (f.format === 'csv') {
      if (f.state !== 'revocation_manual') throw new AppError(400, 'The export lists the certificates to revoke by hand only', 'pkiInvalidRequest');
      const csv = await manualRevocationsCsv(tenantId, f);
      attachment(res, `manual-revocations-${new Date().toISOString().slice(0, 10)}.csv`, 'text/csv; charset=utf-8');
      res.send(`﻿${csv}`);
      return;
    }
    res.json({ data: await listIssuances(tenantId, f) });
  }));

  router.post('/issuances/revoke', manage, async (req, res, next) => {
    try {
      const tenantId = req.tenantId!;
      const b = (req.body ?? {}) as { issuanceIds?: unknown; reason?: unknown; justification?: unknown; ticket?: unknown; confirm?: unknown; preview?: unknown };
      const params = parse(RevokeCredentialsParams, { issuanceIds: b.issuanceIds, reason: b.reason });
      const deviceIds = await devicesOfIssuances(tenantId, params.issuanceIds);
      const input = {
        actionKey: REVOKE_CREDENTIALS_ACTION, selection: { deviceIds }, params,
        reason: typeof b.justification === 'string' ? b.justification : '', ticket: typeof b.ticket === 'string' ? b.ticket : undefined, confirm: b.confirm,
      } as Parameters<typeof guard.request>[1];
      if (b.preview === true) { res.json({ data: await guard.preview(req, input) }); return; }
      res.status(202).json({ data: await guard.request(req, input) });
    } catch (err) {
      if (err instanceof GuardStepUpError) { sendStepUpFailure(res, err.outcome); return; }
      next(asAppError(err) ?? err);
    }
  });

  router.post('/issuances/:id/renew', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = issuanceId(req.params.id);
    const row = await db('credential_issuances').where({ tenant_id: tenantId, id }).first('device_id') as { device_id: number } | undefined;
    if (!row) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
    await requireDeviceWrite(req, Number(row.device_id));
    res.status(202).json({ data: await renewNow(tenantId, id, actorOf(req)) });
  }));

  // The operator revoked a certificate by hand at the outside CA (P03-D7).
  router.post('/issuances/:id/confirm-revoked', manage, h(async (req, res) => {
    const tenantId = req.tenantId!;
    const id = issuanceId(req.params.id);
    // Another tenant's or an unknown certificate: 404 first, before any audit intent is opened.
    const known = await db('credential_issuances').where({ tenant_id: tenantId, id }).first('id') as { id: string } | undefined;
    if (!known) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
    const out = await audit.withIntent({
      tenantId, action: 'pki.certificate_revoked', target: { type: 'credential_issuance', id }, details: { manual: true },
    }, await audit.fromRequest(req, tenantId),
    () => withTenantTransaction(tenantId, actorOf(req), (trx) => confirmManualRevocation(trx, tenantId, id)),
    { resultDetails: (o) => ({ deviceId: o.deviceId, connectorId: o.connectorId }) });
    res.json({ data: { id, state: 'revoked', deviceId: out.deviceId } });
  }));

  return router;
}

const issuanceListSchema = z.object({
  templateId: z.string().uuid().transform((s) => s.toLowerCase()).optional(),
  state: z.enum(CREDENTIAL_ISSUANCE_STATES).optional(),
  deviceId: z.coerce.number().int().positive().optional(),
  cursor: z.string().max(200).optional(),
  limit: z.coerce.number().int().min(1).max(500).optional(),
  format: z.enum(['json', 'csv']).optional(),
}).strict();

function issuanceId(raw: unknown): string {
  const s = String(raw ?? '').toLowerCase();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s)) throw new AppError(404, 'Certificate not found', 'issuanceNotFound');
  return s;
}

/** The capability mdm:profiles on the device, with write access to it (a platform administrator passes). */
async function requireDeviceWrite(req: Request, deviceId: number): Promise<void> {
  const outcome = await resolveRequestDevice(req, deviceId, { capability: 'mdm:profiles' });
  if (!outcome.ok) throw new AppError(outcome.status, outcome.error, outcome.status === 403 ? 'capabilityMissing' : undefined);
  if (Number(outcome.device.tenant_id) !== Number(req.tenantId)) throw new AppError(404, 'Device not found');
  if (!outcome.isAdmin && !(await permissionService.canWriteDevice(req.session.userId!, deviceId, false))) {
    throw new AppError(403, 'Insufficient permissions', 'capabilityMissing');
  }
}
