import { z } from 'zod';
import { guardReviewerPolicy } from '../../guard/approvals';
import { userActor } from '../../db/context';
import { AppError } from '../../middleware/errorHandler';
import { refuse, registerApprovalRequestType, requireTenantCapability, withAuditAs, type ApprovalExecution } from '../../services/approval.service';
import { registerRestrictableActions } from '../../services/restriction.service';
import { retireConnector, rotateInternalCa } from './connectors';

// =============================================================================
// Guards of the certificate authorities (P0-3 §4.6): the rotation of an internal CA (every RADIUS server must trust the
// new CA) and the retirement of an active internal connector (every certificate of the CA revoked) go through the
// restrictable action PKI_CA_ACTION, recommended level 'sensitive' for the new tenants (a second factor), and become an
// approval request of the type 'pki' when the tenant's matrix holds it at 'restricted' (a second approver, reviewed
// like the guarded actions: client approver, strict step-up), executed as the requester, whose capability
// mdm.certificates.manage is read again. The executor calls apple-edge and writes the critical entry.
// =============================================================================

export const PKI_CA_ACTION = 'mdm.pki_ca';
export const PKI_APPROVAL_TYPE = 'pki';

const Payload = z.discriminatedUnion('op', [
  z.object({ action: z.literal(PKI_APPROVAL_TYPE), op: z.literal('ca_rotate'), connectorId: z.string().uuid() }).passthrough(),
  z.object({ action: z.literal(PKI_APPROVAL_TYPE), op: z.literal('connector_retire'), connectorId: z.string().uuid() }).passthrough(),
]);

/** The rotation of an internal CA, audited (critical pki.ca_rotated): the route after its guard, or the executor. */
export async function auditedRotation(tenantId: number, userId: number, connectorId: string, approvalId: number | null): Promise<unknown> {
  const out = await withAuditAs(tenantId, userId, 'pki.ca_rotated',
    { resourceType: 'pki_connector', resourcePath: connectorId, details: { approvalId } },
    () => rotateInternalCa(tenantId, connectorId, userActor(userId)),
    (o) => ({ caSha256: o.view.caSha256, previousCaSha256: o.previousSha256, caNotAfter: o.view.caNotAfter }));
  return out.view;
}

/** The retirement of a connector, audited (critical pki.connector_retired). */
export async function auditedRetirement(tenantId: number, userId: number, connectorId: string, approvalId: number | null): Promise<{ revokedCertificates: number }> {
  return withAuditAs(tenantId, userId, 'pki.connector_retired',
    { resourceType: 'pki_connector', resourcePath: connectorId, details: { approvalId } },
    () => retireConnector(tenantId, connectorId, userActor(userId)), (o) => ({ revokedCertificates: o.revokedCertificates }));
}

/** A returned string is a partial outcome (execution_error): a success returns nothing. */
async function executePki(x: ApprovalExecution): Promise<string | void> {
  const parsed = Payload.safeParse(x.payload ?? {});
  if (!parsed.success) refuse('Malformed certificate authority request');
  const p = parsed.data;
  await requireTenantCapability(x.requesterId, x.tenantId, 'mdm.certificates.manage');
  const id = p.connectorId.toLowerCase();
  try {
    if (p.op === 'ca_rotate') await auditedRotation(x.tenantId, x.requesterId, id, x.approvalId ?? null);
    else await auditedRetirement(x.tenantId, x.requesterId, id, x.approvalId ?? null);
    return undefined;
  } catch (err) {
    if (err instanceof AppError && err.statusCode < 500) refuse(`${err.code ?? 'refused'}: ${err.message}`);
    throw err;
  }
}

let registered = false;

export function registerPkiGuards(): void {
  if (registered) return;
  registered = true;
  registerApprovalRequestType(PKI_APPROVAL_TYPE, executePki, { expiryMinutes: 240, reviewerPolicy: guardReviewerPolicy, reviewerStepUp: 'strict' });
  registerRestrictableActions([{ key: PKI_CA_ACTION, label: 'Rotate an internal certificate authority or retire an active one', category: 'MDM' }],
    { [PKI_CA_ACTION]: 'sensitive' });
}
