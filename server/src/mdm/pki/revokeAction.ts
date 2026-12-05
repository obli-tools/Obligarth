import { z } from 'zod';
import { db } from '../../db';
import { registerGuardedAction } from '../../guard/catalog';
import type { GuardExecutionContext, GuardTargetRefusal, GuardTargetResult } from '../../guard/types';
import { PKI_LIMITS } from '@obligarth/shared';
import { revocationStep } from './revocationRules';
import { scheduleRevocation } from './revokeQueue';

// =============================================================================
// The guarded action mdm.revoke_credentials (lot P0-3, T6, §4.6): the revocation of device certificates asked from
// the console. Family device_control, Apple MDM channel, capability mdm:profiles on each device; one device:
// 'sensitive' (a second factor) with the typed confirmation; from three certificates or three devices: 'restricted'
// (a second approver) with the count typed; never the whole fleet; no destructive cap. The targets are the devices of
// the issuances; the batch counts the larger of the devices and the certificates (bulkUnits). The execution sends
// pki.revoke (mdm/pki/revocation.ts) for the issuances of the devices still valid: the internal CA revokes them, an
// outside CA's wait in « revocation by hand ».
// =============================================================================

export const REVOKE_CREDENTIALS_ACTION = 'mdm.revoke_credentials';

const MAX_ISSUANCES = PKI_LIMITS.revokeBatchMax;

export const RevokeCredentialsParams = z.object({
  issuanceIds: z.array(z.string().uuid().transform((s) => s.toLowerCase())).min(1).max(MAX_ISSUANCES)
    .refine((a) => new Set(a).size === a.length, { message: 'duplicate issuance' }),
  reason: z.enum(['keyCompromise', 'cessationOfOperation', 'superseded']),
}).strict();
export type RevokeCredentialsParamsT = z.infer<typeof RevokeCredentialsParams>;

/** The issuances of the parameters that belong to the targets, by device. */
async function issuancesByDevice(ctx: GuardExecutionContext<RevokeCredentialsParamsT>, deviceIds: number[]):
  Promise<Map<number, Array<{ id: string; state: string; cert: boolean; kind: string }>>> {
  const out = new Map<number, Array<{ id: string; state: string; cert: boolean; kind: string }>>();
  if (!deviceIds.length) return out;
  const rows = await db('credential_issuances as i')
    .join('pki_connectors as c', function joinConnector() { this.on('c.id', '=', 'i.connector_id').andOn('c.tenant_id', '=', 'i.tenant_id'); })
    .where('i.tenant_id', ctx.tenantId).whereIn('i.id', ctx.params.issuanceIds).whereIn('i.device_id', deviceIds)
    .select('i.id', 'i.device_id', 'i.state', 'i.cert_sha256', 'c.kind') as
    Array<{ id: string; device_id: number; state: string; cert_sha256: string | null; kind: string }>;
  for (const r of rows) {
    const list = out.get(Number(r.device_id)) ?? [];
    list.push({ id: String(r.id).toLowerCase(), state: r.state, cert: !!r.cert_sha256, kind: r.kind });
    out.set(Number(r.device_id), list);
  }
  return out;
}

async function serialsOf(tenantId: number, deviceIds: number[]): Promise<Map<number, string>> {
  if (!deviceIds.length) return new Map();
  const rows = await db('devices').where({ tenant_id: tenantId }).whereIn('id', deviceIds).select('id', 'serial_number') as
    Array<{ id: number; serial_number: string | null }>;
  return new Map(rows.map((r) => [Number(r.id), r.serial_number ?? '']));
}

let registered = false;

export function registerRevokeCredentialsAction(): void {
  if (registered) return;
  registered = true;
  registerGuardedAction<RevokeCredentialsParamsT>({
    key: REVOKE_CREDENTIALS_ACTION, label: 'Revoke device certificates', family: 'device_control', singleFloor: 'sensitive',
    singleStrictStepUp: false, bulkThreshold: 3, singleDelaySeconds: 0, bulkDelaySeconds: 0, hourlyCap: false, forbidWholeFleet: true,
    refuseOwnership: [], channels: ['apple_mdm'], confirmation: 'typed',
    paramsSchema: RevokeCredentialsParams as unknown as z.ZodType<RevokeCredentialsParamsT>,
    deviceCapability: 'mdm:profiles', tenantCapability: 'mdm.certificates.manage', category: 'MDM', serialsOf,
    bulkUnits: (p) => (Array.isArray(p?.issuanceIds) ? p.issuanceIds.length : 0),
    async revalidate(ctx) {
      const by = await issuancesByDevice(ctx, ctx.deviceIds);
      const out = new Map<number, 'ok' | GuardTargetRefusal>();
      for (const id of ctx.deviceIds) {
        const list = by.get(id) ?? [];
        out.set(id, list.some((x) => revocationStep(x.state, x.cert, x.kind) !== 'skip') ? 'ok' : { code: 'nothing_to_revoke' });
      }
      return out;
    },
    async execute(ctx, deviceIds) {
      const by = await issuancesByDevice(ctx, deviceIds);
      const ids = deviceIds.flatMap((d) => (by.get(d) ?? []).map((x) => x.id));
      // Deterministic: pki.revoke skips what is closed already, so a second run revokes nothing twice.
      await db.transaction((trx) => scheduleRevocation(trx, ctx.tenantId, ids, ctx.params.reason));
      const out = new Map<number, GuardTargetResult>();
      for (const d of deviceIds) out.set(d, (by.get(d) ?? []).length ? { status: 'queued' } : { status: 'skipped', code: 'nothing_to_revoke' });
      return out;
    },
  });
}
