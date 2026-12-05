import type { Knex } from 'knex';

// =============================================================================
// The issuances a device's rendering reads (lot P0-3, T5, §4.4 point 4): for
// each profile version (artifact_key, artifact_hash) and each template it
// cites, the live issuance of the highest generation. 'Live' is what a profile
// can carry: ready (its challenge sealed, waiting for the command), delivering
// and issued. An issuance only being prepared is not in the context: when it
// becomes ready, the rendered hash of the profile changes, which makes the
// store put the artifact back to 'pending' without the reason
// credential_pending (the gate's), and the reconciliation sends it.
// The rendered body carries the issuance id, never its challenge
// (render.ts, renderBody). Pure but loadDeviceCredentials (one query).
// =============================================================================

/** The states of an issuance a rendered profile may cite. */
export const LIVE_ISSUANCE_STATES = ['ready', 'delivering', 'issued'] as const;

/** One live issuance of a device, as the resolution context carries it. */
export interface DeviceCredentialIssuance {
  issuanceId: string;
  templateId: string;
  artifactKey: string;
  artifactHash: string;
  generation: number;
  state: string;
}

/** What a rendering of one artifact reads: template id → its issuance (render.ts, CredentialIssuances). */
export type ArtifactCredentials = Record<string, { issuanceId: string; state: string }>;

/** The issuances of one profile version of a device, by template (the highest live generation). Empty when none. */
export function credentialsFor(list: readonly DeviceCredentialIssuance[] | undefined, artifactKey: string, artifactHash: string): ArtifactCredentials {
  const out: ArtifactCredentials = {};
  const gen: Record<string, number> = {};
  for (const c of list ?? []) {
    if (c.artifactKey !== artifactKey || c.artifactHash !== artifactHash) continue;
    if (!(LIVE_ISSUANCE_STATES as readonly string[]).includes(c.state)) continue;
    if (gen[c.templateId] !== undefined && gen[c.templateId] >= c.generation) continue;
    gen[c.templateId] = c.generation;
    out[c.templateId] = { issuanceId: c.issuanceId, state: c.state };
  }
  return out;
}

/** The live issuances of devices of a tenant (all: null), by device, in one query. */
export async function loadDeviceCredentials(q: Knex | Knex.Transaction, tenantId: number, deviceIds: number[] | null):
  Promise<Map<number, DeviceCredentialIssuance[]>> {
  const out = new Map<number, DeviceCredentialIssuance[]>();
  if (deviceIds !== null && deviceIds.length === 0) return out;
  const query = q('credential_issuances').where({ tenant_id: tenantId }).whereIn('state', [...LIVE_ISSUANCE_STATES]);
  if (deviceIds !== null) query.whereIn('device_id', deviceIds);
  const rows = await query.select('id', 'device_id', 'template_id', 'artifact_key', 'artifact_hash', 'generation', 'state') as
    Array<{ id: string; device_id: number; template_id: string; artifact_key: string; artifact_hash: string; generation: number; state: string }>;
  for (const r of rows) {
    const list = out.get(Number(r.device_id)) ?? [];
    list.push({
      issuanceId: String(r.id).toLowerCase(), templateId: String(r.template_id).toLowerCase(), artifactKey: r.artifact_key,
      artifactHash: String(r.artifact_hash).trim(), generation: Number(r.generation), state: r.state,
    });
    out.set(Number(r.device_id), list);
  }
  return out;
}
