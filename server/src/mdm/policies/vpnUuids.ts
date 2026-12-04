import type { Knex } from 'knex';
import type { KnownVpnUuid, PolicyContentV1 } from '@obligarth/shared';
import { db } from '../../db';
import { APPLAYER_TYPE, vpnUuidsOfContent } from './applayer';

export { APPLAYER_TYPE, vpnUuidsOfContent };

// =============================================================================
// The per-app VPNs of a tenant (lot P0-2, tranche T7): the VPNUUID of every
// com.apple.vpn.managed.applayer item of its policies, published versions and
// open drafts (an app may be assigned its VPN before the policy is published).
// Read in the tenant's context (RLS). The policies of the master's library
// that the tenant assigns (include) are listed too, from their current
// version: the resolver brings that version onto the tenant's devices, so its
// per-app VPNs do reach them. Read by the console (the picker of the
// VPNUUID: EAS, Mail, the options of an app) and by a change of assignments,
// whose answer warns (vpnUuidUnknown, never a refusal) when an app names a
// VPNUUID no applayer of the tenant carries.
// =============================================================================

/** The versions read: the published one and the open ones (draft, pending approval). */
const VERSION_STATES = ['published', 'draft', 'pending_approval'] as const;

type VpnRow = { content: unknown; policy_id: number; policy_name: string };

/** The per-app VPNs of the tenant's policies (not archived) and of the library policies it assigns, sorted by VPNUUID
 *  then policy, each pair once. */
export async function knownVpnUuids(tenantId: number, q: Knex | Knex.Transaction = db): Promise<KnownVpnUuid[]> {
  const own = await q('policy_versions as v')
    .join('policies as p', function joinPolicy() { this.on('p.id', '=', 'v.policy_id').andOn('p.tenant_id', '=', 'v.tenant_id'); })
    .where({ 'v.tenant_id': tenantId })
    .whereNot('p.state', 'archived')
    .whereIn('v.state', VERSION_STATES as unknown as string[])
    // Only the versions that name the type at all are read whole.
    .whereRaw('v.content::text LIKE ?', [`%"${APPLAYER_TYPE}"%`])
    .select('v.content', 'p.id as policy_id', 'p.name as policy_name') as VpnRow[];
  // The library policies the tenant includes somewhere: their current version, as the resolver loads it (loader.ts).
  const pairs = (await q('assignments').where({ tenant_id: tenantId, resource_type: 'policy', mode: 'include' })
    .whereNot('resource_tenant_id', tenantId)
    .distinct('resource_tenant_id', 'resource_id') as Array<{ resource_tenant_id: number; resource_id: number }>)
    .map((r) => [Number(r.resource_tenant_id), Number(r.resource_id)] as [number, number]);
  const library: VpnRow[] = [];
  for (let i = 0; i < pairs.length; i += 200) {
    library.push(...await q('policies as p')
      .join('policy_versions as v', function joinVersion() { this.on('v.id', '=', 'p.current_version_id').andOn('v.tenant_id', '=', 'p.tenant_id'); })
      .whereIn(['p.tenant_id', 'p.id'], pairs.slice(i, i + 200))
      .whereNot('p.state', 'archived')
      .whereRaw('v.content::text LIKE ?', [`%"${APPLAYER_TYPE}"%`])
      .select('v.content', 'p.id as policy_id', 'p.name as policy_name') as VpnRow[]);
  }
  const seen = new Set<string>();
  const out: KnownVpnUuid[] = [];
  for (const r of [...own, ...library]) {
    let content: PolicyContentV1 | null = null;
    try { content = (typeof r.content === 'string' ? JSON.parse(r.content) : r.content) as PolicyContentV1; } catch { continue; }
    for (const { vpnUuid, name } of vpnUuidsOfContent(content)) {
      const key = `${vpnUuid}\u0000${r.policy_id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ vpnUuid, policyId: Number(r.policy_id), policyName: String(r.policy_name), name });
    }
  }
  return out.sort((a, b) => (a.vpnUuid < b.vpnUuid ? -1 : a.vpnUuid > b.vpnUuid ? 1 : a.policyId - b.policyId));
}
