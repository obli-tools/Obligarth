import type { JsonValue, PolicyContentV1 } from '@obligarth/shared';

// The per-app VPNs a policy content defines (lot P0-2, tranche T7), pure: read by knownVpnUuids (vpnUuids.ts) and the
// tests.

export const APPLAYER_TYPE = 'com.apple.vpn.managed.applayer';

/** The VPNUUIDs a policy content carries (the applayer items, not the tombstones), with the VPN's name. */
export function vpnUuidsOfContent(content: PolicyContentV1 | null | undefined): Array<{ vpnUuid: string; name: string | null }> {
  const out: Array<{ vpnUuid: string; name: string | null }> = [];
  for (const item of content?.sections?.apple?.items ?? []) {
    if (item.type !== APPLAYER_TYPE || item.remove) continue;
    const values = (item.values ?? {}) as Record<string, JsonValue>;
    const id = values.VPNUUID;
    if (typeof id !== 'string' || !id) continue;
    const name = typeof values.UserDefinedName === 'string' && values.UserDefinedName && !values.UserDefinedName.includes('{{')
      ? values.UserDefinedName : null;
    out.push({ vpnUuid: id, name });
  }
  return out;
}
