import type { JsonValue, PolicyContentV1 } from '@obligarth/shared';
import type { AppleCatalogView } from '../apple/catalog';
import { policyContributions, type Contribution } from './contributions';

// =============================================================================
// The settings that can cut a device from the network (lot P0-2, tranche T7;
// D-P02-9): a global HTTP proxy, and an encrypted DNS the user cannot turn
// off (ProhibitDisablement true). A version that adds or changes one against
// the policy's published version is marked 'network_critical' in the
// thresholds of its impact preview, for information only: no level of
// publication beyond the existing ones, never a second approver.
// =============================================================================

export const GLOBAL_PROXY_TYPE = 'com.apple.proxy.http.global';
export const MANAGED_DNS_TYPE = 'com.apple.dnsSettings.managed';

/** The network-critical types (the form overlay marks them networkCritical). */
export const NETWORK_CRITICAL_TYPES: ReadonlySet<string> = new Set([GLOBAL_PROXY_TYPE, MANAGED_DNS_TYPE]);

function isObject(v: JsonValue | undefined): v is Record<string, JsonValue> {
  return v !== null && v !== undefined && typeof v === 'object' && !Array.isArray(v);
}

/** Is a contribution network-critical: a global proxy, or a DNS whose disablement is prohibited? */
function critical(c: Contribution): boolean {
  if (c.removed) return false;
  if (c.type === GLOBAL_PROXY_TYPE) return true;
  if (c.type === MANAGED_DNS_TYPE) return isObject(c.value) && c.value.ProhibitDisablement === true;
  return false;
}

/** Does `after` add or change a network-critical setting against `before` (the published version, null when none)?
 *  Compared by setting key and value hash; a removal is not critical (the device goes back to its own network). */
export function networkCriticalChanged(before: PolicyContentV1 | null, after: PolicyContentV1 | null,
  catalog: AppleCatalogView, policyUuid: string): boolean {
  if (!after) return false;
  const now = policyContributions(after, catalog, policyUuid).filter(critical);
  if (!now.length) return false;
  const was = new Map((before ? policyContributions(before, catalog, policyUuid) : []).map((c) => [c.settingKey, c.valueHash]));
  return now.some((c) => was.get(c.settingKey) !== c.valueHash);
}
