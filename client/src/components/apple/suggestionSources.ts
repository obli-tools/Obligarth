import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { AppCatalogEntry, KnownVpnUuid } from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import type { SuggestOption } from '@/components/forms';
import { useTenantStore } from '@/store/tenantStore';

// =============================================================================
// The suggestions of the generated forms and of the options of an app (lot
// P0-2, tranche T7): the identifiers of the Apple apps of the catalog (widget
// appPicker), the VPNUUIDs of the per-app VPNs of the tenant's policies
// (widget vpnUuid, the per-app VPN of an app). Asked for once per short
// period: several fields of a form share the same request. A list belongs to
// the tenant that was current when it was asked for: the tenant changes
// without a page reload, so a list asked for under another tenant (even one
// still in flight at the switch) is never served.
// =============================================================================

/** How long a list is reused before it is asked for again (a policy saved meanwhile may add a VPN). */
const FRESH_MS = 30_000;

interface Cached<T> { at: number; tenantId: number | null; request: Promise<T> }

function cachedRequest<T>(slot: { current: Cached<T> | null }, load: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const tenantId = useTenantStore.getState().currentTenantId;
  if (slot.current && slot.current.tenantId === tenantId && now - slot.current.at < FRESH_MS) return slot.current.request;
  const request = load();
  slot.current = { at: now, tenantId, request };
  request.catch(() => { if (slot.current?.request === request) slot.current = null; });
  return request;
}

const appsSlot: { current: Cached<AppCatalogEntry[]> | null } = { current: null };
const vpnSlot: { current: Cached<KnownVpnUuid[]> | null } = { current: null };

/** The per-app VPNs of the tenant (shared request). */
export function loadVpnUuids(): Promise<KnownVpnUuid[]> {
  return cachedRequest(vpnSlot, () => mdmApi.vpnUuids());
}

/** A list read by a hook: its options and whether it is still loading (a failure gives an empty list: free typing). */
function useOptions<T>(load: () => Promise<T[]>, toOptions: (rows: T[]) => SuggestOption[]): { options: SuggestOption[]; loading: boolean } {
  const [state, setState] = useState<{ options: SuggestOption[]; loading: boolean }>({ options: [], loading: true });
  useEffect(() => {
    let cancelled = false;
    load().then((rows) => { if (!cancelled) setState({ options: toOptions(rows), loading: false }); })
      .catch(() => { if (!cancelled) setState({ options: [], loading: false }); });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return state;
}

/** The identifiers of the Apple apps of the catalog (not archived), with their names. */
export function useAppIdentifierOptions(): { options: SuggestOption[]; loading: boolean } {
  return useOptions(() => cachedRequest(appsSlot, () => mdmApi.listApps()), (apps) => {
    const seen = new Set<string>();
    const out: SuggestOption[] = [];
    for (const a of apps) {
      if (a.platformFamily !== 'apple' || a.archivedAt || seen.has(a.identifier)) continue;
      seen.add(a.identifier);
      out.push({ value: a.identifier, detail: a.name });
    }
    return out.sort((x, y) => x.value.localeCompare(y.value));
  });
}

/** The VPNUUIDs of the tenant's per-app VPNs, each once, with the VPN's name and its policies. */
export function useVpnUuidOptions(): { options: SuggestOption[]; loading: boolean; known: ReadonlySet<string> } {
  const { t } = useTranslation();
  const r = useOptions(loadVpnUuids, (rows) => {
    const by = new Map<string, { names: Set<string>; policies: Set<string> }>();
    for (const k of rows) {
      const e = by.get(k.vpnUuid) ?? { names: new Set<string>(), policies: new Set<string>() };
      if (k.name) e.names.add(k.name);
      e.policies.add(k.policyName);
      by.set(k.vpnUuid, e);
    }
    return [...by.entries()].map(([value, e]) => ({
      value,
      detail: [[...e.names].join(', '), t('apps.options.vpnUuidPolicies', { policies: [...e.policies].join(', ') })
        || [...e.policies].join(', ')].filter(Boolean).join(' · '),
    }));
  });
  return { ...r, known: new Set(r.options.map((o) => o.value)) };
}
