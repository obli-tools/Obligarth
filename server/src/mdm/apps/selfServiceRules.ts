import type { SelfServiceItemState } from '@obligarth/shared';

// =============================================================================
// The rules of the self-service (P0-7 T4, spec §4.2, §11), pure: no database,
// no logger; the unit tests load them.
//   itemStateOfArtifact  what a request shows the user, from the artifact of
//                        its app on the device;
//   closureOnDrift       an app applied that the ManagedApplicationList no
//                        longer shows: closed (removed_by_user, never
//                        installed again) when it went there on a request of
//                        the user and is offered only, delivered again
//                        (drift_absent) when an assignment requires it;
//   requestsToWithdraw   the active requests of the devices of a resolution
//                        whose app no longer applies to the device at all
//                        (its assignment 'available' went away: D4).
// =============================================================================

/** At most this many requests per device and per hour (counted in the database, app_install_requests.created_at). */
export const SELF_SERVICE_REQUESTS_PER_HOUR = 10;
/** The actor of what the delivery writes for the self-service (the closure on an uninstall by the user). */
export const SELF_SERVICE_JOB = 'mdm.apps-self-service';

/** The state of a requested app, from its artifact app:<identifier> on the device (none yet: the resolution follows). */
export function itemStateOfArtifact(a: { state: string; state_reasons?: unknown } | null | undefined): SelfServiceItemState {
  if (!a) return 'requested';
  switch (a.state) {
    case 'pending': return 'requested';               // waiting for its licence (license_pending) or its command
    case 'delivering': return 'installing';
    case 'applied': return 'installed';
    case 'error': return 'failed';
    case 'not_applicable': return 'failed';           // no licence available (license_unavailable), refused by the bus
    default: return 'requested';                      // removing, removed: the resolution of the request follows
  }
}

/** What an active request of the app says about the drift of its artifact: the install mode of the assignment that
 *  wins the app's key on the device (null: no effective row of that app any more). */
export interface DriftRequest { install: 'required' | 'available' | null }

/**
 * An app applied that the managed list no longer shows (appDrifted): 'removed_by_user' when an active request brought
 * it and no assignment requires it (the request closes, the artifact is removed without RemoveApplication, the licence
 * goes back: never installed again, spec §11); 'drift_absent' otherwise (a required app is delivered again).
 */
export function closureOnDrift(o: { state: string; drifted: boolean; request: DriftRequest | null }): 'removed_by_user' | 'drift_absent' | null {
  if (o.state !== 'applied' || !o.drifted) return null;
  if (o.request && o.request.install !== 'required') return 'removed_by_user';
  return 'drift_absent';
}

/** A setting of a resolved device, as far as the withdrawal needs it. */
export interface WithdrawSetting { source: { type: string; id: number; tenantId: number } }

/**
 * The active requests (of the devices resolved) whose app has no effective row on its device any more: the
 * assignment 'available' went away, or no longer targets the device (D4: the app the request installed is removed as
 * a required one, by the writer of the artifacts). A request whose assignment became 'required' keeps a row: it stays
 * active (without effect).
 */
export function requestsToWithdraw<R extends { id: number; deviceId: number; appTenantId: number; appId: number }>(
  devices: ReadonlyArray<{ deviceId: number; settings: ReadonlyArray<WithdrawSetting> }>, requests: ReadonlyArray<R>): R[] {
  const kept = new Set<string>();
  for (const d of devices) {
    for (const s of d.settings) if (s.source.type === 'app') kept.add(`${d.deviceId}:${Number(s.source.tenantId)}:${Number(s.source.id)}`);
  }
  const resolved = new Set(devices.map((d) => d.deviceId));
  return requests.filter((r) => resolved.has(r.deviceId) && !kept.has(`${r.deviceId}:${r.appTenantId}:${r.appId}`));
}

/** An AMAPI app offered by managed Google Play: a retained and available key android:app[<package>] whose value is
 *  installed by the user from the Play Store (installType AVAILABLE). The package, or null. */
export function amapiOfferedPackage(s: { settingKey: string; removed: boolean; availability: { status: string }; value?: unknown }): string | null {
  const m = /^android:app\[(.+)\]$/.exec(s.settingKey);
  if (!m || s.removed || s.availability.status !== 'available') return null;
  const v = s.value;
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  return (v as Record<string, unknown>).installType === 'AVAILABLE' ? m[1] : null;
}
