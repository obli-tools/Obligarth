import type { Knex } from 'knex';
import { appArtifactKey } from '@obligarth/shared';
import { db } from '../../db';
import { requestDdmRecompute } from '../../apple/ddm/engine';
import { audit } from '../../audit';
import { logger } from '../../utils/logger';
import { lockDeviceRows, reasonsOf, rollupConfigState, type ArtifactRow } from '../policies/artifacts';
import { requestDeviceResolution } from '../policies/triggers';
import { AWAITING_INVENTORY, LICENSE_PENDING, requestManagedAppList, runAppRemovedHook } from '../apple/reconcile';
import { requestArtifactReconcile, requestComplianceEvaluation } from '../apple/requests';
import { SELF_SERVICE_JOB, closureOnDrift, type DriftRequest } from './selfServiceRules';

// =============================================================================
// The delivery of the apps (docs: modele-donnees-mdm §8.3, §10.3; lot C4):
//   markLicenseReady  the licence of an app is associated for a device: its
//                     artifact leaves license_pending (and 'not_applicable'
//                     license_unavailable) and is delivered (the bus for the
//                     command method, the DDM set for the declaration)
//   licenseTargetsOf  the devices an app goes to, with the licence each needs
//                     (device: serial number; user: Managed Apple Account)
//   applyManagedApps  what a ManagedApplicationList shows (the hook of the
//                     ingestor): an app acknowledged is 'applied' once managed
//                     (Managed), in 'error' on Failed or UserRejected, or still
//                     prompting after 24 hours; an app applied that the list no
//                     longer shows is delivered again (drift_absent), unless
//                     a self-service request of the user brought it and no
//                     assignment requires it (P0-7 T4, spec §11): the request
//                     closes (removed_by_user), the artifact is removed without
//                     RemoveApplication, its licence goes back, and the app is
//                     offered again (never installed again on its own)
// For the declaration app.managed, the status of the declaration is the state
// (onDeclarationStatus of the policies provider).
// =============================================================================

/** Licence reasons the gate writes on an app's artifact. */
export const LICENSE_REASONS = [LICENSE_PENDING, 'license_unavailable'] as const;
const PROMPTING_TIMEOUT_MS = 24 * 3600_000;
const FAILED_STATUSES = new Set(['Failed', 'UserRejected', 'ManagementRejected']);

const isLicenseHeld = (r: Pick<ArtifactRow, 'state' | 'state_reasons'>): boolean => {
  const reasons = reasonsOf(r);
  return reasons.some((x) => (LICENSE_REASONS as readonly string[]).includes(x));
};

/** The artifact keys an app identifier goes to (the command and the declaration). */
export const appKeysOf = (identifier: string): string[] => [`app:${identifier}`, appArtifactKey(identifier, true)];

/**
 * markLicenseReady(trx, tenantId, deviceId, identifier): the licence of the app is associated for the device; its
 * artifact is delivered. Locks the device's row (the order of every writer of device_artifacts).
 */
export async function markLicenseReady(trx: Knex.Transaction, tenantId: number, deviceId: number, identifier: string): Promise<void> {
  const keys = appKeysOf(identifier);
  const rows = await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId }).whereIn('artifact_key', keys).whereNotNull('desired_hash')
    .select('artifact_key', 'state', 'state_reasons') as Array<Pick<ArtifactRow, 'artifact_key' | 'state' | 'state_reasons'>>;
  const held = rows.filter(isLicenseHeld);
  if (held.length === 0) return;
  await lockDeviceRows(trx, tenantId, [deviceId]);
  await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId }).whereIn('artifact_key', held.map((r) => r.artifact_key))
    .update({ state: 'pending', state_reasons: '[]', state_at: new Date() });
  await rollupConfigState(trx, [deviceId]);
  if (held.some((r) => r.artifact_key.startsWith('ddm:'))) await requestDdmRecompute(trx, tenantId, { deviceIds: [deviceId] });
  if (held.some((r) => r.artifact_key.startsWith('app:'))) await requestArtifactReconcile(trx, tenantId, [deviceId]);
}

/** licenseTargetsOf(tenantId, appId): the devices the app goes to (a desired artifact of it), with their licence. */
export async function licenseTargetsOf(tenantId: number, appId: number, q: Knex | Knex.Transaction = db): Promise<Array<{ deviceId: number;
  kind: 'device' | 'user'; serialNumber?: string; managedAppleAccount?: string }>> {
  const app = await q('apps').where({ tenant_id: tenantId, id: appId }).first('identifier') as { identifier: string } | undefined;
  if (!app) return [];
  const rows = await q('device_artifacts as x').join('devices as d', function on() { this.on('d.id', 'x.device_id').andOn('d.tenant_id', 'x.tenant_id'); })
    .leftJoin('end_users as u', function on() { this.on('u.id', 'd.end_user_id').andOn('u.tenant_id', 'd.tenant_id'); })
    .where({ 'x.tenant_id': tenantId }).whereIn('x.artifact_key', appKeysOf(app.identifier)).whereNotNull('x.desired_hash')
    .distinct('d.id', 'd.ownership', 'd.serial_number', 'u.managed_apple_account') as
    Array<{ id: number; ownership: string; serial_number: string | null; managed_apple_account: string | null }>;
  return rows.map((r) => (r.ownership === 'personal'
    ? { deviceId: Number(r.id), kind: 'user' as const, ...(r.managed_apple_account ? { managedAppleAccount: r.managed_apple_account } : {}) }
    : { deviceId: Number(r.id), kind: 'device' as const, ...(r.serial_number ? { serialNumber: r.serial_number } : {}) }));
}

/**
 * An app applied is no longer on the device when the managed list does not show it: no row (a personal or COPE
 * device, the row deleted), a row no longer managed (a corporate device keeps it, managed false), or the status
 * ManagedButUninstalled (still managed, removed from the device).
 */
export function appDrifted(a: { managed: boolean; management_status: string | null } | undefined): boolean {
  return !a || !a.managed || a.management_status === 'ManagedButUninstalled';
}

interface ActiveRequest { id: number; uuid: string; app_tenant_id: number; app_id: number; identifier: string; install: string | null }

/** The active self-service requests of a device for these identifiers, with the install mode of the assignment that
 *  wins the app's key (apple:app[<identifier>]) on the device, whichever app of the catalog it is (none: no effective
 *  row of it, its assignment going away). */
async function activeRequestsOf(trx: Knex.Transaction, tenantId: number, deviceId: number, identifiers: string[]): Promise<Map<string, ActiveRequest>> {
  const out = new Map<string, ActiveRequest>();
  if (identifiers.length === 0) return out;
  const rows = await trx('app_install_requests as r')
    .join('apps as a', function on() { this.on('a.tenant_id', 'r.app_tenant_id').andOn('a.id', 'r.app_id'); })
    .where({ 'r.tenant_id': tenantId, 'r.device_id': deviceId, 'r.state': 'active' }).whereIn('a.identifier', identifiers)
    .orderBy('r.id').select('r.id', 'r.uuid', 'r.app_tenant_id', 'r.app_id', 'a.identifier') as Array<Omit<ActiveRequest, 'install'>>;
  if (rows.length === 0) return out;
  const modes = new Map((await trx('device_effective_settings as e')
    .leftJoin('assignments as s', function on() { this.on('s.tenant_id', 'e.tenant_id').andOn('s.id', 'e.source_assignment_id'); })
    .where({ 'e.tenant_id': tenantId, 'e.device_id': deviceId, 'e.source_type': 'app', 'e.removed': false })
    .whereIn('e.setting_key', rows.map((r) => `apple:app[${r.identifier}]`))
    .select('e.setting_key', trx.raw("s.options->>'install' AS install")) as Array<{ setting_key: string; install: string | null }>)
    .map((m) => [m.setting_key, m.install]));
  for (const r of rows) {
    if (out.has(r.identifier)) continue;
    // A stored assignment without install is a required app (the options of an older row).
    const key = `apple:app[${r.identifier}]`;
    out.set(r.identifier, { ...r, install: modes.has(key) ? (modes.get(key) ?? 'required') : null });
  }
  return out;
}

const driftRequestOf = (r: ActiveRequest | undefined): DriftRequest | null =>
  (r ? { install: r.install === 'required' ? 'required' : r.install === 'available' ? 'available' : null } : null);

/** The hook of the ingestor of ManagedApplicationList (section 8.3, step 3). */
export async function applyManagedApps(trx: Knex.Transaction, tenantId: number, deviceId: number): Promise<void> {
  const any = await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId, channel: 'app' }).whereNotNull('desired_hash')
    .whereIn('state', ['delivering', 'applied']).first('artifact_key');
  if (!any) return;
  await lockDeviceRows(trx, tenantId, [deviceId]);
  const rows = await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId, channel: 'app' }).whereNotNull('desired_hash')
    .whereIn('state', ['delivering', 'applied']).forUpdate().select('*') as ArtifactRow[];
  if (rows.length === 0) return;
  const identifiers = rows.map((r) => r.artifact_key.slice('app:'.length));
  const apps = new Map((await trx('device_apps').where({ tenant_id: tenantId, device_id: deviceId }).whereIn('identifier', identifiers)
    .select('identifier', 'managed', 'management_status') as Array<{ identifier: string; managed: boolean; management_status: string | null }>)
    .map((a) => [a.identifier, a]));
  const drifted = rows.filter((r) => r.state === 'applied' && appDrifted(apps.get(r.artifact_key.slice('app:'.length))));
  const requests = await activeRequestsOf(trx, tenantId, deviceId, drifted.map((r) => r.artifact_key.slice('app:'.length)));
  const now = new Date();
  let changed = false;
  let again = false;
  const closed: ActiveRequest[] = [];
  for (const row of rows) {
    const a = apps.get(row.artifact_key.slice('app:'.length));
    const awaiting = row.state === 'delivering' && reasonsOf(row).includes(AWAITING_INVENTORY);
    const set = async (u: Record<string, unknown>): Promise<void> => {
      await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId, artifact_key: row.artifact_key }).update({ ...u, state_at: now });
      changed = true;
    };
    if (a && a.managed && a.management_status === 'Managed') {
      if (row.state !== 'applied') await set({ state: 'applied', state_reasons: '[]' });
    } else if (a && a.management_status && FAILED_STATUSES.has(a.management_status)) {
      if (row.state !== 'error' || reasonsOf(row).join('|') !== `app:${a.management_status}`) await set({ state: 'error', state_reasons: JSON.stringify([`app:${a.management_status}`]) });
    } else if (awaiting && a?.management_status && /^Prompting/.test(a.management_status)
      && now.getTime() - new Date(row.delivered_at ?? row.state_at).getTime() > PROMPTING_TIMEOUT_MS) {
      await set({ state: 'error', state_reasons: JSON.stringify([`app:${a.management_status}`]) });
    } else if (row.state === 'applied' && appDrifted(a)
      && closureOnDrift({ state: row.state, drifted: true, request: driftRequestOf(requests.get(row.artifact_key.slice('app:'.length))) }) === 'removed_by_user') {
      // Removed by the user, installed on the user's request and offered only (P0-7 T4, spec §11): the request closes,
      // the artifact leaves the desired state without a RemoveApplication (the app is gone already), the licence goes
      // back. The resolution that follows offers the app again; the writer leaves a 'removed' row alone, and wants it
      // again only on a new request or a required assignment.
      const r = requests.get(row.artifact_key.slice('app:'.length))!;
      await trx('app_install_requests').where({ tenant_id: tenantId, id: r.id, state: 'active' }).update({ state: 'removed_by_user', state_at: now });
      await set({ state: 'removed', state_reasons: JSON.stringify(['removed_by_user']), desired_hash: null, rendered_hash: null, sources: '[]',
        delivered_hash: null, delivered_at: null, last_command_id: null });
      await runAppRemovedHook(trx, tenantId, deviceId, r.identifier);
      closed.push(r);
    } else if (row.state === 'applied' && appDrifted(a)) {
      // Applied, gone now: removed by the user or the device; delivered again (the idempotency keys of the version
      // bound the deliveries: attempts_exhausted, mdm/apple/reconcile.ts).
      await set({ state: 'pending', state_reasons: JSON.stringify(['drift_absent']), desired_at: now });
      again = true;
    }
  }
  if (!changed) return;
  if (closed.length) {
    await requestDeviceResolution(trx, tenantId, [deviceId]);
    for (const r of closed) {
      await audit.appendInTx(trx, {
        tenantId, action: 'app.self_service_removed_by_user', target: { type: 'app', id: String(r.app_id), device: deviceId },
        details: { deviceId, appId: Number(r.app_id), appTenantId: Number(r.app_tenant_id), identifier: r.identifier, request: r.uuid },
      }, audit.fromJob({ name: SELF_SERVICE_JOB, requestId: `ss-${deviceId}-${now.getTime()}` }), { onFailure: 'spool' })
        .catch((err) => logger.warn({ tenantId, deviceId, err: { message: (err as Error)?.message } }, 'self-service closure not audited'));
    }
  }
  await rollupConfigState(trx, [deviceId]);
  await requestComplianceEvaluation(trx, tenantId, [deviceId]);
  if (again) await requestArtifactReconcile(trx, tenantId, [deviceId]);
}

export { requestManagedAppList };
