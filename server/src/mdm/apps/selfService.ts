import type { Knex } from 'knex';
import type { SelfServiceCatalogItem, SelfServiceRequestView } from '@obligarth/shared';
import { AppError } from '../../middleware/errorHandler';
import { lockDeviceRows } from '../policies/artifacts';
import { loadResolutionInput } from '../policies/loader';
import { indexAssignments, resolveDevice } from '../policies/resolver';
import { requestDeviceResolution } from '../policies/triggers';
import { SELF_SERVICE_REQUESTS_PER_HOUR, amapiOfferedPackage, itemStateOfArtifact } from './selfServiceRules';

// =============================================================================
// The self-service of the apps (P0-7 T4, spec §4.2; D2 A, D4, D5): an app
// assigned with install 'available' is offered to the devices it applies to
// (device_effective_settings: not_applicable / self_service_offered, written
// by the resolution); a request of the device (the console for the support,
// the portal for its end user, P1-1) makes it a required app of that device
// only (the resolution reads the active requests, policies/loader.ts), with
// the same delivery (licence, InstallApplication, the managed list).
//   listOffered    the catalog of a device: the apps offered, those requested
//                  with their state (the artifact app:<identifier>); AMAPI:
//                  the apps of its effective policy in installType AVAILABLE,
//                  installed by the user from managed Google Play (no request
//                  possible); the bridge agent: nothing (out of scope);
//   requestInstall an app offered to the device, one active request per
//                  device and app (idempotent: the existing one comes back),
//                  ten new requests per device and per hour at most (counted
//                  in the database), then the resolution of the device;
//   cancelRequest  before the app is installed (409 alreadyInstalled after),
//                  then the resolution of the device (the artifact not yet
//                  delivered goes away, the licence associated goes back by
//                  the existing path).
// No guarded action (spec §4.2): a request touches one device and one app an
// administrator offered already; a mass removal goes through
// mdm.policy_publish. No approval (D5).
// The closure on an uninstall by the user (removed_by_user) is the delivery's
// (apps/delivery.ts applyManagedApps), the withdrawal when the assignment goes
// away the writer's (policies/writer.ts).
// =============================================================================

type Q = Knex | Knex.Transaction;

interface RequestRow {
  id: number; uuid: string; device_id: number; app_tenant_id: number; app_id: number; requested_via: 'portal' | 'console';
  state: SelfServiceRequestView['state']; state_at: Date | string; created_at: Date | string;
}
interface AppRow { id: number; tenant_id: number; uuid: string; identifier: string; name: string; icon_url: string | null; platform_family: string }

const iso = (v: Date | string | null | undefined): string | null => (v === null || v === undefined ? null : new Date(v).toISOString());

export function requestViewOf(r: RequestRow): SelfServiceRequestView {
  return {
    uuid: r.uuid, deviceId: Number(r.device_id), appId: Number(r.app_id), requestedVia: r.requested_via, state: r.state,
    stateAt: iso(r.state_at)!, createdAt: iso(r.created_at)!,
  };
}

const REQUEST_COLUMNS = ['id', 'uuid', 'device_id', 'app_tenant_id', 'app_id', 'requested_via', 'state', 'state_at', 'created_at'];

async function deviceOf(q: Q, tenantId: number, deviceId: number):
  Promise<{ id: number; channel: string; enrollment_state: string } | undefined> {
  const d = await q('devices').where({ tenant_id: tenantId, id: deviceId }).first('id', 'management_channel', 'enrollment_state') as
    { id: number; management_channel: string; enrollment_state: string } | undefined;
  return d ? { id: Number(d.id), channel: d.management_channel, enrollment_state: d.enrollment_state } : undefined;
}

/** Apps by (tenant, id): the tenant's own or the master's library (RLS of apps). */
async function appsOf(q: Q, pairs: Array<[number, number]>): Promise<Map<string, AppRow>> {
  const out = new Map<string, AppRow>();
  if (pairs.length === 0) return out;
  const rows = await q('apps').whereIn(['tenant_id', 'id'], pairs)
    .select('id', 'tenant_id', 'uuid', 'identifier', 'name', 'icon_url', 'platform_family') as AppRow[];
  for (const r of rows) out.set(`${Number(r.tenant_id)}:${Number(r.id)}`, r);
  return out;
}

const itemOf = (a: AppRow, o: Pick<SelfServiceCatalogItem, 'state' | 'action' | 'requestUuid' | 'requestedAt'>): SelfServiceCatalogItem => ({
  appId: Number(a.id), appUuid: a.uuid, appTenantId: Number(a.tenant_id), identifier: a.identifier, name: a.name, iconUrl: a.icon_url,
  platformFamily: a.platform_family === 'android' ? 'android' : 'apple', ...o,
});

const byName = (x: SelfServiceCatalogItem, y: SelfServiceCatalogItem): number =>
  x.name.localeCompare(y.name) || x.identifier.localeCompare(y.identifier) || x.appTenantId - y.appTenantId || x.appId - y.appId;

/** The self-service catalog of a device (spec §4.2), in its tenant's context. */
export async function listOffered(q: Q, tenantId: number, deviceId: number): Promise<SelfServiceCatalogItem[]> {
  const d = await deviceOf(q, tenantId, deviceId);
  if (!d || d.enrollment_state === 'unenrolled') return [];
  if (d.channel === 'amapi') return listAmapiOffered(q, tenantId, deviceId);
  if (d.channel !== 'apple_mdm') return [];            // the bridge agent: out of the scope of the self-service

  const offered = await q('device_effective_settings').where({
    tenant_id: tenantId, device_id: deviceId, source_type: 'app', availability: 'not_applicable', unavailable_reason: 'self_service_offered',
  }).select('source_tenant_id', 'source_id') as Array<{ source_tenant_id: number; source_id: number }>;
  const requests = await q('app_install_requests').where({ tenant_id: tenantId, device_id: deviceId, state: 'active' })
    .select(REQUEST_COLUMNS) as RequestRow[];
  const pairs = new Map<string, [number, number]>();
  for (const o of offered) pairs.set(`${Number(o.source_tenant_id)}:${Number(o.source_id)}`, [Number(o.source_tenant_id), Number(o.source_id)]);
  for (const r of requests) pairs.set(`${Number(r.app_tenant_id)}:${Number(r.app_id)}`, [Number(r.app_tenant_id), Number(r.app_id)]);
  const apps = await appsOf(q, [...pairs.values()]);
  const identifiers = [...new Set(requests.map((r) => apps.get(`${Number(r.app_tenant_id)}:${Number(r.app_id)}`)?.identifier).filter((x): x is string => !!x))];
  const artifacts = identifiers.length ? new Map((await q('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId })
    .whereIn('artifact_key', identifiers.map((i) => `app:${i}`)).select('artifact_key', 'state', 'state_reasons') as
    Array<{ artifact_key: string; state: string; state_reasons: unknown }>).map((a) => [a.artifact_key, a])) : new Map();

  const out: SelfServiceCatalogItem[] = [];
  const requested = new Set<string>();
  for (const r of requests) {
    const k = `${Number(r.app_tenant_id)}:${Number(r.app_id)}`;
    const a = apps.get(k);
    if (!a) continue;
    requested.add(k);
    out.push(itemOf(a, { state: itemStateOfArtifact(artifacts.get(`app:${a.identifier}`)), action: null, requestUuid: r.uuid, requestedAt: iso(r.created_at) }));
  }
  for (const [k] of pairs) {
    if (requested.has(k)) continue;
    const a = apps.get(k);
    if (a) out.push(itemOf(a, { state: 'offered', action: 'request', requestUuid: null, requestedAt: null }));
  }
  return out.sort(byName);
}

/** AMAPI (managed Google Play): the apps of the device's effective policy installed by the user from the Play Store. */
async function listAmapiOffered(q: Q, tenantId: number, deviceId: number): Promise<SelfServiceCatalogItem[]> {
  const input = await loadResolutionInput(q, tenantId, [deviceId]);
  const d = input.devices.find((x) => x.id === deviceId);
  if (!d) return [];
  const r = resolveDevice(input, d, indexAssignments(input.assignments));
  const packages = new Map<string, { tenantId: number; id: number } | null>();
  for (const s of r.settings) {
    const pkg = amapiOfferedPackage(s);
    if (pkg) packages.set(pkg, s.source.type === 'app' ? { tenantId: Number(s.source.tenantId), id: Number(s.source.id) } : null);
  }
  if (packages.size === 0) return [];
  // The catalog's app of each package: the assignment's own app, else the tenant's (or the master's shared) app of it.
  const byPair = await appsOf(q, [...packages.values()].filter((x): x is { tenantId: number; id: number } => !!x).map((x) => [x.tenantId, x.id]));
  const byIdentifier = new Map<string, AppRow>();
  for (const a of await q('apps').where({ platform_family: 'android' }).whereIn('identifier', [...packages.keys()]).whereNull('archived_at')
    .orderByRaw('CASE WHEN tenant_id = ? THEN 0 ELSE 1 END', [tenantId]).orderBy('id')
    .select('id', 'tenant_id', 'uuid', 'identifier', 'name', 'icon_url', 'platform_family') as AppRow[]) {
    if (!byIdentifier.has(a.identifier)) byIdentifier.set(a.identifier, a);
  }
  const out: SelfServiceCatalogItem[] = [];
  for (const [pkg, src] of packages) {
    const a = (src && byPair.get(`${src.tenantId}:${src.id}`)) || byIdentifier.get(pkg);
    if (!a) continue;                                   // a package of a policy without an app of the catalog: no name to show
    out.push(itemOf(a, { state: 'offered', action: 'open_play', requestUuid: null, requestedAt: null }));
  }
  return out.sort(byName);
}

export interface RequestInstallInput {
  tenantId: number; deviceId: number; appTenantId: number; appId: number; via: 'console' | 'portal'; userId?: number | null; endUserId?: number | null;
}

/**
 * requestInstall(trx, …): an app offered to the device (404 appNotOffered otherwise), one active request per device and
 * app: the existing one comes back (created false). Ten new requests per device and per hour (429). The resolution of
 * the device follows, in the transaction. In the tenant's context.
 */
export async function requestInstall(trx: Knex.Transaction, i: RequestInstallInput): Promise<{ request: SelfServiceRequestView; created: boolean; identifier: string }> {
  const notOffered = (): AppError => new AppError(404, 'This app is not offered to this device', 'appNotOffered');
  const [locked] = await lockDeviceRows(trx, i.tenantId, [i.deviceId]);
  if (!locked || locked.enrollment_state === 'unenrolled') throw new AppError(404, 'Device not found');
  const app = await trx('apps').where({ tenant_id: i.appTenantId, id: i.appId }).first('identifier', 'archived_at') as
    { identifier: string; archived_at: Date | null } | undefined;
  if (!app) throw notOffered();
  const existing = await trx('app_install_requests').where({
    tenant_id: i.tenantId, device_id: i.deviceId, app_tenant_id: i.appTenantId, app_id: i.appId, state: 'active',
  }).first(REQUEST_COLUMNS) as RequestRow | undefined;
  if (existing) return { request: requestViewOf(existing), created: false, identifier: app.identifier };
  if (app.archived_at) throw notOffered();
  const offered = await trx('device_effective_settings').where({
    tenant_id: i.tenantId, device_id: i.deviceId, source_type: 'app', source_tenant_id: i.appTenantId, source_id: i.appId,
    availability: 'not_applicable', unavailable_reason: 'self_service_offered',
  }).first('setting_key');
  if (!offered) throw notOffered();
  const recent = await trx('app_install_requests').where({ tenant_id: i.tenantId, device_id: i.deviceId })
    .whereRaw("created_at > now() - interval '1 hour'").count({ n: '*' }).first() as { n: string | number } | undefined;
  if (Number(recent?.n ?? 0) >= SELF_SERVICE_REQUESTS_PER_HOUR) {
    throw new AppError(429, 'Too many self-service requests for this device in the last hour', 'selfServiceRateLimited',
      { limit: SELF_SERVICE_REQUESTS_PER_HOUR });
  }
  // Idempotent on the partial index air_active_uq: a concurrent request of the same app (the device row is locked, but
  // a request may come from another path) returns the existing one.
  const inserted = await trx.raw(`
    INSERT INTO obligarth.app_install_requests (tenant_id, device_id, app_tenant_id, app_id, requested_via, requested_by_user, requested_by_end_user)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (tenant_id, device_id, app_tenant_id, app_id) WHERE state = 'active' DO NOTHING
    RETURNING ${REQUEST_COLUMNS.join(', ')}`,
  [i.tenantId, i.deviceId, i.appTenantId, i.appId, i.via, i.via === 'console' ? (i.userId ?? null) : null,
    i.via === 'portal' ? (i.endUserId ?? null) : null]) as { rows: RequestRow[] };
  let row = inserted.rows[0];
  const created = !!row;
  if (!row) {
    row = await trx('app_install_requests').where({
      tenant_id: i.tenantId, device_id: i.deviceId, app_tenant_id: i.appTenantId, app_id: i.appId, state: 'active',
    }).first(REQUEST_COLUMNS) as RequestRow;
  }
  if (created) await requestDeviceResolution(trx, i.tenantId, [i.deviceId]);
  return { request: requestViewOf(row), created, identifier: app.identifier };
}

/**
 * cancelRequest(trx, …): the active request of the app on the device (404 selfServiceRequestNotFound), refused once
 * the app is installed (409 alreadyInstalled: the user removes it from the device). 'cancelled', then the resolution
 * of the device (an artifact not delivered goes away, its licence goes back by the path of the writer).
 */
export async function cancelRequest(trx: Knex.Transaction, i: { tenantId: number; deviceId: number; appTenantId: number; appId: number }):
  Promise<{ request: SelfServiceRequestView; identifier: string }> {
  await lockDeviceRows(trx, i.tenantId, [i.deviceId]);
  const row = await trx('app_install_requests').where({
    tenant_id: i.tenantId, device_id: i.deviceId, app_tenant_id: i.appTenantId, app_id: i.appId, state: 'active',
  }).forUpdate().first(REQUEST_COLUMNS) as RequestRow | undefined;
  if (!row) throw new AppError(404, 'No active self-service request for this app on this device', 'selfServiceRequestNotFound');
  const app = await trx('apps').where({ tenant_id: i.appTenantId, id: i.appId }).first('identifier') as { identifier: string } | undefined;
  const identifier = app?.identifier ?? '';
  if (identifier) {
    const a = await trx('device_artifacts').where({ tenant_id: i.tenantId, device_id: i.deviceId, artifact_key: `app:${identifier}` })
      .whereNotNull('desired_hash').first('state') as { state: string } | undefined;
    if (a?.state === 'applied') throw new AppError(409, 'The app is installed already', 'alreadyInstalled');
  }
  const now = new Date();
  await trx('app_install_requests').where({ tenant_id: i.tenantId, id: row.id }).update({ state: 'cancelled', state_at: now });
  await requestDeviceResolution(trx, i.tenantId, [i.deviceId]);
  return { request: requestViewOf({ ...row, state: 'cancelled', state_at: now }), identifier };
}

/** The app of a route: an id of the tenant's own apps, or of the master's library (?appTenantId=1). */
export function appRefOf(tenantId: number, rawAppId: unknown, rawAppTenantId: unknown): { appTenantId: number; appId: number } {
  const appId = Number(rawAppId);
  const appTenantId = rawAppTenantId === undefined || rawAppTenantId === '' ? tenantId : Number(rawAppTenantId);
  if (!Number.isSafeInteger(appId) || appId <= 0 || appId > 2147483647 || (appTenantId !== tenantId && appTenantId !== 1)) {
    throw new AppError(404, 'This app is not offered to this device', 'appNotOffered');
  }
  return { appTenantId, appId };
}

