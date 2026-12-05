import { Router, type NextFunction, type Request, type Response } from 'express';
import { db } from '../../db';
import { asTenant, type DbActor } from '../../db/context';
import { audit } from '../../audit';
import { asTargetTenant } from '../../middleware/dbContext';
import { AppError } from '../../middleware/errorHandler';
import { permissionService } from '../../services/permission.service';
import { appRefOf, cancelRequest, listOffered, requestInstall } from '../apps/selfService';
import { resolveDevice } from './devices.routes';

// =============================================================================
// The routes of the self-service (P0-7 T4, spec §4.2).
// The console (support), mounted with the console API at /api/mdm, under
// /devices/:id/self-service: the device of the route with write access
// (resolveDevice(true)) and the device capability mdm:apps (as the app
// commands of a device):
//   GET    /                    the catalog of the device (SelfServiceCatalogItem[])
//   POST   /:appId/install      a request (Idempotency-Key admitted: the same
//                               request comes back); ?appTenantId=1 for an app
//                               of the master's library
//   DELETE /:appId/install      the request cancelled (409 once installed)
// Audit: app.self_service_requested, app.self_service_cancelled (standard,
// the app and the device). No guarded action (no step-up): a request touches
// one device and one app an administrator offered (spec §4.2), no approval
// (D5).
// The portal of the end user (P1-1): createSelfServicePortalRouter, a contract
// NOT mounted anywhere; P1-1 brings the authentication (resolvePrincipal) and
// mounts it on mdm.:
//   GET    /portal/v1/devices                                 the user's devices
//   GET    /portal/v1/devices/:uuid/catalog                   their catalog
//   POST   /portal/v1/devices/:uuid/catalog/:appUuid/install  a request (via portal)
//   DELETE /portal/v1/devices/:uuid/catalog/:appUuid/install  cancelled
// In the principal's tenant (asTenant); a device that is not the user's
// answers 404 like an unknown one.
// =============================================================================

const router = Router();

/** The device capability mdm:apps on the device of the route (a platform administrator passes). */
async function requireAppsCapability(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    if (req.session.role !== 'admin' && !(await permissionService.canUseCapability(req.session.userId!, req.mdmDevice!.id, false, 'mdm:apps'))) {
      next(new AppError(403, "Capability 'mdm:apps' not permitted for your team", 'capabilityMissing'));
      return;
    }
    next();
  } catch (err) { next(err); }
}

/** The Idempotency-Key header, checked (the request itself is idempotent: one active request per device and app). */
function checkIdempotencyKey(req: Request): void {
  const v = req.header('Idempotency-Key');
  if (v !== undefined && !/^[A-Za-z0-9_.-]{8,100}$/.test(v)) {
    throw new AppError(400, 'Idempotency-Key: 8 to 100 characters (letters, digits, . _ -)', 'invalidRequest');
  }
}

const BASE = '/devices/:id/self-service';
const deviceOfRoute = [resolveDevice(true), requireAppsCapability];

// GET /api/mdm/devices/:id/self-service
router.get(BASE, ...deviceOfRoute, async (req, res, next) => {
  try {
    const { id, tenantId } = req.mdmDevice!;
    const items = await asTargetTenant(req, tenantId, () => listOffered(db, tenantId, id));
    res.setHeader('Cache-Control', 'no-store');
    res.json({ data: items });
  } catch (err) { next(err); }
});

// POST /api/mdm/devices/:id/self-service/:appId/install[?appTenantId=1]
router.post(`${BASE}/:appId/install`, ...deviceOfRoute, async (req, res, next) => {
  try {
    checkIdempotencyKey(req);
    const { id, tenantId } = req.mdmDevice!;
    const ref = appRefOf(tenantId, req.params.appId, req.query.appTenantId);
    const out = await asTargetTenant(req, tenantId, async () => {
      const r = await db.transaction((trx) => requestInstall(trx, {
        tenantId, deviceId: id, ...ref, via: 'console', userId: Number(req.session.userId) || null,
      }));
      if (r.created) {
        await audit.append({
          tenantId, action: 'app.self_service_requested', target: { type: 'app', id: String(ref.appId), device: id },
          details: { deviceId: id, appId: ref.appId, appTenantId: ref.appTenantId, identifier: r.identifier, via: 'console', request: r.request.uuid },
        }, await audit.fromRequest(req, tenantId));
      }
      return r;
    });
    res.status(out.created ? 201 : 200).json({ data: out.request });
  } catch (err) { next(err); }
});

// DELETE /api/mdm/devices/:id/self-service/:appId/install[?appTenantId=1]
router.delete(`${BASE}/:appId/install`, ...deviceOfRoute, async (req, res, next) => {
  try {
    const { id, tenantId } = req.mdmDevice!;
    const ref = appRefOf(tenantId, req.params.appId, req.query.appTenantId);
    const out = await asTargetTenant(req, tenantId, async () => {
      const r = await db.transaction((trx) => cancelRequest(trx, { tenantId, deviceId: id, ...ref }));
      await audit.append({
        tenantId, action: 'app.self_service_cancelled', target: { type: 'app', id: String(ref.appId), device: id },
        details: { deviceId: id, appId: ref.appId, appTenantId: ref.appTenantId, identifier: r.identifier, via: 'console', request: r.request.uuid },
      }, await audit.fromRequest(req, tenantId));
      return r;
    });
    res.json({ data: out.request });
  } catch (err) { next(err); }
});

export default router;

// ── The portal of the end user (P1-1 contract, not mounted) ─────────────────

/** Who calls the portal: an end user of a tenant (P1-1 authenticates them); null: not signed in (401). */
export interface SelfServicePrincipal { tenantId: number; endUserId: number }

/** The actor of the database context and of the audit of the portal. */
const PORTAL_ACTOR: DbActor = Object.freeze({ type: 'anonymous', name: 'portal' }) as DbActor;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const deviceNotFound = (): AppError => new AppError(404, 'Device not found', 'deviceNotFound');

export interface PortalDeviceView { uuid: string; name: string; platform: string; model: string | null; osVersion: string | null }

/**
 * The router of the self-service portal (P1-1), NOT mounted: resolvePrincipal authenticates the end user (P1-1); each
 * route runs in the principal's tenant (asTenant), on the user's own devices only (devices.end_user_id): any other
 * device, of the tenant or not, answers the same 404.
 */
export function createSelfServicePortalRouter(resolvePrincipal: (req: Request) => Promise<SelfServicePrincipal | null>): Router {
  const portal = Router();

  async function principalOf(req: Request): Promise<SelfServicePrincipal> {
    const p = await resolvePrincipal(req);
    if (!p || !Number.isSafeInteger(p.tenantId) || p.tenantId <= 0 || !Number.isSafeInteger(p.endUserId) || p.endUserId <= 0) {
      throw new AppError(401, 'Not signed in', 'unauthorized');
    }
    return { tenantId: p.tenantId, endUserId: p.endUserId };
  }

  /** The user's device of the route (by uuid), in the tenant's context. */
  async function ownDevice(p: SelfServicePrincipal, rawUuid: unknown): Promise<number> {
    if (typeof rawUuid !== 'string' || !UUID_RE.test(rawUuid)) throw deviceNotFound();
    const d = await db('devices').where({ tenant_id: p.tenantId, uuid: rawUuid.toLowerCase(), end_user_id: p.endUserId })
      .whereNot('enrollment_state', 'unenrolled').first('id') as { id: number } | undefined;
    if (!d) throw deviceNotFound();
    return Number(d.id);
  }

  /** The app of the route (by uuid): the tenant's own or one of the master's library shared with it (RLS of apps). */
  async function appOf(p: SelfServicePrincipal, rawUuid: unknown): Promise<{ appTenantId: number; appId: number }> {
    const notOffered = new AppError(404, 'This app is not offered to this device', 'appNotOffered');
    if (typeof rawUuid !== 'string' || !UUID_RE.test(rawUuid)) throw notOffered;
    const a = await db('apps').where({ uuid: rawUuid.toLowerCase() }).whereIn('tenant_id', [...new Set([p.tenantId, 1])])
      .first('id', 'tenant_id', 'target_tenant_ids') as { id: number; tenant_id: number; target_tenant_ids: number[] | null } | undefined;
    if (!a || (Number(a.tenant_id) !== p.tenantId && !(a.target_tenant_ids ?? []).map(Number).includes(p.tenantId))) throw notOffered;
    return { appTenantId: Number(a.tenant_id), appId: Number(a.id) };
  }

  const handle = (fn: (req: Request, p: SelfServicePrincipal) => Promise<{ status?: number; body: unknown }>) =>
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const p = await principalOf(req);
        const out = await asTenant(p.tenantId, PORTAL_ACTOR, async () => {
          // The end user of the principal, still one of the tenant (deleted: nothing of the portal answers).
          if (!(await db('end_users').where({ tenant_id: p.tenantId, id: p.endUserId }).first('id'))) throw new AppError(401, 'Not signed in', 'unauthorized');
          return fn(req, p);
        });
        res.setHeader('Cache-Control', 'no-store');
        res.status(out.status ?? 200).json(out.body);
      } catch (err) { next(err); }
    };

  const auditCtx = () => audit.system('anonymous', 'portal');

  portal.get('/portal/v1/devices', handle(async (_req, p) => {
    const rows = await db('devices').where({ tenant_id: p.tenantId, end_user_id: p.endUserId }).whereNot('enrollment_state', 'unenrolled')
      .orderBy('id').limit(100).select('uuid', 'label', 'platform', 'model_name', 'os_version') as
      Array<{ uuid: string; label: string | null; platform: string; model_name: string | null; os_version: string | null }>;
    const data: PortalDeviceView[] = rows.map((r) => ({ uuid: r.uuid, name: r.label ?? '', platform: r.platform, model: r.model_name, osVersion: r.os_version }));
    return { body: { data } };
  }));

  portal.get('/portal/v1/devices/:uuid/catalog', handle(async (req, p) => {
    const deviceId = await ownDevice(p, req.params.uuid);
    return { body: { data: await listOffered(db, p.tenantId, deviceId) } };
  }));

  portal.post('/portal/v1/devices/:uuid/catalog/:appUuid/install', handle(async (req, p) => {
    checkIdempotencyKey(req);
    const deviceId = await ownDevice(p, req.params.uuid);
    const ref = await appOf(p, req.params.appUuid);
    const r = await db.transaction((trx) => requestInstall(trx, { tenantId: p.tenantId, deviceId, ...ref, via: 'portal', endUserId: p.endUserId }));
    if (r.created) {
      await audit.append({
        tenantId: p.tenantId, action: 'app.self_service_requested', target: { type: 'app', id: String(ref.appId), device: deviceId },
        details: { deviceId, appId: ref.appId, appTenantId: ref.appTenantId, identifier: r.identifier, via: 'portal', endUserId: p.endUserId, request: r.request.uuid },
      }, auditCtx());
    }
    return { status: r.created ? 201 : 200, body: { data: r.request } };
  }));

  portal.delete('/portal/v1/devices/:uuid/catalog/:appUuid/install', handle(async (req, p) => {
    const deviceId = await ownDevice(p, req.params.uuid);
    const ref = await appOf(p, req.params.appUuid);
    const r = await db.transaction((trx) => cancelRequest(trx, { tenantId: p.tenantId, deviceId, ...ref }));
    await audit.append({
      tenantId: p.tenantId, action: 'app.self_service_cancelled', target: { type: 'app', id: String(ref.appId), device: deviceId },
      details: { deviceId, appId: ref.appId, appTenantId: ref.appTenantId, identifier: r.identifier, via: 'portal', endUserId: p.endUserId, request: r.request.uuid },
    }, auditCtx());
    return { body: { data: r.request } };
  }));

  return portal;
}
