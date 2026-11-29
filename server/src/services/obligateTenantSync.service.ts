import { db } from '../db';
import { asNone, type DbActor } from '../db/context';
import { audit } from '../audit';
import { MASTER_TENANT_ID } from '@obligarth/shared';
import { tenantService } from './tenant.service';
import { logger } from '../utils/logger';

/**
 * Tenant synchronisation with Obligate (Obligate migration 030,
 * services/tenantSync.service.ts there): Obligate reads our tenants from
 * GET /api/auth/app-info (data.tenants, data.tenantSync 1) and pushes the
 * tenants created in another Obli tool:
 *   POST /api/auth/tenant-sync { action: 'tenant-upsert', tenant: { slug, name } }
 *   → 200 { success: true, data: { created } }
 *
 * The push only CREATES an empty tenant when its slug is unknown here
 * (case-insensitive): never a rename, never a deletion, never the master
 * tenant, no membership, no grant. The creation goes through tenantService.create
 * (default restrictions, first data key, apple-edge provisioning, entry
 * tenant.created in the master tenant's journal), as the actor
 * i:obligate-tenant-sync in the context 'none' — the only actor besides a
 * platform administrator that obligarth.tenant_create admits (migration
 * 20261129100000_tenant_create_obligate_sync). Tenant creation from the
 * console needs a platform administrator, no second factor and no approval:
 * this machine path grants nothing more than an empty tenant with defaults.
 *
 * The Bearer secret may be public (it may be the API key, see
 * verifyInboundBearer): the creations are capped (CREATE_CAP per hour, then
 * 429, which Obligate retries) and serialised in this process.
 */

/** Database actor of the creations made for Obligate (tenant_create admits it in the context 'none'). */
export const TENANT_SYNC_ACTOR: DbActor = { type: 'integration', name: 'obligate-tenant-sync' };

/** Contract with Obligate (SLUG_RE of its tenantSync.service.ts). */
export const TENANT_SYNC_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
const MASTER_SLUG = 'default';
/** tenants.name is varchar(200). */
const NAME_MAX = 200;

/** Creations through the synchronisation allowed per sliding hour (a leaked key cannot flood the registry). */
export const CREATE_CAP = { perHour: 30 };
const HOUR_MS = 60 * 60_000;

export type TenantUpsert = { ok: true; slug: string; name: string } | { ok: false; error: string };

/** The tenant of a push body, validated; never throws. */
export function parseTenantUpsert(body: unknown): TenantUpsert {
  const b = (body && typeof body === 'object' ? body : {}) as { action?: unknown; tenant?: unknown };
  if (b.action !== 'tenant-upsert') return { ok: false, error: 'Unsupported action' };
  const t = (b.tenant && typeof b.tenant === 'object' ? b.tenant : {}) as { slug?: unknown; name?: unknown };
  if (typeof t.slug !== 'string' || !TENANT_SYNC_SLUG_RE.test(t.slug)) return { ok: false, error: 'Invalid tenant slug' };
  if (t.slug.toLowerCase() === MASTER_SLUG) return { ok: false, error: 'The master tenant is not synchronised' };
  // eslint-disable-next-line no-control-regex
  const name = (typeof t.name === 'string' ? t.name : '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, NAME_MAX).trim();
  return { ok: true, slug: t.slug, name: name || t.slug };
}

export type UpsertResult = { kind: 'done'; created: boolean; tenantId: number | null } | { kind: 'throttled' };

/** Replaceable in the unit tests (no database there). */
export const deps = {
  /** Id of the tenant whose slug is `slug`, case-insensitive (integrations read the whole registry). */
  async findBySlug(slug: string): Promise<number | null> {
    const row = await db('tenants').whereRaw('lower(slug) = ?', [slug.toLowerCase()]).first('id') as { id: number } | undefined;
    return row ? Number(row.id) : null;
  },
  async create(data: { name: string; slug: string }, ip: string | undefined): Promise<number> {
    const auditCtx = await audit.fromDbActor(TENANT_SYNC_ACTOR, MASTER_TENANT_ID, { ip, route: 'POST /api/auth/tenant-sync' });
    const tenant = await tenantService.create(data, { auditCtx, ipAddress: ip });
    return tenant.id;
  },
  now: (): number => Date.now(),
};

let created: number[] = [];
let chain: Promise<unknown> = Promise.resolve();

function isUniqueViolation(err: unknown): boolean {
  return !!err && typeof err === 'object' && (err as { code?: unknown }).code === '23505';
}

async function upsertNow(t: { slug: string; name: string }, ip: string | undefined): Promise<UpsertResult> {
  return asNone(TENANT_SYNC_ACTOR, async () => {
    const existing = await deps.findBySlug(t.slug);
    if (existing !== null) return { kind: 'done', created: false, tenantId: existing };
    const now = deps.now();
    created = created.filter((at) => now - at < HOUR_MS);
    if (created.length >= CREATE_CAP.perHour) {
      logger.warn({ slug: t.slug, perHour: CREATE_CAP.perHour, ip }, 'Obligate tenant sync: creation cap reached — 429, Obligate retries');
      return { kind: 'throttled' };
    }
    try {
      const id = await deps.create({ name: t.name, slug: t.slug }, ip);
      created.push(now);
      logger.info({ tenantId: id, slug: t.slug }, 'Obligate tenant sync: tenant created');
      return { kind: 'done', created: true, tenantId: id };
    } catch (err) {
      // Created meanwhile (another process): nothing to do.
      if (isUniqueViolation(err)) return { kind: 'done', created: false, tenantId: await deps.findBySlug(t.slug) };
      throw err;
    }
  });
}

export const obligateTenantSync = {
  /** Creates the tenant when its slug is unknown; serialised (one push at a time in this process). */
  upsert(t: { slug: string; name: string }, ip?: string): Promise<UpsertResult> {
    const run = chain.then(() => upsertNow(t, ip));
    chain = run.catch(() => undefined);
    return run;
  },

  /** Test hook. */
  _reset(): void {
    created = [];
    chain = Promise.resolve();
  },
};
