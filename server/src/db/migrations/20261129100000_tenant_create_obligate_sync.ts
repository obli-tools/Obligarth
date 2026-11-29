import type { Knex } from 'knex';

// =============================================================================
// Tenant creation by Obligate's tenant synchronisation (Obligate migration 030)
// =============================================================================
// Obligate keeps a registry of the tenants of every Obli tool, keyed by slug, and pushes a tenant created in one tool
// to the others: POST /api/auth/tenant-sync { action: 'tenant-upsert', tenant: { slug, name } }
// (routes/obligateCallback.routes.ts, services/obligateTenantSync.service.ts). The tenant is created through the same
// path as a creation from the console (tenantService.create: default restrictions, first data key, apple-edge
// provisioning, entry tenant.created), so obligarth.tenant_create admits, besides an active platform administrator, the
// actor of that synchronisation alone: i:obligate-tenant-sync, in the context 'none' (the context of
// tenantService.create). No other integration, job or anonymous actor; the other Obligate routes (sign-in, user sync,
// app-info) act as i:obligate and stay refused. The function only INSERTS an empty tenant: no membership, no grant, no
// setting other than the defaults; deletion (tenant_delete) is unchanged (platform administrator only).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply untouched (no new table), the function
// keeps SET search_path = pg_catalog, pg_temp and EXECUTE revoked from PUBLIC, rls_assert_clean() last, a down that
// raises. Runs as obligarth_owner (server-migrate), after rls_foundation and rls_signed_context.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- tenant_create admits the Obligate tenant synchronisation (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth.tenant_create(text, text, jsonb)') IS NULL
     OR to_regprocedure('obligarth.ctx_actor()') IS NULL
     OR to_regprocedure('obligarth.ctx_kind()') IS NULL THEN
    RAISE EXCEPTION 'tenant_create_obligate_sync: apply the migrations rls_foundation and rls_signed_context first';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION obligarth.tenant_create(p_name text, p_slug text, p_restrictions jsonb) RETURNS integer
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_id integer;
BEGIN
  IF NOT (obligarth.ctx_actor_is_platform_admin()
          OR (COALESCE(obligarth.ctx_actor() = 'i:obligate-tenant-sync', false)
              AND COALESCE(obligarth.ctx_kind() = 'none', false))) THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'tenant_create: platform administrator or Obligate tenant sync required';
  END IF;
  INSERT INTO obligarth.tenants (name, slug, action_restrictions)
  VALUES (p_name, p_slug, COALESCE(p_restrictions, '{}'::jsonb))
  RETURNING id INTO v_id;
  RETURN v_id;
END $$;
REVOKE ALL ON FUNCTION obligarth.tenant_create(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION obligarth.tenant_create(text, text, jsonb) TO obligarth;

INSERT INTO obligarth_private.rls_registry (object_kind, object_name, rls_class, note) VALUES
  ('function', 'obligarth.tenant_create', 'definer',
   'tenant creation: an active platform administrator, or the Obligate tenant sync (i:obligate-tenant-sync, context none)')
ON CONFLICT (object_kind, object_name) DO UPDATE SET rls_class = EXCLUDED.rls_class, note = EXCLUDED.note;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('tenant_create_obligate_sync cannot be rolled back: restore the backup taken before the upgrade');
}
