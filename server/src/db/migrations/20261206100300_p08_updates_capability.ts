import type { Knex } from 'knex';

// =============================================================================
// Capability mdm.updates.manage in the admin permission set (P0-8 T1, M4; coordination P0 §3.2)
// =============================================================================
//   - mdm.updates.manage (shared/src/capabilities.ts, last of TENANT_CAPABILITIES): create, launch, pause, resume and
//     cancel the OS update campaigns, and their emergency stop (reading them needs no capability). A tenant administrator
//     holds every capability already (requireTenantCapability); the admin set shows it in its matrix, as
//     mdm.privacy.manage (privacy_capability). The client sets (approver, auditor) do not get it.
// Idempotent (a set that holds it already is left alone). The trigger permission_sets_privilege_change records a
// destructive capability only (devices.manage): nothing here.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p08_os_update_campaigns.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Capability mdm.updates.manage in the admin set (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.permission_sets') IS NULL
     OR to_regclass('obligarth.os_update_campaigns') IS NULL THEN
    RAISE EXCEPTION 'p08_updates_capability: apply the base schema and p08_os_update_campaigns first';
  END IF;
END $$;

UPDATE obligarth.permission_sets SET capabilities = capabilities || '["mdm.updates.manage"]'::jsonb
 WHERE slug = 'admin' AND NOT capabilities @> '["mdm.updates.manage"]'::jsonb;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
