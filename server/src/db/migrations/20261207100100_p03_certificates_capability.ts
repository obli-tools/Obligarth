import type { Knex } from 'knex';

// =============================================================================
// Capability mdm.certificates.manage in the admin permission set (P0-3 T1, §4.3, P03-D2)
// =============================================================================
//   - mdm.certificates.manage (shared/src/capabilities.ts, last of TENANT_CAPABILITIES): create, change and retire the
//     CA connectors and the credential templates, renew and revoke the issued certificates (reading them needs settings
//     or this one). A tenant administrator holds every capability already (requireTenantCapability); the admin set
//     shows it in its matrix, as mdm.updates.manage. The client sets (approver, auditor) do not get it.
// Idempotent (a set that holds it already is left alone). The trigger permission_sets_privilege_change records a
// destructive capability only (devices.manage): nothing here.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p03_pki_model.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Capability mdm.certificates.manage in the admin set (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.permission_sets') IS NULL
     OR to_regclass('obligarth.pki_connectors') IS NULL THEN
    RAISE EXCEPTION 'p03_certificates_capability: apply the base schema and p03_pki_model first';
  END IF;
END $$;

UPDATE obligarth.permission_sets SET capabilities = capabilities || '["mdm.certificates.manage"]'::jsonb
 WHERE slug = 'admin' AND NOT capabilities @> '["mdm.certificates.manage"]'::jsonb;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
