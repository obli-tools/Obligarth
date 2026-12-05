import type { Knex } from 'knex';

// =============================================================================
// AppConfig specification of an app (P0-7 T7, M4 of the spec §3)
// =============================================================================
//   - app_config_specs (class tenant): the specification of the managed configuration of an app of the tenant, one
//     per app, from which the console generates the form of AppConfigEditor and against which the configuration of
//     an assignment is checked at the publication (shared validateAppConfig). Imported from an AppConfig XML file
//     (source 'appconfig_xml', raw_sha256 the SHA-256 of the file read; the strict XML reader of T7) or written by
//     hand ('manual'). spec: the shared AppConfigSpec (version 1, fields, groups), a JSON object of 256 KiB at most
//     once stored. Gone with the app (acs_app_fk).
//   The tenant and the app never change: the runtime role updates source, spec, raw_sha256, created_by and
//   updated_at (a specification replaced keeps its row).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for the table, rls_assert_clean()
// last. Runs as obligarth_owner (server-migrate), after p07_app_versions.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- AppConfig specification of an app (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regclass('obligarth.apps') IS NULL
     OR to_regclass('obligarth.users') IS NULL THEN
    RAISE EXCEPTION 'p07_app_config_specs: apply the RLS migrations and mdm_model_expand first';
  END IF;
END $$;

CREATE TABLE obligarth.app_config_specs (
  tenant_id   integer       NOT NULL DEFAULT obligarth.ctx_tenant()
              REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  app_id      integer       NOT NULL,
  source      varchar(16)   NOT NULL,
  spec        jsonb         NOT NULL,
  raw_sha256  char(64),
  created_by  integer       REFERENCES obligarth.users (id) ON DELETE SET NULL,
  updated_at  timestamptz   NOT NULL DEFAULT now(),
  CONSTRAINT app_config_specs_pkey PRIMARY KEY (tenant_id, app_id),
  CONSTRAINT acs_app_fk FOREIGN KEY (tenant_id, app_id)
    REFERENCES obligarth.apps (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT acs_source_check CHECK (source IN ('appconfig_xml', 'manual')),
  CONSTRAINT acs_spec_check CHECK (
        COALESCE(jsonb_typeof(spec) = 'object', false)
    AND pg_column_size(spec) <= 262144),
  CONSTRAINT acs_raw_sha256_check CHECK (raw_sha256 IS NULL OR raw_sha256 ~ '^[0-9a-f]{64}$'),
  -- An imported file says which one.
  CONSTRAINT acs_source_raw CHECK (source <> 'appconfig_xml' OR raw_sha256 IS NOT NULL)
);
SELECT obligarth_private.rls_apply('obligarth.app_config_specs', 'tenant', 'P0-7: AppConfig spec of an app');
-- The tenant and the app of a specification never change.
REVOKE UPDATE ON obligarth.app_config_specs FROM obligarth;
GRANT UPDATE (source, spec, raw_sha256, created_by, updated_at) ON obligarth.app_config_specs TO obligarth;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
