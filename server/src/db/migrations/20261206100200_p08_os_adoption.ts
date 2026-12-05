import type { Knex } from 'knex';

// =============================================================================
// Adoption of OS versions (P0-8 T1, M3 of the spec §3)
// =============================================================================
//   - os_adoption_snapshots (class tenant): the number of devices per day, platform and bucket of a tenant (a version
//     x.y.z, or patch:<age> for Android: the age of the security patch level). Written once a day by the adoption task
//     (T2), purged after 400 days (OS_UPDATE_LIMITS.adoptionRetentionDays, mdm/inventory/retention.ts).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate).
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Adoption of OS versions (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regclass('obligarth.tenants') IS NULL THEN
    RAISE EXCEPTION 'p08_os_adoption: apply the base schema and the RLS migrations first';
  END IF;
END $$;

CREATE TABLE obligarth.os_adoption_snapshots (
  tenant_id  integer      NOT NULL DEFAULT obligarth.ctx_tenant()
             REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  day        date         NOT NULL,
  platform   varchar(16)  NOT NULL,
  bucket     varchar(32)  NOT NULL,
  devices    integer      NOT NULL,
  CONSTRAINT os_adoption_snapshots_pkey PRIMARY KEY (tenant_id, day, platform, bucket),
  CONSTRAINT os_adoption_snapshots_platform_check CHECK (platform ~ '^[a-z]{2,16}$'),
  CONSTRAINT os_adoption_snapshots_bucket_check CHECK (bucket ~ '^[0-9A-Za-z:.<>+_-]{1,32}$'),
  CONSTRAINT os_adoption_snapshots_devices_check CHECK (devices >= 0)
);
-- The purge of the oldest days, every tenant at once.
CREATE INDEX os_adoption_snapshots_day ON obligarth.os_adoption_snapshots (day);
SELECT obligarth_private.rls_apply('obligarth.os_adoption_snapshots', 'tenant');
COMMENT ON TABLE obligarth.os_adoption_snapshots IS 'P0-8: daily adoption of OS versions per tenant';

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
