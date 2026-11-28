import type { Knex } from 'knex';

// =============================================================================
// Bench: the agent served is « latest » (owner decision of 28/11/2026)
// =============================================================================
// servedRelease (bench/apk.service.ts) serves the version a platform administrator pinned, else the highest version not
// withdrawn whose signer is admitted. The pin set by hand until now (bench_served) is cleared once, so the bench serves
// the latest version; a pin can still be set again from the console (PUT /api/admin/bench/release), and unpinned
// (releaseId null). Data only: no table, no function, no grant changes. Rules of the specs README §3: SQL by
// String.raw, no question mark, rls_assert_clean() last, a down that raises. Runs as obligarth_owner (server-migrate).
// =============================================================================

const UP = String.raw`-- =============================================================================
-- The bench serves the latest agent (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.legacy_agent_releases') IS NULL THEN
    RAISE EXCEPTION 'bench_release_latest: apply the legacy_agent migrations first';
  END IF;
END $$;

UPDATE obligarth.legacy_agent_releases SET bench_served = false WHERE bench_served;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('bench_release_latest cannot be rolled back: pin the version again from the console');
}
