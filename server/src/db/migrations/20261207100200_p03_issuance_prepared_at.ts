import type { Knex } from 'knex';

// =============================================================================
// When an issuance was prepared (P0-3 T5, §4.4 point 7, §4.6)
// =============================================================================
//   - credential_issuances.prepared_at: set when the preparation sealed the challenge (state ready). The limiter of the
//     preparations (500 per minute and per tenant) counts the rows prepared within the last minute; state_at cannot
//     serve, a ready issuance moves on to delivering within seconds. Pure expansion: NULL for the rows before.
//   - index (tenant_id, prepared_at) WHERE prepared_at IS NOT NULL: the count of the limiter.
// The table keeps its RLS class (tenant, rls_apply of p03_pki_model): a column changes nothing of its policies.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p03_certificates_capability.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- credential_issuances.prepared_at (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.credential_issuances') IS NULL THEN
    RAISE EXCEPTION 'p03_issuance_prepared_at: apply p03_pki_model first';
  END IF;
END $$;

ALTER TABLE obligarth.credential_issuances ADD COLUMN IF NOT EXISTS prepared_at timestamptz;

CREATE INDEX IF NOT EXISTS credential_issuances_prepared_at
    ON obligarth.credential_issuances (tenant_id, prepared_at) WHERE prepared_at IS NOT NULL;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
