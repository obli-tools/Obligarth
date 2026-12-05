import type { Knex } from 'knex';

// =============================================================================
// The reads of a DDM credential asset (P0-3 T9, §4.7, P03-D10)
// =============================================================================
//   - credential_issuances.asset_reads: how many times the data of the asset (GET /t/<key>/asset/<token>) was served;
//     three at most (the route refuses beyond, the CHECK bounds it). Pure expansion: 0 for the rows before.
//   - unique index (tenant_id, asset_token_hash) WHERE asset_token_hash IS NOT NULL: the route finds an issuance by
//     the SHA-256 of its token, within the tenant of the key of the URL (only the hash is stored, never the token).
// The table keeps its RLS class (tenant, rls_apply of p03_pki_model): a column changes nothing of its policies.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p03_issuance_prepared_at.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- credential_issuances.asset_reads (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.credential_issuances') IS NULL THEN
    RAISE EXCEPTION 'p03_pki_asset_reads: apply p03_pki_model first';
  END IF;
END $$;

ALTER TABLE obligarth.credential_issuances ADD COLUMN IF NOT EXISTS asset_reads integer NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'credential_issuances_asset_reads_check'
                    AND conrelid = 'obligarth.credential_issuances'::regclass) THEN
    ALTER TABLE obligarth.credential_issuances
      ADD CONSTRAINT credential_issuances_asset_reads_check CHECK (asset_reads BETWEEN 0 AND 3);
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS credential_issuances_asset_token
    ON obligarth.credential_issuances (tenant_id, asset_token_hash) WHERE asset_token_hash IS NOT NULL;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
