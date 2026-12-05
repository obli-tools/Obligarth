import type { Knex } from 'knex';

// =============================================================================
// The EST connectors (P0-3 T10, §4.9, P03-D4)
// =============================================================================
//   - pki_connectors.est_url: the base URL of the EST server (RFC 7030, …/.well-known/est with an optional label) of a
//     connector of kind 'est'; https only, and only for that kind (pki_connectors_est_url_kind).
//   - pki_connectors_est_no_secret: the brain never keeps the RA identity of an EST connector. Its PKCS#12 and password
//     are relayed once to apple-edge (PUT …/credential-cas/{ref}/ra-identity), which seals the key; secret_enc stays
//     NULL for that kind.
//   - The anchors of the client PKI are the connector's ca_chain_pem (ca_sha256: the first one), as for the other kinds.
// No EST connector could be created before this slice (the service answered 400 est_not_available): the checks hold
// on every existing row. The table keeps its RLS class (tenant, rls_apply of p03_pki_model).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p03_pki_asset_reads.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- pki_connectors.est_url (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regclass('obligarth.pki_connectors') IS NULL THEN
    RAISE EXCEPTION 'p03_est_connector: apply p03_pki_model first';
  END IF;
END $$;

ALTER TABLE obligarth.pki_connectors ADD COLUMN IF NOT EXISTS est_url varchar(500);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'pki_connectors_est_url_check'
                    AND conrelid = 'obligarth.pki_connectors'::regclass) THEN
    ALTER TABLE obligarth.pki_connectors
      ADD CONSTRAINT pki_connectors_est_url_check CHECK (est_url IS NULL OR est_url ~ '^https://[^[:space:][:cntrl:]]+$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'pki_connectors_est_url_kind'
                    AND conrelid = 'obligarth.pki_connectors'::regclass) THEN
    ALTER TABLE obligarth.pki_connectors
      ADD CONSTRAINT pki_connectors_est_url_kind CHECK ((kind = 'est') = (est_url IS NOT NULL));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'pki_connectors_est_no_secret'
                    AND conrelid = 'obligarth.pki_connectors'::regclass) THEN
    ALTER TABLE obligarth.pki_connectors
      ADD CONSTRAINT pki_connectors_est_no_secret CHECK (kind <> 'est' OR secret_enc IS NULL);
  END IF;
END $$;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
