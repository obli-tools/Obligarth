import type { Knex } from 'knex';

// =============================================================================
// App Store metadata cache (P0-7 T1, M1 of the spec §3; D1, D10)
// =============================================================================
//   - app_store_metadata (class catalog): the public metadata of an App Store app in a storefront (its Adam ID, its
//     bundle id, name, seller, icon, platforms, minimum OS, version, free or paid), as a provider gave it ('itunes':
//     the iTunes Search API, interim; 'abm_metadata': the Apps and Books Metadata API of the E4 prerequisite). Public
//     data, common to the platform (the same class as legacy_agent_releases): read by every context, written by the
//     identity context only, and by a tenant through app_store_metadata_upsert. Never a tenant's data: the provider
//     is only sent the search term and the country (storeSearch.ts, T1).
//       icon_url  HTTPS on *.mzstatic.com only (the provider drops any other icon; the CHECK refuses it anyway);
//       raw       the provider's record, kept for the refresh (64 KiB at most once stored);
//       fetched_at the last time the provider gave the row (the refresh task, mdm.apps-metadata, reads it).
//   - obligarth.app_store_metadata_upsert(p_rows jsonb): a search or a lookup of a tenant (a console request, a task
//     of a tenant) feeds the cache: 200 rows at most per call, each validated by the CHECKs of the table, a row given
//     twice in one call kept once (the last one), an existing row replaced and its fetched_at set to now(). SECURITY
//     DEFINER (the catalog class lets the runtime role write in the identity context only), callable in a tenant or
//     an identity context, never without a context. Returns the number of rows written.
// The tenant setting apps.storefront (default 'fr', D10) is a row of the settings table (shared APP_SETTINGS_KEYS):
// no migration.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for the table, function with
// SET search_path = pg_catalog, pg_temp (rls_audit 11b), EXECUTE revoked from PUBLIC and granted to the runtime role,
// registered as a definer, rls_assert_clean() last. Runs as obligarth_owner (server-migrate).
// =============================================================================

const UP = String.raw`-- =============================================================================
-- App Store metadata cache (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regprocedure('obligarth.ctx_kind()') IS NULL
     OR to_regclass('obligarth.apps') IS NULL THEN
    RAISE EXCEPTION 'p07_app_store_metadata: apply the RLS migrations and mdm_model_expand first';
  END IF;
END $$;

-- 1. app_store_metadata ------------------------------------------------------------------
CREATE TABLE obligarth.app_store_metadata (
  store_id             varchar(20)    NOT NULL,
  storefront           char(2)        NOT NULL,
  bundle_id            varchar(255),
  name                 varchar(255)   NOT NULL,
  seller               varchar(255),
  icon_url             varchar(1024),
  supported_platforms  varchar(16)[]  NOT NULL DEFAULT '{}',
  minimum_os_version   varchar(32),
  version              varchar(64),
  free                 boolean,
  provider             varchar(16)    NOT NULL,
  raw                  jsonb          NOT NULL DEFAULT '{}',
  fetched_at           timestamptz    NOT NULL DEFAULT now(),
  CONSTRAINT app_store_metadata_pkey PRIMARY KEY (store_id, storefront),
  CONSTRAINT app_store_metadata_store_id_check CHECK (store_id ~ '^[0-9]{1,20}$'),
  CONSTRAINT app_store_metadata_storefront_check CHECK (storefront ~ '^[a-z]{2}$'),
  CONSTRAINT app_store_metadata_bundle_id_check CHECK (bundle_id IS NULL OR bundle_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'),
  CONSTRAINT app_store_metadata_name_check CHECK (btrim(name) <> '' AND name !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT app_store_metadata_icon_url_check CHECK (icon_url IS NULL OR icon_url ~ '^https://[a-z0-9-]+\.mzstatic\.com/'),
  CONSTRAINT app_store_metadata_platforms_check CHECK (
        supported_platforms <@ ARRAY['ios', 'ipados', 'macos', 'tvos', 'visionos']::varchar[]
    AND array_position(supported_platforms, NULL) IS NULL),
  CONSTRAINT app_store_metadata_provider_check CHECK (provider IN ('itunes', 'abm_metadata')),
  CONSTRAINT app_store_metadata_raw_check CHECK (
        COALESCE(jsonb_typeof(raw) = 'object', false)
    AND pg_column_size(raw) <= 65536)
);
-- The refresh (mdm.apps-metadata, T1): the oldest rows first.
CREATE INDEX app_store_metadata_fetched ON obligarth.app_store_metadata (fetched_at);
-- A lookup by bundle id (a custom app pasted by its identifier).
CREATE INDEX app_store_metadata_bundle ON obligarth.app_store_metadata (bundle_id, storefront) WHERE bundle_id IS NOT NULL;
SELECT obligarth_private.rls_apply('obligarth.app_store_metadata', 'catalog', 'P0-7: public App Store metadata');
COMMENT ON TABLE obligarth.app_store_metadata IS 'P0-7: public App Store metadata';

-- 2. The cache fed by a tenant ----------------------------------------------------------
-- p_rows: a JSON array of objects {storeId, storefront, bundleId, name, seller, iconUrl, supportedPlatforms,
-- minimumOsVersion, version, free, provider, raw}. Each value is checked by the CHECKs of the table (a bad row fails
-- the whole call: the caller validated it first, a refusal here is a defect). Returns the number of rows written.
CREATE FUNCTION obligarth.app_store_metadata_upsert(p_rows jsonb) RETURNS integer
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_n integer;
BEGIN
  IF obligarth.ctx_kind() IS NULL OR obligarth.ctx_kind() NOT IN ('tenant', 'identity') THEN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = 'app_store_metadata_upsert: a tenant or an identity context only';
  END IF;
  IF p_rows IS NULL OR jsonb_typeof(p_rows) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'app_store_metadata_upsert: an array of rows is expected';
  END IF;
  IF jsonb_array_length(p_rows) = 0 THEN
    RETURN 0;
  END IF;
  IF jsonb_array_length(p_rows) > 200 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'app_store_metadata_upsert: 200 rows at most per call';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_rows) e WHERE jsonb_typeof(e) IS DISTINCT FROM 'object'
                OR jsonb_typeof(e -> 'storeId') IS DISTINCT FROM 'string'
                OR jsonb_typeof(e -> 'storefront') IS DISTINCT FROM 'string'
                OR jsonb_typeof(e -> 'supportedPlatforms') NOT IN ('array', 'null')   -- absent: NULL, admitted
                OR jsonb_typeof(e -> 'raw') NOT IN ('object', 'null')) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'app_store_metadata_upsert: a row is not an object of the expected shape';
  END IF;

  INSERT INTO obligarth.app_store_metadata AS m
         (store_id, storefront, bundle_id, name, seller, icon_url, supported_platforms, minimum_os_version, version,
          free, provider, raw, fetched_at)
  SELECT DISTINCT ON (r.store_id, r.storefront)
         r.store_id, r.storefront, r.bundle_id, r.name, r.seller, r.icon_url,
         COALESCE(r.supported_platforms, '{}'::varchar[]), r.minimum_os_version, r.version, r.free, r.provider,
         COALESCE(r.raw, '{}'::jsonb), now()
    FROM (SELECT e.n,
                 e.v ->> 'storeId'          AS store_id,
                 e.v ->> 'storefront'       AS storefront,
                 e.v ->> 'bundleId'         AS bundle_id,
                 e.v ->> 'name'             AS name,
                 e.v ->> 'seller'           AS seller,
                 e.v ->> 'iconUrl'          AS icon_url,
                 CASE WHEN jsonb_typeof(e.v -> 'supportedPlatforms') = 'array'
                      THEN ARRAY(SELECT CAST(p AS varchar(16)) FROM jsonb_array_elements_text(e.v -> 'supportedPlatforms') p)
                 END                        AS supported_platforms,
                 e.v ->> 'minimumOsVersion' AS minimum_os_version,
                 e.v ->> 'version'          AS version,
                 CAST(e.v ->> 'free' AS boolean) AS free,
                 e.v ->> 'provider'         AS provider,
                 CASE WHEN jsonb_typeof(e.v -> 'raw') = 'object' THEN e.v -> 'raw' END AS raw
            FROM jsonb_array_elements(p_rows) WITH ORDINALITY AS e(v, n)) r
   ORDER BY r.store_id, r.storefront, r.n DESC
  ON CONFLICT (store_id, storefront) DO UPDATE SET
         bundle_id = EXCLUDED.bundle_id, name = EXCLUDED.name, seller = EXCLUDED.seller, icon_url = EXCLUDED.icon_url,
         supported_platforms = EXCLUDED.supported_platforms, minimum_os_version = EXCLUDED.minimum_os_version,
         version = EXCLUDED.version, free = EXCLUDED.free, provider = EXCLUDED.provider, raw = EXCLUDED.raw,
         fetched_at = EXCLUDED.fetched_at;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END $$;
REVOKE ALL ON FUNCTION obligarth.app_store_metadata_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION obligarth.app_store_metadata_upsert(jsonb) TO obligarth;
COMMENT ON FUNCTION obligarth.app_store_metadata_upsert(jsonb) IS
  'P0-7: the App Store metadata cache fed by a tenant or identity context (200 rows at most, checked by the table)';
INSERT INTO obligarth_private.rls_registry (object_kind, object_name, rls_class, note) VALUES
  ('function', 'obligarth.app_store_metadata_upsert', 'definer',
   'P0-7: public App Store metadata written from a tenant context (catalog class: identity writes only)');

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
