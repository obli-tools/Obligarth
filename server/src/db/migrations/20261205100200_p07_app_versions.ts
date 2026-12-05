import type { Knex } from 'knex';

// =============================================================================
// Internal apps: the kind apk, the versions of an internal app (P0-7 T4 and T8, M3 of the spec §3; D6, D8, D9)
// =============================================================================
//   a) apps_kind_check admits 'apk' (an APK of the bridge agent, out of Play), through
//      obligarth_private.widen_in_check (S3 brick: idempotent, never DROP/ADD by hand). An 'apk' app is of the family
//      android (apps_kind_family: 'apk' is not one of the Apple kinds) and its identifier a package name, without
//      store id, licence 'none', never shared (apps_android_identifier: only a 'play' app is shared).
//   b) apps_internal_rules: an internal app ('enterprise': an IPA of the client's Enterprise programme or ad hoc;
//      'apk') has no store id, no licence and is never shared by the master tenant (the IPA comes from the client:
//      P0-7 §11, programme Enterprise). Added NOT VALID then validated (no 'enterprise' app could be created before
//      P0-7: APPLE_APP_KINDS_MVP; the precondition says which rows would refuse it). apps_store_id_check is left as
//      it is (app_store and custom only).
//   c) app_versions (class tenant): the versions of an internal app, an IPA ('ipa', stored by content under
//      CUSTOM_DIR/app-files/<tenant>/<sha256>.ipa, T4) or an APK of the bridge agent ('apk', the package of
//      legacy_agent_packages it is, T8: app_versions_apk_pkg). What the server read from the file: bundle_version
//      (CFBundleVersion, or the versionCode of an APK), short_version, minimum_os_version, supported_platforms, the
//      signing (an IPA: {teamId, teamName, profileName, profileKind, profileExpiresAt, certExpiresAt, certSha256};
//      an APK: {signerSha256}) and the UDIDs of an ad hoc profile (1000 at most). One file once per app
//      (app_versions_sha_uq); one published version per app at most (app_versions_one_published: found by the
//      partial index, without a circular key from apps). States: uploaded → published → withdrawn (the service);
//      published_at and withdrawn_at say when.
//      The package of an APK version is held: a package named by a version cannot be deleted (NO ACTION rather than
//      the spec's RESTRICT: same refusal for a direct deletion, checked at the end of the statement so that the
//      deletion of a tenant, which cascades to both tables, still goes through).
//      The tenant, the uuid, the app, the file and what was read from it never change: the runtime role updates
//      state, published_at and withdrawn_at only.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for the table, rls_assert_clean()
// last. Runs as obligarth_owner (server-migrate), after p07_app_self_service.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Internal apps: kind apk, versions (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
DECLARE v_bad integer;
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regprocedure('obligarth_private.widen_in_check(regclass, text, text[])') IS NULL
     OR to_regclass('obligarth.apps') IS NULL
     OR to_regclass('obligarth.legacy_agent_packages') IS NULL
     OR to_regclass('obligarth.users') IS NULL THEN
    RAISE EXCEPTION 'p07_app_versions: apply the RLS migrations, mdm_model_expand, legacy_agent and coordination_socle first';
  END IF;
  -- apps_kind_family ranks 'apk' in the family android, apps_android_identifier admits it: both as written by
  -- mdm_model_expand and android_junction.
  IF NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid = 'obligarth.apps'::regclass
                    AND c.conname = 'apps_kind_family'
                    AND pg_get_constraintdef(c.oid) LIKE '%platform_family%apple%app_store%custom%enterprise%'
                    AND pg_get_constraintdef(c.oid) NOT LIKE '%apk%') THEN
    RAISE EXCEPTION 'p07_app_versions: apps_kind_family differs from mdm_model_expand';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conrelid = 'obligarth.apps'::regclass
                    AND c.conname = 'apps_android_identifier' AND c.convalidated) THEN
    RAISE EXCEPTION 'p07_app_versions: apps_android_identifier (android_junction) is missing';
  END IF;
  SELECT count(*) INTO v_bad FROM obligarth.apps a
   WHERE a.kind = 'enterprise' AND (a.store_id IS NOT NULL OR a.license_mode <> 'none' OR a.target_tenant_ids IS NOT NULL);
  IF v_bad > 0 THEN
    RAISE EXCEPTION 'p07_app_versions: % enterprise app(s) with a store id, a licence or shared: apps_internal_rules would refuse them', v_bad;
  END IF;
END $$;

-- a) The kind apk ------------------------------------------------------------------------
SELECT obligarth_private.widen_in_check('obligarth.apps', 'apps_kind_check', ARRAY['apk']);

-- b) The rules of an internal app --------------------------------------------------------
ALTER TABLE obligarth.apps
  ADD CONSTRAINT apps_internal_rules CHECK (
    kind NOT IN ('enterprise', 'apk')
    OR (store_id IS NULL AND license_mode = 'none' AND target_tenant_ids IS NULL)) NOT VALID;
ALTER TABLE obligarth.apps VALIDATE CONSTRAINT apps_internal_rules;

-- c) app_versions ------------------------------------------------------------------------
CREATE TABLE obligarth.app_versions (
  id                   serial          PRIMARY KEY,
  uuid                 uuid            NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  tenant_id            integer         NOT NULL DEFAULT obligarth.ctx_tenant()
                       REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  app_id               integer         NOT NULL,
  file_kind            varchar(4)      NOT NULL,
  sha256               char(64)        NOT NULL,
  size_bytes           bigint          NOT NULL,
  bundle_version       varchar(64)     NOT NULL,
  short_version        varchar(64),
  minimum_os_version   varchar(32),
  supported_platforms  varchar(16)[]   NOT NULL DEFAULT '{}',
  signing              jsonb           NOT NULL DEFAULT '{}',
  provisioned_udids    varchar(64)[],
  legacy_package_id    uuid,
  state                varchar(12)     NOT NULL DEFAULT 'uploaded',
  created_by           integer         REFERENCES obligarth.users (id) ON DELETE SET NULL,
  created_at           timestamptz     NOT NULL DEFAULT now(),
  published_at         timestamptz,
  withdrawn_at         timestamptz,
  CONSTRAINT app_versions_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT app_versions_sha_uq UNIQUE (tenant_id, app_id, sha256),
  CONSTRAINT app_versions_app_fk FOREIGN KEY (tenant_id, app_id)
    REFERENCES obligarth.apps (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT app_versions_pkg_fk FOREIGN KEY (tenant_id, legacy_package_id)
    REFERENCES obligarth.legacy_agent_packages (tenant_id, id),
  CONSTRAINT app_versions_file_kind_check CHECK (file_kind IN ('ipa', 'apk')),
  CONSTRAINT app_versions_sha256_check CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT app_versions_size_check CHECK (size_bytes BETWEEN 1 AND 4294967296),
  CONSTRAINT app_versions_bundle_version_check CHECK (btrim(bundle_version) <> '' AND bundle_version !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT app_versions_short_version_check CHECK (short_version IS NULL OR short_version !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT app_versions_minimum_os_check CHECK (minimum_os_version IS NULL OR minimum_os_version ~ '^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$'),
  CONSTRAINT app_versions_platforms_check CHECK (
        supported_platforms <@ ARRAY['ios', 'ipados', 'macos', 'tvos', 'visionos', 'android']::varchar[]
    AND array_position(supported_platforms, NULL) IS NULL),
  CONSTRAINT app_versions_signing_check CHECK (
        COALESCE(jsonb_typeof(signing) = 'object', false)
    AND pg_column_size(signing) <= 16384),
  CONSTRAINT app_versions_udids_check CHECK (
        provisioned_udids IS NULL
     OR (cardinality(provisioned_udids) <= 1000 AND array_position(provisioned_udids, NULL) IS NULL)),
  CONSTRAINT app_versions_apk_pkg CHECK ((file_kind = 'apk') = (legacy_package_id IS NOT NULL)),
  CONSTRAINT app_versions_state_check CHECK (state IN ('uploaded', 'published', 'withdrawn')),
  -- A published version says since when; a withdrawn one too.
  CONSTRAINT app_versions_state_dates CHECK (
        (state <> 'published' OR published_at IS NOT NULL)
    AND (state <> 'withdrawn' OR withdrawn_at IS NOT NULL))
);
-- One published version per app (the version delivered).
CREATE UNIQUE INDEX app_versions_one_published ON obligarth.app_versions (tenant_id, app_id) WHERE state = 'published';
-- The package of an APK version (the deletion of a package checks it; the reconciliation of the bridge agent).
CREATE INDEX app_versions_package ON obligarth.app_versions (tenant_id, legacy_package_id) WHERE legacy_package_id IS NOT NULL;
-- The quota of a tenant (D6) and the garbage collection of the files (mdm.apps-files-gc, T9): the files of a tenant.
CREATE INDEX app_versions_sha256 ON obligarth.app_versions (tenant_id, sha256);
SELECT obligarth_private.rls_apply('obligarth.app_versions', 'tenant', 'P0-7: internal app versions (IPA, APK)');
-- What a version is never changes: its state only.
REVOKE UPDATE ON obligarth.app_versions FROM obligarth;
GRANT UPDATE (state, published_at, withdrawn_at) ON obligarth.app_versions TO obligarth;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
