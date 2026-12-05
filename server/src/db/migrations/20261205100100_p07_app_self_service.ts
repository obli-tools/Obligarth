import type { Knex } from 'knex';

// =============================================================================
// Self-service install requests (P0-7 T2, M2 of the spec §3; D2, D3, D4, D5)
// =============================================================================
//   - app_install_requests (class tenant): a request to install an app assigned as 'available' on a device, made by
//     its end user (requested_via 'portal', the contract of the portal, P1-1) or by the support (requested_via
//     'console'). One active request per (device, app) (air_active_uq); a request leaves 'active' for good:
//       removed_by_user  the user deleted the app (ManagedApplicationList): never installed again (P0-7 §11);
//       withdrawn        the assignment 'available' went away (D4: the app is removed as a required one);
//       cancelled        cancelled by the support or the user before or after the install.
//     state_at says since when. The app is one of the tenant's own, or one of the master tenant's library shared
//     with it (app_tenant_id 1): air_owner.
//   References:
//     air_device_fk     the device of the tenant, gone with it (composite key);
//     air_end_user_fk   the end user of the tenant who asked (portal), NULL once the end user is deleted (ON DELETE
//                       SET NULL of that column only, PostgreSQL 15+);
//     the app           NOT a foreign key: the app may be the master tenant's (app_tenant_id 1), and a key whose
//                       columns hold no tenant_id on the child side is refused by rls_audit (rule 10: a reference
//                       across tenants). Checked instead by the trigger app_install_requests_check (SECURITY
//                       INVOKER: the app must be visible to the tenant, its own or shared with it, under the RLS of
//                       apps; errcode 23503, constraint air_app_fk, as a foreign key would answer), and the requests
//                       of an app are removed with it by app_install_requests_app_cleanup (AFTER DELETE ON apps,
//                       SECURITY DEFINER: a master app's requests live in the other tenants).
//   air_requester: a request from the portal names its end user at its creation (the trigger), a console request
//   never names one (the CHECK); a portal request keeps its row once its end user is deleted (the CHECK admits the
//   NULL left by air_end_user_fk, where the spec's equality would make the deletion of an end user fail).
//   The tenant, the uuid, the device, the app, the channel and the requesters never change: the runtime role updates
//   state and state_at only.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for the table, functions with
// SET search_path = pg_catalog, pg_temp and EXECUTE revoked from PUBLIC, the definer registered, rls_assert_clean()
// last. Runs as obligarth_owner (server-migrate), after p07_app_store_metadata.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Self-service install requests (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regclass('obligarth.devices') IS NULL
     OR to_regclass('obligarth.apps') IS NULL
     OR to_regclass('obligarth.users') IS NULL
     OR to_regclass('obligarth.end_users') IS NULL THEN
    RAISE EXCEPTION 'p07_app_self_service: apply the RLS migrations and mdm_model_expand first';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint c
                  WHERE c.conrelid = 'obligarth.end_users'::regclass AND c.conname = 'end_users_tenant_id_id_unique'
                    AND c.contype = 'u') THEN
    RAISE EXCEPTION 'p07_app_self_service: end_users_tenant_id_id_unique is missing';
  END IF;
END $$;

-- 1. app_install_requests ----------------------------------------------------------------
CREATE TABLE obligarth.app_install_requests (
  id                     bigserial     PRIMARY KEY,
  uuid                   uuid          NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  tenant_id              integer       NOT NULL DEFAULT obligarth.ctx_tenant()
                         REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  device_id              integer       NOT NULL,
  app_tenant_id          integer       NOT NULL,
  app_id                 integer       NOT NULL,
  requested_via          varchar(8)    NOT NULL,
  requested_by_user      integer       REFERENCES obligarth.users (id) ON DELETE SET NULL,
  requested_by_end_user  integer,
  state                  varchar(16)   NOT NULL DEFAULT 'active',
  state_at               timestamptz   NOT NULL DEFAULT now(),
  created_at             timestamptz   NOT NULL DEFAULT now(),
  CONSTRAINT app_install_requests_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT air_device_fk FOREIGN KEY (tenant_id, device_id)
    REFERENCES obligarth.devices (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT air_end_user_fk FOREIGN KEY (tenant_id, requested_by_end_user)
    REFERENCES obligarth.end_users (tenant_id, id) ON DELETE SET NULL (requested_by_end_user),
  CONSTRAINT air_requested_via_check CHECK (requested_via IN ('portal', 'console')),
  CONSTRAINT air_state_check CHECK (state IN ('active', 'removed_by_user', 'withdrawn', 'cancelled')),
  CONSTRAINT air_owner CHECK (app_tenant_id = tenant_id OR app_tenant_id = 1),
  -- A console request never names an end user; a portal request names its own at its creation (the trigger below),
  -- NULL afterwards only when that end user was deleted (air_end_user_fk).
  CONSTRAINT air_requester CHECK (requested_via = 'portal' OR requested_by_end_user IS NULL)
);
-- One active request per device and app.
CREATE UNIQUE INDEX air_active_uq ON obligarth.app_install_requests (tenant_id, device_id, app_tenant_id, app_id)
  WHERE state = 'active';
-- The requests of a device (the self-service catalog of a device, the resolution).
CREATE INDEX app_install_requests_device ON obligarth.app_install_requests (tenant_id, device_id, state);
-- The requests of an app (its page; the cleanup when the app is deleted).
CREATE INDEX app_install_requests_app ON obligarth.app_install_requests (app_tenant_id, app_id);
SELECT obligarth_private.rls_apply('obligarth.app_install_requests', 'tenant', 'P0-7: self-service install requests');
-- The identity of a request never changes: its state only.
REVOKE UPDATE ON obligarth.app_install_requests FROM obligarth;
GRANT UPDATE (state, state_at) ON obligarth.app_install_requests TO obligarth;

-- 2. The app of a request: visible to the tenant (its own, or the master's shared with it) ----------------------
CREATE FUNCTION obligarth.app_install_requests_check() RETURNS trigger
  LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' AND NEW.requested_via = 'portal' AND NEW.requested_by_end_user IS NULL THEN
    RAISE EXCEPTION USING ERRCODE = '23514', CONSTRAINT = 'air_requester', TABLE = 'app_install_requests',
      SCHEMA = 'obligarth', MESSAGE = 'app_install_requests: a request from the portal names its end user';
  END IF;
  IF TG_OP = 'INSERT' OR NEW.app_tenant_id IS DISTINCT FROM OLD.app_tenant_id OR NEW.app_id IS DISTINCT FROM OLD.app_id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    IF NOT EXISTS (SELECT 1 FROM obligarth.apps a
                    WHERE a.tenant_id = NEW.app_tenant_id AND a.id = NEW.app_id
                      AND (a.tenant_id = NEW.tenant_id OR a.target_tenant_ids @> ARRAY[NEW.tenant_id])) THEN
      RAISE EXCEPTION USING ERRCODE = '23503', CONSTRAINT = 'air_app_fk', TABLE = 'app_install_requests',
        SCHEMA = 'obligarth',
        MESSAGE = format('app_install_requests: app (%s, %s) is not an app of tenant %s', NEW.app_tenant_id, NEW.app_id, NEW.tenant_id);
    END IF;
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION obligarth.app_install_requests_check() FROM PUBLIC;
COMMENT ON FUNCTION obligarth.app_install_requests_check() IS
  'P0-7: the app of a self-service request is one of its tenant (own or shared by the master), a portal request names its end user';
CREATE TRIGGER app_install_requests_check BEFORE INSERT OR UPDATE ON obligarth.app_install_requests
  FOR EACH ROW EXECUTE FUNCTION obligarth.app_install_requests_check();

-- 3. The requests of an app removed with it (every tenant: a master app is shared) ------------------------------
CREATE FUNCTION obligarth.app_install_requests_app_cleanup() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM obligarth.app_install_requests r WHERE r.app_tenant_id = OLD.tenant_id AND r.app_id = OLD.id;
  RETURN OLD;
END $$;
REVOKE ALL ON FUNCTION obligarth.app_install_requests_app_cleanup() FROM PUBLIC;
COMMENT ON FUNCTION obligarth.app_install_requests_app_cleanup() IS
  'P0-7: the self-service requests of a deleted app removed with it, in every tenant (in place of a foreign key)';
CREATE TRIGGER apps_install_requests_cleanup AFTER DELETE ON obligarth.apps
  FOR EACH ROW EXECUTE FUNCTION obligarth.app_install_requests_app_cleanup();
INSERT INTO obligarth_private.rls_registry (object_kind, object_name, rls_class, note) VALUES
  ('function', 'obligarth.app_install_requests_app_cleanup', 'definer',
   'P0-7: trigger of apps, removes the self-service requests of a deleted app in every tenant (master library)');

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
