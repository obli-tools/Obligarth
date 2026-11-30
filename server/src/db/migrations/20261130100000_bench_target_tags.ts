import type { Knex } from 'knex';

// =============================================================================
// Bench: the tags of a target (30/11/2026)
// =============================================================================
// bench_station_targets.device_tags: the tags the bench gives every device it prepares for this target (added to
// devices.tags, never removed), as soon as the provisioning knows its device (a conversion or « compléter les apps » at
// its plan, a new device at its enrollment), so a policy assigned to a dynamic group on the tag reaches the device
// before the bench installs its apps and grants its permissions. Set with the target (strict second factor, as every
// change of a target): the target's configuration is the decision, the bench applies it and writes it in the audit.
// 5 tags at most (the base), each 1 to 100 characters, trimmed, without control character (the route, as devices.tags).
// bench_station_admin_targets returns it (the console of the platform); the station does not read it.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last, a down that raises.
// Runs as obligarth_owner (server-migrate).
// =============================================================================

const UP = String.raw`-- =============================================================================
-- The tags of a bench target (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

ALTER TABLE obligarth.bench_station_targets
  ADD COLUMN device_tags text[] NOT NULL DEFAULT '{}'::text[],
  ADD CONSTRAINT bench_station_targets_device_tags_check CHECK (
    cardinality(device_tags) <= 5
    AND array_position(device_tags, NULL) IS NULL
    AND char_length(array_to_string(device_tags, '')) <= 500);

DROP FUNCTION obligarth.bench_station_admin_targets(uuid);
CREATE FUNCTION obligarth.bench_station_admin_targets(p_station uuid)
  RETURNS TABLE (tenant_id integer, tenant_name text, group_id integer, group_path text, role_policy text, allow_legacy_owner boolean,
                 name_prefix text, disable_dev_options boolean, suspended_at timestamptz, created_at timestamptz, created_by integer,
                 name_template text, suspended_by_platform boolean, device_tags text[])
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF obligarth.ctx_kind() IS DISTINCT FROM 'identity' OR NOT obligarth.ctx_actor_is_platform_admin() THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'bench_station_admin_targets: a platform administrator only';
  END IF;
  RETURN QUERY
    SELECT t.tenant_id, te.name::text, t.group_id, obligarth_private.bench_group_path(t.tenant_id, t.group_id), t.role_policy,
           t.allow_legacy_owner, t.name_prefix, t.disable_dev_options, t.suspended_at, t.created_at, t.created_by, t.name_template,
           t.suspended_by_platform, t.device_tags
      FROM obligarth.bench_station_targets t JOIN obligarth.tenants te ON te.id = t.tenant_id
     WHERE t.station_id = p_station ORDER BY te.name, t.group_id;
END $$;
REVOKE ALL ON FUNCTION obligarth.bench_station_admin_targets(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION obligarth.bench_station_admin_targets(uuid) TO obligarth;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('bench_target_tags cannot be rolled back: clear the tags of the targets from the console');
}
