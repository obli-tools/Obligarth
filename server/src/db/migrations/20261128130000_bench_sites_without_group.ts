import type { Knex } from 'knex';

// =============================================================================
// Bench: a site without group in every target of its tenant (owner report of 28/11/2026)
// =============================================================================
// bench_station_sites (20261128100000_bench_station_owner) offered a site without group to the targets on a ROOT group
// of its tenant only: a station whose target is a sub-group (France > Magasin) saw none of the sites imported without
// a group. Such a site now belongs to every target of its tenant; the device enrolled there goes to the target's group
// (placementGroup, unchanged). Only that condition changes: same signature and columns, so CREATE OR REPLACE keeps the
// grants (EXECUTE revoked from PUBLIC, the station's role). bench_station_site_devices reads this function and follows.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last, a down that raises. Runs
// as obligarth_owner (server-migrate), after bench_station_owner.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- A site without group in every target of its tenant (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth.bench_station_sites(uuid, integer, uuid, text)') IS NULL THEN
    RAISE EXCEPTION 'bench_sites_without_group: apply the bench_station_owner migration first';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION obligarth.bench_station_sites(p_station uuid, p_tenant integer, p_site uuid, p_search text)
  RETURNS TABLE (tenant_id integer, id uuid, code text, name text, city text, group_id integer, group_path text, devices integer,
                 target_group_ids integer[])
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_pattern text;
BEGIN
  IF obligarth.ctx_actor() IS DISTINCT FROM 'i:bench-station:' || p_station::text THEN
    RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'bench_station_sites: the station itself only';
  END IF;
  IF p_tenant IS NULL AND p_site IS NULL THEN RETURN; END IF;
  IF p_search IS NOT NULL AND btrim(p_search) <> '' THEN
    v_pattern := '%' || replace(replace(replace(left(btrim(p_search), 100), '\', '\\'), '%', '\%'), '_', '\_') || '%';
  END IF;
  RETURN QUERY
    WITH s AS (
      SELECT si.tenant_id AS tid, si.id AS sid, si.code::text AS scode, si.name::text AS sname, si.city::text AS scity, si.group_id AS sgroup,
             ARRAY(SELECT t.group_id FROM obligarth.bench_station_targets t
                    WHERE t.station_id = p_station AND t.tenant_id = si.tenant_id AND t.suspended_at IS NULL
                      -- 28/11/2026: a site without group belongs to every target of its tenant (the device goes to the target's group).
                      AND (si.group_id IS NULL OR obligarth_private.bench_group_within(si.tenant_id, si.group_id, t.group_id))
                    ORDER BY t.group_id) AS tgs
        FROM obligarth.sites si
       WHERE si.archived_at IS NULL
         AND (p_site IS NULL OR si.id = p_site)
         AND (p_tenant IS NULL OR si.tenant_id = p_tenant)
         AND EXISTS (SELECT 1 FROM obligarth.bench_station_targets t0
                      WHERE t0.station_id = p_station AND t0.tenant_id = si.tenant_id AND t0.suspended_at IS NULL)
         AND (v_pattern IS NULL OR si.code ILIKE v_pattern ESCAPE '\' OR si.name ILIKE v_pattern ESCAPE '\'
              OR COALESCE(si.city, '') ILIKE v_pattern ESCAPE '\'))
    SELECT s.tid, s.sid, s.scode, s.sname, s.scity, s.sgroup,
           CASE WHEN s.sgroup IS NULL THEN NULL::text ELSE obligarth_private.bench_group_path(s.tid, s.sgroup) END,
           (SELECT count(*)::integer FROM obligarth.devices d
             WHERE d.tenant_id = s.tid AND d.site_id = s.sid AND d.enrollment_state <> 'unenrolled'
               AND EXISTS (SELECT 1 FROM unnest(s.tgs) AS r(gid) WHERE obligarth_private.bench_group_within(s.tid, d.group_id, r.gid))),
           s.tgs
      FROM s WHERE cardinality(s.tgs) > 0
     ORDER BY lower(s.scode), s.sid
     LIMIT 200;
END $$;

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('bench_sites_without_group cannot be rolled back: restore the backup taken before the upgrade');
}
