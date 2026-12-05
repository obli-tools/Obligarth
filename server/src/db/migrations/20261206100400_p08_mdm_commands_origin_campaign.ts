import type { Knex } from 'knex';

// =============================================================================
// OS update campaigns: the origin 'campaign' of an Apple command (P0-8 T9, M4 of the spec §3; D-OSU-3)
// =============================================================================
//   mdm_commands_origin_check admits 'campaign': the ScheduleOSUpdate a campaign step enqueues for a supervised
//   iOS 15 or 16 device (the fallback of the declaration softwareupdate.enforcement.specific, iOS 17 and later).
//   Through obligarth_private.widen_in_check (coordination socle: idempotent, never DROP/ADD by hand).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_assert_clean() last. Runs as
// obligarth_owner (server-migrate), after p08_updates_capability.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Origin 'campaign' of an Apple command (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.widen_in_check(regclass, text, text[])') IS NULL
     OR to_regclass('obligarth.mdm_commands') IS NULL
     OR to_regclass('obligarth.os_update_campaign_devices') IS NULL THEN
    RAISE EXCEPTION 'p08_mdm_commands_origin_campaign: apply mdm_commands, coordination_socle and p08_os_update_campaigns first';
  END IF;
END $$;

SELECT obligarth_private.widen_in_check('obligarth.mdm_commands', 'mdm_commands_origin_check', ARRAY['campaign']);

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
