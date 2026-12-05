import type { Knex } from 'knex';

// =============================================================================
// OS update campaigns (P0-8 T1, M2 of the spec §3)
// =============================================================================
// Four tables of class tenant (tenant_id DEFAULT ctx_tenant(), UNIQUE (tenant_id, id), composite foreign keys
// (tenant_id, x) as the neighbouring tables):
//   - os_update_campaigns: a campaign pushes a target version of an OS family through rings. State with its dates
//     (running => started_at, completed => completed_at, cancelled => cancelled_at; pause_reason set exactly when
//     paused), the emergency stop (enforcement_withdrawn), the thresholds of the automatic advance and pause, the
//     approval and the sizes approved (plan_snapshot). One active campaign of a given name per tenant.
//   - os_update_campaign_rings: 1 to 5 rings per campaign (position), start mode, observation, relative deadline
//     (offset in days, local time) and the computed deadline, a timestamp without a time zone (TargetLocalDateTime).
//   - os_update_ring_targets: what a ring targets. Instead of the generic trigger check_scope_reference (which does not
//     know the dynamic groups), one nullable column per scope with its composite foreign key (ON DELETE CASCADE: a
//     deleted group, dynamic group or device leaves the ring) and a CHECK: exactly the column of the scope, none for
//     'remainder'. 'remainder' on the last ring only is a rule of the service.
//   - os_update_campaign_devices: the state of each device in a campaign (PK (campaign_id, device_id)); a reason is a
//     code only (^[a-z][a-z0-9_]*$: os_below_17 has digits), never a text of the device; active is false once the
//     campaign is over or the device unenrolled, and a
//     device is in one active campaign at most (a partial unique index: two enforcement declarations never coexist).
// mdm_change_ledger_kind_check admits the two governed kinds of P0-8 (shared POLICY_PUBLISH_KINDS: os_campaign_launch,
// os_campaign_ring_start), by widen_in_check: the launch goes through the governed change of the requests
// mdm_policy_publish (coordination P0 §2).
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for each table, rls_assert_clean() last.
// Runs as obligarth_owner (server-migrate), after p08_os_catalog.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- OS update campaigns (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regprocedure('obligarth_private.widen_in_check(regclass, text, text[])') IS NULL
     OR to_regclass('obligarth.smart_groups') IS NULL
     OR to_regclass('obligarth.mdm_change_ledger') IS NULL
     OR to_regclass('obligarth.os_releases') IS NULL THEN
    RAISE EXCEPTION 'p08_os_update_campaigns: apply the RLS migrations, p05_smart_groups, lot_r_recommendations and p08_os_catalog first';
  END IF;
END $$;

-- 1. os_update_campaigns -----------------------------------------------------------------
CREATE TABLE obligarth.os_update_campaigns (
  id                     serial         PRIMARY KEY,
  uuid                   uuid           NOT NULL DEFAULT gen_random_uuid() UNIQUE,
  tenant_id              integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                         REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  name                   varchar(200)   NOT NULL,
  os_family              varchar(16)    NOT NULL DEFAULT 'iOS',
  target_version         varchar(32)    NOT NULL,
  target_build           varchar(32),
  details_url            varchar(2000),
  state                  varchar(16)    NOT NULL DEFAULT 'draft',
  enforcement_withdrawn  boolean        NOT NULL DEFAULT false,
  pause_reason           varchar(32),
  current_ring           smallint,
  auto_advance           boolean        NOT NULL DEFAULT true,
  advance_success_ratio  numeric(3,2)   NOT NULL DEFAULT 0.90,
  pause_failure_ratio    numeric(3,2)   NOT NULL DEFAULT 0.10,
  min_grace_days         smallint       NOT NULL DEFAULT 2,
  approval_id            integer,                              -- pending_approvals.id (the launch)
  plan_snapshot          jsonb,
  created_by             integer        REFERENCES obligarth.users (id) ON DELETE SET NULL,
  updated_by             integer        REFERENCES obligarth.users (id) ON DELETE SET NULL,
  created_at             timestamptz    NOT NULL DEFAULT now(),
  updated_at             timestamptz    NOT NULL DEFAULT now(),
  started_at             timestamptz,
  completed_at           timestamptz,
  cancelled_at           timestamptz,
  CONSTRAINT os_update_campaigns_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT os_update_campaigns_name_check CHECK (btrim(name) <> '' AND name !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT os_update_campaigns_os_family_check CHECK (os_family IN ('iOS', 'macOS', 'tvOS', 'visionOS')),
  CONSTRAINT os_update_campaigns_target_version_check CHECK (target_version ~ '^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$'),
  CONSTRAINT os_update_campaigns_target_build_check CHECK (target_build IS NULL OR target_build ~ '^[0-9A-Za-z]{1,32}$'),
  CONSTRAINT os_update_campaigns_details_url_check CHECK (details_url IS NULL OR details_url ~ '^https://[^[:space:][:cntrl:]]+$'),
  CONSTRAINT os_update_campaigns_state_check CHECK (state IN ('draft', 'scheduled', 'running', 'paused', 'completed', 'cancelled')),
  CONSTRAINT os_update_campaigns_pause_reason_check CHECK (pause_reason IS NULL OR pause_reason IN ('manual', 'failure_threshold', 'tenant_frozen')),
  CONSTRAINT os_update_campaigns_current_ring_check CHECK (current_ring IS NULL OR current_ring BETWEEN 1 AND 5),
  CONSTRAINT os_update_campaigns_ratios_check CHECK (
        advance_success_ratio BETWEEN 0 AND 1 AND pause_failure_ratio BETWEEN 0 AND 1),
  CONSTRAINT os_update_campaigns_min_grace_days_check CHECK (min_grace_days BETWEEN 0 AND 90),
  CONSTRAINT os_update_campaigns_plan_snapshot_check CHECK (
        plan_snapshot IS NULL OR (jsonb_typeof(plan_snapshot) = 'object' AND pg_column_size(plan_snapshot) <= 65536)),
  CONSTRAINT os_update_campaigns_state_dates CHECK (
        (state <> 'running' OR started_at IS NOT NULL)
    AND (state <> 'completed' OR completed_at IS NOT NULL)
    AND (state <> 'cancelled' OR cancelled_at IS NOT NULL)),
  CONSTRAINT os_update_campaigns_pause_state CHECK ((pause_reason IS NOT NULL) = (state = 'paused'))
);
-- One campaign of a given name among the campaigns not over, per tenant.
CREATE UNIQUE INDEX os_update_campaigns_active_name ON obligarth.os_update_campaigns (tenant_id, lower(name))
  WHERE state NOT IN ('completed', 'cancelled');
CREATE INDEX os_update_campaigns_tenant_state ON obligarth.os_update_campaigns (tenant_id, state);
SELECT obligarth_private.rls_apply('obligarth.os_update_campaigns', 'tenant');
COMMENT ON TABLE obligarth.os_update_campaigns IS 'P0-8: OS update campaigns';

-- 2. os_update_campaign_rings ------------------------------------------------------------
CREATE TABLE obligarth.os_update_campaign_rings (
  id                    serial         PRIMARY KEY,
  tenant_id             integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                        REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  campaign_id           integer        NOT NULL,
  position              smallint       NOT NULL,
  name                  varchar(64)    NOT NULL,
  start_mode            varchar(8)     NOT NULL DEFAULT 'manual',
  start_at              timestamptz,
  soak_days             smallint       NOT NULL DEFAULT 0,
  deadline_offset_days  smallint       NOT NULL,
  deadline_time         time           NOT NULL DEFAULT '18:00',
  deadline_local        timestamp,
  state                 varchar(16)    NOT NULL DEFAULT 'pending',
  started_at            timestamptz,
  completed_at          timestamptz,
  CONSTRAINT os_update_campaign_rings_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT os_update_campaign_rings_position_unique UNIQUE (campaign_id, position),
  CONSTRAINT os_update_campaign_rings_campaign_fk FOREIGN KEY (tenant_id, campaign_id)
    REFERENCES obligarth.os_update_campaigns (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_campaign_rings_position_check CHECK (position BETWEEN 1 AND 5),
  CONSTRAINT os_update_campaign_rings_name_check CHECK (btrim(name) <> '' AND name !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT os_update_campaign_rings_start_mode_check CHECK (start_mode IN ('manual', 'auto')),
  CONSTRAINT os_update_campaign_rings_soak_days_check CHECK (soak_days BETWEEN 0 AND 30),
  CONSTRAINT os_update_campaign_rings_deadline_offset_check CHECK (deadline_offset_days BETWEEN 0 AND 90),
  CONSTRAINT os_update_campaign_rings_state_check CHECK (state IN ('pending', 'active', 'completed', 'skipped')),
  CONSTRAINT os_update_campaign_rings_state_dates CHECK (
        (state <> 'active' OR started_at IS NOT NULL)
    AND (state <> 'completed' OR completed_at IS NOT NULL))
);
SELECT obligarth_private.rls_apply('obligarth.os_update_campaign_rings', 'tenant');
COMMENT ON TABLE obligarth.os_update_campaign_rings IS 'P0-8: rings of an OS update campaign';

-- 3. os_update_ring_targets --------------------------------------------------------------
CREATE TABLE obligarth.os_update_ring_targets (
  id              serial         PRIMARY KEY,
  tenant_id       integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                  REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  ring_id         integer        NOT NULL,
  target_scope    varchar(16)    NOT NULL,
  group_id        integer,
  smart_group_id  integer,
  device_id       integer,
  CONSTRAINT os_update_ring_targets_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT os_update_ring_targets_ring_fk FOREIGN KEY (tenant_id, ring_id)
    REFERENCES obligarth.os_update_campaign_rings (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_ring_targets_group_fk FOREIGN KEY (tenant_id, group_id)
    REFERENCES obligarth.device_groups (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_ring_targets_smart_group_fk FOREIGN KEY (tenant_id, smart_group_id)
    REFERENCES obligarth.smart_groups (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_ring_targets_device_fk FOREIGN KEY (tenant_id, device_id)
    REFERENCES obligarth.devices (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_ring_targets_scope_check CHECK (
       (target_scope = 'remainder'   AND group_id IS NULL     AND smart_group_id IS NULL     AND device_id IS NULL)
    OR (target_scope = 'group'       AND group_id IS NOT NULL AND smart_group_id IS NULL     AND device_id IS NULL)
    OR (target_scope = 'smart_group' AND group_id IS NULL     AND smart_group_id IS NOT NULL AND device_id IS NULL)
    OR (target_scope = 'device'      AND group_id IS NULL     AND smart_group_id IS NULL     AND device_id IS NOT NULL))
);
-- A target once per ring (the scope CHECK leaves one non null column at most).
CREATE UNIQUE INDEX os_update_ring_targets_unique ON obligarth.os_update_ring_targets
  (ring_id, target_scope, COALESCE(group_id, smart_group_id, device_id, 0));
-- The cascades of a deleted group, dynamic group or device.
CREATE INDEX os_update_ring_targets_group ON obligarth.os_update_ring_targets (tenant_id, group_id) WHERE group_id IS NOT NULL;
CREATE INDEX os_update_ring_targets_smart_group ON obligarth.os_update_ring_targets (tenant_id, smart_group_id) WHERE smart_group_id IS NOT NULL;
CREATE INDEX os_update_ring_targets_device ON obligarth.os_update_ring_targets (tenant_id, device_id) WHERE device_id IS NOT NULL;
SELECT obligarth_private.rls_apply('obligarth.os_update_ring_targets', 'tenant');
COMMENT ON TABLE obligarth.os_update_ring_targets IS 'P0-8: targets of a ring of an OS update campaign';

-- 4. os_update_campaign_devices ----------------------------------------------------------
CREATE TABLE obligarth.os_update_campaign_devices (
  tenant_id           integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                      REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  campaign_id         integer        NOT NULL,
  device_id           integer        NOT NULL,
  ring_id             integer        NOT NULL,
  state               varchar(16)    NOT NULL DEFAULT 'waiting',
  reason              varchar(48),
  deadline_local      timestamp,
  os_version_at_join  varchar(32),
  joined_at           timestamptz    NOT NULL DEFAULT now(),
  offered_at          timestamptz,
  updated_at_device   timestamptz,
  last_status_at      timestamptz,
  state_at            timestamptz    NOT NULL DEFAULT now(),
  active              boolean        NOT NULL DEFAULT true,
  CONSTRAINT os_update_campaign_devices_pkey PRIMARY KEY (campaign_id, device_id),
  CONSTRAINT os_update_campaign_devices_campaign_fk FOREIGN KEY (tenant_id, campaign_id)
    REFERENCES obligarth.os_update_campaigns (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_campaign_devices_ring_fk FOREIGN KEY (tenant_id, ring_id)
    REFERENCES obligarth.os_update_campaign_rings (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_campaign_devices_device_fk FOREIGN KEY (tenant_id, device_id)
    REFERENCES obligarth.devices (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT os_update_campaign_devices_state_check CHECK (state IN ('waiting', 'ineligible', 'excluded', 'scheduled',
    'acknowledged', 'downloading', 'prepared', 'installing', 'failed', 'updated', 'overdue', 'left')),
  CONSTRAINT os_update_campaign_devices_reason_check CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]*$'),
  CONSTRAINT os_update_campaign_devices_os_version_check CHECK (os_version_at_join IS NULL OR os_version_at_join !~ '[\x01-\x1f\x7f]')
);
-- A device is in one active campaign at most.
CREATE UNIQUE INDEX os_update_campaign_devices_one_active ON obligarth.os_update_campaign_devices (tenant_id, device_id) WHERE active;
CREATE INDEX os_update_campaign_devices_campaign_state ON obligarth.os_update_campaign_devices (tenant_id, campaign_id, state);
CREATE INDEX os_update_campaign_devices_ring ON obligarth.os_update_campaign_devices (tenant_id, ring_id);
CREATE INDEX os_update_campaign_devices_device ON obligarth.os_update_campaign_devices (tenant_id, device_id);
SELECT obligarth_private.rls_apply('obligarth.os_update_campaign_devices', 'tenant');
COMMENT ON TABLE obligarth.os_update_campaign_devices IS 'P0-8: devices of an OS update campaign';

-- 5. The governed kinds of P0-8 in the ledger ---------------------------------------------
SELECT obligarth_private.widen_in_check('obligarth.mdm_change_ledger', 'mdm_change_ledger_kind_check',
  ARRAY['os_campaign_launch', 'os_campaign_ring_start']);

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
