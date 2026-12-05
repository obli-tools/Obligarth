import type { Knex } from 'knex';

// =============================================================================
// Dynamic certificates: data model of the brain (P0-3 T1, spec §3.1)
// =============================================================================
// Three tables of class tenant (tenant_id DEFAULT ctx_tenant(), UNIQUE (tenant_id, id), composite foreign keys
// (tenant_id, x) as the neighbouring tables):
//   - pki_connectors: a certificate authority the tenant issues from. 'internal' (the CA of apple-edge, edge_ca_ref),
//     'scep_external' (an outside SCEP server, its challenge none, static or fetched from NDES) and 'est' (optional,
//     through apple-edge). secret_enc is sealed by the vault (NDES password, static challenge or EST RA identity): the
//     form of the seal is checked as s_token_enc; the fields of each kind are checked by kind_fields.
//   - credential_templates: what a device certificate looks like (subject and SAN with the policy variables, key,
//     usages, validity, renewal), for SCEP or ACME (EC keys and hardware binding for ACME only). platforms is a subset
//     of {apple, android}; the service refuses android until P0-9 is delivered.
//   - credential_issuances: one certificate prepared for a device, for a profile version (artifact_key, artifact_hash)
//     and a generation. The challenge is sealed and transient: it exists only while the issuance is ready or delivering
//     (challenge_live). A device deleted takes its issuances away.
// mdm_artifacts.credential_refs: the templates an artifact cites (pure expansion, as secret_refs).
// integration_deadline_items_kind_check admits 'pki_ca' (the expiry of a CA of a connector), by widen_in_check.
// Rules of the specs README §3: SQL by String.raw, no question mark, rls_apply for each table, rls_assert_clean() last.
// Runs as obligarth_owner (server-migrate), after the P0-8 migrations.
// =============================================================================

const UP = String.raw`-- =============================================================================
-- Dynamic certificates: connectors, templates, issuances (run as obligarth_owner)
-- =============================================================================
SET LOCAL search_path = pg_catalog, pg_temp;

DO $$
BEGIN
  IF to_regprocedure('obligarth_private.rls_apply(regclass, text, text)') IS NULL
     OR to_regprocedure('obligarth_private.widen_in_check(regclass, text, text[])') IS NULL
     OR to_regclass('obligarth.mdm_artifacts') IS NULL
     OR to_regclass('obligarth.integration_deadline_items') IS NULL
     OR to_regclass('obligarth.devices') IS NULL THEN
    RAISE EXCEPTION 'p03_pki_model: apply the RLS migrations, mdm_model_expand, apple_tenants and coordination_socle first';
  END IF;
END $$;

-- 1. pki_connectors ----------------------------------------------------------------------
CREATE TABLE obligarth.pki_connectors (
  id               uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                   REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  kind             varchar(16)    NOT NULL,
  label            varchar(100)   NOT NULL,
  state            varchar(16)    NOT NULL DEFAULT 'provisioning',
  state_at         timestamptz    NOT NULL DEFAULT now(),
  last_error_code  varchar(64),
  edge_ca_ref      uuid,
  ca_chain_pem     text,
  ca_sha256        char(64),
  ca_not_after     timestamptz,
  scep_url         varchar(500),
  challenge_mode   varchar(8)     NOT NULL DEFAULT 'none',
  ndes_admin_url   varchar(500),
  ndes_username    varchar(256),
  secret_enc       text,
  created_by       integer        REFERENCES obligarth.users (id) ON DELETE SET NULL,
  created_at       timestamptz    NOT NULL DEFAULT now(),
  updated_at       timestamptz    NOT NULL DEFAULT now(),
  CONSTRAINT pki_connectors_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT pki_connectors_kind_check CHECK (kind IN ('internal', 'scep_external', 'est')),
  CONSTRAINT pki_connectors_label_check CHECK (btrim(label) <> '' AND label !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT pki_connectors_state_check CHECK (state IN ('provisioning', 'active', 'error', 'disabled', 'retired')),
  CONSTRAINT pki_connectors_last_error_code_check CHECK (last_error_code IS NULL OR last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  CONSTRAINT pki_connectors_challenge_mode_check CHECK (challenge_mode IN ('none', 'static', 'ndes')),
  CONSTRAINT pki_connectors_ca_sha256_check CHECK (ca_sha256 IS NULL OR ca_sha256 ~ '^[0-9a-f]{64}$'),
  CONSTRAINT pki_connectors_ca_chain_pem_check CHECK (ca_chain_pem IS NULL OR (length(ca_chain_pem) <= 65536
        AND ca_chain_pem LIKE '-----BEGIN CERTIFICATE-----%')),
  CONSTRAINT pki_connectors_scep_url_check CHECK (scep_url IS NULL OR scep_url ~ '^https{0,1}://[^[:space:][:cntrl:]]+$'),
  CONSTRAINT pki_connectors_ndes_admin_url_check CHECK (ndes_admin_url IS NULL OR ndes_admin_url ~ '^https://[^[:space:][:cntrl:]]+$'),
  CONSTRAINT pki_connectors_ndes_username_check CHECK (ndes_username IS NULL OR (btrim(ndes_username) <> '' AND ndes_username !~ '[\x01-\x1f\x7f]')),
  CONSTRAINT pki_connectors_secret_enc_sealed CHECK (secret_enc IS NULL OR secret_enc ~
    '^v1:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]*:[A-Za-z0-9_-]{22}$'),
  -- The fields of each kind: internal and est hold no SCEP address nor NDES; an active one has its reference in
  -- apple-edge. scep_external holds its address and no edge reference; NDES needs its page and account; a connector
  -- without challenge holds no secret. internal holds no secret (apple-edge issues its challenges).
  CONSTRAINT pki_connectors_kind_fields CHECK (
    CASE kind
      WHEN 'internal' THEN scep_url IS NULL AND challenge_mode = 'none' AND ndes_admin_url IS NULL AND ndes_username IS NULL
                           AND secret_enc IS NULL AND (state <> 'active' OR edge_ca_ref IS NOT NULL)
      WHEN 'est' THEN scep_url IS NULL AND challenge_mode = 'none' AND ndes_admin_url IS NULL AND ndes_username IS NULL
                      AND (state <> 'active' OR edge_ca_ref IS NOT NULL)
      WHEN 'scep_external' THEN scep_url IS NOT NULL AND edge_ca_ref IS NULL
                      AND ((challenge_mode = 'ndes') = (ndes_admin_url IS NOT NULL AND ndes_username IS NOT NULL))
                      AND (challenge_mode = 'ndes' OR (ndes_admin_url IS NULL AND ndes_username IS NULL))
                      AND (challenge_mode <> 'none' OR secret_enc IS NULL)
      ELSE false
    END)
);
CREATE INDEX pki_connectors_tenant_state ON obligarth.pki_connectors (tenant_id, state);
SELECT obligarth_private.rls_apply('obligarth.pki_connectors', 'tenant');
COMMENT ON TABLE obligarth.pki_connectors IS 'P0-3: certificate authorities a tenant issues device certificates from';

-- 2. credential_templates ----------------------------------------------------------------
CREATE TABLE obligarth.credential_templates (
  id                     uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id              integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                         REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  connector_id           uuid           NOT NULL,
  label                  varchar(100)   NOT NULL,
  protocol               varchar(8)     NOT NULL,
  platforms              text[]         NOT NULL DEFAULT '{apple}',
  subject                jsonb          NOT NULL DEFAULT '[]',
  san                    jsonb          NOT NULL DEFAULT '{}',
  key_type               varchar(20)    NOT NULL DEFAULT 'RSA',
  key_size               integer        NOT NULL DEFAULT 2048,
  key_usage              integer        NOT NULL DEFAULT 5,
  eku                    text[]         NOT NULL DEFAULT '{1.3.6.1.5.5.7.3.2}',
  validity_days          integer        NOT NULL DEFAULT 365,
  renew_before_days      integer        NOT NULL DEFAULT 30,
  hardware_bound         boolean        NOT NULL DEFAULT false,
  attest                 boolean        NOT NULL DEFAULT false,
  key_extractable        boolean        NOT NULL DEFAULT false,
  allow_all_apps_access  boolean        NOT NULL DEFAULT false,
  include_ca_anchor      boolean        NOT NULL DEFAULT true,
  extra_anchor_pem       text,
  state                  varchar(8)     NOT NULL DEFAULT 'active',
  created_by             integer        REFERENCES obligarth.users (id) ON DELETE SET NULL,
  created_at             timestamptz    NOT NULL DEFAULT now(),
  updated_at             timestamptz    NOT NULL DEFAULT now(),
  CONSTRAINT credential_templates_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT credential_templates_connector_fk FOREIGN KEY (tenant_id, connector_id)
    REFERENCES obligarth.pki_connectors (tenant_id, id),
  CONSTRAINT credential_templates_label_check CHECK (btrim(label) <> '' AND label !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT credential_templates_protocol_check CHECK (protocol IN ('scep', 'acme')),
  CONSTRAINT credential_templates_platforms_check CHECK (
        cardinality(platforms) BETWEEN 1 AND 2 AND platforms <@ ARRAY['apple', 'android']::text[]),
  CONSTRAINT credential_templates_subject_check CHECK (jsonb_typeof(subject) = 'array' AND pg_column_size(subject) <= 8192),
  CONSTRAINT credential_templates_san_check CHECK (jsonb_typeof(san) = 'object' AND pg_column_size(san) <= 8192),
  CONSTRAINT credential_templates_key_type_check CHECK (key_type IN ('RSA', 'ECSECPrimeRandom')),
  -- EC keys for ACME only; RSA 2048 to 4096, EC P-256 or P-384.
  CONSTRAINT credential_templates_key_check CHECK (
        (key_type = 'RSA' AND key_size IN (2048, 3072, 4096))
     OR (key_type = 'ECSECPrimeRandom' AND protocol = 'acme' AND key_size IN (256, 384))),
  CONSTRAINT credential_templates_key_usage_check CHECK (key_usage IN (1, 4, 5)),
  CONSTRAINT credential_templates_eku_check CHECK (cardinality(eku) <= 16
        AND (cardinality(eku) = 0 OR array_to_string(eku, ',') ~ '^[0-2](\.[0-9]{1,10}){1,20}(,[0-2](\.[0-9]{1,10}){1,20})*$')),
  CONSTRAINT credential_templates_validity_check CHECK (validity_days BETWEEN 1 AND 3650
        AND renew_before_days BETWEEN 1 AND 365 AND renew_before_days < validity_days),
  -- Hardware binding and attestation for ACME only; attestation needs a hardware-bound key.
  CONSTRAINT credential_templates_acme_flags_check CHECK (
        (protocol = 'acme' OR (NOT hardware_bound AND NOT attest)) AND (NOT attest OR hardware_bound)),
  CONSTRAINT credential_templates_extra_anchor_pem_check CHECK (extra_anchor_pem IS NULL OR (length(extra_anchor_pem) <= 65536
        AND extra_anchor_pem LIKE '-----BEGIN CERTIFICATE-----%')),
  CONSTRAINT credential_templates_state_check CHECK (state IN ('active', 'retired'))
);
CREATE INDEX credential_templates_connector ON obligarth.credential_templates (tenant_id, connector_id);
SELECT obligarth_private.rls_apply('obligarth.credential_templates', 'tenant');
COMMENT ON TABLE obligarth.credential_templates IS 'P0-3: templates of the device certificates (SCEP, ACME)';

-- 3. credential_issuances ----------------------------------------------------------------
CREATE TABLE obligarth.credential_issuances (
  id                    uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             integer        NOT NULL DEFAULT obligarth.ctx_tenant()
                        REFERENCES obligarth.tenants (id) ON DELETE CASCADE,
  device_id             integer        NOT NULL,
  template_id           uuid           NOT NULL,
  connector_id          uuid           NOT NULL,
  artifact_key          varchar(210)   NOT NULL,
  artifact_hash         char(64)       NOT NULL,
  generation            integer        NOT NULL DEFAULT 1,
  state                 varchar(20)    NOT NULL DEFAULT 'preparing',
  state_at              timestamptz    NOT NULL DEFAULT now(),
  challenge_enc         text,
  challenge_expires_at  timestamptz,
  edge_challenge_id     uuid,
  asset_token_hash      char(64),
  asset_sha256          char(64),
  asset_size            integer,
  cert_sha256           char(64),
  serial_hex            varchar(128),
  issuer                varchar(1024),
  subject               varchar(1024),
  not_before            timestamptz,
  not_after             timestamptz,
  delivered_via         varchar(8),
  superseded_by         uuid,
  revoke_reason         varchar(32),
  revoked_at            timestamptz,
  failure_code          varchar(64),
  attempts              integer        NOT NULL DEFAULT 0,
  created_at            timestamptz    NOT NULL DEFAULT now(),
  CONSTRAINT credential_issuances_tenant_id_id_unique UNIQUE (tenant_id, id),
  CONSTRAINT credential_issuances_generation_unique UNIQUE (tenant_id, device_id, template_id, artifact_key, generation),
  CONSTRAINT credential_issuances_device_fk FOREIGN KEY (tenant_id, device_id)
    REFERENCES obligarth.devices (tenant_id, id) ON DELETE CASCADE,
  CONSTRAINT credential_issuances_template_fk FOREIGN KEY (tenant_id, template_id)
    REFERENCES obligarth.credential_templates (tenant_id, id),
  CONSTRAINT credential_issuances_connector_fk FOREIGN KEY (tenant_id, connector_id)
    REFERENCES obligarth.pki_connectors (tenant_id, id),
  CONSTRAINT credential_issuances_artifact_key_check CHECK (btrim(artifact_key) <> '' AND artifact_key !~ '[\x01-\x1f\x7f]'),
  CONSTRAINT credential_issuances_artifact_hash_check CHECK (artifact_hash ~ '^[0-9a-f]{64}$'),
  CONSTRAINT credential_issuances_generation_check CHECK (generation >= 1),
  CONSTRAINT credential_issuances_state_check CHECK (state IN ('preparing', 'ready', 'delivering', 'issued', 'failed',
        'superseded', 'revoking', 'revoked', 'revocation_manual', 'expired')),
  CONSTRAINT credential_issuances_challenge_enc_sealed CHECK (challenge_enc IS NULL OR challenge_enc ~
    '^v1:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]*:[A-Za-z0-9_-]{22}$'),
  -- The challenge is transient: it lives only while the issuance is ready or being delivered.
  CONSTRAINT credential_issuances_challenge_live CHECK (challenge_enc IS NULL OR state IN ('ready', 'delivering')),
  CONSTRAINT credential_issuances_hashes_check CHECK (
        (asset_token_hash IS NULL OR asset_token_hash ~ '^[0-9a-f]{64}$')
    AND (asset_sha256 IS NULL OR asset_sha256 ~ '^[0-9a-f]{64}$')
    AND (cert_sha256 IS NULL OR cert_sha256 ~ '^[0-9a-f]{64}$')),
  CONSTRAINT credential_issuances_asset_size_check CHECK (asset_size IS NULL OR asset_size BETWEEN 0 AND 1048576),
  CONSTRAINT credential_issuances_serial_hex_check CHECK (serial_hex IS NULL OR serial_hex ~ '^[0-9a-f]{1,128}$'),
  CONSTRAINT credential_issuances_names_check CHECK (
        (issuer IS NULL OR issuer !~ '[\x01-\x1f\x7f]') AND (subject IS NULL OR subject !~ '[\x01-\x1f\x7f]')),
  CONSTRAINT credential_issuances_validity_check CHECK (not_before IS NULL OR not_after IS NULL OR not_after > not_before),
  -- An issued certificate is known: the renewal reads its not_after.
  CONSTRAINT credential_issuances_issued_facts CHECK (state <> 'issued' OR (cert_sha256 IS NOT NULL AND not_after IS NOT NULL)),
  CONSTRAINT credential_issuances_delivered_via_check CHECK (delivered_via IS NULL OR delivered_via IN ('profile', 'ddm')),
  CONSTRAINT credential_issuances_revoke_reason_check CHECK (
        revoke_reason IS NULL OR revoke_reason IN ('superseded', 'cessationOfOperation', 'keyCompromise')),
  CONSTRAINT credential_issuances_revoked_check CHECK (state <> 'revoked' OR revoked_at IS NOT NULL),
  CONSTRAINT credential_issuances_failure_code_check CHECK (failure_code IS NULL OR failure_code ~ '^[A-Za-z][A-Za-z0-9_.:-]{0,63}$'),
  CONSTRAINT credential_issuances_attempts_check CHECK (attempts BETWEEN 0 AND 1000)
);
-- Renewal: the issued certificates by expiry.
CREATE INDEX credential_issuances_renewal ON obligarth.credential_issuances (tenant_id, not_after) WHERE state = 'issued';
-- Live issuances, which the jobs walk.
CREATE INDEX credential_issuances_live ON obligarth.credential_issuances (tenant_id, state)
  WHERE state IN ('preparing', 'ready', 'delivering', 'revoking');
CREATE INDEX credential_issuances_template ON obligarth.credential_issuances (tenant_id, template_id);
SELECT obligarth_private.rls_apply('obligarth.credential_issuances', 'tenant');
COMMENT ON TABLE obligarth.credential_issuances IS 'P0-3: device certificates prepared, delivered, issued and revoked';

-- 4. The templates an artifact cites ------------------------------------------------------
ALTER TABLE obligarth.mdm_artifacts ADD COLUMN IF NOT EXISTS credential_refs uuid[] NOT NULL DEFAULT '{}';

-- 5. Deadline of the CA of a connector ---------------------------------------------------
SELECT obligarth_private.widen_in_check('obligarth.integration_deadline_items', 'integration_deadline_items_kind_check',
  ARRAY['pki_ca']);

SELECT obligarth.rls_assert_clean();
`;

export async function up(knex: Knex): Promise<void> {
  await knex.raw(UP);
}

export async function down(): Promise<void> {
  throw new Error('irreversible: restore the backup taken before the upgrade');
}
