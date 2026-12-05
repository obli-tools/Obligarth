-- apple_edge schema, step 4: certificate authorities for credentials (lot P0-3,
-- decisions P03-D1, D3, D8, D13 and D14). A credential CA issues the device
-- certificates of the templates (Wi-Fi EAP-TLS, VPN, ...). It is distinct from
-- the MDM identity CA: the verifier of the device surface only trusts the
-- mdm_identity CAs, so a credential certificate is never an MDM identity.
-- Additive only.

ALTER TABLE apple_edge.tenant_cas
    ADD COLUMN purpose         text        NOT NULL DEFAULT 'mdm_identity'
                               CHECK (purpose IN ('mdm_identity', 'credential')),
    ADD COLUMN ca_ref          uuid,
    ADD COLUMN crl_number      bigint      NOT NULL DEFAULT 0,
    ADD COLUMN crl_der         bytea,
    ADD COLUMN crl_next_update timestamptz;

ALTER TABLE apple_edge.tenant_cas
    ADD CONSTRAINT tenant_cas_credential_ref CHECK (purpose = 'mdm_identity' OR ca_ref IS NOT NULL);

DROP INDEX apple_edge.tenant_cas_one_active;
CREATE UNIQUE INDEX tenant_cas_one_active ON apple_edge.tenant_cas (tenant_key)
    WHERE status = 'active' AND purpose = 'mdm_identity';
CREATE UNIQUE INDEX tenant_cas_one_active_credential ON apple_edge.tenant_cas (tenant_key, ca_ref)
    WHERE status = 'active' AND purpose = 'credential';
CREATE INDEX tenant_cas_credential_ref ON apple_edge.tenant_cas (tenant_key, ca_ref) WHERE purpose = 'credential';

-- One-time challenges of the credential CAs, kept hashed. The certificate
-- content (subject, SAN, EKU, key usage, validity) is imposed by the
-- challenge; nothing is taken from the CSR but the public key.
CREATE TABLE apple_edge.credential_challenges (
    id             uuid        PRIMARY KEY,
    tenant_key     text        NOT NULL REFERENCES apple_edge.tenants (key),
    ca_id          uuid        NOT NULL REFERENCES apple_edge.tenant_cas (id),
    kind           text        NOT NULL DEFAULT 'scep' CHECK (kind IN ('scep', 'acme')),
    hash           bytea       NOT NULL UNIQUE,
    issuance_ref   uuid        NOT NULL,
    enrollment_id  text        NOT NULL,
    subject        jsonb       NOT NULL CHECK (jsonb_typeof(subject) = 'array'),
    san            jsonb       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(san) = 'object'),
    eku            text[]      NOT NULL DEFAULT '{}',
    key_usage      int         NOT NULL CHECK (key_usage IN (1, 4, 5)),
    validity_days  int         NOT NULL CHECK (validity_days BETWEEN 1 AND 3650),
    min_key_bits   int         NOT NULL DEFAULT 2048 CHECK (min_key_bits IN (2048, 3072, 4096)),
    expires_at     timestamptz NOT NULL,
    used_at        timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX credential_challenges_tenant ON apple_edge.credential_challenges (tenant_key);
CREATE INDEX credential_challenges_expiry ON apple_edge.credential_challenges ((coalesce(used_at, expires_at)));

ALTER TABLE apple_edge.issued_certs
    ADD COLUMN purpose                 text NOT NULL DEFAULT 'mdm_identity'
                                       CHECK (purpose IN ('mdm_identity', 'credential')),
    ADD COLUMN credential_challenge_id uuid REFERENCES apple_edge.credential_challenges (id),
    ADD COLUMN issuance_ref            uuid,
    ADD COLUMN enrollment_id           text;
CREATE INDEX issued_certs_ca ON apple_edge.issued_certs (ca_id);
CREATE INDEX issued_certs_enrollment ON apple_edge.issued_certs (tenant_key, enrollment_id) WHERE purpose = 'credential';
CREATE INDEX issued_certs_credential_challenge ON apple_edge.issued_certs (credential_challenge_id) WHERE credential_challenge_id IS NOT NULL;
