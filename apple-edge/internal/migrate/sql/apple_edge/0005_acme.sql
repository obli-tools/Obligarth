-- apple_edge schema, step 5: the ACME server of the credential CAs (lot
-- P0-3, slice T8, decision P03-D11) on /t/<key>/acme/<ref>/: RFC 8555
-- accounts, anti-replay nonces, and the orders with their single
-- authorization and device-attest-01 challenge. An order consumes a
-- credential_challenges row of kind 'acme' (its ClientIdentifier, single
-- use); the certificate content stays the one the challenge imposes.
-- Additive only.

-- Anti-replay nonces (RFC 8555 §7.2): each is accepted once, until its
-- expiry; the purge job removes the expired ones.
CREATE TABLE apple_edge.acme_nonces (
    nonce      text        PRIMARY KEY CHECK (nonce ~ '^[A-Za-z0-9_-]{22,64}$'),
    tenant_key text        NOT NULL REFERENCES apple_edge.tenants (key),
    expires_at timestamptz NOT NULL
);
CREATE INDEX acme_nonces_expiry ON apple_edge.acme_nonces (expires_at);

-- Accounts, by tenant, connector and key (JWK thumbprint, RFC 7638).
CREATE TABLE apple_edge.acme_accounts (
    id         uuid        PRIMARY KEY,
    tenant_key text        NOT NULL REFERENCES apple_edge.tenants (key),
    ca_ref     uuid        NOT NULL,
    thumbprint text        NOT NULL CHECK (thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
    jwk        jsonb       NOT NULL CHECK (jsonb_typeof(jwk) = 'object' AND octet_length(jwk::text) <= 4096),
    status     text        NOT NULL DEFAULT 'valid' CHECK (status IN ('valid', 'deactivated', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_key, ca_ref, thumbprint)
);

-- Orders: one identifier (permanent-identifier, the ClientIdentifier,
-- kept sealed), one authorization and its device-attest-01 challenge. The
-- attested key (SubjectPublicKeyInfo of the attestation leaf) must be the
-- key of the CSR at finalize.
CREATE TABLE apple_edge.acme_orders (
    id              uuid        PRIMARY KEY,
    tenant_key      text        NOT NULL REFERENCES apple_edge.tenants (key),
    ca_id           uuid        NOT NULL REFERENCES apple_edge.tenant_cas (id),
    ca_ref          uuid        NOT NULL,
    account_id      uuid        NOT NULL REFERENCES apple_edge.acme_accounts (id),
    -- The order dies with its challenge (purged a day after use when no
    -- certificate refers to it, scep.PurgeChallenges).
    challenge_id    uuid        NOT NULL UNIQUE REFERENCES apple_edge.credential_challenges (id) ON DELETE CASCADE,
    identifier_enc  text        NOT NULL CHECK (octet_length(identifier_enc) <= 2048),
    status          text        NOT NULL DEFAULT 'pending'
                                CHECK (status IN ('pending', 'ready', 'processing', 'valid', 'invalid')),
    expires_at      timestamptz NOT NULL,
    authz_id        uuid        NOT NULL UNIQUE,
    authz_status    text        NOT NULL DEFAULT 'pending' CHECK (authz_status IN ('pending', 'valid', 'invalid')),
    chall_id        uuid        NOT NULL UNIQUE,
    chall_token     text        NOT NULL CHECK (chall_token ~ '^[A-Za-z0-9_-]{43}$'),
    chall_status    text        NOT NULL DEFAULT 'pending' CHECK (chall_status IN ('pending', 'processing', 'valid', 'invalid')),
    validated_at    timestamptz,
    attested_key    bytea       CHECK (attested_key IS NULL OR octet_length(attested_key) <= 2048),
    error_type      text        CHECK (error_type IS NULL OR length(error_type) <= 64),
    cert_sha256     text        CHECK (cert_sha256 IS NULL OR cert_sha256 ~ '^[0-9a-f]{64}$'),
    cert_der        bytea,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT acme_orders_valid_cert CHECK (status <> 'valid' OR (cert_sha256 IS NOT NULL AND cert_der IS NOT NULL)),
    CONSTRAINT acme_orders_ready_attested CHECK (status NOT IN ('ready', 'processing', 'valid') OR attested_key IS NOT NULL)
);
CREATE INDEX acme_orders_tenant ON apple_edge.acme_orders (tenant_key);
CREATE INDEX acme_orders_account ON apple_edge.acme_orders (account_id);
CREATE INDEX acme_orders_expiry ON apple_edge.acme_orders (expires_at) WHERE status IN ('pending', 'ready');
