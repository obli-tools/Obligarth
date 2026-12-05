-- apple_edge schema, step 6: EST registration authority (lot P0-3, T10,
-- decision P03-D4). A credential "CA" with an est_url holds no signing key:
-- apple-edge acts as the registration authority of an external EST server
-- (RFC 7030). It decrypts the SCEP envelopes with the RA key, checks the
-- one-time challenge and the CSR against the imposed content, then relays
-- simpleenroll over TLS with the RA identity as client certificate.
-- cert_pem holds the anchor of the client PKI. Additive only.

ALTER TABLE apple_edge.tenant_cas
    ADD COLUMN est_url     text,
    ADD COLUMN ra_cert_der bytea,
    ADD COLUMN ra_key_enc  text;

ALTER TABLE apple_edge.tenant_cas
    ADD CONSTRAINT tenant_cas_est_fields CHECK (
        (est_url IS NULL AND ra_cert_der IS NULL AND ra_key_enc IS NULL)
        OR (purpose = 'credential' AND est_url LIKE 'https://%' AND length(est_url) <= 2048
            AND key_enc IS NULL AND (ra_key_enc IS NULL OR ra_cert_der IS NOT NULL)));

-- The anchor of a client PKI may serve several EST connectors (or tenants):
-- the fingerprint stays unique for the CAs that apple-edge holds itself.
ALTER TABLE apple_edge.tenant_cas DROP CONSTRAINT IF EXISTS tenant_cas_sha256_key;
CREATE UNIQUE INDEX IF NOT EXISTS tenant_cas_sha256_own ON apple_edge.tenant_cas (sha256) WHERE est_url IS NULL;
CREATE INDEX IF NOT EXISTS tenant_cas_sha256 ON apple_edge.tenant_cas (sha256);
