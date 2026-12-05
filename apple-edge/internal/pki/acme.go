package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/lib/pq"

	"github.com/MeeJay/Obligarth/apple-edge/internal/scep"
)

// What the ACME server of /t/<key>/acme/<ref>/ (lot P0-3, T8) needs from
// the credential CAs: the active CA of a connector, the single-use
// ClientIdentifier (credential_challenges, kind 'acme') and the issuance
// of a certificate whose content the challenge imposes, as for SCEP.

// ErrIdentifierRefused is returned when a ClientIdentifier is unknown,
// already used, expired, of another tenant or of another CA.
var ErrIdentifierRefused = errors.New("pki: ACME identifier refused")

// ErrKeyRefused is returned when the key of an ACME CSR is not EC P-256,
// EC P-384 or RSA of at least the challenge's minimum size.
var ErrKeyRefused = errors.New("pki: ACME key refused")

// ActiveCA returns the active credential CA of a connector, its key opened.
func (s *Service) ActiveCA(ctx context.Context, key, ref string) (scep.CA, error) {
	var id, certPEM string
	var enc sql.NullString
	err := s.DB.QueryRowContext(ctx, `
SELECT id, cert_pem, key_enc FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).Scan(&id, &certPEM, &enc)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enc.Valid) {
		return scep.CA{}, ErrNoCA
	}
	if err != nil {
		return scep.CA{}, err
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return scep.CA{}, err
	}
	priv, err := s.caKey(ctx, s.DB, key, id, enc.String)
	if err != nil {
		return scep.CA{}, err
	}
	return scep.CA{ID: id, Cert: cert, Key: priv}, nil
}

// ActiveCAID returns the id of the active credential CA of a connector,
// without opening its key.
func (s *Service) ActiveCAID(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key, ref string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `
SELECT id FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoCA
	}
	return id, err
}

// ACMEChallenge is what new-order learns of a consumed ClientIdentifier.
type ACMEChallenge struct {
	ID           string
	EnrollmentID string
}

// ConsumeACMEIdentifier consumes, in tx, the ACME challenge whose
// ClientIdentifier is identifier, for CA caID of tenant key. Single use:
// it is burnt even if it turns out expired. The clear value is never
// stored nor logged.
func ConsumeACMEIdentifier(ctx context.Context, tx *sql.Tx, key, caID, identifier string, now time.Time) (ACMEChallenge, error) {
	sum := sha256.Sum256([]byte(identifier))
	var c ACMEChallenge
	var expires time.Time
	err := tx.QueryRowContext(ctx, `
UPDATE apple_edge.credential_challenges SET used_at = now()
 WHERE tenant_key = $1 AND ca_id = $2 AND hash = $3 AND kind = 'acme' AND used_at IS NULL
RETURNING id, enrollment_id, expires_at`, key, caID, sum[:]).Scan(&c.ID, &c.EnrollmentID, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrIdentifierRefused
	}
	if err != nil {
		return c, err
	}
	if !now.Before(expires) {
		return c, ErrIdentifierRefused
	}
	return c, nil
}

// AcceptACMEKey reports whether an ACME key is accepted: EC P-256 or
// P-384, or RSA of at least minBits.
func AcceptACMEKey(pub any, minBits int) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	case *rsa.PublicKey:
		return k.N.BitLen() >= max(minBits, 2048)
	}
	return false
}

// IssueACME issues, in tx, the certificate of the ACME challenge chID
// (consumed by new-order) for the public key pub, with the content the
// challenge imposes (same signer, same CDP as SCEP), and writes it with
// its outbox event. Nothing but the public key comes from the CSR.
func (s *Service) IssueACME(ctx context.Context, tx *sql.Tx, key, ref string, ca scep.CA, chID string, pub any) (*x509.Certificate, error) {
	var (
		issuanceRef, enrollmentID string
		subject, san              []byte
		eku                       []string
		c                         Content
	)
	err := tx.QueryRowContext(ctx, `
SELECT issuance_ref, enrollment_id, subject, san, eku, key_usage, validity_days, min_key_bits
  FROM apple_edge.credential_challenges
 WHERE id = $1 AND tenant_key = $2 AND ca_id = $3 AND kind = 'acme' AND used_at IS NOT NULL`, chID, key, ca.ID).
		Scan(&issuanceRef, &enrollmentID, &subject, &san, pq.Array(&eku), &c.KeyUsage, &c.ValidityDays, &c.MinKeyBits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrIdentifierRefused
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(subject, &c.Subject); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(san, &c.SAN); err != nil {
		return nil, err
	}
	c.EKU = eku
	if !AcceptACMEKey(pub, c.MinKeyBits) {
		return nil, ErrKeyRefused
	}
	cert, err := s.issue(key, ref, ca, &c, pub, s.now())
	if err != nil {
		return nil, err
	}
	if err := s.record(ctx, tx, key, ref, ca.ID, chID, issuanceRef, enrollmentID, cert); err != nil {
		return nil, err
	}
	return cert, nil
}

// Issued counts an issued certificate after the commit of IssueACME.
func (s *Service) Issued(key string) {
	s.Out.Committed()
	s.Metrics.PKIIssued.Inc(key)
}
