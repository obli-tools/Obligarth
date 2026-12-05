// Package pki holds the credential CAs of lot P0-3: one CA per internal
// connector of the brain (ca_ref), distinct from the MDM identity CA, its
// one-time challenges whose content is imposed, the SCEP signer of
// /t/<key>/pki/<ref>/scep and the CRL of /t/<key>/pki/<ref>/crl.
package pki

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/MeeJay/Obligarth/apple-edge/internal/apierr"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ids"
	"github.com/MeeJay/Obligarth/apple-edge/internal/obs"
	"github.com/MeeJay/Obligarth/apple-edge/internal/outbox"
	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
	"github.com/MeeJay/Obligarth/apple-edge/internal/tenant"
)

// Purposes of a CA and of an issued certificate.
const (
	PurposeMDM        = "mdm_identity"
	PurposeCredential = "credential"
)

// Challenge limits (decision P03-D9: 72 hours by default, 7 days at most).
const (
	ChallengeMinTTL     = 60 * time.Second
	ChallengeMaxTTL     = 7 * 24 * time.Hour
	ChallengeDefaultTTL = 72 * time.Hour
)

// CRLValidity is the nextUpdate of a regular CRL (decision P03-D8).
const CRLValidity = 7 * 24 * time.Hour

// Service manages the credential CAs.
type Service struct {
	DB         *sql.DB
	Keys       *store.Keyring
	Out        *outbox.Writer
	Logger     *obs.Logger
	Metrics    *obs.Metrics
	PublicBase string
	CAYears    int
	Now        func() time.Time
	// ESTTimeout bounds a relay to an EST server (10 s by default);
	// ESTRoots replaces the system roots of the EST TLS client (tests).
	ESTTimeout time.Duration
	ESTRoots   *x509.CertPool

	mu       sync.Mutex
	handlers map[string]*cachedHandler // by CA id
	crls     map[string]cachedCRL      // by tenant/ref/ca
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// CAInfo describes a credential CA in API responses.
type CAInfo struct {
	ID       string    `json:"id"`
	CAREF    string    `json:"ca_ref"`
	CertPEM  string    `json:"cert_pem"`
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
	Status   string    `json:"status"`
	// est marks the "CA" of an EST connector (no local key).
	est bool
}

var (
	errCANotFound = apierr.NotFound("ca_not_found", "credential CA not found")
	errCARetired  = apierr.Conflict("ca_retired", "the credential CA was retired")
	errNotLive    = apierr.Conflict("tenant_not_live", "the tenant is retiring or retired")
)

func lockCA(ctx context.Context, tx *sql.Tx, key, ref string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "apple_edge:pki-ca:"+key+"/"+ref)
	return err
}

func liveTenant(ctx context.Context, q store.Querier, key string, forUpdate bool) error {
	qs := `SELECT state FROM apple_edge.tenants WHERE key = $1`
	if forUpdate {
		qs += ` FOR SHARE`
	}
	var st string
	err := q.QueryRowContext(ctx, qs, key).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return apierr.TenantNotFound
	}
	if err != nil {
		return err
	}
	if st != tenant.StateActive && st != tenant.StateSuspended {
		return errNotLive
	}
	return nil
}

// newCA generates a credential CA, outside any transaction.
func (s *Service) newCA(key, ref string) (*x509.Certificate, []byte, error) {
	years := s.CAYears
	if years <= 0 {
		years = 10
	}
	cert, priv, err := tenant.NewNamedCA("Obligarth Credential CA "+key+"/"+ref, key, years, s.now())
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	return cert, der, err
}

func (s *Service) insertCA(ctx context.Context, tx *sql.Tx, key, ref string, cert *x509.Certificate, keyDER []byte) (CAInfo, error) {
	id := ids.NewUUID()
	sum := sha256.Sum256(cert.Raw)
	info := CAInfo{ID: id, CAREF: ref, SHA256: hex.EncodeToString(sum[:]), NotAfter: cert.NotAfter.UTC(), Status: "active",
		CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))}
	dek, err := s.Keys.ActiveDEK(ctx, tx, key)
	if err != nil {
		return info, err
	}
	enc, err := dek.Seal("apple_edge.tenant_cas", "key_enc", id, key, keyDER)
	if err != nil {
		return info, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO apple_edge.tenant_cas (id, tenant_key, status, cert_pem, key_enc, sha256, not_after, purpose, ca_ref)
VALUES ($1, $2, 'active', $3, $4, $5, $6, 'credential', $7)`, id, key, info.CertPEM, enc, info.SHA256, info.NotAfter, ref); err != nil {
		return info, err
	}
	return info, nil
}

func (s *Service) activeInfo(ctx context.Context, q store.Querier, key, ref string) (*CAInfo, error) {
	c := CAInfo{CAREF: ref}
	err := q.QueryRowContext(ctx, `
SELECT id, cert_pem, sha256, not_after, status, est_url IS NOT NULL FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).
		Scan(&c.ID, &c.CertPEM, &c.SHA256, &c.NotAfter, &c.Status, &c.est)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.NotAfter = c.NotAfter.UTC()
	return &c, nil
}

func (s *Service) refExists(ctx context.Context, q store.Querier, key, ref string) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM apple_edge.tenant_cas WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential')`, key, ref).Scan(&ok)
	return ok, err
}

// CreateCA creates the credential CA of a connector, idempotently on ref.
// The key is generated before any transaction or lock.
func (s *Service) CreateCA(ctx context.Context, key, ref string) (CAInfo, bool, error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return CAInfo{}, false, apierr.BadRequest("ca_ref must be a UUID")
	}
	if err := liveTenant(ctx, s.DB, key, false); err != nil {
		return CAInfo{}, false, err
	}
	if c, err := s.activeInfo(ctx, s.DB, key, ref); err != nil || c != nil {
		if c != nil && c.est {
			return CAInfo{}, false, errESTKind
		}
		if c != nil {
			return *c, false, nil
		}
		return CAInfo{}, false, err
	}
	cert, keyDER, err := s.newCA(key, ref)
	if err != nil {
		return CAInfo{}, false, err
	}
	var out CAInfo
	created := false
	err = store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := lockCA(ctx, tx, key, ref); err != nil {
			return err
		}
		if err := liveTenant(ctx, tx, key, true); err != nil {
			return err
		}
		if c, err := s.activeInfo(ctx, tx, key, ref); err != nil || c != nil {
			if c != nil && c.est {
				return errESTKind
			}
			if c != nil {
				out = *c
			}
			return err
		}
		if ok, err := s.refExists(ctx, tx, key, ref); err != nil || ok {
			if ok {
				return errCARetired
			}
			return err
		}
		var err error
		if out, err = s.insertCA(ctx, tx, key, ref, cert, keyDER); err != nil {
			return err
		}
		created = true
		if err := s.writeCRL(ctx, tx, key, out.ID, nil); err != nil {
			return err
		}
		return s.Out.Insert(ctx, tx, outbox.T(key, "pki.ca_created", map[string]any{
			"ca_ref": ref, "ca_id": out.ID, "sha256": out.SHA256, "not_after": out.NotAfter.Format(time.RFC3339)}))
	})
	if err != nil {
		return CAInfo{}, false, err
	}
	s.Out.Committed()
	return out, created, nil
}

// Rotation is the result of RotateCA.
type Rotation struct {
	CA       CAInfo   `json:"ca"`
	Previous []CAInfo `json:"verify_only"`
}

// RotateCA gives a connector a new credential CA. The previous one goes to
// verify_only: it issues no more certificates but keeps its key to sign its
// CRL until it is retired, so that the certificates it issued stay
// revocable.
func (s *Service) RotateCA(ctx context.Context, key, ref string) (Rotation, error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return Rotation{}, errCANotFound
	}
	if err := liveTenant(ctx, s.DB, key, false); err != nil {
		return Rotation{}, err
	}
	cert, keyDER, err := s.newCA(key, ref)
	if err != nil {
		return Rotation{}, err
	}
	var out Rotation
	err = store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := lockCA(ctx, tx, key, ref); err != nil {
			return err
		}
		if err := liveTenant(ctx, tx, key, true); err != nil {
			return err
		}
		prev, err := s.activeInfo(ctx, tx, key, ref)
		if err != nil {
			return err
		}
		if prev == nil {
			return errCANotFound
		}
		if prev.est {
			return errESTRotation
		}
		if _, err := tx.ExecContext(ctx, `UPDATE apple_edge.tenant_cas SET status = 'verify_only' WHERE id = $1`, prev.ID); err != nil {
			return err
		}
		prev.Status = "verify_only"
		out.Previous = []CAInfo{*prev}
		if out.CA, err = s.insertCA(ctx, tx, key, ref, cert, keyDER); err != nil {
			return err
		}
		if err := s.writeCRL(ctx, tx, key, out.CA.ID, nil); err != nil {
			return err
		}
		return s.Out.Insert(ctx, tx, outbox.T(key, "pki.ca_rotated", map[string]any{
			"ca_ref": ref, "ca_id": out.CA.ID, "sha256": out.CA.SHA256, "not_after": out.CA.NotAfter.Format(time.RFC3339),
			"verify_only": []string{prev.ID}}))
	})
	if err != nil {
		return Rotation{}, err
	}
	s.Out.Committed()
	s.dropHandlers()
	return out, nil
}

// RetireCA retires every CA of a connector: the certificates still valid
// are revoked (cessationOfOperation), a final CRL valid until the expiry of
// each CA is published, then the keys are destroyed.
func (s *Service) RetireCA(ctx context.Context, key, ref string) (int, error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return 0, errCANotFound
	}
	revoked := 0
	err := store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := lockCA(ctx, tx, key, ref); err != nil {
			return err
		}
		ok, err := s.refExists(ctx, tx, key, ref)
		if err != nil {
			return err
		}
		if !ok {
			return errCANotFound
		}
		n, err := s.finalCRLs(ctx, tx, key, `AND ca_ref = $2`, ref)
		revoked = n
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE apple_edge.tenant_cas SET status = 'retired', key_enc = NULL, ra_key_enc = NULL
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status <> 'retired'`, key, ref); err != nil {
			return err
		}
		return s.Out.Insert(ctx, tx, outbox.T(key, "pki.ca_retired", map[string]any{"ca_ref": ref, "revoked_certificates": n}))
	})
	if err != nil {
		return 0, err
	}
	s.Out.Committed()
	s.dropHandlers()
	return revoked, nil
}

// ChallengeRequest describes a challenge to create.
type ChallengeRequest struct {
	IssuanceRef  string
	EnrollmentID string
	Content      Content
	TTL          time.Duration
	// Kind is "scep" (default) or "acme": an ACME challenge is the
	// ClientIdentifier of a com.apple.security.acme payload, consumed by
	// new-order on /t/<key>/acme/<ref>/ (lot P0-3, T8).
	Kind string
}

// Challenge kinds (credential_challenges.kind).
const (
	KindSCEP = "scep"
	KindACME = "acme"
)

// NewChallenge stores a one-time challenge (hashed) bound to the active CA
// of the connector and returns it in clear. The clear value is never
// stored nor logged.
func (s *Service) NewChallenge(ctx context.Context, key, ref string, req ChallengeRequest) (challenge, id string, expires time.Time, err error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return "", "", time.Time{}, errCANotFound
	}
	if !ids.ValidUUID(req.IssuanceRef) {
		return "", "", time.Time{}, apierr.BadRequest("issuance_ref must be a UUID")
	}
	if !ids.BelongsTo(key, req.EnrollmentID) {
		return "", "", time.Time{}, apierr.Unprocessable("target_outside_tenant", "the enrollment does not belong to this tenant")
	}
	if req.Content.MinKeyBits == 0 {
		req.Content.MinKeyBits = 2048
	}
	if req.Content.SAN == nil {
		req.Content.SAN = map[string]string{}
	}
	if req.Content.EKU == nil {
		req.Content.EKU = []string{}
	}
	if err := req.Content.Validate(); err != nil {
		return "", "", time.Time{}, apierr.Unprocessable("validation_failed", err.Error())
	}
	if req.Kind == "" {
		req.Kind = KindSCEP
	}
	if req.Kind != KindSCEP && req.Kind != KindACME {
		return "", "", time.Time{}, apierr.BadRequest("kind must be scep or acme")
	}
	if req.TTL == 0 {
		req.TTL = ChallengeDefaultTTL
	}
	if req.TTL < ChallengeMinTTL || req.TTL > ChallengeMaxTTL {
		return "", "", time.Time{}, apierr.BadRequest("ttl_seconds must be between 60 and 604800")
	}
	subject, _ := json.Marshal(req.Content.Subject)
	san, _ := json.Marshal(req.Content.SAN)
	challenge = ids.RandomString(32)
	sum := sha256.Sum256([]byte(challenge))
	id = ids.NewUUID()
	err = store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := liveTenant(ctx, tx, key, true); err != nil {
			return err
		}
		ca, err := s.activeInfo(ctx, tx, key, ref)
		if err != nil {
			return err
		}
		if ca == nil {
			return errCANotFound
		}
		if ca.est && req.Kind != KindSCEP {
			return apierr.BadRequest("an EST connector serves SCEP only")
		}
		return tx.QueryRowContext(ctx, `
INSERT INTO apple_edge.credential_challenges
       (id, tenant_key, ca_id, kind, hash, issuance_ref, enrollment_id, subject, san, eku, key_usage, validity_days, min_key_bits, expires_at)
VALUES ($1, $2, $3, $14, $4, $5, $6, $7, $8, $9, $10, $11, $12, now() + make_interval(secs => $13))
RETURNING expires_at`, id, key, ca.ID, sum[:], strings.ToLower(req.IssuanceRef), req.EnrollmentID, string(subject), string(san),
			pqArray(req.Content.EKU), req.Content.KeyUsage, req.Content.ValidityDays, req.Content.MinKeyBits, req.TTL.Seconds(), req.Kind).Scan(&expires)
	})
	if err != nil {
		return "", "", time.Time{}, err
	}
	return challenge, id, expires.UTC(), nil
}

// RevokeByEnrollment revokes the credential certificates issued for an
// enrollment (release and purge, defense in depth). It returns the CAs
// whose CRL must be regenerated.
func RevokeByEnrollment(ctx context.Context, q store.Querier, key, enrollmentID, reason string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `
UPDATE apple_edge.issued_certs SET revoked_at = now(), revoke_reason = $3
 WHERE tenant_key = $1 AND purpose = 'credential' AND revoked_at IS NULL
   AND (enrollment_id = $2 OR left(enrollment_id, length($2) + 1) = $2 || ':')
RETURNING ca_id`, key, enrollmentID, reason)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// CredentialCA returns the CA of a credential certificate of the tenant
// ("" when the fingerprint is not a credential certificate).
func CredentialCA(ctx context.Context, q store.Querier, key, sha string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT ca_id FROM apple_edge.issued_certs WHERE tenant_key = $1 AND sha256 = $2 AND purpose = 'credential'`, key, sha).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// caKey opens the key of a credential CA.
func (s *Service) caKey(ctx context.Context, q store.Querier, key, id, enc string) (*rsa.PrivateKey, error) {
	der, err := s.Keys.Open(ctx, q, key, "apple_edge.tenant_cas", "key_enc", id, enc)
	if err != nil {
		return nil, fmt.Errorf("credential CA key: %w", err)
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("credential CA key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("credential CA key is not RSA")
	}
	return rk, nil
}

func parseCertPEM(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("invalid certificate PEM")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// pqArray encodes a text[] literal of OIDs (digits and dots only).
func pqArray(v []string) string { return "{" + strings.Join(v, ",") + "}" }
