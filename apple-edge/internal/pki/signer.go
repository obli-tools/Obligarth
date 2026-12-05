package pki

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/lib/pq"
	scepcrypto "github.com/micromdm/scep/v2/cryptoutil"
	smscep "github.com/smallstep/scep"

	"github.com/MeeJay/Obligarth/apple-edge/internal/outbox"
	"github.com/MeeJay/Obligarth/apple-edge/internal/reqctx"
	"github.com/MeeJay/Obligarth/apple-edge/internal/scep"
	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
)

// ErrNoCA is returned by Handler when the connector has no active CA.
var ErrNoCA = errors.New("pki: no active credential CA")

type cachedHandler struct {
	h       http.Handler
	created time.Time
}

type cachedCRL struct {
	der     []byte
	next    time.Time
	fetched time.Time
}

// handlerTTL bounds the life of a cached SCEP service (key in memory).
const (
	handlerTTL = 10 * time.Minute
	crlTTL     = time.Minute
)

// Handler returns the SCEP handler of the active CA of a connector. It
// serves the path "/scep".
func (s *Service) Handler(ctx context.Context, key, ref string) (http.Handler, error) {
	var id, certPEM string
	var enc, estURL, raEnc sql.NullString
	var raDER []byte
	err := s.DB.QueryRowContext(ctx, `
SELECT id, cert_pem, key_enc, est_url, ra_cert_der, ra_key_enc FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).Scan(&id, &certPEM, &enc, &estURL, &raDER, &raEnc)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enc.Valid && !raEnc.Valid) {
		return nil, ErrNoCA
	}
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if c, ok := s.handlers[id]; ok && time.Since(c.created) < handlerTTL {
		s.mu.Unlock()
		return c.h, nil
	}
	s.mu.Unlock()
	var h http.Handler
	if estURL.Valid {
		// EST: the SCEP envelopes are addressed to the RA, which signs the
		// replies; GetCACert also returns the anchors of the client PKI.
		raCert, err := x509.ParseCertificate(raDER)
		if err != nil {
			return nil, err
		}
		anchors, err := parseAnchors(certPEM)
		if err != nil {
			return nil, err
		}
		raKey, err := s.raKey(ctx, s.DB, key, id, raEnc.String)
		if err != nil {
			return nil, err
		}
		ca := scep.CA{ID: id, Cert: raCert, Key: raKey}
		est := newESTClient(estURL.String, anchors, raCert, raKey, s.ESTRoots, s.ESTTimeout)
		if h, err = scep.NewSignerHandler(s.Logger, key, ca, &signer{svc: s, tenant: key, ref: ref, ca: ca, est: est}, anchors...); err != nil {
			return nil, err
		}
	} else {
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			return nil, err
		}
		priv, err := s.caKey(ctx, s.DB, key, id, enc.String)
		if err != nil {
			return nil, err
		}
		ca := scep.CA{ID: id, Cert: cert, Key: priv}
		if h, err = scep.NewSignerHandler(s.Logger, key, ca, &signer{svc: s, tenant: key, ref: ref, ca: ca}); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	if s.handlers == nil {
		s.handlers = map[string]*cachedHandler{}
	}
	for k, c := range s.handlers {
		if time.Since(c.created) >= handlerTTL {
			delete(s.handlers, k)
		}
	}
	s.handlers[id] = &cachedHandler{h: h, created: time.Now()}
	s.mu.Unlock()
	return h, nil
}

func (s *Service) dropHandlers() {
	s.mu.Lock()
	s.handlers = nil
	s.mu.Unlock()
	s.dropCRLCache()
}

func (s *Service) cachedCRL(k string) (cachedCRL, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.crls[k]
	if !ok || time.Since(c.fetched) >= crlTTL {
		return cachedCRL{}, false
	}
	return c, true
}

func (s *Service) putCRL(k string, der []byte, next time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.crls == nil || len(s.crls) > 10000 {
		s.crls = map[string]cachedCRL{}
	}
	s.crls[k] = cachedCRL{der: der, next: next, fetched: time.Now()}
}

func (s *Service) dropCRLCache() {
	s.mu.Lock()
	s.crls = nil
	s.mu.Unlock()
}

// Rejection reasons (metric label).
const (
	reasonUnknown   = "unknown_challenge"
	reasonExpired   = "expired_challenge"
	reasonKey       = "key"
	reasonSignature = "csr_signature"
	reasonInternal  = "internal"
	reasonContent   = "csr_content"
	reasonUpstream  = "est_upstream"
	reasonTimeout   = "est_timeout"
)

var errRefused = errors.New("pki: request refused")

type signer struct {
	svc    *Service
	tenant string
	ref    string
	ca     scep.CA
	// est relays the CSR to an EST server instead of signing it (the CA
	// is then the RA identity).
	est *estClient
}

func (s *signer) reject(reason string) error {
	s.svc.Metrics.SCEPRejected.Inc(s.tenant, reason, PurposeCredential)
	return errRefused
}

func (s *signer) fail(err error) error {
	s.svc.Logger.Error("msg", "credential scep signer", "component", "pki", "tenant", s.tenant, "err", err)
	s.svc.Metrics.SCEPRejected.Inc(s.tenant, reasonInternal, PurposeCredential)
	return errRefused
}

// SignCSRContext consumes the one-time challenge of this CA and issues the
// certificate whose content the challenge imposes. Only the public key
// comes from the CSR.
func (s *signer) SignCSRContext(ctx context.Context, m *smscep.CSRReqMessage) (*x509.Certificate, error) {
	if m == nil || m.CSR == nil || m.ChallengePassword == "" {
		return nil, s.reject(reasonUnknown)
	}
	sum := sha256.Sum256([]byte(m.ChallengePassword))
	tx, err := s.svc.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, s.fail(err)
	}
	defer tx.Rollback()
	var (
		chID, issuanceRef, enrollmentID string
		subject, san                    []byte
		eku                             []string
		c                               Content
		expires                         time.Time
	)
	// One-time: consumed even if expired or if the CSR is refused below. A
	// challenge of another tenant or another CA is not touched.
	err = tx.QueryRowContext(ctx, `
UPDATE apple_edge.credential_challenges SET used_at = now()
 WHERE tenant_key = $1 AND ca_id = $2 AND hash = $3 AND kind = 'scep' AND used_at IS NULL
RETURNING id, issuance_ref, enrollment_id, subject, san, eku, key_usage, validity_days, min_key_bits, expires_at`,
		s.tenant, s.ca.ID, sum[:]).Scan(&chID, &issuanceRef, &enrollmentID, &subject, &san, pq.Array(&eku),
		&c.KeyUsage, &c.ValidityDays, &c.MinKeyBits, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, s.reject(reasonUnknown)
	}
	if err != nil {
		return nil, s.fail(err)
	}
	if err := json.Unmarshal(subject, &c.Subject); err != nil {
		return nil, s.fail(err)
	}
	if err := json.Unmarshal(san, &c.SAN); err != nil {
		return nil, s.fail(err)
	}
	c.EKU = eku
	now := s.svc.now()
	reason := ""
	switch {
	case !now.Before(expires):
		reason = reasonExpired
	case m.CSR.CheckSignature() != nil:
		reason = reasonSignature
	default:
		if pub, ok := m.CSR.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() < c.MinKeyBits {
			reason = reasonKey
		}
	}
	if reason == "" && s.est != nil && CheckCSR(m.CSR, &c) != nil {
		reason = reasonContent
	}
	if reason != "" {
		if err := tx.Commit(); err != nil {
			return nil, s.fail(err)
		}
		return nil, s.reject(reason)
	}
	if s.est != nil {
		// The challenge is consumed before the relay: no lock is held
		// during the call to the EST server.
		if err := tx.Commit(); err != nil {
			return nil, s.fail(err)
		}
		return s.relay(ctx, m.CSR, chID, issuanceRef, enrollmentID)
	}
	cert, err := s.svc.issue(s.tenant, s.ref, s.ca, &c, m.CSR.PublicKey, now)
	if err != nil {
		return nil, s.fail(err)
	}
	if err := s.svc.record(ctx, tx, s.tenant, s.ref, s.ca.ID, chID, issuanceRef, enrollmentID, cert); err != nil {
		return nil, s.fail(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, s.fail(err)
	}
	s.svc.Out.Committed()
	s.svc.Metrics.PKIIssued.Inc(s.tenant)
	s.svc.Logger.Info("msg", "credential certificate issued", "component", "pki", "tenant", s.tenant, "request_id", reqctx.RequestID(ctx))
	return cert, nil
}

// relay sends a conforming CSR to the EST server and records the
// certificate it returns. No PENDING state: a refusal, a 202 or a timeout
// is a SCEP failure; the brain prepares a new issuance.
func (s *signer) relay(ctx context.Context, csr *x509.CertificateRequest, chID, issuanceRef, enrollmentID string) (*x509.Certificate, error) {
	cert, err := s.est.simpleEnroll(ctx, csr)
	if err != nil {
		s.svc.Logger.Warn("msg", "EST enrollment failed", "component", "pki", "tenant", s.tenant, "ca_ref", s.ref, "err", err)
		if errors.Is(err, errESTTimeout) {
			return nil, s.reject(reasonTimeout)
		}
		return nil, s.reject(reasonUpstream)
	}
	err = store.InTx(ctx, s.svc.DB, func(tx *sql.Tx) error {
		return s.svc.record(ctx, tx, s.tenant, s.ref, s.ca.ID, chID, issuanceRef, enrollmentID, cert)
	})
	if err != nil {
		return nil, s.fail(err)
	}
	s.svc.Out.Committed()
	s.svc.Metrics.PKIIssued.Inc(s.tenant)
	s.svc.Logger.Info("msg", "credential certificate issued by EST", "component", "pki", "tenant", s.tenant, "request_id", reqctx.RequestID(ctx))
	return cert, nil
}

// record writes the issued credential certificate and its outbox event in
// tx (SCEP and ACME alike).
func (s *Service) record(ctx context.Context, tx *sql.Tx, key, ref, caID, chID, issuanceRef, enrollmentID string, cert *x509.Certificate) error {
	fp := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(fp[:])
	serial := hex.EncodeToString(cert.SerialNumber.Bytes())
	if _, err := tx.ExecContext(ctx, `
INSERT INTO apple_edge.issued_certs (sha256, tenant_key, ca_id, serial_hex, not_after, purpose, credential_challenge_id, issuance_ref, enrollment_id)
VALUES ($1, $2, $3, $4, $5, 'credential', $6, $7, $8)`, fingerprint, key, caID, serial, cert.NotAfter.UTC(), chID, issuanceRef, enrollmentID); err != nil {
		return err
	}
	ev := outbox.T(key, "pki.certificate_issued", map[string]any{
		"issuance_ref": issuanceRef, "ca_ref": ref, "cert_sha256": fingerprint, "serial_hex": serial,
		"subject": cert.Subject.String(), "not_before": cert.NotBefore.UTC().Format(time.RFC3339),
		"not_after": cert.NotAfter.UTC().Format(time.RFC3339),
	})
	return s.Out.Insert(ctx, tx, ev)
}

// CDP returns the CRL distribution point of the certificates of a CA. The
// "ca" parameter names the issuing CA, so that the certificates of a CA
// rotated to verify_only keep pointing at the CRL of their issuer.
func (s *Service) CDP(key, ref, caID string) string {
	return s.PublicBase + "/t/" + key + "/pki/" + ref + "/crl?ca=" + caID
}

// issue builds a credential certificate from the imposed content.
func (s *Service) issue(key, ref string, ca scep.CA, c *Content, pub any, now time.Time) (*x509.Certificate, error) {
	serial, err := scep.RandomSerial()
	if err != nil {
		return nil, err
	}
	skid, err := scepcrypto.GenerateSubjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	raw, err := c.rawSubject()
	if err != nil {
		return nil, err
	}
	ekus, unknown, err := c.extKeyUsages()
	if err != nil {
		return nil, err
	}
	var extra []pkix.Extension
	san, err := c.sanExtension()
	if err != nil {
		return nil, err
	}
	if san != nil {
		extra = append(extra, *san)
	}
	notAfter := now.AddDate(0, 0, c.ValidityDays).UTC()
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter.UTC()
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		RawSubject:            raw,
		NotBefore:             now.Add(-5 * time.Minute).UTC(),
		NotAfter:              notAfter,
		SubjectKeyId:          skid,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
		KeyUsage:              c.keyUsage(),
		ExtKeyUsage:           ekus,
		UnknownExtKeyUsage:    unknown,
		BasicConstraintsValid: true,
		IsCA:                  false,
		CRLDistributionPoints: []string{s.CDP(key, ref, ca.ID)},
		ExtraExtensions:       extra,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, pub, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
