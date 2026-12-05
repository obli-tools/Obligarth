package pki

// EST registration authority (lot P0-3, T10, decision P03-D4). A credential
// "CA" with an est_url holds no signing key: apple-edge is the registration
// authority of an external EST server (RFC 7030). The device does SCEP on
// /t/<key>/pki/<ref>/scep; apple-edge decrypts the envelope with the RA key,
// consumes the one-time challenge, checks the CSR against the imposed
// content, then relays simpleenroll over TLS with the RA identity as client
// certificate. There is no PENDING state: a 202 is a SCEP failure.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/smallstep/pkcs7"
	gopkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/MeeJay/Obligarth/apple-edge/internal/apierr"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ids"
	"github.com/MeeJay/Obligarth/apple-edge/internal/outbox"
	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
)

// EST limits.
const (
	ESTDefaultTimeout = 10 * time.Second
	estMaxResponse    = 256 << 10
	estMaxAnchors     = 8
	estMaxURL         = 2048
	// RAIdentityMax bounds the PKCS#12 of an RA identity.
	RAIdentityMax = 64 << 10
)

var (
	errESTKind      = apierr.Conflict("ca_kind_mismatch", "the connector already has a credential CA of another kind")
	errESTRotation  = apierr.Conflict("est_no_rotation", "an EST connector has no local CA to rotate")
	errESTTimeout   = errors.New("est: upstream timeout")
	errESTPending   = errors.New("est: upstream answered 202 (pending is not supported)")
	errCSRConflicts = errors.New("est: the CSR does not match the imposed content")
)

// RAInfo describes the RA identity of an EST connector, never its key.
type RAInfo struct {
	CAREF    string    `json:"ca_ref"`
	SHA256   string    `json:"ra_sha256"`
	Subject  string    `json:"ra_subject"`
	NotAfter time.Time `json:"ra_not_after"`
}

// validESTURL checks the base URL of an EST server (…/.well-known/est with
// an optional label): https, a host, no credentials, query or fragment.
func validESTURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || len(raw) > estMaxURL || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", apierr.BadRequest("est_url must be an https URL without credentials, query or fragment")
	}
	return raw, nil
}

// parseAnchors reads the anchors of the client PKI (PEM, 1 to 8 CA
// certificates).
func parseAnchors(s string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !c.IsCA {
			return nil, apierr.BadRequest("anchor_pem must hold CA certificates")
		}
		out = append(out, c)
	}
	if len(out) == 0 || len(out) > estMaxAnchors {
		return nil, apierr.BadRequest("anchor_pem must hold 1 to 8 CA certificates")
	}
	return out, nil
}

func anchorsPEM(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// CreateESTCA creates (or updates, idempotently on ref) the EST "CA" of a
// connector: the URL of the EST server and the anchors of the client PKI.
// It issues nothing until its RA identity is set.
func (s *Service) CreateESTCA(ctx context.Context, key, ref, estURL, anchorPEM string) (CAInfo, bool, error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return CAInfo{}, false, apierr.BadRequest("ca_ref must be a UUID")
	}
	u, err := validESTURL(estURL)
	if err != nil {
		return CAInfo{}, false, err
	}
	anchors, err := parseAnchors(anchorPEM)
	if err != nil {
		return CAInfo{}, false, err
	}
	certPEM := anchorsPEM(anchors)
	sum := sha256.Sum256(anchors[0].Raw)
	info := CAInfo{CAREF: ref, CertPEM: certPEM, SHA256: hex.EncodeToString(sum[:]), NotAfter: anchors[0].NotAfter.UTC(), Status: "active"}
	created := false
	err = store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := lockCA(ctx, tx, key, ref); err != nil {
			return err
		}
		if err := liveTenant(ctx, tx, key, true); err != nil {
			return err
		}
		var id string
		var cur sql.NullString
		err := tx.QueryRowContext(ctx, `
SELECT id, est_url FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).Scan(&id, &cur)
		switch {
		case err == nil && !cur.Valid:
			return errESTKind
		case err == nil:
			info.ID = id
			_, err = tx.ExecContext(ctx, `
UPDATE apple_edge.tenant_cas SET est_url = $2, cert_pem = $3, sha256 = $4, not_after = $5 WHERE id = $1`,
				id, u, certPEM, info.SHA256, info.NotAfter)
			return err
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if ok, err := s.refExists(ctx, tx, key, ref); err != nil || ok {
			if ok {
				return errCARetired
			}
			return err
		}
		info.ID = ids.NewUUID()
		if _, err := tx.ExecContext(ctx, `
INSERT INTO apple_edge.tenant_cas (id, tenant_key, status, cert_pem, sha256, not_after, purpose, ca_ref, est_url)
VALUES ($1, $2, 'active', $3, $4, $5, 'credential', $6, $7)`, info.ID, key, certPEM, info.SHA256, info.NotAfter, ref, u); err != nil {
			return err
		}
		created = true
		return s.Out.Insert(ctx, tx, outbox.T(key, "pki.ca_created", map[string]any{
			"ca_ref": ref, "ca_id": info.ID, "sha256": info.SHA256, "not_after": info.NotAfter.Format(time.RFC3339)}))
	})
	if err != nil {
		return CAInfo{}, false, err
	}
	if created {
		s.Out.Committed()
	}
	s.dropHandlers()
	return info, created, nil
}

// decodeRAIdentity reads a PKCS#12 RA identity: an RSA key of 2048 bits at
// least (SCEP envelopes are RSA), the matching certificate, currently
// valid. It returns the key as PKCS#8 DER.
func decodeRAIdentity(p12 []byte, password string, now time.Time) (*x509.Certificate, []byte, error) {
	if len(p12) == 0 || len(p12) > RAIdentityMax {
		return nil, nil, apierr.BadRequest("the RA identity must be a PKCS#12 of 64 KiB at most")
	}
	k, cert, _, err := gopkcs12.DecodeChain(p12, password)
	if err != nil {
		return nil, nil, apierr.Unprocessable("ra_identity_invalid", "the PKCS#12 cannot be read with this password")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok || rk.N.BitLen() < 2048 {
		return nil, nil, apierr.Unprocessable("ra_identity_key", "the RA key must be RSA of 2048 bits at least")
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&rk.PublicKey) {
		return nil, nil, apierr.Unprocessable("ra_identity_invalid", "the RA certificate does not match its key")
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, nil, apierr.Unprocessable("ra_identity_expired", "the RA certificate is not valid now")
	}
	der, err := x509.MarshalPKCS8PrivateKey(rk)
	if err != nil {
		return nil, nil, err
	}
	return cert, der, nil
}

// SetRAIdentity imports the RA identity of an EST connector and seals its
// key with the tenant key (itself wrapped by edge_kek). The key is never
// returned.
func (s *Service) SetRAIdentity(ctx context.Context, key, ref string, p12 []byte, password string) (RAInfo, error) {
	ref = strings.ToLower(ref)
	if !ids.ValidUUID(ref) {
		return RAInfo{}, errCANotFound
	}
	cert, keyDER, err := decodeRAIdentity(p12, password, s.now())
	if err != nil {
		return RAInfo{}, err
	}
	defer clear(keyDER)
	sum := sha256.Sum256(cert.Raw)
	out := RAInfo{CAREF: ref, SHA256: hex.EncodeToString(sum[:]), Subject: cert.Subject.String(), NotAfter: cert.NotAfter.UTC()}
	err = store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
		if err := lockCA(ctx, tx, key, ref); err != nil {
			return err
		}
		if err := liveTenant(ctx, tx, key, true); err != nil {
			return err
		}
		var id string
		var est sql.NullString
		err := tx.QueryRowContext(ctx, `
SELECT id, est_url FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND status = 'active'`, key, ref).Scan(&id, &est)
		if errors.Is(err, sql.ErrNoRows) {
			return errCANotFound
		}
		if err != nil {
			return err
		}
		if !est.Valid {
			return errESTKind
		}
		dek, err := s.Keys.ActiveDEK(ctx, tx, key)
		if err != nil {
			return err
		}
		enc, err := dek.Seal("apple_edge.tenant_cas", "ra_key_enc", id, key, keyDER)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE apple_edge.tenant_cas SET ra_cert_der = $2, ra_key_enc = $3 WHERE id = $1`, id, cert.Raw, enc)
		return err
	})
	if err != nil {
		return RAInfo{}, err
	}
	s.dropHandlers()
	s.Logger.Info("msg", "EST RA identity set", "component", "pki", "tenant", key, "ca_ref", ref, "ra_sha256", out.SHA256)
	return out, nil
}

// raKey opens the RA key of an EST connector.
func (s *Service) raKey(ctx context.Context, q store.Querier, key, id, enc string) (*rsa.PrivateKey, error) {
	der, err := s.Keys.Open(ctx, q, key, "apple_edge.tenant_cas", "ra_key_enc", id, enc)
	if err != nil {
		return nil, fmt.Errorf("RA key: %w", err)
	}
	defer clear(der)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("RA key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("RA key is not RSA")
	}
	return rk, nil
}

// estClient relays simpleenroll to an EST server with the RA identity.
type estClient struct {
	url     string
	anchors []*x509.Certificate
	client  *http.Client
	timeout time.Duration
}

// newESTClient builds the TLS client of an EST connector: the RA identity
// as client certificate, the system roots plus the anchors of the client
// PKI (plus extra roots, for tests), no redirect.
func newESTClient(estURL string, anchors []*x509.Certificate, raCert *x509.Certificate, raKey crypto.PrivateKey, extra *x509.CertPool, timeout time.Duration) *estClient {
	var roots *x509.CertPool
	if extra != nil {
		roots = extra.Clone()
	} else if sys, err := x509.SystemCertPool(); err == nil && sys != nil {
		roots = sys
	} else {
		roots = x509.NewCertPool()
	}
	for _, a := range anchors {
		roots.AddCert(a)
	}
	var certs []tls.Certificate
	if raCert != nil {
		certs = []tls.Certificate{{Certificate: [][]byte{raCert.Raw}, PrivateKey: raKey, Leaf: raCert}}
	}
	if timeout <= 0 {
		timeout = ESTDefaultTimeout
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			RootCAs:      roots,
			Certificates: certs,
		},
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &estClient{url: strings.TrimRight(estURL, "/"), anchors: anchors, timeout: timeout, client: &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// simpleEnroll posts the CSR (RFC 7030 §4.2.1) and returns the issued
// certificate: the one of the certs-only answer that carries the CSR key,
// and that chains to an anchor of the client PKI.
func (e *estClient) simpleEnroll(ctx context.Context, csr *x509.CertificateRequest) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	body := base64.StdEncoding.EncodeToString(csr.Raw)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url+"/simpleenroll", strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/pkcs10")
	req.Header.Set("Content-Transfer-Encoding", "base64")
	resp, err := e.client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errESTTimeout
		}
		return nil, fmt.Errorf("est: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, estMaxResponse+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errESTTimeout
		}
		return nil, fmt.Errorf("est: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusAccepted:
		return nil, errESTPending
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("est: upstream HTTP %d", resp.StatusCode)
	case len(raw) > estMaxResponse:
		return nil, errors.New("est: response too large")
	}
	der, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(raw), nil)))
	if err != nil {
		return nil, errors.New("est: response is not base64")
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("est: certs-only: %w", err)
	}
	var leaf *x509.Certificate
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		if eq, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(csr.PublicKey) && !c.IsCA {
			leaf = c
		} else {
			inter.AddCert(c)
		}
	}
	if leaf == nil {
		return nil, errors.New("est: no certificate for the CSR key")
	}
	roots := x509.NewCertPool()
	for _, a := range e.anchors {
		roots.AddCert(a)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("est: issued certificate does not chain to the anchors: %w", err)
	}
	return leaf, nil
}

// CSR extensions a device may request from an EST server.
var (
	oidKeyUsageExt = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidEKUExt      = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidBasicExt    = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidSKIDExt     = asn1.ObjectIdentifier{2, 5, 29, 14}
)

// rdnStrings flattens a subject for comparison: one "oid=value" string per
// attribute, RDN order kept, attributes of a multi-valued RDN sorted.
func rdnStrings(raw []byte) ([]string, error) {
	var seq pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &seq); err != nil || len(rest) != 0 {
		return nil, errors.New("invalid subject")
	}
	var out []string
	for _, rdn := range seq {
		var set []string
		for _, av := range rdn {
			v, ok := av.Value.(string)
			if !ok {
				return nil, errors.New("subject value is not a string")
			}
			set = append(set, av.Type.String()+"="+v)
		}
		sort.Strings(set)
		out = append(out, strings.Join(set, "+"))
	}
	return out, nil
}

// sanStrings decodes a SAN extension into sorted "tag:value" strings
// (otherName UPN, rfc822Name, dNSName, URI).
func sanStrings(der []byte) ([]string, error) {
	var names []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &names); err != nil || len(rest) != 0 {
		return nil, errors.New("invalid SAN")
	}
	var out []string
	for _, n := range names {
		if n.Class != asn1.ClassContextSpecific {
			return nil, errors.New("invalid SAN name")
		}
		switch n.Tag {
		case 1, 6:
			out = append(out, fmt.Sprintf("%d:%s", n.Tag, n.Bytes))
		case 2:
			out = append(out, "2:"+strings.ToLower(string(n.Bytes)))
		case 0:
			var oid asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(n.Bytes, &oid)
			if err != nil || !oid.Equal(oidUPN) {
				return nil, errors.New("unsupported otherName")
			}
			var wrap asn1.RawValue
			if _, err := asn1.Unmarshal(rest, &wrap); err != nil || wrap.Tag != 0 || wrap.Class != asn1.ClassContextSpecific {
				return nil, errors.New("invalid otherName")
			}
			var inner asn1.RawValue
			if _, err := asn1.Unmarshal(wrap.Bytes, &inner); err != nil {
				return nil, errors.New("invalid otherName")
			}
			out = append(out, "0:"+string(inner.Bytes))
		default:
			return nil, fmt.Errorf("unsupported SAN name type %d", n.Tag)
		}
	}
	sort.Strings(out)
	return out, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CheckCSR verifies that a CSR asks for exactly the imposed content: the
// same subject (RDN order kept), the same subject alternative names, an RSA
// key of the minimum size, a key usage equal to the imposed one when
// requested, extended key usages within the imposed ones, and no other
// extension (never a CA). The EST server signs what it receives, so
// nothing beyond the imposed content may reach it.
func CheckCSR(csr *x509.CertificateRequest, c *Content) error {
	if csr == nil || csr.CheckSignature() != nil {
		return errCSRConflicts
	}
	if pub, ok := csr.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() < max(c.MinKeyBits, 2048) {
		return fmt.Errorf("%w: key", errCSRConflicts)
	}
	wantSubject, err := c.rawSubject()
	if err != nil {
		return err
	}
	want, err := rdnStrings(wantSubject)
	if err != nil {
		return err
	}
	got, err := rdnStrings(csr.RawSubject)
	if err != nil || !equalStrings(want, got) {
		return fmt.Errorf("%w: subject", errCSRConflicts)
	}
	var wantSAN []string
	if ext, err := c.sanExtension(); err != nil {
		return err
	} else if ext != nil {
		if wantSAN, err = sanStrings(ext.Value); err != nil {
			return err
		}
	}
	var gotSAN []string
	for _, ext := range csr.Extensions {
		switch {
		case ext.Id.Equal(oidSAN):
			if gotSAN != nil {
				return fmt.Errorf("%w: SAN", errCSRConflicts)
			}
			if gotSAN, err = sanStrings(ext.Value); err != nil {
				return fmt.Errorf("%w: SAN", errCSRConflicts)
			}
			if gotSAN == nil {
				gotSAN = []string{}
			}
		case ext.Id.Equal(oidKeyUsageExt):
			var bits asn1.BitString
			if _, err := asn1.Unmarshal(ext.Value, &bits); err != nil {
				return fmt.Errorf("%w: key usage", errCSRConflicts)
			}
			var ku x509.KeyUsage
			for i := 0; i < 9; i++ {
				if bits.At(i) != 0 {
					ku |= 1 << uint(i)
				}
			}
			if ku != c.keyUsage() {
				return fmt.Errorf("%w: key usage", errCSRConflicts)
			}
		case ext.Id.Equal(oidEKUExt):
			var oids []asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(ext.Value, &oids); err != nil {
				return fmt.Errorf("%w: extended key usage", errCSRConflicts)
			}
			allowed := map[string]bool{}
			for _, o := range c.EKU {
				allowed[o] = true
			}
			for _, o := range oids {
				if !allowed[o.String()] {
					return fmt.Errorf("%w: extended key usage", errCSRConflicts)
				}
			}
		case ext.Id.Equal(oidBasicExt):
			var bc struct {
				IsCA bool `asn1:"optional"`
				Max  int  `asn1:"optional,default:-1"`
			}
			if _, err := asn1.Unmarshal(ext.Value, &bc); err != nil || bc.IsCA {
				return fmt.Errorf("%w: basic constraints", errCSRConflicts)
			}
		case ext.Id.Equal(oidSKIDExt):
		default:
			return fmt.Errorf("%w: extension %s", errCSRConflicts, ext.Id)
		}
	}
	if !equalStrings(wantSAN, gotSAN) {
		return fmt.Errorf("%w: SAN", errCSRConflicts)
	}
	return nil
}
