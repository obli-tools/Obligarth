package api

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/MeeJay/Obligarth/apple-edge/internal/apierr"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ids"
	"github.com/MeeJay/Obligarth/apple-edge/internal/pki"
)

// ------------------------------------------------- credential CAs (P0-3)

func (s *Server) pkiService() (*pki.Service, error) {
	if s.PKI == nil {
		return nil, apierr.New(http.StatusServiceUnavailable, "pki_unavailable", "credential CAs are not available")
	}
	return s.PKI, nil
}

func caRef(r *http.Request) (string, error) {
	ref := strings.ToLower(r.PathValue("ref"))
	if !ids.ValidUUID(ref) {
		return "", apierr.NotFound("ca_not_found", "credential CA not found")
	}
	return ref, nil
}

func (s *Server) createCredentialCA(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	var req struct {
		CARef     string `json:"ca_ref"`
		Kind      string `json:"kind"`
		ESTURL    string `json:"est_url"`
		AnchorPEM string `json:"anchor_pem"`
	}
	if err := decode(r, defaultBodyLimit, &req); err != nil {
		return err
	}
	var ca pki.CAInfo
	var created bool
	switch req.Kind {
	case "", "internal":
		ca, created, err = p.CreateCA(r.Context(), key, req.CARef)
	case "est":
		// The "CA" of an EST connector: the anchors of the client PKI and
		// the URL of its EST server; no key is generated.
		ca, created, err = p.CreateESTCA(r.Context(), key, req.CARef, req.ESTURL, req.AnchorPEM)
	default:
		return apierr.BadRequest("kind must be internal or est")
	}
	if err != nil {
		return err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	return writeJSON(w, status, map[string]any{"id": ca.ID, "cert_pem": ca.CertPEM, "sha256": ca.SHA256, "not_after": ca.NotAfter})
}

func (s *Server) rotateCredentialCA(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	ref, err := caRef(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	rot, err := p.RotateCA(r.Context(), key, ref)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, rot)
}

func (s *Server) retireCredentialCA(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	ref, err := caRef(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	if err := s.tenantExists(r, key); err != nil {
		return err
	}
	n, err := p.RetireCA(r.Context(), key, ref)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"ca_ref": ref, "retired": true, "revoked_certificates": n})
}

// putRAIdentity imports the RA identity (PKCS#12, base64) of an EST
// connector. The key is sealed and never returned nor logged.
func (s *Server) putRAIdentity(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	ref, err := caRef(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	var req struct {
		PKCS12   string `json:"pkcs12"`
		Password string `json:"password"`
	}
	if err := decode(r, 4*pki.RAIdentityMax/3+4096, &req); err != nil {
		return err
	}
	p12, err := base64.StdEncoding.DecodeString(req.PKCS12)
	if err != nil {
		return apierr.BadRequest("pkcs12 must be base64")
	}
	defer clear(p12)
	info, err := p.SetRAIdentity(r.Context(), key, ref, p12, req.Password)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, info)
}

// createCredentialChallenge returns the challenge in clear: here only,
// never stored (hashed) nor logged.
func (s *Server) createCredentialChallenge(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	ref, err := caRef(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	var req struct {
		IssuanceRef  string            `json:"issuance_ref"`
		EnrollmentID string            `json:"enrollment_id"`
		Subject      [][][2]string     `json:"subject"`
		SAN          map[string]string `json:"san"`
		EKU          []string          `json:"eku"`
		KeyUsage     int               `json:"key_usage"`
		ValidityDays int               `json:"validity_days"`
		KeySize      int               `json:"key_size"`
		TTLSeconds   int               `json:"ttl_seconds"`
		Kind         string            `json:"kind"`
	}
	if err := decode(r, defaultBodyLimit, &req); err != nil {
		return err
	}
	if req.KeyUsage == 0 {
		req.KeyUsage = 5
	}
	if req.TTLSeconds < 0 {
		return apierr.BadRequest("ttl_seconds must be between 60 and 604800")
	}
	ch, id, expires, err := p.NewChallenge(r.Context(), key, ref, pki.ChallengeRequest{
		IssuanceRef: strings.ToLower(req.IssuanceRef), EnrollmentID: req.EnrollmentID, TTL: time.Duration(req.TTLSeconds) * time.Second, Kind: req.Kind,
		Content: pki.Content{Subject: req.Subject, SAN: req.SAN, EKU: req.EKU, KeyUsage: req.KeyUsage, ValidityDays: req.ValidityDays, MinKeyBits: req.KeySize},
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"challenge": ch, "challenge_id": id, "expires_at": expires})
}

func (s *Server) credentialCRL(w http.ResponseWriter, r *http.Request) error {
	key, err := tenantKey(r)
	if err != nil {
		return err
	}
	ref, err := caRef(r)
	if err != nil {
		return err
	}
	p, err := s.pkiService()
	if err != nil {
		return err
	}
	caID := strings.ToLower(r.URL.Query().Get("ca"))
	if caID != "" && !ids.ValidUUID(caID) {
		return apierr.NotFound("ca_not_found", "credential CA not found")
	}
	der, _, err := p.CRL(r.Context(), key, ref, caID)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.WriteHeader(http.StatusOK)
	_, err = w.Write(der)
	return err
}
