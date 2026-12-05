package acme

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"errors"

	jose "github.com/go-jose/go-jose/v4"
)

// The JWS of an ACME request (RFC 8555 §6.2): flattened JSON, a single
// signature, everything in the protected header (alg ES256 or RS256,
// nonce, url, and exactly one of jwk and kid).

var signatureAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256}

// errJWS is a malformed or unverifiable JWS (problem "malformed" or
// "unauthorized"); its text never repeats the request.
var errJWS = errors.New("acme: invalid JWS")

// request is a parsed ACME request, not yet verified.
type request struct {
	obj   *jose.JSONWebSignature
	alg   string
	nonce string
	url   string
	jwk   *jose.JSONWebKey
	kid   string
}

// parseRequest parses a flattened JWS and checks the form of its header.
func parseRequest(body []byte) (*request, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return nil, errJWS
	}
	obj, err := jose.ParseSignedJSON(string(body), signatureAlgorithms)
	if err != nil || len(obj.Signatures) != 1 {
		return nil, errJWS
	}
	sig := obj.Signatures[0]
	u := sig.Unprotected
	if u.KeyID != "" || u.JSONWebKey != nil || u.Nonce != "" || u.Algorithm != "" || len(u.ExtraHeaders) != 0 {
		return nil, errJWS
	}
	h := sig.Protected
	r := &request{obj: obj, alg: h.Algorithm, nonce: h.Nonce, jwk: h.JSONWebKey, kid: h.KeyID}
	if s, ok := h.ExtraHeaders[jose.HeaderKey("url")].(string); ok {
		r.url = s
	}
	if r.url == "" || r.nonce == "" || len(r.nonce) > 64 || len(r.url) > 512 || len(r.kid) > 512 {
		return nil, errJWS
	}
	if (r.jwk == nil) == (r.kid == "") {
		return nil, errJWS
	}
	return r, nil
}

// acceptedKey reports whether an account key is accepted for its
// algorithm: EC P-256 with ES256, RSA 2048 to 4096 with RS256.
func acceptedKey(k *jose.JSONWebKey, alg string) bool {
	if k == nil || !k.Valid() || !k.IsPublic() {
		return false
	}
	switch pub := k.Key.(type) {
	case *ecdsa.PublicKey:
		return alg == string(jose.ES256) && pub.Curve == elliptic.P256()
	case *rsa.PublicKey:
		n := pub.N.BitLen()
		return alg == string(jose.RS256) && n >= 2048 && n <= 4096
	}
	return false
}

// verify checks the signature with the account key and returns the
// payload ("" for a POST-as-GET).
func (r *request) verify(k *jose.JSONWebKey) ([]byte, error) {
	if !acceptedKey(k, r.alg) {
		return nil, errJWS
	}
	payload, err := r.obj.Verify(k)
	if err != nil {
		return nil, errJWS
	}
	return payload, nil
}

// thumbprint is the RFC 7638 thumbprint of a key, base64url.
func thumbprint(k *jose.JSONWebKey) (string, error) {
	t, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(t), nil
}
