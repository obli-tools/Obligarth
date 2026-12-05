package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// The device-attest-01 challenge with the "apple" attestation format
// (draft-acme-device-attest; Apple's ACME payload with Attest = true): the
// attestation object is CBOR {fmt: "apple", attStmt: {x5c: [leaf, CAs…]},
// authData}; the leaf, issued by Apple's Enterprise Attestation CA,
// certifies the hardware-bound key and carries the device identifiers and
// the freshness nonce (SHA-256 of the challenge token) in Apple
// extensions.

// Apple attestation extensions of the leaf.
var (
	oidAppleSerialNumber = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 1}
	oidAppleUDID         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 2}
	oidAppleNonce        = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 11, 1}
)

// Bounds of the attestation object (risk 4 of P0-3: a bounded parser).
const (
	maxAttObj     = 32 << 10
	maxX5C        = 4
	maxCertDER    = 8 << 10
	maxIdentifier = 128
)

// Attestation rejection reasons (logs and the metric label).
const (
	reasonMalformed = "malformed"
	reasonFormat    = "format"
	reasonChain     = "chain"
	reasonNonce     = "nonce"
	reasonKey       = "key"
	reasonDevice    = "device"
)

// AttestationError is a refused attestation; Reason is a fixed label.
type AttestationError struct{ Reason string }

func (e *AttestationError) Error() string { return "acme: attestation refused: " + e.Reason }

func refused(reason string) error { return &AttestationError{Reason: reason} }

// AttestationReason returns the reason of a refused attestation, or "".
func AttestationReason(err error) string {
	var ae *AttestationError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return ""
}

// Attestation is what a verified attestation proves.
type Attestation struct {
	// SPKI is the SubjectPublicKeyInfo of the attested (hardware-bound) key:
	// the CSR of finalize must carry the same.
	SPKI   []byte
	Serial string
	UDID   string
}

type attestationObject struct {
	Format  string `cbor:"fmt"`
	AttStmt struct {
		X5C [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		MaxNestedLevels:  4,
		MaxArrayElements: 16,
		MaxMapPairs:      16,
		IndefLength:      cbor.IndefLengthForbidden,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		TagsMd:           cbor.TagsForbidden,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// ParseAttestationObject decodes a CBOR attestation object within bounds.
func ParseAttestationObject(raw []byte) (*attestationObject, error) {
	if len(raw) == 0 || len(raw) > maxAttObj {
		return nil, refused(reasonMalformed)
	}
	var o attestationObject
	if err := decMode.Unmarshal(raw, &o); err != nil {
		return nil, refused(reasonMalformed)
	}
	if o.Format != "apple" {
		return nil, refused(reasonFormat)
	}
	if len(o.AttStmt.X5C) == 0 || len(o.AttStmt.X5C) > maxX5C {
		return nil, refused(reasonMalformed)
	}
	for _, der := range o.AttStmt.X5C {
		if len(der) == 0 || len(der) > maxCertDER {
			return nil, refused(reasonMalformed)
		}
	}
	return &o, nil
}

// Verifier checks attestations against the Apple Enterprise Attestation
// root (or, in tests, an injected root).
type Verifier struct {
	Roots *x509.CertPool
	Now   func() time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks an attestation object for the challenge token: the chain
// up to the root, the freshness nonce (SHA-256 of the token) and the
// attested key (EC P-256/P-384 or RSA 2048+). It returns the device
// identifiers the leaf carries.
func (v *Verifier) Verify(raw []byte, token string) (*Attestation, error) {
	o, err := ParseAttestationObject(raw)
	if err != nil {
		return nil, err
	}
	certs := make([]*x509.Certificate, 0, len(o.AttStmt.X5C))
	for _, der := range o.AttStmt.X5C {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, refused(reasonMalformed)
		}
		certs = append(certs, c)
	}
	if v.Roots == nil {
		return nil, refused(reasonChain)
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	leaf := certs[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: v.Roots, Intermediates: inter, CurrentTime: v.now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, refused(reasonChain)
	}
	var a Attestation
	var nonce []byte
	for _, ext := range leaf.Extensions {
		switch {
		case ext.Id.Equal(oidAppleSerialNumber):
			a.Serial = identifierValue(ext.Value)
		case ext.Id.Equal(oidAppleUDID):
			a.UDID = identifierValue(ext.Value)
		case ext.Id.Equal(oidAppleNonce):
			nonce = ext.Value
		}
	}
	// Freshness: the nonce is the SHA-256 of the token of this challenge.
	sum := sha256.Sum256([]byte(token))
	if len(nonce) != len(sum) || subtle.ConstantTimeCompare(nonce, sum[:]) != 1 {
		return nil, refused(reasonNonce)
	}
	if !attestedKey(leaf.PublicKey) {
		return nil, refused(reasonKey)
	}
	a.SPKI = bytes.Clone(leaf.RawSubjectPublicKeyInfo)
	return &a, nil
}

// identifierValue reads a device identifier extension: printable ASCII,
// bounded; anything else reads as absent.
func identifierValue(v []byte) string {
	if len(v) == 0 || len(v) > maxIdentifier {
		return ""
	}
	for _, b := range v {
		if b < 0x21 || b > 0x7e {
			return ""
		}
	}
	return string(v)
}

func attestedKey(pub any) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048
	}
	return false
}

// MatchDevice checks the identifiers of an attestation against the device
// of the issuance (its serial number and UDID): at least one must be
// present on both sides and equal, and none may differ. An attestation
// without device identifiers (User Enrollment) is refused.
func MatchDevice(a *Attestation, serial, udid string) error {
	matched := false
	if a.Serial != "" && serial != "" {
		if !strings.EqualFold(a.Serial, serial) {
			return refused(reasonDevice)
		}
		matched = true
	}
	if a.UDID != "" && udid != "" {
		if !strings.EqualFold(a.UDID, udid) {
			return refused(reasonDevice)
		}
		matched = true
	}
	if !matched {
		return refused(reasonDevice)
	}
	return nil
}
