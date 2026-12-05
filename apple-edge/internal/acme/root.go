package acme

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
)

// AppleAttestationRootSHA256 is the SHA-256 fingerprint of the DER of the
// Apple Enterprise Attestation Root CA (public certificate, published by
// Apple; P-384, valid until 2047-02-20). The embedded copy is checked
// against it before use.
const AppleAttestationRootSHA256 = "ccf59ef8fcb3017d97f8b5fa6fa90e7a3f9283f76b55ac6cf6eda8b8b949f05b"

// appleAttestationRootPEM is the Apple Enterprise Attestation Root CA.
const appleAttestationRootPEM = `
-----BEGIN CERTIFICATE-----
MIICJDCCAamgAwIBAgIUQsDCuyxyfFxeq/bxpm8frF15hzcwCgYIKoZIzj0EAwMw
UTEtMCsGA1UEAwwkQXBwbGUgRW50ZXJwcmlzZSBBdHRlc3RhdGlvbiBSb290IENB
MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzAeFw0yMjAyMTYxOTAx
MjRaFw00NzAyMjAwMDAwMDBaMFExLTArBgNVBAMMJEFwcGxlIEVudGVycHJpc2Ug
QXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UE
BhMCVVMwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT6Jigq+Ps9Q4CoT8t8q+UnOe2p
oT9nRaUfGhBTbgvqSGXPjVkbYlIWYO+1zPk2Sz9hQ5ozzmLrPmTBgEWRcHjA2/y7
7GEicps9wn2tj+G89l3INNDKETdxSPPIZpPj8VmjQjBAMA8GA1UdEwEB/wQFMAMB
Af8wHQYDVR0OBBYEFPNqTQGd8muBpV5du+UIbVbi+d66MA4GA1UdDwEB/wQEAwIB
BjAKBggqhkjOPQQDAwNpADBmAjEA1xpWmTLSpr1VH4f8Ypk8f3jMUKYz4QPG8mL5
8m9sX/b2+eXpTv2pH4RZgJjucnbcAjEA4ZSB6S45FlPuS/u4pTnzoz632rA+xW/T
ZwFEh9bhKjJ+5VQ9/Do1os0u3LEkgN/r
-----END CERTIFICATE-----
`

// AppleAttestationRoot returns the embedded Apple Enterprise Attestation
// Root CA, checked against its fingerprint.
func AppleAttestationRoot() (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(appleAttestationRootPEM))
	if blk == nil {
		return nil, errors.New("acme: Apple attestation root unreadable")
	}
	sum := sha256.Sum256(blk.Bytes)
	if hex.EncodeToString(sum[:]) != AppleAttestationRootSHA256 {
		return nil, errors.New("acme: Apple attestation root fingerprint mismatch")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// AppleRoots returns a pool holding the Apple attestation root and, for
// development and tests only, extra roots.
func AppleRoots(extra ...*x509.Certificate) (*x509.CertPool, error) {
	root, err := AppleAttestationRoot()
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(root)
	for _, c := range extra {
		p.AddCert(c)
	}
	return p, nil
}
