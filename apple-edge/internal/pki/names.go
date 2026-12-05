package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Content is the certificate content imposed by a credential challenge.
// Nothing of it comes from the CSR.
type Content struct {
	Subject      [][][2]string     `json:"subject"`
	SAN          map[string]string `json:"san"`
	EKU          []string          `json:"eku"`
	KeyUsage     int               `json:"key_usage"`
	ValidityDays int               `json:"validity_days"`
	MinKeyBits   int               `json:"min_key_bits"`
}

// Bounds of the imposed content (shared/src/mdm/pki.ts PKI_LIMITS).
const (
	subjectRDNMax   = 16
	subjectValueMax = 256
	sanValueMax     = 256
	ekuMax          = 16
	validityMax     = 3650
)

var (
	attrOIDs = map[string]asn1.ObjectIdentifier{
		"CN":           {2, 5, 4, 3},
		"SERIALNUMBER": {2, 5, 4, 5},
		"C":            {2, 5, 4, 6},
		"L":            {2, 5, 4, 7},
		"ST":           {2, 5, 4, 8},
		"O":            {2, 5, 4, 10},
		"OU":           {2, 5, 4, 11},
		"E":            {1, 2, 840, 113549, 1, 9, 1},
		"EMAILADDRESS": {1, 2, 840, 113549, 1, 9, 1},
		"DC":           {0, 9, 2342, 19200300, 100, 1, 25},
		"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
	}
	oidRe     = regexp.MustCompile(`^[0-2](\.[0-9]{1,10}){1,20}$`)
	oidSAN    = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUPN    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidEmail  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	sanKeys   = map[string]bool{"rfc822Name": true, "dNSName": true, "uniformResourceIdentifier": true, "ntPrincipalName": true}
	errNoName = errors.New("subject is empty")
)

func parseOID(s string) (asn1.ObjectIdentifier, error) {
	if !oidRe.MatchString(s) {
		return nil, fmt.Errorf("invalid OID %q", s)
	}
	parts := strings.Split(s, ".")
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err != nil {
			return nil, fmt.Errorf("invalid OID %q", s)
		}
		oid[i] = n
	}
	return oid, nil
}

func attrOID(name string) (asn1.ObjectIdentifier, error) {
	if oid, ok := attrOIDs[strings.ToUpper(name)]; ok {
		return oid, nil
	}
	if oidRe.MatchString(name) {
		return parseOID(name)
	}
	return nil, fmt.Errorf("unsupported subject attribute %q", name)
}

func validText(v string, max int) bool {
	return v != "" && len(v) <= max && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// Validate checks the content before a challenge is stored.
func (c *Content) Validate() error {
	if len(c.Subject) == 0 {
		return errNoName
	}
	if len(c.Subject) > subjectRDNMax {
		return errors.New("subject has too many RDNs")
	}
	if _, err := c.rawSubject(); err != nil {
		return err
	}
	if len(c.SAN) > len(sanKeys) {
		return errors.New("san has unknown names")
	}
	for k, v := range c.SAN {
		if !sanKeys[k] {
			return fmt.Errorf("unsupported san name %q", k)
		}
		if !validText(v, sanValueMax) {
			return fmt.Errorf("invalid san value for %s", k)
		}
		if k == "uniformResourceIdentifier" {
			if u, err := url.Parse(v); err != nil || u.Scheme == "" {
				return errors.New("san uniformResourceIdentifier must be an absolute URI")
			}
		}
		if (k == "rfc822Name" || k == "dNSName" || k == "uniformResourceIdentifier") && !isASCII(v) {
			return fmt.Errorf("san %s must be ASCII", k)
		}
	}
	if len(c.EKU) > ekuMax {
		return errors.New("too many EKU")
	}
	for _, e := range c.EKU {
		if _, err := parseOID(e); err != nil {
			return err
		}
	}
	switch c.KeyUsage {
	case 1, 4, 5:
	default:
		return errors.New("key_usage must be 1, 4 or 5")
	}
	if c.ValidityDays < 1 || c.ValidityDays > validityMax {
		return errors.New("validity_days must be between 1 and 3650")
	}
	switch c.MinKeyBits {
	case 2048, 3072, 4096:
	default:
		return errors.New("key_size must be 2048, 3072 or 4096")
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7e {
			return false
		}
	}
	return true
}

// rawSubject encodes the subject in the order given (one RDN per entry).
func (c *Content) rawSubject() ([]byte, error) {
	var seq pkix.RDNSequence
	for _, rdn := range c.Subject {
		if len(rdn) == 0 || len(rdn) > subjectRDNMax {
			return nil, errors.New("invalid subject RDN")
		}
		var set pkix.RelativeDistinguishedNameSET
		for _, av := range rdn {
			oid, err := attrOID(av[0])
			if err != nil {
				return nil, err
			}
			if !validText(av[1], subjectValueMax) {
				return nil, fmt.Errorf("invalid subject value for %s", av[0])
			}
			var val any = av[1]
			if oid.Equal(oidEmail) || oid.Equal(attrOIDs["DC"]) {
				if !isASCII(av[1]) {
					return nil, fmt.Errorf("subject %s must be ASCII", av[0])
				}
				val = asn1.RawValue{Tag: asn1.TagIA5String, Class: asn1.ClassUniversal, Bytes: []byte(av[1])}
			} else if oid.Equal(attrOIDs["C"]) {
				if len(av[1]) != 2 || !isASCII(av[1]) {
					return nil, errors.New("subject C must be a two-letter country code")
				}
				val = asn1.RawValue{Tag: asn1.TagPrintableString, Class: asn1.ClassUniversal, Bytes: []byte(av[1])}
			} else {
				val = asn1.RawValue{Tag: asn1.TagUTF8String, Class: asn1.ClassUniversal, Bytes: []byte(av[1])}
			}
			set = append(set, pkix.AttributeTypeAndValue{Type: oid, Value: val})
		}
		seq = append(seq, set)
	}
	return asn1.Marshal(seq)
}

// sanExtension encodes the subject alternative names (nil when none).
func (c *Content) sanExtension() (*pkix.Extension, error) {
	var names []asn1.RawValue
	add := func(tag int, b []byte, compound bool) {
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: compound, Bytes: b})
	}
	if v := c.SAN["ntPrincipalName"]; v != "" {
		utf, err := asn1.MarshalWithParams(v, "utf8")
		if err != nil {
			return nil, err
		}
		inner, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: utf})
		if err != nil {
			return nil, err
		}
		oid, err := asn1.Marshal(oidUPN)
		if err != nil {
			return nil, err
		}
		add(0, append(oid, inner...), true)
	}
	if v := c.SAN["rfc822Name"]; v != "" {
		add(1, []byte(v), false)
	}
	if v := c.SAN["dNSName"]; v != "" {
		add(2, []byte(v), false)
	}
	if v := c.SAN["uniformResourceIdentifier"]; v != "" {
		add(6, []byte(v), false)
	}
	if len(names) == 0 {
		return nil, nil
	}
	der, err := asn1.Marshal(names)
	if err != nil {
		return nil, err
	}
	return &pkix.Extension{Id: oidSAN, Value: der}, nil
}

// keyUsage maps the Apple key usage bitmask (1 signing, 4 encryption).
func (c *Content) keyUsage() x509.KeyUsage {
	var ku x509.KeyUsage
	if c.KeyUsage&1 != 0 {
		ku |= x509.KeyUsageDigitalSignature
	}
	if c.KeyUsage&4 != 0 {
		ku |= x509.KeyUsageKeyEncipherment
	}
	return ku
}

// extKeyUsages splits the EKU OIDs between the ones Go knows and the others.
func (c *Content) extKeyUsages() ([]x509.ExtKeyUsage, []asn1.ObjectIdentifier, error) {
	known := map[string]x509.ExtKeyUsage{
		"1.3.6.1.5.5.7.3.1": x509.ExtKeyUsageServerAuth,
		"1.3.6.1.5.5.7.3.2": x509.ExtKeyUsageClientAuth,
		"1.3.6.1.5.5.7.3.4": x509.ExtKeyUsageEmailProtection,
		"1.3.6.1.5.5.7.3.3": x509.ExtKeyUsageCodeSigning,
	}
	var out []x509.ExtKeyUsage
	var unknown []asn1.ObjectIdentifier
	for _, e := range c.EKU {
		if k, ok := known[e]; ok {
			out = append(out, k)
			continue
		}
		oid, err := parseOID(e)
		if err != nil {
			return nil, nil, err
		}
		unknown = append(unknown, oid)
	}
	return out, unknown, nil
}
