package pki

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
)

// Revocation reasons of RFC 5280 (§5.3.1). The free-text reasons of the
// internal API keep working: the end of an enrollment maps to
// cessationOfOperation, anything unknown to unspecified.
var reasonCodes = map[string]int{
	"unspecified":          0,
	"keycompromise":        1,
	"cacompromise":         2,
	"affiliationchanged":   3,
	"superseded":           4,
	"cessationofoperation": 5,
	"certificatehold":      6,
	"privilegewithdrawn":   9,
	"aacompromise":         10,
	"released":             5,
	"purged":               5,
	"retired":              5,
}

// ReasonCode returns the RFC 5280 code of a revocation reason.
func ReasonCode(reason string) int {
	return reasonCodes[strings.ToLower(strings.ReplaceAll(reason, "_", ""))]
}

func lockCRL(ctx context.Context, tx *sql.Tx, caID string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "apple_edge:crl:"+caID)
	return err
}

// writeCRL signs and stores a new CRL of a credential CA (number + 1).
// final, when set, is the nextUpdate of a final CRL (end of the CA or of
// the tenant); otherwise nextUpdate is now + CRLValidity. A CA without key
// (retired) keeps its last CRL.
func (s *Service) writeCRL(ctx context.Context, tx *sql.Tx, key, caID string, final *time.Time) error {
	var certPEM string
	var enc sql.NullString
	var number int64
	err := tx.QueryRowContext(ctx, `
SELECT cert_pem, key_enc, crl_number FROM apple_edge.tenant_cas
 WHERE id = $1 AND tenant_key = $2 AND purpose = 'credential' FOR UPDATE`, caID, key).Scan(&certPEM, &enc, &number)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !enc.Valid {
		return nil
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	// An expired CA cannot sign a regular CRL (its nextUpdate would fall
	// before thisUpdate): it keeps its last CRL.
	if final == nil && !cert.NotAfter.After(now) {
		return nil
	}
	priv, err := s.caKey(ctx, tx, key, caID, enc.String)
	if err != nil {
		return err
	}
	// Expired certificates leave a regular CRL (RFC 5280 §3.3); the final
	// CRL lists every revoked certificate.
	q := `SELECT serial_hex, revoked_at, coalesce(revoke_reason, '') FROM apple_edge.issued_certs
 WHERE ca_id = $1 AND revoked_at IS NOT NULL`
	args := []any{caID}
	if final == nil {
		q += ` AND not_after > $2`
		args = append(args, now)
	}
	rows, err := tx.QueryContext(ctx, q+` ORDER BY revoked_at, serial_hex`, args...)
	if err != nil {
		return err
	}
	var entries []x509.RevocationListEntry
	for rows.Next() {
		var serialHex, reason string
		var at time.Time
		if err := rows.Scan(&serialHex, &at, &reason); err != nil {
			rows.Close()
			return err
		}
		n, ok := new(big.Int).SetString(serialHex, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: at.UTC(), ReasonCode: ReasonCode(reason)})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	next := now.Add(CRLValidity)
	if final != nil {
		next = final.UTC()
	} else if next.After(cert.NotAfter) {
		next = cert.NotAfter.UTC()
	}
	number++
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: now, NextUpdate: next, RevokedCertificateEntries: entries,
	}, cert, priv)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE apple_edge.tenant_cas SET crl_number = $2, crl_der = $3, crl_next_update = $4 WHERE id = $1`,
		caID, number, der, next)
	return err
}

// RefreshCRLs regenerates the CRL of each CA (after a revocation). A
// failure is caught up by the periodic job (RefreshDue).
func (s *Service) RefreshCRLs(ctx context.Context, key string, caIDs []string) {
	for _, id := range caIDs {
		err := store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
			if err := lockCRL(ctx, tx, id); err != nil {
				return err
			}
			return s.writeCRL(ctx, tx, key, id, nil)
		})
		if err != nil {
			s.Logger.Error("msg", "CRL regeneration", "component", "pki", "tenant", key, "id", id, "err", err)
		}
	}
	if len(caIDs) > 0 {
		s.dropCRLCache()
	}
}

// RefreshDue regenerates the CRLs that are a day old, that miss a recent
// revocation or that were never written. Every replica may run it: each CA
// is taken under TryXactLock("crl:<ca>"). An expired CA is left out (it
// keeps its last CRL); a CA that fails is logged and skipped, so that it
// never blocks the CRLs of the others; the errors come back joined.
func (s *Service) RefreshDue(ctx context.Context) (int, error) {
	rows, err := s.DB.QueryContext(ctx, `
SELECT ca.id, ca.tenant_key FROM apple_edge.tenant_cas ca
 WHERE ca.purpose = 'credential' AND ca.status IN ('active', 'verify_only') AND ca.key_enc IS NOT NULL
   AND ca.not_after > $1
   AND (ca.crl_der IS NULL OR ca.crl_next_update < now() + interval '6 days'
        OR EXISTS (SELECT 1 FROM apple_edge.issued_certs i
                    WHERE i.ca_id = ca.id AND i.revoked_at > ca.crl_next_update - interval '7 days'))
 ORDER BY ca.crl_next_update NULLS FIRST, ca.id`, s.now().UTC())
	if err != nil {
		return 0, err
	}
	type due struct{ id, key string }
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.key); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	done := 0
	var errs []error
	for _, d := range list {
		wrote := false
		err := store.InTx(ctx, s.DB, func(tx *sql.Tx) error {
			ok, err := store.TryXactLock(ctx, tx, "crl:"+d.id)
			if err != nil || !ok {
				return err
			}
			if err := s.writeCRL(ctx, tx, d.key, d.id, nil); err != nil {
				return err
			}
			wrote = true
			return nil
		})
		if err != nil {
			if ctx.Err() != nil {
				errs = append(errs, err)
				break
			}
			if s.Logger != nil {
				s.Logger.Error("msg", "CRL refresh", "component", "pki", "tenant", d.key, "id", d.id, "err", err)
			}
			errs = append(errs, fmt.Errorf("CRL of CA %s: %w", d.id, err))
			continue
		}
		if wrote {
			done++
		}
	}
	if done > 0 {
		s.dropCRLCache()
	}
	return done, errors.Join(errs...)
}

// finalCRLs revokes every valid certificate of the credential CAs of a
// tenant matching filter (cessationOfOperation) and publishes for each CA
// still holding its key a final CRL valid until the expiry of the CA.
func (s *Service) finalCRLs(ctx context.Context, tx *sql.Tx, key, filter string, args ...any) (int, error) {
	params := append([]any{key}, args...)
	rows, err := tx.QueryContext(ctx, `
SELECT id, not_after FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND purpose = 'credential' AND key_enc IS NOT NULL `+filter+` ORDER BY created_at`, params...)
	if err != nil {
		return 0, err
	}
	type ca struct {
		id       string
		notAfter time.Time
	}
	var cas []ca
	for rows.Next() {
		var c ca
		if err := rows.Scan(&c.id, &c.notAfter); err != nil {
			rows.Close()
			return 0, err
		}
		cas = append(cas, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	revoked := 0
	for _, c := range cas {
		if err := lockCRL(ctx, tx, c.id); err != nil {
			return revoked, err
		}
		res, err := tx.ExecContext(ctx, `
UPDATE apple_edge.issued_certs SET revoked_at = now(), revoke_reason = 'cessationOfOperation'
 WHERE ca_id = $1 AND revoked_at IS NULL`, c.id)
		if err != nil {
			return revoked, err
		}
		n, _ := res.RowsAffected()
		revoked += int(n)
		end := c.notAfter
		if err := s.writeCRL(ctx, tx, key, c.id, &end); err != nil {
			return revoked, err
		}
	}
	s.dropCRLCache()
	return revoked, nil
}

// FinalTenantCRL is the hook of tenant.Service.FinalizeRetired: inside its
// transaction, before the keys are destroyed (decision P03-D13).
func (s *Service) FinalTenantCRL(ctx context.Context, tx *sql.Tx, key string) error {
	n, err := s.finalCRLs(ctx, tx, key, "")
	if err == nil && n > 0 {
		s.Logger.Info("msg", "final tenant CRL published", "component", "pki", "tenant", key, "count", n)
	}
	return err
}

// CRL returns the current CRL of a connector: the CRL of the CA caID when
// given (CDP of the certificates), otherwise of the active CA, otherwise
// of the most recent one. The CRL of a retired tenant or CA stays served.
func (s *Service) CRL(ctx context.Context, key, ref, caID string) ([]byte, time.Time, error) {
	ck := key + "/" + ref + "/" + caID
	if c, ok := s.cachedCRL(ck); ok {
		return c.der, c.next, nil
	}
	q := `SELECT crl_der, crl_next_update FROM apple_edge.tenant_cas
 WHERE tenant_key = $1 AND ca_ref = $2 AND purpose = 'credential' AND crl_der IS NOT NULL`
	args := []any{key, ref}
	if caID != "" {
		q += ` AND id = $3`
		args = append(args, caID)
	}
	q += ` ORDER BY (status = 'active') DESC, created_at DESC LIMIT 1`
	var der []byte
	var next sql.NullTime
	err := s.DB.QueryRowContext(ctx, q, args...).Scan(&der, &next)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, errCANotFound
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	s.putCRL(ck, der, next.Time)
	return der, next.Time, nil
}

// SampleCRLAge sets the crl_age_seconds gauge: the age of the oldest
// regular CRL of a live credential CA (thisUpdate = nextUpdate - 7 days).
func (s *Service) SampleCRLAge(ctx context.Context) {
	var age sql.NullFloat64
	err := s.DB.QueryRowContext(ctx, `
SELECT extract(epoch FROM now() - min(crl_next_update - interval '7 days'))::float8 FROM apple_edge.tenant_cas
 WHERE purpose = 'credential' AND status IN ('active', 'verify_only') AND key_enc IS NOT NULL AND crl_der IS NOT NULL`).Scan(&age)
	if err == nil && s.Metrics != nil {
		s.Metrics.CRLAge.Set(max(age.Float64, 0))
	}
}
