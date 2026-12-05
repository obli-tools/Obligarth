// Package acme is the ACME server of the credential CAs (lot P0-3, slice
// T8, decision P03-D11): a minimal RFC 8555 on /t/<key>/acme/<ref>/ for the
// com.apple.security.acme payload of iOS and iPadOS 16+. An order names
// the single-use ClientIdentifier the brain obtained for one issuance
// (credential_challenges, kind 'acme'); its only challenge is
// device-attest-01, an Apple attestation of the hardware-bound key checked
// against the Apple Enterprise Attestation root, fresh (nonce = SHA-256 of
// the token) and from the device of the issuance (serial number, UDID).
// The certificate content is imposed by the challenge, as for SCEP: same
// signer, same CDP; nothing but the attested public key comes from the CSR.
//
// ACME requires a TLS that complies with ATS (TLS 1.2+, AEAD suites, a
// certificate trusted by the device), unlike SCEP: the edge-proxy in front
// of apple-edge must serve /t/<key>/acme/ with such a certificate.
package acme

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/MeeJay/Obligarth/apple-edge/internal/ids"
	"github.com/MeeJay/Obligarth/apple-edge/internal/obs"
	"github.com/MeeJay/Obligarth/apple-edge/internal/pki"
	"github.com/MeeJay/Obligarth/apple-edge/internal/reqctx"
	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
)

// Limits of the protocol.
const (
	// MaxBody bounds a request body (the attestation object travels in it).
	MaxBody int64 = 64 << 10
	// NonceTTL is the life of an anti-replay nonce.
	NonceTTL = time.Hour
	// OrderTTL is the life of an order (and of its authorization).
	OrderTTL = time.Hour
	maxCSR   = 16 << 10
	maxIdent = 256
)

// Server serves the ACME operations of the credential CAs.
type Server struct {
	DB         *sql.DB
	PKI        *pki.Service
	Keys       *store.Keyring
	Logger     *obs.Logger
	Metrics    *obs.Metrics
	PublicBase string
	Attest     *Verifier
	Now        func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Op is a parsed ACME path: /t/<key>/acme/<ref>/<name>[/<id>].
type Op struct {
	Ref  string
	Name string
	ID   string
}

var (
	directoryOps = map[string]bool{"directory": true, "new-nonce": true, "new-account": true, "new-order": true}
	resourceOps  = map[string]bool{"acct": true, "order": true, "authz": true, "chall": true, "finalize": true, "cert": true}
)

// SplitOp parses the operation that follows "/t/<key>/" ("acme/<ref>/…");
// ok is false for anything but the routes of this server.
func SplitOp(op string) (Op, bool) {
	rest, ok := strings.CutPrefix(op, "acme/")
	if !ok {
		return Op{}, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || len(parts) > 3 || !validRef(parts[0]) {
		return Op{}, false
	}
	o := Op{Ref: parts[0], Name: parts[1]}
	switch {
	case len(parts) == 2 && directoryOps[o.Name]:
		return o, true
	case len(parts) == 3 && resourceOps[o.Name] && validRef(parts[2]):
		o.ID = parts[2]
		return o, true
	}
	return Op{}, false
}

func validRef(s string) bool { return len(s) == 36 && ids.ValidUUID(s) && strings.ToLower(s) == s }

func (s *Server) base(key, ref string) string { return s.PublicBase + "/t/" + key + "/acme/" + ref }

func (s *Server) url(key string, o Op) string {
	u := s.base(key, o.Ref) + "/" + o.Name
	if o.ID != "" {
		u += "/" + o.ID
	}
	return u
}

// problem is an RFC 7807 problem document of ACME.
type problem struct {
	status int
	kind   string
	detail string
}

func (p *problem) Error() string { return p.kind }

func prob(status int, kind, detail string) *problem {
	return &problem{status: status, kind: kind, detail: detail}
}

var (
	errNotFound     = prob(http.StatusNotFound, "malformed", "not found")
	errUnauthorized = prob(http.StatusForbidden, "unauthorized", "request not authorized")
	errMalformed    = prob(http.StatusBadRequest, "malformed", "malformed request")
)

// Serve answers one ACME request of tenant key. The surface has already
// checked the tenant, the limiters and the source.
func (s *Server) Serve(w http.ResponseWriter, r *http.Request, key string, o Op) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Link", "<"+s.base(key, o.Ref)+"/directory>;rel=\"index\"")
	var err error
	switch {
	case o.Name == "directory":
		err = s.directory(w, r, key, o)
	case o.Name == "new-nonce":
		err = s.newNonce(w, r, key, o)
	case r.Method != http.MethodPost:
		err = prob(http.StatusMethodNotAllowed, "malformed", "method not allowed")
	default:
		err = s.post(w, r, key, o)
	}
	if err == nil {
		return
	}
	var p *problem
	if !errors.As(err, &p) {
		s.Logger.Error("msg", "acme", "component", "acme", "tenant", key, "op", o.Name, "request_id", reqctx.RequestID(ctx), "err", err)
		p = prob(http.StatusInternalServerError, "serverInternal", "internal error")
	}
	if p.kind != "serverInternal" {
		s.Metrics.ACMERejected.Inc(key, p.kind)
	}
	s.writeProblem(ctx, w, key, p)
}

func (s *Server) writeProblem(ctx context.Context, w http.ResponseWriter, key string, p *problem) {
	if n, err := s.issueNonce(ctx, key); err == nil {
		w.Header().Set("Replay-Nonce", n)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + p.kind, "detail": p.detail, "status": p.status})
}

func (s *Server) writeJSON(ctx context.Context, w http.ResponseWriter, key string, status int, location string, v any) error {
	n, err := s.issueNonce(ctx, key)
	if err != nil {
		return err
	}
	w.Header().Set("Replay-Nonce", n)
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	return json.NewEncoder(w).Encode(v)
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) issueNonce(ctx context.Context, key string) (string, error) {
	n := randomToken(16)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO apple_edge.acme_nonces (nonce, tenant_key, expires_at) VALUES ($1, $2, $3)`,
		n, key, s.now().Add(NonceTTL).UTC())
	return n, err
}

// consumeNonce accepts a nonce of the tenant once, before its expiry.
func (s *Server) consumeNonce(ctx context.Context, key, nonce string) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM apple_edge.acme_nonces WHERE nonce = $1 AND tenant_key = $2 AND expires_at > $3`,
		nonce, key, s.now().UTC())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Purge removes the expired nonces.
func Purge(ctx context.Context, db *sql.DB) (int64, error) {
	res, err := db.ExecContext(ctx, `DELETE FROM apple_edge.acme_nonces WHERE expires_at < now()`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// activeCA checks that the connector has an active credential CA.
func (s *Server) activeCA(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, key, ref string) (string, error) {
	id, err := s.PKI.ActiveCAID(ctx, q, key, ref)
	if errors.Is(err, pki.ErrNoCA) {
		return "", errNotFound
	}
	return id, err
}

func (s *Server) directory(w http.ResponseWriter, r *http.Request, key string, o Op) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return prob(http.StatusMethodNotAllowed, "malformed", "method not allowed")
	}
	if _, err := s.activeCA(r.Context(), s.DB, key, o.Ref); err != nil {
		return err
	}
	b := s.base(key, o.Ref)
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodHead {
		return nil
	}
	return json.NewEncoder(w).Encode(map[string]any{
		"newNonce": b + "/new-nonce", "newAccount": b + "/new-account", "newOrder": b + "/new-order",
		"meta": map[string]any{"externalAccountRequired": false},
	})
}

func (s *Server) newNonce(w http.ResponseWriter, r *http.Request, key string, o Op) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return prob(http.StatusMethodNotAllowed, "malformed", "method not allowed")
	}
	if _, err := s.activeCA(r.Context(), s.DB, key, o.Ref); err != nil {
		return err
	}
	n, err := s.issueNonce(r.Context(), key)
	if err != nil {
		return err
	}
	w.Header().Set("Replay-Nonce", n)
	if r.Method == http.MethodGet {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	return nil
}

// account is the account of a verified request.
type account struct {
	id     string
	status string
}

// post verifies a JWS request (url, nonce, key) and dispatches it.
func (s *Server) post(w http.ResponseWriter, r *http.Request, key string, o Op) error {
	ctx := r.Context()
	if ct := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]); !strings.EqualFold(ct, "application/jose+json") {
		return prob(http.StatusUnsupportedMediaType, "malformed", "content type must be application/jose+json")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		// A streamed body cut by the surface (http.MaxBytesReader): as a declared one.
		return prob(http.StatusRequestEntityTooLarge, "malformed", "request too large")
	}
	if err != nil {
		return errMalformed
	}
	if int64(len(body)) > MaxBody {
		return prob(http.StatusRequestEntityTooLarge, "malformed", "request too large")
	}
	req, err := parseRequest(body)
	if err != nil {
		return errMalformed
	}
	if req.url != s.url(key, o) {
		return errUnauthorized
	}
	ok, err := s.consumeNonce(ctx, key, req.nonce)
	if err != nil {
		return err
	}
	if !ok {
		return prob(http.StatusBadRequest, "badNonce", "invalid or replayed nonce")
	}
	if o.Name == "new-account" {
		if req.jwk == nil {
			return errMalformed
		}
		payload, err := req.verify(req.jwk)
		if err != nil {
			return errUnauthorized
		}
		return s.newAccount(w, r, key, o, req.jwk, payload)
	}
	if req.jwk != nil {
		return errMalformed
	}
	accID, ok := strings.CutPrefix(req.kid, s.base(key, o.Ref)+"/acct/")
	if !ok || !validRef(accID) {
		return errUnauthorized
	}
	var raw []byte
	acc := account{id: accID}
	err = s.DB.QueryRowContext(ctx, `SELECT jwk, status FROM apple_edge.acme_accounts WHERE id = $1 AND tenant_key = $2 AND ca_ref = $3`,
		accID, key, o.Ref).Scan(&raw, &acc.status)
	if errors.Is(err, sql.ErrNoRows) {
		return prob(http.StatusBadRequest, "accountDoesNotExist", "unknown account")
	}
	if err != nil {
		return err
	}
	var k jose.JSONWebKey
	if err := k.UnmarshalJSON(raw); err != nil {
		return err
	}
	payload, err := req.verify(&k)
	if err != nil {
		return errUnauthorized
	}
	if acc.status != "valid" {
		return errUnauthorized
	}
	switch o.Name {
	case "acct":
		return s.accountOp(w, r, key, o, acc, payload)
	case "new-order":
		return s.newOrder(w, r, key, o, acc, payload)
	case "order":
		return s.orderGet(w, r, key, o, acc, payload)
	case "authz":
		return s.authzGet(w, r, key, o, acc, payload)
	case "chall":
		return s.challenge(w, r, key, o, acc, payload)
	case "finalize":
		return s.finalize(w, r, key, o, acc, payload)
	case "cert":
		return s.certificate(w, r, key, o, acc, payload)
	}
	return errNotFound
}

// decodePayload reads a JSON payload into v (unknown fields ignored).
func decodePayload(payload []byte, v any) error {
	if len(payload) == 0 {
		return errMalformed
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return errMalformed
	}
	return nil
}

// accountObject is the account resource; the orders list (RFC 8555 §7.1.2.1)
// is not served: Apple's client never reads it.
func accountObject(status string) map[string]any {
	return map[string]any{"status": status}
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request, key string, o Op, jwk *jose.JSONWebKey, payload []byte) error {
	ctx := r.Context()
	var p struct {
		OnlyReturnExisting bool `json:"onlyReturnExisting"`
	}
	if err := decodePayload(payload, &p); err != nil {
		return err
	}
	if _, err := s.activeCA(ctx, s.DB, key, o.Ref); err != nil {
		return err
	}
	tp, err := thumbprint(jwk)
	if err != nil {
		return errMalformed
	}
	raw, err := jwk.Public().MarshalJSON()
	if err != nil {
		return errMalformed
	}
	// Contacts are not kept (no personal data).
	var id, status string
	err = s.DB.QueryRowContext(ctx, `SELECT id, status FROM apple_edge.acme_accounts WHERE tenant_key = $1 AND ca_ref = $2 AND thumbprint = $3`,
		key, o.Ref, tp).Scan(&id, &status)
	created := false
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if p.OnlyReturnExisting {
			return prob(http.StatusBadRequest, "accountDoesNotExist", "unknown account")
		}
		id = ids.NewUUID()
		err = s.DB.QueryRowContext(ctx, `
INSERT INTO apple_edge.acme_accounts (id, tenant_key, ca_ref, thumbprint, jwk) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (tenant_key, ca_ref, thumbprint) DO UPDATE SET thumbprint = EXCLUDED.thumbprint
RETURNING id, status, (xmax = 0)`, id, key, o.Ref, tp, string(raw)).Scan(&id, &status, &created)
		if err != nil {
			return err
		}
	case err != nil:
		return err
	}
	code := http.StatusOK
	if created {
		code = http.StatusCreated
	}
	return s.writeJSON(ctx, w, key, code, s.base(key, o.Ref)+"/acct/"+id, accountObject(status))
}

func (s *Server) accountOp(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	ctx := r.Context()
	if o.ID != acc.id {
		return errUnauthorized
	}
	status := acc.status
	if len(payload) > 0 {
		var p struct {
			Status string `json:"status"`
		}
		if err := decodePayload(payload, &p); err != nil {
			return err
		}
		if p.Status == "deactivated" {
			if _, err := s.DB.ExecContext(ctx, `UPDATE apple_edge.acme_accounts SET status = 'deactivated' WHERE id = $1 AND tenant_key = $2`, acc.id, key); err != nil {
				return err
			}
			status = "deactivated"
		} else if p.Status != "" {
			return errMalformed
		}
	}
	return s.writeJSON(ctx, w, key, http.StatusOK, "", accountObject(status))
}

// order is one row of apple_edge.acme_orders.
type order struct {
	id, caID, accountID, challengeID, identifierEnc, status string
	expires                                                 time.Time
	authzID, authzStatus, challID, token, challStatus       string
	validated                                               sql.NullTime
	attested                                                []byte
	certSHA                                                 sql.NullString
	certDER                                                 []byte
}

const orderColumns = `id, ca_id, account_id, challenge_id, identifier_enc, status, expires_at, authz_id, authz_status,
       chall_id, chall_token, chall_status, validated_at, attested_key, cert_sha256, cert_der`

func scanOrder(row *sql.Row) (*order, error) {
	var x order
	err := row.Scan(&x.id, &x.caID, &x.accountID, &x.challengeID, &x.identifierEnc, &x.status, &x.expires, &x.authzID, &x.authzStatus,
		&x.challID, &x.token, &x.challStatus, &x.validated, &x.attested, &x.certSHA, &x.certDER)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	return &x, nil
}

// loadOrder reads the order whose column col (id, authz_id, chall_id) is
// id, for this tenant, connector and account (FOR UPDATE in a transaction).
func (s *Server) loadOrder(ctx context.Context, q store.Querier, key, ref, col, id, accountID string, lock bool) (*order, error) {
	if col != "id" && col != "authz_id" && col != "chall_id" {
		return nil, errNotFound
	}
	query := `SELECT ` + orderColumns + ` FROM apple_edge.acme_orders WHERE ` + col + ` = $1 AND tenant_key = $2 AND ca_ref = $3`
	if lock {
		query += ` FOR UPDATE`
	}
	x, err := scanOrder(q.QueryRowContext(ctx, query, id, key, ref))
	if err != nil {
		return nil, err
	}
	if x.accountID != accountID {
		return nil, errUnauthorized
	}
	return x, nil
}

func (x *order) expired(now time.Time) bool {
	return !now.Before(x.expires) && (x.status == "pending" || x.status == "ready")
}

func (s *Server) identifier(ctx context.Context, key string, x *order) string {
	v, err := s.Keys.Open(ctx, s.DB, key, "apple_edge.acme_orders", "identifier_enc", x.id, x.identifierEnc)
	if err != nil {
		return ""
	}
	return string(v)
}

func (s *Server) orderObject(ctx context.Context, key, ref string, x *order, ident string) map[string]any {
	if ident == "" {
		ident = s.identifier(ctx, key, x)
	}
	b := s.base(key, ref)
	status := x.status
	if x.expired(s.now()) {
		status = "invalid"
	}
	obj := map[string]any{
		"status": status, "expires": x.expires.UTC().Format(time.RFC3339),
		"identifiers":    []map[string]string{{"type": "permanent-identifier", "value": ident}},
		"authorizations": []string{b + "/authz/" + x.authzID},
		"finalize":       b + "/finalize/" + x.id,
	}
	if x.status == "valid" {
		obj["certificate"] = b + "/cert/" + x.id
	}
	return obj
}

func (s *Server) challengeObject(key, ref string, x *order) map[string]any {
	obj := map[string]any{"type": "device-attest-01", "url": s.base(key, ref) + "/chall/" + x.challID, "status": x.challStatus, "token": x.token}
	if x.validated.Valid {
		obj["validated"] = x.validated.Time.UTC().Format(time.RFC3339)
	}
	if x.challStatus == "invalid" {
		obj["error"] = map[string]any{"type": "urn:ietf:params:acme:error:badAttestationStatement", "status": http.StatusForbidden}
	}
	return obj
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	ctx := r.Context()
	var p struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := decodePayload(payload, &p); err != nil {
		return err
	}
	if len(p.Identifiers) != 1 || p.Identifiers[0].Type != "permanent-identifier" {
		return prob(http.StatusBadRequest, "unsupportedIdentifier", "one permanent-identifier is expected")
	}
	ident := p.Identifiers[0].Value
	if ident == "" || len(ident) > maxIdent {
		return prob(http.StatusBadRequest, "rejectedIdentifier", "identifier refused")
	}
	now := s.now()
	x := &order{id: ids.NewUUID(), accountID: acc.id, status: "pending", expires: now.Add(OrderTTL).UTC(),
		authzID: ids.NewUUID(), authzStatus: "pending", challID: ids.NewUUID(), token: randomToken(32), challStatus: "pending"}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	caID, err := s.activeCA(ctx, tx, key, o.Ref)
	if err != nil {
		return err
	}
	x.caID = caID
	ch, err := pki.ConsumeACMEIdentifier(ctx, tx, key, caID, ident, now)
	if errors.Is(err, pki.ErrIdentifierRefused) {
		// A retried new-order whose first answer was lost (the order was
		// committed, the response never reached the device): the same
		// account presenting the same identifier gets its open order back
		// (RFC 8555 §7.4 allows returning an existing order) instead of a
		// refusal that would kill the issuance for good. Another account,
		// or an order no longer open, is still refused.
		if prev, err := s.openOrderOf(ctx, tx, key, o.Ref, caID, acc.id, ident, now); err != nil {
			return err
		} else if prev != nil {
			if err := tx.Commit(); err != nil {
				return err
			}
			return s.writeJSON(ctx, w, key, http.StatusCreated, s.base(key, o.Ref)+"/order/"+prev.id, s.orderObject(ctx, key, o.Ref, prev, ident))
		}
		// Burnt even when expired: commit the consumption.
		if err := tx.Commit(); err != nil {
			return err
		}
		return prob(http.StatusBadRequest, "rejectedIdentifier", "identifier refused")
	}
	if err != nil {
		return err
	}
	x.challengeID = ch.ID
	dek, err := s.Keys.ActiveDEK(ctx, tx, key)
	if err != nil {
		return err
	}
	x.identifierEnc, err = dek.Seal("apple_edge.acme_orders", "identifier_enc", x.id, key, []byte(ident))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO apple_edge.acme_orders (id, tenant_key, ca_id, ca_ref, account_id, challenge_id, identifier_enc, expires_at, authz_id, chall_id, chall_token)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`, x.id, key, caID, o.Ref, acc.id, ch.ID, x.identifierEnc, x.expires, x.authzID, x.challID, x.token); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.writeJSON(ctx, w, key, http.StatusCreated, s.base(key, o.Ref)+"/order/"+x.id, s.orderObject(ctx, key, o.Ref, x, ident))
}

// openOrderOf returns the order still open (pending or ready, not expired)
// that account accountID already holds for the consumed identifier, or
// nil. The identifier is matched by its hash, as at its consumption.
func (s *Server) openOrderOf(ctx context.Context, tx *sql.Tx, key, ref, caID, accountID, ident string, now time.Time) (*order, error) {
	sum := sha256.Sum256([]byte(ident))
	var id string
	err := tx.QueryRowContext(ctx, `
SELECT o.id FROM apple_edge.acme_orders o
  JOIN apple_edge.credential_challenges c ON c.id = o.challenge_id AND c.tenant_key = o.tenant_key
 WHERE o.tenant_key = $1 AND o.ca_ref = $2 AND o.ca_id = $3 AND o.account_id = $4
   AND o.status IN ('pending', 'ready') AND o.expires_at > $5
   AND c.ca_id = $3 AND c.hash = $6 AND c.kind = 'acme' AND c.used_at IS NOT NULL
 ORDER BY o.expires_at DESC LIMIT 1`, key, ref, caID, accountID, now, sum[:]).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.loadOrder(ctx, tx, key, ref, "id", id, accountID, false)
}

func (s *Server) orderGet(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	if len(payload) != 0 {
		return errMalformed
	}
	x, err := s.loadOrder(r.Context(), s.DB, key, o.Ref, "id", o.ID, acc.id, false)
	if err != nil {
		return err
	}
	return s.writeJSON(r.Context(), w, key, http.StatusOK, "", s.orderObject(r.Context(), key, o.Ref, x, ""))
}

func (s *Server) authzGet(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	if len(payload) != 0 {
		return errMalformed
	}
	ctx := r.Context()
	x, err := s.loadOrder(ctx, s.DB, key, o.Ref, "authz_id", o.ID, acc.id, false)
	if err != nil {
		return err
	}
	status := x.authzStatus
	if status == "pending" && !s.now().Before(x.expires) {
		status = "expired"
	}
	return s.writeJSON(ctx, w, key, http.StatusOK, "", map[string]any{
		"status": status, "expires": x.expires.UTC().Format(time.RFC3339),
		"identifier": map[string]string{"type": "permanent-identifier", "value": s.identifier(ctx, key, x)},
		"challenges": []map[string]any{s.challengeObject(key, o.Ref, x)},
	})
}

// deviceOf returns the serial number and the UDID of the device of an
// enrollment of tenant key (nanomdm), "" when unknown.
func deviceOf(ctx context.Context, q store.Querier, key, enrollmentID string) (serial, udid string, err error) {
	if !ids.BelongsTo(key, enrollmentID) {
		return "", "", nil
	}
	var deviceID string
	var sn sql.NullString
	err = q.QueryRowContext(ctx, `
SELECT d.id, d.serial_number FROM nanomdm.enrollments e JOIN nanomdm.devices d ON d.id = e.device_id WHERE e.id = $1`, enrollmentID).Scan(&deviceID, &sn)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	if k, rest, ok := ids.SplitNamespaced(deviceID); ok && k == key {
		udid = rest
	}
	return sn.String, udid, nil
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	ctx := r.Context()
	if len(payload) == 0 {
		x, err := s.loadOrder(ctx, s.DB, key, o.Ref, "chall_id", o.ID, acc.id, false)
		if err != nil {
			return err
		}
		return s.writeJSON(ctx, w, key, http.StatusOK, "", s.challengeObject(key, o.Ref, x))
	}
	var p struct {
		AttObj string `json:"attObj"`
	}
	if err := decodePayload(payload, &p); err != nil {
		return err
	}
	attObj, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.AttObj, "="))
	if err != nil || len(attObj) == 0 {
		return errMalformed
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	x, err := s.loadOrder(ctx, tx, key, o.Ref, "chall_id", o.ID, acc.id, true)
	if err != nil {
		return err
	}
	now := s.now()
	if x.challStatus != "pending" || x.status != "pending" {
		return prob(http.StatusForbidden, "orderNotReady", "challenge already processed")
	}
	if x.expired(now) {
		return prob(http.StatusForbidden, "unauthorized", "order expired")
	}
	reason := ""
	att, verr := s.Attest.Verify(attObj, x.token)
	if verr != nil {
		reason = AttestationReason(verr)
		if reason == "" {
			return verr
		}
	} else {
		var enrollmentID string
		if err := tx.QueryRowContext(ctx, `SELECT enrollment_id FROM apple_edge.credential_challenges WHERE id = $1 AND tenant_key = $2`,
			x.challengeID, key).Scan(&enrollmentID); err != nil {
			return err
		}
		serial, udid, err := deviceOf(ctx, tx, key, enrollmentID)
		if err != nil {
			return err
		}
		if derr := MatchDevice(att, serial, udid); derr != nil {
			reason = AttestationReason(derr)
		}
	}
	if reason != "" {
		// One attempt: the order is closed, the brain prepares a new issuance.
		if _, err := tx.ExecContext(ctx, `
UPDATE apple_edge.acme_orders SET chall_status = 'invalid', authz_status = 'invalid', status = 'invalid', error_type = $2, updated_at = now()
 WHERE id = $1`, x.id, "attestation_"+reason); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		s.Logger.Warn("msg", "acme attestation refused", "component", "acme", "tenant", key, "reason", reason, "request_id", reqctx.RequestID(ctx))
		s.Metrics.ACMERejected.Inc(key, "attestation_"+reason)
		s.writeProblem(ctx, w, key, prob(http.StatusForbidden, "badAttestationStatement", "attestation refused"))
		return nil
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE apple_edge.acme_orders SET chall_status = 'valid', authz_status = 'valid', status = 'ready', validated_at = $2, attested_key = $3, updated_at = now()
 WHERE id = $1`, x.id, now.UTC(), att.SPKI); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	x.challStatus, x.validated = "valid", sql.NullTime{Time: now, Valid: true}
	w.Header().Add("Link", "<"+s.base(key, o.Ref)+"/authz/"+x.authzID+">;rel=\"up\"")
	return s.writeJSON(ctx, w, key, http.StatusOK, "", s.challengeObject(key, o.Ref, x))
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	ctx := r.Context()
	var p struct {
		CSR string `json:"csr"`
	}
	if err := decodePayload(payload, &p); err != nil {
		return err
	}
	der, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.CSR, "="))
	if err != nil || len(der) == 0 || len(der) > maxCSR {
		return prob(http.StatusBadRequest, "badCSR", "CSR unreadable")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return prob(http.StatusBadRequest, "badCSR", "CSR unreadable")
	}
	ca, err := s.PKI.ActiveCA(ctx, key, o.Ref)
	if errors.Is(err, pki.ErrNoCA) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	x, err := s.loadOrder(ctx, tx, key, o.Ref, "id", o.ID, acc.id, true)
	if err != nil {
		return err
	}
	if x.status != "ready" || x.expired(s.now()) {
		return prob(http.StatusForbidden, "orderNotReady", "order not ready")
	}
	fail := func(kind, detail, code string) error {
		if _, err := tx.ExecContext(ctx, `UPDATE apple_edge.acme_orders SET status = 'invalid', error_type = $2, updated_at = now() WHERE id = $1`, x.id, code); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return prob(http.StatusBadRequest, kind, detail)
	}
	// The key of the CSR is the attested hardware-bound key.
	if !bytes.Equal(csr.RawSubjectPublicKeyInfo, x.attested) {
		return fail("badCSR", "the CSR key is not the attested key", "csr_key_mismatch")
	}
	if x.caID != ca.ID {
		return fail("badCSR", "the authority changed", "ca_rotated")
	}
	cert, err := s.PKI.IssueACME(ctx, tx, key, o.Ref, ca, x.challengeID, csr.PublicKey)
	switch {
	case errors.Is(err, pki.ErrKeyRefused):
		return fail("badCSR", "key type or size refused", "key_refused")
	case errors.Is(err, pki.ErrIdentifierRefused):
		return fail("badCSR", "the issuance is no longer valid", "challenge_gone")
	case err != nil:
		return err
	}
	sum := sha256.Sum256(cert.Raw)
	x.certSHA = sql.NullString{String: hex.EncodeToString(sum[:]), Valid: true}
	x.certDER = cert.Raw
	if _, err := tx.ExecContext(ctx, `
UPDATE apple_edge.acme_orders SET status = 'valid', cert_sha256 = $2, cert_der = $3, updated_at = now() WHERE id = $1`,
		x.id, x.certSHA.String, x.certDER); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.PKI.Issued(key)
	s.Logger.Info("msg", "credential certificate issued", "component", "acme", "tenant", key, "request_id", reqctx.RequestID(ctx))
	x.status = "valid"
	return s.writeJSON(ctx, w, key, http.StatusOK, s.base(key, o.Ref)+"/order/"+x.id, s.orderObject(ctx, key, o.Ref, x, ""))
}

func (s *Server) certificate(w http.ResponseWriter, r *http.Request, key string, o Op, acc account, payload []byte) error {
	ctx := r.Context()
	if len(payload) != 0 {
		return errMalformed
	}
	x, err := s.loadOrder(ctx, s.DB, key, o.Ref, "id", o.ID, acc.id, false)
	if err != nil {
		return err
	}
	if x.status != "valid" || len(x.certDER) == 0 {
		return errNotFound
	}
	var caPEM string
	if err := s.DB.QueryRowContext(ctx, `SELECT cert_pem FROM apple_edge.tenant_cas WHERE id = $1 AND tenant_key = $2`, x.caID, key).Scan(&caPEM); err != nil {
		return err
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.certDER}), []byte(strings.TrimSpace(caPEM)+"\n")...)
	n, err := s.issueNonce(ctx, key)
	if err != nil {
		return err
	}
	w.Header().Set("Replay-Nonce", n)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.Header().Set("Content-Length", strconv.Itoa(len(chain)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chain)
	return nil
}
