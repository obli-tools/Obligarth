// Package mdm is the device surface of apple-edge: the router of
// /t/<key>/{mdm,checkin,scep}, the limits and rate limiters, the verifier
// that checks device identities against the CA of the tenant named in the
// URL, and the guard placed in front of NanoMDM's certauth and core
// services (topic, namespacing, cross-tenant policy, secrets, outbox).
package mdm

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/micromdm/nanomdm/cryptoutil"
	"github.com/micromdm/plist"

	"github.com/MeeJay/Obligarth/apple-edge/internal/acme"
	"github.com/MeeJay/Obligarth/apple-edge/internal/config"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ids"
	"github.com/MeeJay/Obligarth/apple-edge/internal/obs"
	"github.com/MeeJay/Obligarth/apple-edge/internal/pki"
	"github.com/MeeJay/Obligarth/apple-edge/internal/plistlimit"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ratelimit"
	"github.com/MeeJay/Obligarth/apple-edge/internal/reqctx"
	"github.com/MeeJay/Obligarth/apple-edge/internal/tenant"
)

// Rate limits of the device surface.
const (
	DeviceRate, DeviceBurst       = 5, 60
	TenantRate, TenantBurst       = 500, 2000
	SCEPRate, SCEPBurst           = 20, 100
	FailWindow, FailBlock         = time.Minute, 5 * time.Minute
	largeBody               int64 = 1 << 20
	// PKISCEPBody bounds the body of a SCEP request to a credential CA.
	PKISCEPBody int64 = 256 << 10
	// ACME (lot P0-3, T8): per tenant, and per source address.
	ACMERate, ACMEBurst             = 20, 100
	ACMESourceRate, ACMESourceBurst = 5, 40
)

// Bounds of a property list sent by a device, examined once its identity
// is verified and before any decoder. A check-in message holds a few dozen
// nodes; the largest command results (InstalledApplicationList of a few
// thousand applications) a few hundred thousand.
var (
	CheckinPlist = plistlimit.Limits{MaxDepth: 64, MaxElements: 10_000}
	CommandPlist = plistlimit.Limits{MaxDepth: 64, MaxElements: 500_000}
)

const (
	// HeavyPlist is the number of nodes above which decoding a body needs
	// one of the large-body slots, like a body above 1 MiB.
	HeavyPlist = 50_000
	// plistScanTimeout bounds the examination of a body.
	plistScanTimeout = 2 * time.Second
)

// Retry-After values (seconds).
const (
	retryOverload  = "30"
	retryDevice    = "60"
	retrySuspended = "3600"
)

type ctxKeyState struct{}

// state is the per-request state shared by the layers of the surface.
type state struct {
	tenant    *tenant.Tenant
	requestID string
	stage     string // signature, verified, refused
	certSHA   string
	cert      *x509.Certificate // signer of the Mdm-Signature header (signatureLayer)
	issued    *issuedInfo
	body      []byte // buffered body, examined only once the identity is verified
	checkin   bool   // check-in message (route or Content-Type)
	// largeBytes is the reservation of the large-body budget held by the
	// request (0: none); largeHolder its holder ("dev:" and the
	// fingerprint of the device identity).
	largeBytes  int64
	largeHolder string
}

func stateFrom(ctx context.Context) *state {
	s, _ := ctx.Value(ctxKeyState{}).(*state)
	return s
}

// Surface is the HTTP handler of the device listener.
type Surface struct {
	reg      *tenant.Registry
	cfg      *config.Config
	logger   *obs.Logger
	nanoLog  *obs.Logger
	metrics  *obs.Metrics
	verifier *Verifier
	mdm      http.Handler
	checkin  http.Handler
	inflight chan struct{}
	large    *largeBudget
	pki      *pki.Service
	acme     *acme.Server

	tenantLim *ratelimit.Limiter
	acmeLim   *ratelimit.Limiter
	acmeSrc   *ratelimit.Limiter
	deviceLim *ratelimit.Limiter
	scepLim   *ratelimit.Limiter
	failLim   *ratelimit.FailLimiter
}

// NewSurface assembles the device surface around the guard and verifier.
func NewSurface(cfg *config.Config, reg *tenant.Registry, g *Guard, v *Verifier, logger *obs.Logger, m *obs.Metrics) *Surface {
	s := &Surface{
		reg: reg, cfg: cfg, logger: logger.With("component", "device"), metrics: m, verifier: v,
		inflight:  make(chan struct{}, cfg.MaxInflight),
		large:     newLargeBudget(cfg.LargeBodyBudget, cfg.LargeBodyTenant, cfg.LargeBodySlots),
		tenantLim: ratelimit.New(TenantRate, TenantBurst, 100000),
		deviceLim: ratelimit.New(DeviceRate, DeviceBurst, 1000000),
		scepLim:   ratelimit.New(SCEPRate, SCEPBurst, 100000),
		acmeLim:   ratelimit.New(ACMERate, ACMEBurst, 100000),
		acmeSrc:   ratelimit.New(ACMESourceRate, ACMESourceBurst, 100000),
		failLim:   ratelimit.NewFailLimiter(cfg.FailLimitPerIP, FailWindow, FailBlock, 100000),
	}
	s.nanoLog = logger.With("component", "nanomdm")
	// Signature over the buffered body, identity checked against the URL
	// tenant, device limiter, then only the examination of the body (the
	// layers of NanoMDM's http/mdm, without its copies of the body: see
	// handler.go).
	wrap := func(h http.Handler) http.Handler {
		h = s.bodyGate(h)
		h = s.deviceLimit(h)
		h = s.certLayer(h)
		return s.signatureLayer(h, cryptoutil.VerifyMdmSignature)
	}
	s.mdm = wrap(s.serviceHandler(g, false))
	s.checkin = wrap(s.serviceHandler(g, true))
	return s
}

// SetPKI enables the operations pki/<ref>/scep and pki/<ref>/crl of the
// credential CAs (lot P0-3); without it they answer 404.
func (s *Surface) SetPKI(p *pki.Service) { s.pki = p }

// SetACME enables the operations acme/<ref>/… of the credential CAs (lot
// P0-3, T8); without it they answer 404.
func (s *Surface) SetACME(a *acme.Server) { s.acme = a }

// SweepLimiters drops idle limiter entries (call periodically).
func (s *Surface) SweepLimiters() {
	s.tenantLim.Sweep()
	s.deviceLim.Sweep()
	s.scepLim.Sweep()
	s.acmeLim.Sweep()
	s.acmeSrc.Sweep()
	s.failLim.Sweep()
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// jsonOnSuccess labels a non-empty successful answer as JSON.
type jsonOnSuccess struct {
	http.ResponseWriter
	wrote bool
}

func (w *jsonOnSuccess) WriteHeader(code int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *jsonOnSuccess) Write(b []byte) (int, error) {
	if !w.wrote && len(b) > 0 {
		w.wrote = true
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
	}
	return w.ResponseWriter.Write(b)
}

// uniformErrors hides error bodies written by libraries (the SCEP transport
// copies error texts): any status >= 400 gets the plain status text.
type uniformErrors struct {
	http.ResponseWriter
	failed bool
}

func (w *uniformErrors) WriteHeader(code int) {
	if code >= 400 && !w.failed {
		w.failed = true
		h := w.ResponseWriter.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Del("Content-Length")
		w.ResponseWriter.WriteHeader(code)
		_, _ = io.WriteString(w.ResponseWriter, http.StatusText(code)+"\n")
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *uniformErrors) Write(b []byte) (int, error) {
	if w.failed {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

func fail(w http.ResponseWriter, code int, retryAfter string) {
	if retryAfter != "" {
		w.Header().Set("Retry-After", retryAfter)
	}
	http.Error(w, http.StatusText(code), code)
}

// ServeHTTP routes a device request.
func (s *Surface) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &statusWriter{ResponseWriter: rw}
	st := &state{requestID: reqctx.RequestIDFromHeader(r.Header.Get("X-Request-ID"))}
	route, tenantLabel := "other", ""
	defer func() {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		d := time.Since(start)
		s.metrics.HTTPRequests.Inc("device", route, strconv.Itoa(w.status), tenantLabel)
		s.metrics.HTTPDuration.Observe(d.Seconds(), "device", route)
		kv := []any{"msg", "request", "route", route, "method", r.Method, "status", w.status,
			"duration_ms", d.Milliseconds(), "tenant", tenantLabel, "request_id", st.requestID}
		if w.status >= 500 {
			s.logger.Info(kv...)
		} else {
			s.logger.Debug(kv...)
		}
	}()
	w.Header().Set("X-Request-ID", st.requestID)

	select {
	case s.inflight <- struct{}{}:
		defer func() { <-s.inflight }()
	default:
		s.metrics.RateLimited.Inc("inflight")
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	if r.URL.Path == "/healthz" {
		route = "healthz"
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fail(w, http.StatusMethodNotAllowed, "")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok\n")
		return
	}
	source := s.clientAddr(r)
	// A blocked source address is refused, except for a check-in or command
	// request announcing an identity the verifier would accept for the
	// tenant (an enrolled device behind the same public address as the
	// offender keeps its management, review F098); that identity is still
	// verified on the signature afterwards, and a failure counts again.
	blocked := s.failLim.Blocked(source)
	refuseBlocked := func() {
		s.metrics.RateLimited.Inc("source")
		fail(w, http.StatusTooManyRequests, strconv.Itoa(int(FailBlock.Seconds())))
	}
	key, op, ok := splitPath(r.URL.EscapedPath())
	if !ok {
		if blocked {
			refuseBlocked()
			return
		}
		s.failLim.Fail(source)
		fail(w, http.StatusNotFound, "")
		return
	}
	pkiRef, pkiOp := splitPKI(op)
	if pkiOp == "crl" {
		// The CRL is public and stays served after the retirement of the
		// tenant or of the CA (final CRL, decision P03-D13): it is read in
		// the database, outside the registry snapshot.
		route = "pki_crl"
		if blocked {
			refuseBlocked()
			return
		}
		s.serveCRL(w, r, key, pkiRef, source)
		return
	}
	acmeOp, isACME := acme.SplitOp(op)
	t := s.reg.Get(key)
	if t == nil {
		route = "unknown"
		if blocked {
			refuseBlocked()
			return
		}
		s.failLim.Fail(source)
		fail(w, http.StatusNotFound, "")
		return
	}
	tenantLabel = t.Key
	switch {
	case op == "mdm", op == "checkin", op == "scep":
		route = op
	case pkiOp == "scep" && s.pki != nil:
		route = "pki_scep"
	case isACME && s.acme != nil:
		route = "acme"
	default: // including the reserved ddm/ prefix and unknown acme/ paths
		if blocked {
			refuseBlocked()
			return
		}
		fail(w, http.StatusNotFound, "")
		return
	}
	if blocked {
		// The identity certificate is not secret (it travels in every request):
		// a blocked source replaying the header of an enrolled device is held
		// to the per-device rate for that presumed identity, in a bucket of
		// its own so that it never drains the device's.
		sha := ""
		if op != "scep" && pkiOp == "" && !isACME {
			sha = s.verifier.Presumed(r.Context(), t, r.Header.Get("Mdm-Signature"))
		}
		if sha == "" || !s.deviceLim.Allow("blocked:"+sha) {
			refuseBlocked()
			return
		}
	}
	if t.State == tenant.StateSuspended {
		fail(w, http.StatusServiceUnavailable, retrySuspended)
		return
	}
	if !t.Serviceable() {
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	if !s.tenantLim.Allow(t.Key) {
		s.metrics.RateLimited.Inc("tenant")
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	st.tenant = t
	ctx := context.WithValue(reqctx.WithRequestID(r.Context(), st.requestID), ctxKeyState{}, st)
	switch {
	case op == "scep":
		s.serveSCEP(w, r.WithContext(ctx), t, source)
	case pkiOp == "scep":
		s.servePKISCEP(w, r.WithContext(ctx), t, pkiRef, source)
	case isACME:
		s.serveACME(w, r.WithContext(ctx), t, acmeOp, source)
	default:
		s.serveMDM(w, r.WithContext(ctx), op, source, st)
	}
}

// splitPath parses "/t/<key>/<op>" (op may contain more segments).
func splitPath(p string) (key, op string, ok bool) {
	rest, found := strings.CutPrefix(p, "/t/")
	if !found {
		return "", "", false
	}
	key, op, found = strings.Cut(rest, "/")
	if !found || !ids.ValidTenantKey(key) || op == "" {
		return "", "", false
	}
	return key, op, true
}

func (s *Surface) serveMDM(w *statusWriter, r *http.Request, op, source string, st *state) {
	if r.Method != http.MethodPut {
		fail(w, http.StatusMethodNotAllowed, "")
		return
	}
	limit, timeout := s.cfg.BodyMDM, s.cfg.TimeoutMDM
	if op == "checkin" {
		limit, timeout = s.cfg.BodyCheckin, s.cfg.TimeoutCheckin
	}
	// A large body is reserved for the identity the Mdm-Signature header
	// announces, presumed before the body is read (an enrolled device of the
	// tenant); an anonymous request is held to 1 MiB (AE-C0-R3).
	header := r.Header.Get("Mdm-Signature")
	claim := func() (string, bool) {
		if sha := s.verifier.Presumed(r.Context(), st.tenant, header); sha != "" {
			return deviceHolder(sha), false
		}
		return "", false
	}
	body, reserved, holder, code := s.readBody(r, limit, st.tenant.Key, claim)
	if code != 0 {
		fail(w, code, retryIfOverload(code))
		return
	}
	st.largeBytes, st.largeHolder = reserved, holder
	defer func() {
		if st.largeHolder != "" {
			s.large.release(st.largeHolder)
		}
	}()
	// Query parameters would reach NanoMDM as forgeable Params.
	r.URL.RawQuery = ""
	// The body is only hashed (Mdm-Signature) until the identity of the
	// device is verified: bodyGate examines it afterwards.
	st.body = body
	st.checkin = op == "checkin" || strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-apple-aspen-mdm-checkin")
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	st.stage = "signature"
	if op == "checkin" {
		s.checkin.ServeHTTP(w, r)
	} else {
		s.mdm.ServeHTTP(w, r)
	}
	if w.status == http.StatusBadRequest && st.stage == "signature" {
		if h := r.Header.Get("Mdm-Signature"); h != "" {
			s.verifier.ReportSignatureFailure(r.Context(), st.tenant, h, body)
		}
	}
	if w.status == http.StatusBadRequest && (st.stage == "signature" || st.stage == "refused") {
		s.failLim.Fail(source)
	}
}

func retryIfOverload(code int) string {
	if code == http.StatusServiceUnavailable {
		return retryOverload
	}
	return ""
}

// deviceHolder names the holder of a reservation made for a device identity.
func deviceHolder(sha string) string { return "dev:" + sha }

// tryLarge reserves n bytes (at least 1 MiB) of the large-body budget for
// tenant on behalf of holder, without waiting.
func (s *Surface) tryLarge(tenant, holder string, n int64, anon bool) bool {
	switch s.large.acquire(tenant, holder, max(n, largeBody), anon) {
	case largeOK:
		return true
	case largeHeld:
		s.metrics.RateLimited.Inc("large_body_device")
	default:
		s.metrics.RateLimited.Inc("large_body")
	}
	return false
}

// readBody reads the whole body within limit. Beyond 1 MiB, announced or
// read (chunked body), a body needs a reservation of the large-body budget
// of its tenant, taken before the rest is read: its announced length, or
// the limit when the length is unknown. claim names the holder of the
// reservation (and whether it is anonymous); without one (""), the request
// is held to 1 MiB (413). Without a reservation, a request holds at most
// 1 MiB. It returns the bytes reserved and their holder (the caller
// releases them), or a status code on failure.
func (s *Surface) readBody(r *http.Request, limit int64, tenant string, claim func() (string, bool)) (body []byte, reserved int64, holder string, code int) {
	if r.ContentLength > limit {
		return nil, 0, "", http.StatusRequestEntityTooLarge
	}
	defer func() {
		if code != 0 && holder != "" {
			s.large.release(holder)
			reserved, holder = 0, ""
		}
	}()
	reserve := func(n int64) int {
		h, anon := claim()
		if h == "" {
			s.metrics.RateLimited.Inc("large_body_anonymous")
			return http.StatusRequestEntityTooLarge
		}
		if !s.tryLarge(tenant, h, n, anon) {
			return http.StatusServiceUnavailable
		}
		reserved, holder = max(n, largeBody), h
		return 0
	}
	var err error
	if r.ContentLength > largeBody {
		if c := reserve(r.ContentLength + 1); c != 0 {
			return nil, 0, "", c
		}
		// One buffer of the announced length (one byte more detects a
		// longer body), bounded by the budget.
		body, err = readInto(make([]byte, 0, r.ContentLength+1), r.Body)
	} else {
		// Grows with what arrives: an announced length costs nothing.
		body, err = io.ReadAll(io.LimitReader(r.Body, min(limit, largeBody)+1))
	}
	if err != nil {
		return nil, reserved, holder, http.StatusBadRequest
	}
	if reserved == 0 && int64(len(body)) > largeBody && int64(len(body)) <= limit {
		// Unknown length beyond 1 MiB: a reservation of the limit before
		// the rest is read.
		if c := reserve(limit + 1); c != 0 {
			return nil, 0, "", c
		}
		full := make([]byte, len(body), limit+1)
		copy(full, body)
		if body, err = readInto(full, r.Body); err != nil {
			return nil, reserved, holder, http.StatusBadRequest
		}
	}
	if int64(len(body)) > limit {
		return nil, reserved, holder, http.StatusRequestEntityTooLarge
	}
	return body, reserved, holder, 0
}

// readInto appends what r yields to buf, up to the capacity of buf.
func readInto(buf []byte, r io.Reader) ([]byte, error) {
	for len(buf) < cap(buf) {
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, nil
}

// splitPKI parses the operations "pki/<ref>/scep" and "pki/<ref>/crl" of
// the credential CAs; it returns empty strings for anything else.
func splitPKI(op string) (ref, kind string) {
	rest, ok := strings.CutPrefix(op, "pki/")
	if !ok {
		return "", ""
	}
	ref, kind, ok = strings.Cut(rest, "/")
	if !ok || len(ref) != 36 || !ids.ValidUUID(ref) || strings.ToLower(ref) != ref || (kind != "scep" && kind != "crl") {
		return "", ""
	}
	return ref, kind
}

// serveCRL serves the CRL of a credential CA (GET or HEAD, DER, cached one
// hour by the clients).
func (s *Surface) serveCRL(w *statusWriter, r *http.Request, key, ref, source string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "")
		return
	}
	if s.pki == nil {
		fail(w, http.StatusNotFound, "")
		return
	}
	if !s.scepLim.Allow("crl:" + key) {
		s.metrics.RateLimited.Inc("crl")
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	caID := r.URL.Query().Get("ca")
	if caID != "" && (!ids.ValidUUID(caID) || strings.ToLower(caID) != caID) {
		fail(w, http.StatusNotFound, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.TimeoutSCEP)
	defer cancel()
	der, _, err := s.pki.CRL(ctx, key, ref, caID)
	if err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			s.failLim.Fail(source)
		}
		fail(w, http.StatusNotFound, "")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(der)
	}
}

// servePKISCEP serves SCEP for the active credential CA of a connector,
// with the shared SCEP limiter and a body bounded to PKISCEPBody.
func (s *Surface) servePKISCEP(w *statusWriter, r *http.Request, t *tenant.Tenant, ref, source string) {
	h, err := s.pki.Handler(r.Context(), t.Key, ref)
	if err != nil {
		if !errors.Is(err, pki.ErrNoCA) {
			s.logger.Error("msg", "credential CA load", "tenant", t.Key, "err", err)
			fail(w, http.StatusServiceUnavailable, retryOverload)
			return
		}
		fail(w, http.StatusNotFound, "")
		return
	}
	s.serveSCEPWith(w, r, t, source, h, min(s.cfg.BodySCEP, PKISCEPBody))
}

// serveACME serves the ACME server of a credential CA (lot P0-3, T8): the
// tenant and the source limited, the body bounded to acme.MaxBody, the
// request bounded in time like SCEP.
func (s *Surface) serveACME(w *statusWriter, r *http.Request, t *tenant.Tenant, o acme.Op, source string) {
	if !s.acmeLim.Allow(t.Key) || !s.acmeSrc.Allow(source) {
		s.metrics.RateLimited.Inc("acme")
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	if r.ContentLength > acme.MaxBody {
		fail(w, http.StatusRequestEntityTooLarge, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.TimeoutSCEP)
	defer cancel()
	r = r.WithContext(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, acme.MaxBody)
	s.acme.Serve(w, r, t.Key, o)
}

func (s *Surface) serveSCEP(w *statusWriter, r *http.Request, t *tenant.Tenant, source string) {
	s.serveSCEPWith(w, r, t, source, nil, 0)
}

// serveSCEPWith serves SCEP with handler h (nil: the identity SCEP of the
// tenant) and a body bounded to bodyLimit (0: EDGE_BODY_SCEP).

func (s *Surface) serveSCEPWith(w *statusWriter, r *http.Request, t *tenant.Tenant, source string, h http.Handler, bodyLimit int64) {
	scepLimit := func() int64 {
		if bodyLimit > 0 {
			return bodyLimit
		}
		return s.cfg.BodySCEP
	}
	op := r.URL.Query().Get("operation")
	// The metric label never carries the caller's value: only the known
	// operations, anything else is "other" (an unbounded label would let an
	// anonymous caller grow the registry without limit).
	label := scepOpLabel(op)
	outcome := "error"
	defer func() {
		if w.status > 0 && w.status < 400 {
			outcome = "ok"
		}
		s.metrics.SCEPRequests.Inc(t.Key, label, outcome)
	}()
	switch {
	case r.Method == http.MethodGet && (op == "GetCACaps" || op == "GetCACert" || op == "PKIOperation"):
	case r.Method == http.MethodPost && op == "PKIOperation":
	case r.Method != http.MethodGet && r.Method != http.MethodPost:
		label = "other"
		fail(w, http.StatusMethodNotAllowed, "")
		return
	default:
		label = "other"
		fail(w, http.StatusNotFound, "")
		return
	}
	if op == "PKIOperation" && !s.scepLim.Allow(t.Key) {
		s.metrics.RateLimited.Inc("scep")
		fail(w, http.StatusServiceUnavailable, retryOverload)
		return
	}
	if r.Method == http.MethodPost {
		// SCEP is anonymous: a body above 1 MiB (EDGE_BODY_SCEP raised) is
		// reserved for its source address, within the anonymous share.
		claim := func() (string, bool) { return "src:" + source, true }
		body, _, holder, code := s.readBody(r, scepLimit(), t.Key, claim)
		if code != 0 {
			fail(w, code, retryIfOverload(code))
			return
		}
		if holder != "" {
			defer s.large.release(holder)
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	} else if len(r.URL.RawQuery) > int(scepLimit()) {
		fail(w, http.StatusRequestEntityTooLarge, "")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.TimeoutSCEP)
	defer cancel()
	r2 := r.Clone(ctx)
	r2.URL.Path, r2.URL.RawPath = "/scep", ""
	if h == nil {
		h = t.SCEP
	}
	h.ServeHTTP(&uniformErrors{ResponseWriter: w}, r2)
}

// scepOpLabel returns the metric label of a SCEP operation: the operations
// served, or "other".
func scepOpLabel(op string) string {
	switch op {
	case "GetCACaps", "GetCACert", "PKIOperation":
		return op
	}
	return "other"
}

// clientAddr returns the address used by the failure limiter: the address
// relayed by a trusted proxy, or the peer address.
func (s *Surface) clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	trusted := false
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(peer) {
			trusted = true
			break
		}
	}
	if trusted {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return peer.String()
}

// deviceLimit applies the per-device limiter (certificate fingerprint).
func (s *Surface) deviceLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateFrom(r.Context())
		if st != nil && st.certSHA != "" && !s.deviceLim.Allow(st.certSHA) {
			s.metrics.RateLimited.Inc("device")
			fail(w, http.StatusServiceUnavailable, retryDevice)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// bodyGate examines the body of a device whose identity is verified,
// before any decoder: nesting, nodes and time are bounded (a heavy body
// takes a large-body slot). It then reads MessageType to refuse
// ReturnToService and to label DDM answers as JSON.
func (s *Surface) bodyGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateFrom(r.Context())
		if st == nil || st.tenant == nil || st.stage != "verified" {
			fail(w, http.StatusBadRequest, "")
			return
		}
		lim := CommandPlist
		if st.checkin {
			lim = CheckinPlist
		}
		ctx, cancel := context.WithTimeout(r.Context(), plistScanTimeout)
		stats, err := plistlimit.Check(ctx, st.body, lim)
		cancel()
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
			s.metrics.RateLimited.Inc("plist_scan")
			fail(w, http.StatusServiceUnavailable, retryOverload)
			return
		case err != nil:
			s.metrics.SecurityEvents.Inc(st.tenant.Key, "plist_refused")
			s.logger.Info("msg", "property list refused", "tenant", st.tenant.Key, "request_id", st.requestID, "err", err)
			fail(w, http.StatusBadRequest, "")
			return
		}
		// One reservation per device: what costs memory (decoding,
		// conversion, outbox) comes after this point. A reservation taken
		// before the body was read belongs to the presumed identity, which
		// must be the verified one.
		if st.largeHolder != "" && (st.certSHA == "" || st.largeHolder != deviceHolder(st.certSHA)) {
			s.metrics.SecurityEvents.Inc(st.tenant.Key, "large_body_identity")
			fail(w, http.StatusBadRequest, "")
			return
		}
		if stats.Elements > HeavyPlist && st.largeBytes == 0 {
			n := max(int64(len(st.body)), largeBody)
			if st.certSHA == "" || !s.tryLarge(st.tenant.Key, deviceHolder(st.certSHA), n, false) {
				fail(w, http.StatusServiceUnavailable, retryOverload)
				return
			}
			st.largeBytes, st.largeHolder = n, deviceHolder(st.certSHA)
		}
		if st.checkin {
			var mt struct{ MessageType string }
			if plist.Unmarshal(st.body, &mt) == nil {
				switch mt.MessageType {
				case "ReturnToService":
					s.metrics.Checkins.Inc(st.tenant.Key, "ReturnToService", "refused")
					fail(w, http.StatusBadRequest, "")
					return
				case "DeclarativeManagement":
					// DDM answers (tokens, items, declarations) are JSON.
					w = &jsonOnSuccess{ResponseWriter: w}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

var errNoState = errors.New("mdm: request without surface state")
