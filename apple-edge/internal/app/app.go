// Package app wires the components of apple-edge for the serve command:
// start-up checks, the two listeners, the background jobs and the
// graceful shutdown.
package app

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	pushsvc "github.com/micromdm/nanomdm/push/service"
	"github.com/micromdm/nanomdm/service/certauth"
	"github.com/micromdm/nanomdm/service/nanomdm"
	"github.com/micromdm/nanomdm/storage/pgsql"

	"github.com/MeeJay/Obligarth/apple-edge/internal/acme"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ade"
	"github.com/MeeJay/Obligarth/apple-edge/internal/api"
	"github.com/MeeJay/Obligarth/apple-edge/internal/apns"
	"github.com/MeeJay/Obligarth/apple-edge/internal/config"
	"github.com/MeeJay/Obligarth/apple-edge/internal/crypto/envelope"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ddm"
	"github.com/MeeJay/Obligarth/apple-edge/internal/mdm"
	"github.com/MeeJay/Obligarth/apple-edge/internal/migrate"
	"github.com/MeeJay/Obligarth/apple-edge/internal/obs"
	"github.com/MeeJay/Obligarth/apple-edge/internal/outbox"
	"github.com/MeeJay/Obligarth/apple-edge/internal/pki"
	"github.com/MeeJay/Obligarth/apple-edge/internal/queue"
	"github.com/MeeJay/Obligarth/apple-edge/internal/ratelimit"
	"github.com/MeeJay/Obligarth/apple-edge/internal/scep"
	"github.com/MeeJay/Obligarth/apple-edge/internal/store"
	"github.com/MeeJay/Obligarth/apple-edge/internal/tenant"
)

// ErrSchema is returned when the database is not at the expected version.
var ErrSchema = errors.New("database schema is not at the version expected by this binary")

// Job periods.
const (
	ReconcileInterval  = 60 * time.Second
	ExpiryInterval     = time.Minute
	PurgeInterval      = time.Hour
	RetentionInterval  = 24 * time.Hour
	CommandRetention   = 30 * 24 * time.Hour
	LimiterSweepPeriod = time.Minute
	// AlertInterval runs the expiry alerts (once per threshold) and the
	// release of identifiers proven inactive by APNs.
	AlertInterval = time.Hour
)

// App is a running apple-edge.
type App struct {
	Cfg      *config.Config
	Logger   *obs.Logger
	Metrics  *obs.Metrics
	DB       *sql.DB
	DSN      string
	Keys     *store.Keyring
	Out      *outbox.Writer
	Registry *tenant.Registry
	Tenants  *tenant.Service
	Queue    *queue.Queue
	Surface  *mdm.Surface
	Verifier *mdm.Verifier
	API      *api.Server
	Health   *api.Health
	Push     *apns.Scheduler
	APNs     *apns.Factory
	ADE      *ade.Service
	PKI      *pki.Service
	ACME     *acme.Server
	ADESync  *ade.Supervisor
	Relay    *ddm.Relay

	DeviceAddr   net.Addr
	InternalAddr net.Addr

	tasks    sync.WaitGroup
	stopJobs context.CancelFunc
	device   *http.Server
	internal *http.Server
	lockDB   *sql.DB
}

// Secrets read from files by the caller.
type Secrets struct {
	DBPassword string
	KEK        *envelope.KEK
	APITokens  []string // current first, then next
	DDMKey     []byte   // HMAC key shared with the brain (DDM relay)
}

// Options tune timings for tests; zero values keep the defaults.
type Options struct {
	APNsCircuitOpen  time.Duration
	APNsRetryDelays  []time.Duration
	APNsBackoffMin   time.Duration
	APNsThrottleRep  time.Duration
	ADEBackoffMin    time.Duration
	ADETermsRetry    time.Duration
	ADEReconcile     time.Duration
	DDMTimeout       time.Duration
	DisableAlertJobs bool
	// ACMEAttestationRoots are extra roots trusted for device-attest-01
	// (tests only; production trusts the Apple Enterprise Attestation root).
	ACMEAttestationRoots []*x509.Certificate
}

// SecretFileError names the variable of a secret file that could not be
// used (missing, unreadable by the uid of apple-edge, malformed). The cause
// never repeats the content of the file.
type SecretFileError struct {
	Variable string
	Err      error
}

func (e *SecretFileError) Error() string { return e.Variable + ": " + e.Err.Error() }
func (e *SecretFileError) Unwrap() error { return e.Err }

// LoadSecrets reads the secret files named by the configuration.
func LoadSecrets(cfg *config.Config) (Secrets, error) {
	var s Secrets
	var err error
	if s.DBPassword, err = config.ReadSecretFile(cfg.DBPasswordFile); err != nil {
		return s, &SecretFileError{"EDGE_DB_PASSWORD_FILE", err}
	}
	if s.KEK, err = LoadKEK(cfg.KEKFile); err != nil {
		return s, err
	}
	tok, err := config.ReadSecretFile(cfg.APITokenFile)
	if err != nil {
		return s, &SecretFileError{"EDGE_API_TOKEN_FILE", err}
	}
	s.APITokens = append(s.APITokens, tok)
	if cfg.APITokenNextFile != "" {
		next, err := config.ReadSecretFile(cfg.APITokenNextFile)
		if err != nil {
			return s, &SecretFileError{"EDGE_API_TOKEN_NEXT_FILE", err}
		}
		s.APITokens = append(s.APITokens, next)
	}
	hk, err := config.ReadSecretFile(cfg.DDMHMACKeyFile)
	if err != nil {
		return s, &SecretFileError{"EDGE_DDM_HMAC_KEY_FILE", err}
	}
	if s.DDMKey, err = ddm.ParseKey(hk); err != nil {
		return s, &SecretFileError{"EDGE_DDM_HMAC_KEY_FILE", err}
	}
	return s, nil
}

// LoadKEK reads the KEK file. A missing, unreadable or malformed file is a
// *store.KEKRefusal (the brain's message for its own KEK file, exit code 1);
// the cause never repeats the content of the file.
func LoadKEK(path string) (*envelope.KEK, error) {
	text, err := config.ReadSecretFile(path)
	if err != nil {
		return nil, &store.KEKRefusal{Code: "kek_file", Message: store.KEKFileRefusal(obs.ErrString(err))}
	}
	kek, err := envelope.ParseKEK(text)
	if err != nil {
		return nil, &store.KEKRefusal{Code: "kek_file", Message: store.KEKFileRefusal(obs.ErrString(err))}
	}
	return kek, nil
}

// readCerts reads the PEM certificates of a file.
func readCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate in " + path)
	}
	return out, nil
}

// Start performs the start-up sequence with the default timings.
func Start(ctx context.Context, cfg *config.Config, sec Secrets, logger *obs.Logger, version string) (*App, error) {
	return StartWithOptions(ctx, cfg, sec, logger, version, Options{})
}

// StartWithOptions performs the start-up sequence and opens both
// listeners: database (waited for up to 60 s), schema version, keys,
// registry, internal listener, device listener, jobs.
func StartWithOptions(ctx context.Context, cfg *config.Config, sec Secrets, logger *obs.Logger, version string, opt Options) (*App, error) {
	a := &App{Cfg: cfg, Logger: logger, Metrics: obs.NewMetrics()}
	if len(sec.DDMKey) < ddm.MinKeyBytes {
		return nil, errors.New("DDM relay: HMAC key missing or shorter than 32 bytes")
	}
	dsn, err := store.DSN(cfg.DatabaseURL, sec.DBPassword, "nanomdm")
	if err != nil {
		return nil, err
	}
	a.DSN = dsn
	if a.DB, err = store.OpenPool(dsn, cfg.DBMaxConns); err != nil {
		return nil, err
	}
	fail := func(err error) (*App, error) {
		a.DB.Close()
		if a.lockDB != nil {
			a.lockDB.Close()
		}
		return nil, err
	}
	if err := store.WaitReady(ctx, a.DB, 60*time.Second, func(err error) {
		logger.Info("msg", "waiting for the database", "err", err)
	}); err != nil {
		return fail(err)
	}
	a.Health = &api.Health{DB: a.DB}
	if err := migrate.Check(ctx, a.DB); err != nil {
		var mm *migrate.MismatchError
		if errors.As(err, &mm) {
			logger.Error("msg", "schema mismatch", "err", err)
			return fail(ErrSchema)
		}
		return fail(err)
	}
	a.Health.SchemaOK.Store(true)
	// The canary of the brain's vault: refused (message A or B, exit code 1)
	// unless the KEK opens this database's keys.
	if err := store.CheckKEK(ctx, a.DB, sec.KEK); err != nil {
		return fail(err)
	}
	a.Keys = store.NewKeyring(a.DB, sec.KEK)
	pseudo, err := a.Keys.EnsureInstance(ctx)
	if err != nil {
		return fail(fmt.Errorf("keys: %w", err))
	}
	logger.SetPseudonymKey(pseudo)
	a.Health.KeysOK.Store(true)

	// Session state (advisory locks of the ADE loops) on a dedicated
	// connection that is never recycled.
	lockDSN, err := store.DSN(cfg.DatabaseURL, sec.DBPassword, "")
	if err != nil {
		return fail(err)
	}
	if a.lockDB, err = store.OpenPool(lockDSN, 1); err != nil {
		return fail(err)
	}
	a.lockDB.SetConnMaxLifetime(0)
	a.lockDB.SetConnMaxIdleTime(0)

	a.Out = outbox.NewWriter(a.DB, a.Metrics)
	upstream, err := pgsql.New(pgsql.WithDB(a.DB), pgsql.WithDeleteCommands(), pgsql.WithLogger(logger.With("component", "nanomdm-storage").Nano()))
	if err != nil {
		return fail(err)
	}
	secrets := store.NewSecrets(a.DB, a.Keys)
	nanoStore := store.NewNanoStore(upstream, secrets)
	scepCfg := scep.Config{DB: a.DB, Out: a.Out, Logger: logger, Metrics: a.Metrics, CertDays: cfg.DeviceCertDays}
	a.Registry = tenant.NewRegistry(a.DB, a.Keys, scepCfg, a.Out, logger, a.Metrics)
	a.Health.Reg = a.Registry
	if err := a.Registry.ReloadAll(ctx); err != nil {
		return fail(fmt.Errorf("registry: %w", err))
	}

	// DDM: the relay is the DeclarativeManagement service of the core.
	a.Relay = &ddm.Relay{URL: cfg.DDMURL, Key: sec.DDMKey, Timeout: opt.DDMTimeout, Logger: logger, Metrics: a.Metrics,
		StatusLimiter:     ratelimit.New(ddm.StatusRate, ddm.StatusBurst, 1000000),
		ResponseSignature: cfg.DDMResponseSignature, V1Fallback: ddm.NewV1FallbackCounter(a.Metrics.Registry),
		Client: &http.Client{
			Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second,
				DialContext: (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
	if cfg.DDMResponseSignature == config.DDMResponseSigAcceptV1 {
		// Review F100: an explicit escape hatch for a staggered deployment, logged once.
		// The variable name is in "operation": a free-text message masks long identifiers.
		logger.Warn("msg", "DDM relay: response signature policy accept-v1, a response signed in v1 alone is accepted; "+
			"remove this setting once the brain is updated (v2 is required by default)",
			"component", "ddm", "operation", "EDGE_DDM_RESPONSE_SIGNATURE")
	}
	core := nanomdm.New(nanoStore, nanomdm.WithLogger(logger.With("component", "nanomdm").Nano()), nanomdm.WithDeclarativeManagement(a.Relay))
	auth := certauth.New(core, nanoStore, certauth.WithLogger(logger.With("component", "certauth").Nano()))
	guard := mdm.NewGuard(auth, nanoStore, a.DB, a.Out, secrets, cfg.CrossTenantPolicy, logger, a.Metrics, cfg.DBMaxConns)
	a.Verifier = mdm.NewVerifier(a.DB, a.Registry, a.Out, logger, a.Metrics)
	a.Surface = mdm.NewSurface(cfg, a.Registry, guard, a.Verifier, logger, a.Metrics)
	a.Queue = &queue.Queue{DB: a.DB, Upstream: nanoStore, Secrets: secrets, Out: a.Out}
	a.PKI = &pki.Service{DB: a.DB, Keys: a.Keys, Out: a.Out, Logger: logger, Metrics: a.Metrics, PublicBase: cfg.PublicBase, CAYears: cfg.CAYears}
	a.Surface.SetPKI(a.PKI)
	acmeRoots, err := acme.AppleRoots(opt.ACMEAttestationRoots...)
	if err != nil {
		return fail(err)
	}
	a.ACME = &acme.Server{DB: a.DB, PKI: a.PKI, Keys: a.Keys, Logger: logger, Metrics: a.Metrics, PublicBase: cfg.PublicBase,
		Attest: &acme.Verifier{Roots: acmeRoots}}
	a.Surface.SetACME(a.ACME)
	a.Tenants = &tenant.Service{Reg: a.Registry, DB: a.DB, Keys: a.Keys, Out: a.Out, Logger: logger,
		CAYears: cfg.CAYears, RetireAfter: cfg.RetireAfter, PublicBase: cfg.PublicBase, Metrics: a.Metrics,
		FinalCRL: a.PKI.FinalTenantCRL}

	// APNs: the upstream push service selects the certificate by topic;
	// the provider factory and the scheduler are apple-edge's.
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if cfg.APNsExtraCAFile != "" {
		extra, err := readCerts(cfg.APNsExtraCAFile)
		if err != nil {
			return fail(fmt.Errorf("EDGE_APNS_EXTRA_CA_FILE: %w", err))
		}
		for _, c := range extra {
			roots.AddCert(c)
		}
	}
	reg := a.Registry
	a.APNs = &apns.Factory{BaseURL: cfg.APNsURL, Expiration: cfg.APNsExpiration, RootCAs: roots, CircuitOpen: opt.APNsCircuitOpen,
		Metrics: a.Metrics, Logger: logger.With("component", "apns"),
		TenantOf: func(topic string) string {
			if t := reg.ByTopic(topic); t != nil {
				return t.Key
			}
			return ""
		}}
	a.Tenants.APNsStatus = func(topic string) any {
		if st, ok := a.APNs.LastStatus(topic); ok {
			return st
		}
		return nil
	}
	certStore := &apns.CertStore{DB: a.DB, Keys: a.Keys}
	pusher := pushsvc.New(nanoStore, certStore, a.APNs, logger.With("component", "push").Nano())
	a.Push = &apns.Scheduler{Pusher: pusher, DB: a.DB, Out: a.Out, Logger: logger, Metrics: a.Metrics,
		RetryDelays: opt.APNsRetryDelays, BackoffMin: opt.APNsBackoffMin, ThrottleReport: opt.APNsThrottleRep}

	// ADE.
	miTrust, err := ade.AppleTrust()
	if err != nil {
		return fail(err)
	}
	if cfg.MachineInfoExtraRootFile != "" {
		extra, err := readCerts(cfg.MachineInfoExtraRootFile)
		if err == nil {
			miTrust, err = miTrust.WithTestPKI(extra)
		}
		if err != nil {
			return fail(fmt.Errorf("EDGE_MACHINE_INFO_EXTRA_ROOT_FILE: %w", err))
		}
	}
	a.ADE = &ade.Service{DB: a.DB, Keys: a.Keys, Out: a.Out, Logger: logger, Metrics: a.Metrics, PublicBase: cfg.PublicBase,
		BaseURL: cfg.ADEBaseURL, UserAgent: "Obligarth-apple-edge/" + version, HTTP: ade.NewHTTPClient(cfg.ADEProtocolVersion), Trust: miTrust}

	a.API = &api.Server{Cfg: cfg, DB: a.DB, Keys: a.Keys, Tenants: a.Tenants, Reg: a.Registry, Queue: a.Queue, Disabler: nanoStore,
		Secrets: secrets, Out: a.Out, Verifier: a.Verifier, Push: a.Push, ADE: a.ADE, PKI: a.PKI, Logger: logger, Metrics: a.Metrics,
		Health: a.Health, Version: version}
	if err := a.API.SetTokens(sec.APITokens...); err != nil {
		return fail(err)
	}

	hub := store.NewHub(dsn, func(msg string, err error) { logger.Info("msg", msg, "component", "listener", "err", err) })
	registryNotes := hub.Subscribe(tenant.Channel)
	a.ADESync = &ade.Supervisor{Svc: a.ADE, LockDB: a.lockDB, Notes: hub.Subscribe(ade.Channel), Interval: cfg.ADESyncInterval,
		BackoffMin: opt.ADEBackoffMin, TermsRetry: opt.ADETermsRetry, Reconcile: opt.ADEReconcile, Logger: logger}

	errLog := log.New(&maskedWriter{logger: logger}, "", 0)
	internalLn, err := net.Listen("tcp", cfg.InternalListen)
	if err != nil {
		return fail(fmt.Errorf("internal listener: %w", err))
	}
	deviceLn, err := net.Listen("tcp", cfg.DeviceListen)
	if err != nil {
		internalLn.Close()
		return fail(fmt.Errorf("device listener: %w", err))
	}
	a.InternalAddr, a.DeviceAddr = internalLn.Addr(), deviceLn.Addr()
	a.internal = newServer(a.API.Handler(), cfg, errLog)
	a.device = newServer(a.Surface, cfg, errLog)
	jobsCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	a.stopJobs = cancel
	a.serve(a.internal, internalLn, "internal")
	a.serve(a.device, deviceLn, "device")
	a.startJobs(jobsCtx, hub, registryNotes, opt)
	logger.Info("msg", "apple-edge started", "version", version, "count", len(a.Registry.Keys()))
	return a, nil
}

func newServer(h http.Handler, cfg *config.Config, errLog *log.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		ErrorLog:          errLog,
	}
}

func (a *App) serve(srv *http.Server, ln net.Listener, name string) {
	a.tasks.Add(1)
	go func() {
		defer a.tasks.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Logger.Error("msg", "listener stopped", "component", name, "err", err)
		}
	}()
}

func (a *App) every(ctx context.Context, name string, period time.Duration, fn func(context.Context) error) {
	a.tasks.Add(1)
	go func() {
		defer a.tasks.Done()
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			jctx, cancel := context.WithTimeout(ctx, max(period, time.Minute))
			if err := fn(jctx); err != nil && ctx.Err() == nil {
				a.Logger.Error("msg", "job failed", "component", name, "err", err)
			}
			cancel()
		}
	}()
}

func (a *App) startJobs(ctx context.Context, hub *store.Hub, registryNotes <-chan store.Notification, opt Options) {
	a.tasks.Add(5)
	go func() { defer a.tasks.Done(); a.Out.Run(ctx, a.Logger) }()
	go func() { defer a.tasks.Done(); hub.Run(ctx) }()
	go func() { defer a.tasks.Done(); a.Registry.Run(ctx, registryNotes, ReconcileInterval) }()
	go func() { defer a.tasks.Done(); a.Push.Run(ctx) }()
	go func() { defer a.tasks.Done(); a.ADESync.Run(ctx) }()
	a.every(ctx, "command-expiry", ExpiryInterval, func(ctx context.Context) error {
		_, err := a.Queue.ExpireDue(ctx)
		return err
	})
	a.every(ctx, "outbox-purge", PurgeInterval, func(ctx context.Context) error {
		_, _, err := outbox.PurgeConsumed(ctx, a.DB, a.Cfg.OutboxRetention)
		return err
	})
	a.every(ctx, "challenge-purge", PurgeInterval, func(ctx context.Context) error {
		_, _, err := scep.PurgeChallenges(ctx, a.DB)
		if err == nil {
			_, err = ade.PurgeMachineInfoChecks(ctx, a.DB)
		}
		if err == nil {
			_, err = acme.Purge(ctx, a.DB)
		}
		return err
	})
	// CRLs of the credential CAs: a day old, missing a revocation, or never
	// written (each CA under TryXactLock("crl:<ca>")).
	a.every(ctx, "crl-refresh", PurgeInterval, func(ctx context.Context) error {
		_, err := a.PKI.RefreshDue(ctx)
		return err
	})
	a.every(ctx, "command-retention", RetentionInterval, func(ctx context.Context) error {
		_, err := a.Queue.PurgeClosed(ctx, CommandRetention)
		return err
	})
	a.every(ctx, "tenant-retirement", PurgeInterval, func(ctx context.Context) error {
		_, err := a.Tenants.FinalizeRetired(ctx)
		return err
	})
	a.every(ctx, "limiter-sweep", LimiterSweepPeriod, func(context.Context) error {
		a.Surface.SweepLimiters()
		// Per-tenant state of the push path (lot FIX, AE-B0-R3): idle tenant
		// queues, and the topics no tenant of the loaded registry owns.
		if a.Push != nil {
			a.Push.Sweep()
		}
		if a.APNs != nil && a.Registry != nil && a.Registry.Loaded() {
			a.APNs.Prune(func(topic string) bool { return a.Registry.ByTopic(topic) != nil })
		}
		return nil
	})
	if !opt.DisableAlertJobs {
		a.tasks.Add(1)
		go func() {
			defer a.tasks.Done()
			// At start-up too: thresholds crossed while stopped are reported.
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
			}
			if err := a.RunAlertJobs(ctx); err != nil && ctx.Err() == nil {
				a.Logger.Error("msg", "job failed", "component", "alerts", "err", err)
			}
		}()
		a.every(ctx, "alerts", AlertInterval, a.RunAlertJobs)
	}
	since := time.Now().Add(-2 * a.Cfg.SeenBatchInterval)
	a.every(ctx, "seen-batch", a.Cfg.SeenBatchInterval, func(ctx context.Context) error {
		until := time.Now()
		_, ran, err := outbox.SeenBatch(ctx, a.DB, a.Out, a.Registry.Keys(), since, until)
		if err == nil && ran {
			since = until
		}
		return err
	})
}

// RunAlertJobs runs the expiry alerts of push certificates and ADE tokens
// and the release of identifiers proven inactive by APNs (singletons).
func (a *App) RunAlertJobs(ctx context.Context) error {
	now := time.Now()
	_, err1 := apns.CheckCertExpiry(ctx, a.DB, a.Out, a.Metrics, now)
	_, err2 := ade.CheckTokenExpiry(ctx, a.DB, a.Out, a.Metrics, now)
	_, err3 := apns.ReleaseInactive(ctx, a.DB, a.Out, a.Cfg.ReleaseAfter410)
	return errors.Join(err1, err2, err3)
}

// Shutdown stops apple-edge: readiness fails first, the proxy is given the
// drain delay to stop sending, then both listeners finish their requests
// (outbox included), the jobs stop (ADE loops between two pages, locks
// released), the pushes in flight get 5 s, and the pools close.
func (a *App) Shutdown(ctx context.Context) error {
	a.Health.Stopping.Store(true)
	a.Logger.Info("msg", "shutting down")
	select {
	case <-time.After(a.Cfg.ShutdownDrain):
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.Cfg.ShutdownTimeout)
	defer cancel()
	var errs []error
	for _, srv := range []*http.Server{a.device, a.internal} {
		if err := srv.Shutdown(sctx); err != nil {
			errs = append(errs, err)
		}
	}
	a.stopJobs()
	done := make(chan struct{})
	go func() { a.tasks.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		errs = append(errs, errors.New("background jobs did not stop in time"))
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := a.Push.Wait(pctx); err != nil {
		errs = append(errs, err)
	}
	pcancel()
	a.APNs.Close()
	errs = append(errs, a.lockDB.Close(), a.DB.Close())
	a.Logger.Info("msg", "stopped")
	return errors.Join(errs...)
}

// maskedWriter sends the error log of net/http through the log filter.
type maskedWriter struct{ logger *obs.Logger }

func (w *maskedWriter) Write(p []byte) (int, error) {
	w.logger.Info("msg", "http server", "err", string(p))
	return len(p), nil
}

var _ io.Writer = (*maskedWriter)(nil)
