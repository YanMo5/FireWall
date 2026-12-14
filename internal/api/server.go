package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// DataPlaneProvider returns the platform binding for one agent.
//
// This is the only seam through which the API can reach a host, and it hands back
// a platform.DataPlane — never an agent type. The API therefore cannot call
// ApplyPolicy even by mistake: that method does not exist on any type this package
// names. See docs/adr/0003-management-apply-orchestration.md.
type DataPlaneProvider interface {
	DataPlane(a Agent) (platform.DataPlane, error)
}

// DataPlaneProviderFunc adapts a function to DataPlaneProvider (deployment wiring
// and tests).
type DataPlaneProviderFunc func(a Agent) (platform.DataPlane, error)

// DataPlane implements DataPlaneProvider.
func (f DataPlaneProviderFunc) DataPlane(a Agent) (platform.DataPlane, error) { return f(a) }

// AgentStats proxies the per-agent runtime counters for GET /agents/{id}/stats.
type AgentStats interface {
	Stats(ctx context.Context, a Agent) (platform.Stats, error)
}

// AgentStatsFunc adapts a function to AgentStats.
type AgentStatsFunc func(ctx context.Context, a Agent) (platform.Stats, error)

// Stats implements AgentStats.
func (f AgentStatsFunc) Stats(ctx context.Context, a Agent) (platform.Stats, error) {
	return f(ctx, a)
}

// AgentTraffic takes one live traffic sample from an agent: interface counters and
// per-rule hit counters, with rates derived by the agent against its previous read.
type AgentTraffic interface {
	Traffic(ctx context.Context, a Agent) (platform.Traffic, error)
}

// AgentTrafficFunc adapts a function to AgentTraffic.
type AgentTrafficFunc func(ctx context.Context, a Agent) (platform.Traffic, error)

// Traffic implements AgentTraffic.
func (f AgentTrafficFunc) Traffic(ctx context.Context, a Agent) (platform.Traffic, error) {
	return f(ctx, a)
}

// DryRunReport is the L4 result: the target agent loaded the candidate into a
// throwaway check and reported whether the kernel accepted it. It is transport
// neutral so this package never imports a concrete agent.
type DryRunReport struct {
	AgentID    string          `json:"agentId"`
	Target     platform.Target `json:"target"`
	OK         bool            `json:"ok"`
	Output     string          `json:"output,omitempty"`
	DurationMs int64           `json:"durationMs"`
	CheckedAt  time.Time       `json:"checkedAt"`
}

// AgentDryRunner executes L4 on one agent.
type AgentDryRunner interface {
	DryRun(ctx context.Context, a Agent, p platform.CompiledPolicy) (DryRunReport, error)
}

// MFAVerifier is the reserved MFA slot (AI_CONTEXT.md 8.1 "MFA 预留"). A user with
// MFAEnabled cannot authenticate until a verifier is configured: the API fails
// closed instead of treating the flag as decoration.
type MFAVerifier interface {
	Verify(ctx context.Context, u User, code string) error
}

// RateLimit configures one token bucket.
type RateLimit struct {
	PerSecond float64
	Burst     int
}

// Config configures a Server. Store, Planes and Probe are mandatory: an API that
// cannot prove a rollback is armed must not be able to apply anything.
type Config struct {
	// Store is the persistence port (PostgreSQL in production, memory in tests).
	Store Store
	// Planes maps an agent to its data plane.
	Planes DataPlaneProvider
	// Probe is the external management-channel probe (AI_CONTEXT.md 10.2 step 5).
	// It must run from outside the data path being modified; New refuses to build
	// without one, exactly like platform.NewEngine.
	Probe platform.Probe
	// ProbeTimeout bounds the probe (default 30s, forwarded to platform.Engine).
	ProbeTimeout time.Duration
	// TicketTTL bounds the notarised SafetyTicket (default 2m).
	TicketTTL time.Duration

	// TLS reports whether the listener speaks TLS. It is descriptive only (the
	// server never accepts a plaintext listener from here); the posture board uses
	// it to tell an operator whether transport encryption is actually on.
	TLS bool
	// MTLS reports whether the listener requires a client certificate. Like TLS,
	// it is descriptive: the baseline board distinguishes "TLS" from "TLS+mTLS".
	MTLS bool
	// Stats exposes agent counters; nil makes GET /agents/{id}/stats a 503.
	Stats AgentStats
	// LogDropped reports data-plane log rows dropped by the journald consumer.
	// It is optional; nil omits the metric rather than reporting a fake zero.
	LogDropped func() uint64
	// Traffic exposes live traffic samples; nil makes GET /agents/{id}/traffic a
	// 503 rather than an empty graph that reads as "no traffic".
	Traffic AgentTraffic
	// DryRun exposes the L4 agent check; nil makes POST /policies/{id}/dry-run a
	// 503 rather than passing a compile-time check off as a runtime one.
	DryRun AgentDryRunner
	// MFA is the reserved second factor; nil keeps MFA-enabled users locked out.
	MFA MFAVerifier
	// AuditExporter ships audit rows to a SIEM; nil disables the outbound feed.
	AuditExporter AuditExporter

	// Sessions defaults to NewMemorySessions.
	Sessions SessionStore
	// SessionTTL is the absolute session lifetime (default 8h).
	SessionTTL time.Duration
	// BodyLimit caps request bodies in bytes (default 1 MiB).
	BodyLimit int64
	// AllowedHosts, when non-empty, is a Host header allowlist: the mitigation for
	// DNS rebinding against a management UI on a flat network.
	AllowedHosts []string
	// RequestLimit applies per authenticated principal (default 20/s, burst 40).
	RequestLimit RateLimit
	// LoginLimit applies per source IP to POST /auth/login (default 0.2/s, burst 5).
	LoginLimit RateLimit
	// AnonLimit is the per-source-IP ceiling applied to every request before
	// authentication (default 1000/s, burst 2000). It is a DoS backstop, not the
	// policy: the tight budgets are LoginLimit and AuditDenyLimit.
	AnonLimit RateLimit
	// AuditDenyLimit bounds how many denial rows one actor may append per second
	// (default 5/s, burst 50). Without it a credential-free flood turns the audit
	// trail into the cheapest memory-exhaustion vector the API has.
	AuditDenyLimit RateLimit
	// AutoRollbackOnPartialApply controls whether a multi-agent apply rolls back
	// the agents that already succeeded when a later agent fails (default true).
	AutoRollbackOnPartialApply *bool
	// AgentStaleAfter is how long an agent may go without a check-in before it is
	// treated as unreachable and an apply is refused with 423 instead of being
	// attempted. Default 2m, which is two heartbeat intervals (AI_CONTEXT.md 7.1).
	AgentStaleAfter time.Duration
	// ApplyTimeout bounds one whole multi-agent apply (default 5m).
	ApplyTimeout time.Duration
	// MaxAgentsPerApply caps one request's fan-out so a single call cannot become
	// an unintentional fleet-wide change (default 32).
	MaxAgentsPerApply int
	// ManagementPorts are the TCP ports this management listener is reachable on.
	// When set (the -local-agent deployment, where the console and the filtered
	// host are the same machine), an apply whose policy admits nothing inbound on
	// one of them is refused with 423 before any host is touched (ADR-0006 S1).
	// Empty means "the console is not on a filtered host", so the check is off.
	ManagementPorts []int
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now is overridable for deterministic tests.
	Now func() time.Time
}

// Server is the management-plane HTTP API.
type Server struct {
	cfg          Config
	store        Store
	sessions     SessionStore
	appliers     ApplierFactory
	log          *slog.Logger
	now          func() time.Time
	apiLimit     *limiter
	loginLimit   *limiter
	anonLimit    *limiter
	denyLimit    *limiter
	loginGuard   *loginGuard
	autoRollback bool
	applyMu      *keyedMutex
	applyTimeout time.Duration
	agentStale   time.Duration
	maxAgents    int
	handler      http.Handler
}

// New validates the configuration and builds the router.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("management: store is required")
	}
	if cfg.Planes == nil {
		return nil, errors.New("management: data plane provider is required")
	}
	if cfg.Probe == nil {
		return nil, platform.ErrNoProbe
	}
	s := &Server{
		cfg:      cfg,
		store:    cfg.Store,
		sessions: cfg.Sessions,
		log:      cfg.Logger,
		now:      cfg.Now,
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.sessions == nil {
		s.sessions = NewMemorySessions(s.now)
	}
	if cfg.SessionTTL <= 0 {
		s.cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.BodyLimit <= 0 {
		s.cfg.BodyLimit = 1 << 20
	}
	if cfg.RequestLimit.PerSecond <= 0 {
		s.cfg.RequestLimit = RateLimit{PerSecond: 20, Burst: 40}
	}
	if cfg.LoginLimit.PerSecond <= 0 {
		s.cfg.LoginLimit = RateLimit{PerSecond: 0.2, Burst: 5}
	}
	s.autoRollback = cfg.AutoRollbackOnPartialApply == nil || *cfg.AutoRollbackOnPartialApply
	s.applyMu = newKeyedMutex()
	s.applyTimeout = cfg.ApplyTimeout
	if s.applyTimeout <= 0 {
		s.applyTimeout = 5 * time.Minute
	}
	s.agentStale = cfg.AgentStaleAfter
	if s.agentStale <= 0 {
		s.agentStale = 2 * time.Minute
	}
	s.maxAgents = cfg.MaxAgentsPerApply
	if s.maxAgents <= 0 {
		s.maxAgents = 32
	}
	if cfg.AnonLimit.PerSecond <= 0 {
		s.cfg.AnonLimit = RateLimit{PerSecond: 1000, Burst: 2000}
	}
	if cfg.AuditDenyLimit.PerSecond <= 0 {
		s.cfg.AuditDenyLimit = RateLimit{PerSecond: 5, Burst: 50}
	}
	s.apiLimit = newLimiter(s.cfg.RequestLimit, s.now)
	s.loginLimit = newLimiter(s.cfg.LoginLimit, s.now)
	s.anonLimit = newLimiter(s.cfg.AnonLimit, s.now)
	s.denyLimit = newLimiter(s.cfg.AuditDenyLimit, s.now)
	s.loginGuard = newLoginGuard(s.now)

	factory, err := newEngineFactory(engineFactoryConfig{
		planes:       cfg.Planes,
		probe:        cfg.Probe,
		probeTimeout: cfg.ProbeTimeout,
		ticketTTL:    cfg.TicketTTL,
		audit:        s.emitEngineAudit,
	})
	if err != nil {
		return nil, err
	}
	s.appliers = factory
	s.handler = s.routes()
	return s, nil
}

// Handler returns the middleware-wrapped router.
func (s *Server) Handler() http.Handler { return s.handler }

// TLSConfig is the management plane's TLS floor (AI_CONTEXT.md 8.1): TLS 1.3 only,
// with TLS 1.2 and below refused by the runtime configuration rather than by a
// comment.
//
// It is exported because an embedding process (cmd/serverfw serve, which owns its
// own listener so it can shut down gracefully) must not be able to lower the floor
// by hand-building a config. internal/archtest fails the build on any tls.Config
// literal that does not pin MinVersion to TLS 1.3.
// TLSConfigWithClientCA is TLSConfig plus mutual TLS: the listener requires a
// client certificate that chains to one of the CAs in the bundle.
//
// This is the management-plane answer to "anyone who can reach :8443 may try to
// log in". With it, an unauthenticated peer cannot even complete the handshake, so
// the password path is never exposed to the network.
func TLSConfigWithClientCA(pemBundle []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBundle) {
		return nil, errors.New("management: client CA bundle contains no certificate")
	}
	cfg := TLSConfig()
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	}
}

// ServeTLS runs the API with TLS 1.3 as the floor (AI_CONTEXT.md 8.1).
func (s *Server) ServeTLS(addr, certFile, keyFile string) error {
	srv := s.httpServer(addr)
	srv.TLSConfig = TLSConfig()
	return srv.ListenAndServeTLS(certFile, keyFile)
}

// HTTPServer exposes the configured server for tests and for cmd/serverfwd's
// graceful shutdown.
func (s *Server) HTTPServer(addr string) *http.Server { return s.httpServer(addr) }

// httpServer builds the http.Server with timeouts that make a slow-loris probe
// fail instead of pinning a worker.
func (s *Server) httpServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// A multi-agent apply legitimately runs for minutes. A 60s write deadline
		// would drop the response while the server kept working, leaving the
		// operator with a dead socket and no report of what happened to the fleet.
		WriteTimeout:   s.applyTimeout + 30*time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 32 << 10,
		ErrorLog:       slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
}

// IsLoopback reports whether addr binds only to the loopback interface. The
// management plane must not listen on a routable address without TLS.
//
// An empty host is NOT loopback: ":8443" binds every interface, so treating it as
// loopback would turn the plaintext opt-in into a fail-open. The accepted set is
// deliberately small (no 127.0.0.0/8, no hostnames other than "localhost"): a
// name that resolves differently on the target host is not evidence of anything.
func IsLoopback(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}
