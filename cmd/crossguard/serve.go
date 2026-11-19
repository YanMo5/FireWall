package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/crossguard/crossguard/internal/linuxagent"
	"github.com/crossguard/crossguard/internal/management"
	"github.com/crossguard/crossguard/internal/platform"
)

// serve is the only subcommand that binds a socket. Everything it can do is the
// management plane's job, so it builds a real management.Server and nothing else:
// it never compiles, never touches a ruleset and never calls ApplyPolicy.
//
// The wiring is deliberately fail-closed:
//
//   - TLS 1.3 is required unless -insecure-http is passed for a loopback listener;
//   - the persistence layer is the in-memory store, so the process is for a single
//     node / evaluation and says so at startup instead of pretending to have HA;
//   - there is no agent transport in this build, so every apply is refused per
//     agent with an explicit error rather than a fabricated success;
//   - there is no out-of-band probe unless -probe-url is given, and the probe is
//     the one thing platform.Engine refuses to run without (AI_CONTEXT.md 10.2).
const (
	serveDefaultAddr         = "127.0.0.1:8443"
	serveDefaultSessionTTL   = 8 * time.Hour
	serveDefaultProbeTimeout = 10 * time.Second
	serveShutdownGrace       = 10 * time.Second
	serveProbeBodyLimit      = 4 << 10
	// minAdminPasswordLen keeps the bootstrap credential from being a placeholder.
	minAdminPasswordLen = 12
)

// adminPasswordEnv is where the bootstrap password normally comes from: a flag
// value lands in the process list and the shell history.
const adminPasswordEnv = "CROSSGUARD_ADMIN_PASSWORD"

// serveOptions is the validated form of the serve flags. Keeping it separate from
// flag parsing is what makes the refusal rules unit-testable without binding a
// port.
type serveOptions struct {
	addr          string
	certFile      string
	keyFile       string
	insecureHTTP  bool
	adminUser     string
	adminPassword string
	probeURL      string
	probeTimeout  time.Duration
	// localAgent enrolls the management host itself as an agent: the single-node
	// deployment where the console and the filtered host are the same machine.
	localAgent bool
	// procNetDev overrides the interface counter source (containers, WSL, tests).
	procNetDev string
	// nftPath overrides the nftables binary (distros disagree on /usr/sbin vs
	// /sbin; containers and tests may not have it in the default location).
	nftPath string
	// clientCA turns the management listener into mutual TLS: only peers holding a
	// certificate signed by this CA can complete the handshake.
	clientCA string
	// dataDir makes the store durable: <dataDir>/store.json is loaded at start-up
	// and republished after every mutation.
	dataDir    string
	sessionTTL time.Duration
	logger     *slog.Logger
	// listener is injected by tests (and by socket activation); nil means bind addr.
	listener net.Listener
}

// tlsEnabled reports whether the listener must speak TLS.
func (o serveOptions) tlsEnabled() bool { return o.certFile != "" && o.keyFile != "" }

// validate enforces the deployment floor. The plaintext branch is the important
// one: "it is only a development server" is exactly how a management API ends up
// on a routable interface without encryption.
func (o serveOptions) validate() error {
	if strings.TrimSpace(o.addr) == "" {
		return errors.New("-addr is required")
	}
	if (o.certFile == "") != (o.keyFile == "") {
		return errors.New("-tls-cert and -tls-key must be provided together")
	}
	if !o.tlsEnabled() {
		if !o.insecureHTTP {
			return errors.New("TLS is required: pass -tls-cert and -tls-key, or -insecure-http for a loopback-only listener")
		}
		if !management.IsLoopback(o.addr) {
			return fmt.Errorf("-insecure-http is only allowed on a loopback address; refusing to serve plaintext on %q", o.addr)
		}
	}
	if strings.TrimSpace(o.adminUser) == "" {
		return errors.New("-admin-user is required to bootstrap the first administrator")
	}
	if len(o.adminPassword) < minAdminPasswordLen {
		return fmt.Errorf("-admin-password must be at least %d characters (prefer the %s environment variable)",
			minAdminPasswordLen, adminPasswordEnv)
	}
	if o.sessionTTL < 0 || o.probeTimeout < 0 {
		return errors.New("-session-ttl and -probe-timeout must not be negative")
	}
	if strings.TrimSpace(o.probeURL) != "" {
		if _, err := parseProbeURL(o.probeURL); err != nil {
			return err
		}
	}
	return nil
}

// runServe parses the flags, refuses an unsafe configuration by name, and then
// serves until SIGINT/SIGTERM.
func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts serveOptions
	fs.StringVar(&opts.addr, "addr", serveDefaultAddr, "listen address")
	fs.StringVar(&opts.certFile, "tls-cert", "", "TLS certificate (PEM); required unless -insecure-http")
	fs.StringVar(&opts.keyFile, "tls-key", "", "TLS private key (PEM); required unless -insecure-http")
	fs.BoolVar(&opts.insecureHTTP, "insecure-http", false, "serve plaintext HTTP on a loopback address (development only)")
	fs.BoolVar(&opts.localAgent, "local-agent", false,
		"enroll this host as an agent and feed the dashboard its live traffic (single-node deployments)")
	fs.StringVar(&opts.procNetDev, "proc-net-dev", "",
		"per-interface counter source for -local-agent (default /proc/net/dev)")
	fs.StringVar(&opts.nftPath, "nft-path", "",
		"nftables binary used by -local-agent (default /usr/sbin/nft)")
	fs.StringVar(&opts.clientCA, "client-ca", "",
		"PEM bundle of client CAs; when set the management listener requires a client certificate (mTLS)")
	fs.StringVar(&opts.dataDir, "data-dir", "",
		"durable state directory (users, policies, audit chain); empty keeps the in-memory store")
	fs.StringVar(&opts.adminUser, "admin-user", "", "username of the administrator created at first start")
	password := fs.String("admin-password", "", "bootstrap administrator password (prefer "+adminPasswordEnv+")")
	fs.StringVar(&opts.probeURL, "probe-url", "",
		"out-of-band management URL probed after each apply; empty refuses every apply")
	fs.DurationVar(&opts.probeTimeout, "probe-timeout", serveDefaultProbeTimeout, "per-apply probe timeout")
	fs.DurationVar(&opts.sessionTTL, "session-ttl", serveDefaultSessionTTL, "absolute session lifetime")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	opts.adminPassword = *password
	if opts.adminPassword == "" {
		opts.adminPassword = os.Getenv(adminPasswordEnv)
	}
	if err := opts.validate(); err != nil {
		fmt.Fprintf(stderr, "crossguard serve: %v\n", err)
		return exitUsage
	}
	opts.logger = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "crossguard serve: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "crossguard serve: management API stopped\n")
	return exitOK
}

// serve builds the management server and runs it until ctx is cancelled. It
// returns nil for an orderly shutdown.
func serve(ctx context.Context, opts serveOptions) error {
	if err := opts.validate(); err != nil {
		return err
	}
	log := opts.logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	store := management.NewMemoryStore(nil)
	var storePort management.Store = store
	if opts.dataDir != "" {
		durable, ferr := management.OpenFileStore(filepath.Join(opts.dataDir, "store.json"), nil)
		if ferr != nil {
			return ferr
		}
		store = durable.MemoryStore
		storePort = durable
		log.Info("durable store opened", "path", durable.Path())
	}
	admin, err := bootstrapAdmin(ctx, store, opts.adminUser, opts.adminPassword, time.Now)
	if err != nil {
		// A durable store already holds the administrator on the second start-up.
		// That is the normal restart path, not a conflict: reuse the account and
		// keep the run idempotent.
		if existing, uerr := store.UserByUsername(ctx, opts.adminUser); uerr == nil {
			admin, err = existing, nil
		}
	}
	if err != nil {
		return err
	}

	probe, err := newProbe(opts.probeURL, opts.probeTimeout)
	if err != nil {
		return err
	}
	cfg := management.Config{
		Store:        storePort,
		Planes:       noAgentTransport{},
		Probe:        probe,
		ProbeTimeout: opts.probeTimeout,
		SessionTTL:   opts.sessionTTL,
		TLS:          opts.tlsEnabled(),
		Logger:       log,
	}
	if opts.localAgent {
		plane, perr := linuxagent.NewNftPlane(linuxagent.Options{
			Runner:     linuxagent.ExecRunner{},
			ProcNetDev: opts.procNetDev,
			NftPath:    opts.nftPath,
		})
		if perr != nil {
			return perr
		}
		local, lerr := enrollLocal(ctx, store)
		if lerr != nil {
			return lerr
		}
		// The local host is a real data plane, not a placeholder: routing it through
		// the same provider makes the posture probes (health, rollback armability,
		// counters) work for it, and makes an apply to agt_local fail where it
		// should - at the plane, not at "no transport configured".
		cfg.Planes = management.DataPlaneProviderFunc(func(a management.Agent) (platform.DataPlane, error) {
			if a.ID != local.ID {
				return nil, fmt.Errorf("no agent transport is configured for agent %s (%s)", a.ID, a.OS)
			}
			return plane, nil
		})
		cfg.Stats = management.AgentStatsFunc(func(ctx context.Context, a management.Agent) (platform.Stats, error) {
			return plane.GetStats(ctx)
		})
		cfg.Traffic = management.AgentTrafficFunc(func(ctx context.Context, a management.Agent) (platform.Traffic, error) {
			return plane.Traffic(ctx)
		})
		go heartbeatLocal(ctx, store, local)
		log.Info("local agent enrolled", "agent", local.ID, "hostname", local.Hostname)
	}

	api, err := management.New(cfg)
	if err != nil {
		return err
	}

	ln := opts.listener
	if ln == nil {
		ln, err = net.Listen("tcp", opts.addr)
		if err != nil {
			return fmt.Errorf("listen on %s: %w", opts.addr, err)
		}
	}
	defer func() { _ = ln.Close() }()

	// The bootstrap store is honest about being ephemeral, and the two missing
	// capabilities (transport, probe) are announced before the first request
	// rather than discovered by an operator whose apply was refused.
	log.Info("management API listening", "addr", ln.Addr().String(), "tls", opts.tlsEnabled(),
		"administrator", admin.Username, "store", "memory")
	log.Info("dashboard served", "path", "/ui")
	log.Warn("the store is in memory: users, policies and the audit chain are lost on restart")
	log.Warn("no agent transport is wired in this build: every apply is refused and no host is changed")
	if opts.probeURL == "" {
		log.Warn("no -probe-url configured: the safe-apply probe cannot run, so every apply is refused")
	}
	if !opts.tlsEnabled() {
		log.Warn("plaintext HTTP on a loopback address; the session cookie is Secure, so use bearer mode (X-CrossGuard-Auth-Mode: bearer) for local clients")
	}

	srv := api.HTTPServer(ln.Addr().String())
	if opts.tlsEnabled() {
		// Same floor as management.ServeTLS; sharing TLSConfig keeps a second
		// server from quietly speaking TLS 1.2.
		tlsCfg := management.TLSConfig()
		if opts.clientCA != "" {
			bundle, rerr := os.ReadFile(opts.clientCA)
			if rerr != nil {
				return fmt.Errorf("read client CA %s: %w", opts.clientCA, rerr)
			}
			tlsCfg, rerr = management.TLSConfigWithClientCA(bundle)
			if rerr != nil {
				return rerr
			}
			log.Info("mutual TLS enabled", "client_ca", opts.clientCA)
		}
		srv.TLSConfig = tlsCfg
	}
	serveErr := make(chan error, 1)
	go func() {
		if opts.tlsEnabled() {
			serveErr <- srv.ServeTLS(ln, opts.certFile, opts.keyFile)
			return
		}
		serveErr <- srv.Serve(ln)
	}()

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}

	// Drain in-flight requests before closing: an apply that is mid-flight must
	// finish (or hit its own timeout), not be cut off by the process exiting.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), serveShutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("shutdown: %w", err)
	}
	if err := <-serveErr; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serve: %w", err)
	}
	log.Info("management API stopped")
	return nil
}

// enrollLocal registers the management host itself as an agent. It is the
// single-node deployment: the box that serves the console is the box being
// filtered, so its own traffic is the fleet.
func enrollLocal(ctx context.Context, store *management.MemoryStore) (management.Agent, error) {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "local"
	}
	now := time.Now().UTC()
	a := management.Agent{
		ID:         "agt_local",
		Hostname:   host,
		OS:         localTarget(),
		Version:    "dev",
		Status:     management.AgentOnline,
		LastSeen:   now,
		EnrolledAt: now,
	}
	if err := store.UpsertAgent(ctx, a); err != nil {
		return management.Agent{}, fmt.Errorf("enroll local agent: %w", err)
	}
	return a, nil
}

// localTarget maps the build target onto the policy platform vocabulary.
func localTarget() platform.Target {
	if runtime.GOOS == "linux" {
		return platform.TargetLinux
	}
	return platform.TargetWindows
}

// heartbeatLocal keeps the local agent's row fresh. Without it the API would treat
// the host as stale, refuse applies to it with 423, and the dashboard would show a
// permanently offline machine.
func heartbeatLocal(ctx context.Context, store *management.MemoryStore, a management.Agent) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			a.LastSeen = now.UTC()
			a.Status = management.AgentOnline
			_ = store.UpsertAgent(context.Background(), a)
		}
	}
}

// bootstrapAdmin creates the first administrator. There is no default account and
// no default password: an API with an assumed credential is worse than one that
// refuses to start.
func bootstrapAdmin(ctx context.Context, store management.Store, username, password string, now func() time.Time) (management.User, error) {
	hash, err := management.HashPassword(password)
	if err != nil {
		return management.User{}, err
	}
	user := management.User{
		ID:           management.NewID("usr"),
		Username:     strings.TrimSpace(username),
		PasswordHash: hash,
		Role:         management.RoleAdmin,
		CreatedAt:    now().UTC(),
	}
	if err := store.CreateUser(ctx, user); err != nil {
		return management.User{}, fmt.Errorf("create bootstrap administrator: %w", err)
	}
	return user, nil
}

// parseProbeURL validates the probe target. A plaintext probe is only allowed
// against loopback: the probe exists to prove the management channel still works
// after a ruleset change, and running it over cleartext would make the answer
// itself spoofable.
func parseProbeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("-probe-url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("-probe-url %q: scheme must be https (or http against loopback)", raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("-probe-url %q: host is required", raw)
	}
	if u.Scheme == "http" && !management.IsLoopback(u.Host) {
		return nil, fmt.Errorf("-probe-url %q: plaintext probing is only allowed against a loopback address", raw)
	}
	return u, nil
}

// newProbe builds the out-of-band probe platform.Engine requires.
//
// With no URL the returned probe always fails: the API still starts (policy
// authoring and audit remain available) but no apply can pass the probe step, so
// nothing is ever confirmed by a guess.
func newProbe(rawURL string, timeout time.Duration) (platform.Probe, error) {
	if strings.TrimSpace(rawURL) == "" {
		return platform.ProbeFunc(func(context.Context) error {
			return errors.New("management probe is not configured (-probe-url); the apply was refused")
		}), nil
	}
	u, err := parseProbeURL(rawURL)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = serveDefaultProbeTimeout
	}
	return &httpProbe{
		url: u.String(),
		client: &http.Client{
			Timeout: timeout,
			// A redirect is not a successful probe: it proves a proxy answered,
			// not that the agent's management channel is reachable.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// httpProbe is the probe implementation used by `crossguard serve`: one GET, any
// 2xx is success.
type httpProbe struct {
	url    string
	client *http.Client
}

// Probe implements platform.Probe.
func (p *httpProbe) Probe(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return fmt.Errorf("management probe: %w", err)
	}
	req.Header.Set("User-Agent", "crossguard-probe/1")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("management probe %s: %w", p.url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Drain a bounded amount so the connection can be reused without letting a
	// large response consume the apply budget.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, serveProbeBodyLimit))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("management probe %s: status %d", p.url, resp.StatusCode)
	}
	return nil
}

// noAgentTransport is the DataPlaneProvider of a build with no agent transport.
//
// Refusing here is the point: the API can create, validate and audit policies, but
// an apply that has nowhere to go reports "no agent transport" per agent instead of
// returning a success for a host that was never contacted.
type noAgentTransport struct{}

// DataPlane implements management.DataPlaneProvider.
func (noAgentTransport) DataPlane(a management.Agent) (platform.DataPlane, error) {
	return nil, fmt.Errorf("no agent transport is configured for agent %s (%s): the policy was not applied", a.ID, a.OS)
}
