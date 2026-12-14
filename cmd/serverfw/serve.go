package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/crossguard/crossguard/internal/agent/linux"
	agentrpc "github.com/crossguard/crossguard/internal/agent/rpc"
	"github.com/crossguard/crossguard/internal/agent/windows"
	"github.com/crossguard/crossguard/internal/api"
	"github.com/crossguard/crossguard/internal/audit/syslog"
	"github.com/crossguard/crossguard/internal/platform"
)

// serve is the only subcommand that binds a socket. Everything it can do is the
// management plane's job, so it builds a real api.Server and nothing else:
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
	// dockerForward/allowLoopback are explicit host coexistence switches. They
	// are off by default; DockerForward is required for published container
	// ports on a Docker host, AllowLoopback for local panels/resolved.
	dockerForward bool
	allowLoopback bool
	// appliedPath is the confirmed ruleset copied for the boot restore unit.
	appliedPath string
	// agentRPCLoopback routes the local agent's apply path through the same
	// mTLS gRPC transport a remote agent uses, instead of an in-process pointer.
	agentRPCLoopback bool
	// journalctlPath is the local nft log source (Linux local-agent only).
	journalctlPath string
	// clientCA turns the management listener into mutual TLS: only peers holding a
	// certificate signed by this CA can complete the handshake.
	clientCA string
	// dataDir makes the store durable: <dataDir>/store.json is loaded at start-up
	// and republished after every mutation.
	dataDir string
	// syslogAddr/syslogFormat ship audit rows to a SIEM. Empty disables the feed;
	// the local hash chain remains the system of record either way.
	syslogAddr   string
	syslogFormat string
	syslogCA     string
	syslogCert   string
	syslogKey    string
	sessionTTL   time.Duration
	logger       *slog.Logger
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
		if !api.IsLoopback(o.addr) {
			return fmt.Errorf("-insecure-http is only allowed on a loopback address; refusing to serve plaintext on %q", o.addr)
		}
	}
	if strings.TrimSpace(o.adminUser) == "" {
		return errors.New("-admin-user is required to bootstrap the first administrator")
	}
	// The bootstrap password is intentionally not checked here. On every start
	// after the first one the durable store already holds the administrator, so
	// requiring a password on the command line would force the installer to keep
	// a plaintext bootstrap credential on disk forever (or the unit could not
	// restart). The check moved to bootstrapAdmin, where "the account already
	// exists" is a known fact rather than an assumption.
	if o.sessionTTL < 0 || o.probeTimeout < 0 {
		return errors.New("-session-ttl and -probe-timeout must not be negative")
	}
	if strings.TrimSpace(o.probeURL) != "" {
		if _, err := parseProbeURL(o.probeURL); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.syslogAddr) != "" {
		if _, err := o.newSyslogExporter(); err != nil {
			return err
		}
	} else if o.syslogCA != "" || o.syslogCert != "" || o.syslogKey != "" {
		return errors.New("-syslog-ca/-syslog-cert/-syslog-key require -syslog tls://...")
	}
	return nil
}

// newSyslogExporter builds the SIEM exporter and its TLS identity. It is used
// both by validate (so a bad CA/cert fails before the listener binds) and by
// serve (so there is exactly one construction path).
func (o serveOptions) newSyslogExporter() (*syslog.Exporter, error) {
	format, err := syslog.ParseFormat(o.syslogFormat)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := o.syslogTLSConfig()
	if err != nil {
		return nil, err
	}
	return syslog.NewSyslogTLS(o.syslogAddr, format, 2*time.Second, tlsCfg)
}

func (o serveOptions) syslogTLSConfig() (*tls.Config, error) {
	isTLS := strings.HasPrefix(strings.ToLower(strings.TrimSpace(o.syslogAddr)), "tls://")
	if !isTLS {
		if o.syslogCA != "" || o.syslogCert != "" || o.syslogKey != "" {
			return nil, errors.New("syslog TLS material requires -syslog tls://...")
		}
		return nil, nil
	}
	if (o.syslogCert == "") != (o.syslogKey == "") {
		return nil, errors.New("-syslog-cert and -syslog-key must be provided together")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if o.syslogCA != "" {
		pem, err := os.ReadFile(o.syslogCA)
		if err != nil {
			return nil, fmt.Errorf("read -syslog-ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("-syslog-ca contains no PEM certificates")
		}
		cfg.RootCAs = pool
	}
	if o.syslogCert != "" {
		cert, err := tls.LoadX509KeyPair(o.syslogCert, o.syslogKey)
		if err != nil {
			return nil, fmt.Errorf("load syslog client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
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
	fs.BoolVar(&opts.dockerForward, "docker-forward", false,
		"accept docker0/br-* forwarding so Docker published ports keep working")
	fs.BoolVar(&opts.allowLoopback, "allow-loopback", false,
		"accept loopback traffic in both directions (local panels/resolved)")
	fs.StringVar(&opts.appliedPath, "applied-ruleset", "",
		"boot-persistent confirmed ruleset path (default <data-dir>/applied.nft with -local-agent)")
	fs.BoolVar(&opts.agentRPCLoopback, "agent-rpc-loopback", false,
		"route local-agent DataPlane calls through the mTLS gRPC loopback transport")
	fs.StringVar(&opts.journalctlPath, "journalctl-path", "/usr/bin/journalctl",
		"journalctl binary for the local nft log consumer")
	fs.StringVar(&opts.clientCA, "client-ca", "",
		"PEM bundle of client CAs; when set the management listener requires a client certificate (mTLS)")
	fs.StringVar(&opts.dataDir, "data-dir", "",
		"durable state directory (users, policies, audit chain); empty keeps the in-memory store")
	fs.StringVar(&opts.syslogAddr, "syslog", "",
		"ship audit rows to this syslog endpoint (udp://host:514, tcp://host:601); empty disables the SIEM feed")
	fs.StringVar(&opts.syslogFormat, "syslog-format", "rfc5424",
		"syslog payload format: rfc5424 or cef")
	fs.StringVar(&opts.syslogCA, "syslog-ca", "",
		"PEM CA bundle for tls:// syslog (default: system roots)")
	fs.StringVar(&opts.syslogCert, "syslog-cert", "",
		"PEM client certificate for mTLS syslog (requires -syslog-key)")
	fs.StringVar(&opts.syslogKey, "syslog-key", "",
		"PEM client key for mTLS syslog (requires -syslog-cert)")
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
	if opts.appliedPath == "" && opts.dataDir != "" && opts.localAgent {
		opts.appliedPath = filepath.Join(opts.dataDir, "applied.nft")
	}
	if opts.adminPassword == "" {
		opts.adminPassword = os.Getenv(adminPasswordEnv)
	}
	if err := opts.validate(); err != nil {
		fmt.Fprintf(stderr, "serverfw serve: %v\n", err)
		return exitUsage
	}
	opts.logger = slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, opts); err != nil {
		fmt.Fprintf(stderr, "serverfw serve: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "serverfw serve: management API stopped\n")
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

	store := api.NewMemoryStore(nil)
	var storePort api.Store = store
	if opts.dataDir != "" {
		durable, ferr := api.OpenFileStore(filepath.Join(opts.dataDir, "store.json"), nil)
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
	cfg := api.Config{
		Store:        storePort,
		Planes:       noAgentTransport{},
		Probe:        probe,
		ProbeTimeout: opts.probeTimeout,
		SessionTTL:   opts.sessionTTL,
		TLS:          opts.tlsEnabled(),
		MTLS:         opts.clientCA != "",
		Logger:       log,
	}
	if strings.TrimSpace(opts.syslogAddr) != "" {
		// A short timeout keeps a dead SIEM from adding seconds to every audited
		// request; the row is already in the local hash chain.
		exporter, xerr := opts.newSyslogExporter()
		if xerr != nil {
			return xerr
		}
		cfg.AuditExporter = exporter
		log.Info("audit export enabled", "syslog", opts.syslogAddr, "format", opts.syslogFormat, "tls", strings.HasPrefix(opts.syslogAddr, "tls://"))
	}
	localPlaneReady := false
	if opts.localAgent {
		local, lerr := enrollLocal(ctx, store)
		if lerr != nil {
			return lerr
		}
		probe := localListenerProbe(opts.addr)

		var plane platform.DataPlane
		var localLinux *linux.NftPlane
		var localWFP *windows.WfpPlane
		var statsFn func(context.Context, api.Agent) (platform.Stats, error)
		var trafficFn func(context.Context, api.Agent) (platform.Traffic, error)

		switch runtime.GOOS {
		case "linux":
			nft, perr := linux.NewNftPlane(linux.Options{
				Runner:        linux.ExecRunner{},
				ProcNetDev:    opts.procNetDev,
				NftPath:       opts.nftPath,
				AllowLoopback: opts.allowLoopback,
				DockerForward: opts.dockerForward,
				AppliedPath:   opts.appliedPath,
				Probe:         probe,
				// The profile the console edits is the profile the agent renders.
				// Passing it as a provider (not a value) means a change made while a
				// candidate is being prepared is picked up by the next render, and
				// that the L4 dry-run checks exactly what an apply would load.
				Hardening: func() linux.Hardening {
					h, herr := store.Hardening(context.Background())
					if herr != nil {
						return linux.DefaultHardening()
					}
					return planeHardening(h)
				},
			})
			if perr != nil {
				return perr
			}
			plane, localLinux = nft, nft
			statsFn = func(ctx context.Context, a api.Agent) (platform.Stats, error) { return nft.GetStats(ctx) }
			trafficFn = func(ctx context.Context, a api.Agent) (platform.Traffic, error) { return nft.Traffic(ctx) }
		case "windows":
			// The userland WFP backend needs administrator rights. A refusal here
			// is not fatal: the console keeps running, the agent row exists, and
			// every apply fails with the exact reason instead of pretending the
			// host is protected.
			stateDir := ""
			if opts.dataDir != "" {
				stateDir = filepath.Join(opts.dataDir, "wfp")
			}
			engine, werr := windows.OpenUserlandWFP(stateDir)
			if werr != nil {
				log.Warn("userland WFP backend unavailable; applies to this host will be refused", "error", werr)
			} else {
				wfp, perr := windows.NewWfpPlane(windows.Options{
					Driver:  engine,
					AgentID: local.ID,
					Probe:   probe,
				})
				if perr != nil {
					log.Warn("cannot build the Windows WFP data plane; applies will be refused", "error", perr)
				} else {
					plane, localWFP = wfp, wfp
					statsFn = func(ctx context.Context, a api.Agent) (platform.Stats, error) { return wfp.GetStats(ctx) }
					// There is no per-rule counter in the userland filter backend.
					// Report that per host instead of returning an empty sample
					// that would render as an idle machine.
					trafficFn = func(ctx context.Context, a api.Agent) (platform.Traffic, error) {
						return platform.Traffic{}, errors.New("the userland WFP backend does not expose per-rule traffic counters")
					}
					log.Info("userland WFP data plane ready", "agent", local.ID)
				}
			}
		default:
			log.Warn("no local data plane exists for this OS; applies will be refused", "os", runtime.GOOS)
		}

		if lp, ok := plane.(*linux.NftPlane); ok {
			if err := lp.RecoverStagedApplied(ctx); err != nil {
				log.Warn("staged applied ruleset recovery failed", "error", err)
			}
		}
		var remotePlane *agentrpc.OutboundProxy
		if opts.agentRPCLoopback && plane != nil {
			loop, rerr := agentrpc.StartOutboundLoop(ctx, plane, local.ID)
			if rerr != nil {
				return fmt.Errorf("start agent mTLS outbound transport: %w", rerr)
			}
			defer loop.Close()
			remotePlane = loop.Proxy
			log.Info("agent mTLS outbound transport ready", "transport", "grpc-h2", "addr", loop.Addr, "agent", local.ID)
		}

		// The local host is a real data plane, not a placeholder: routing it through
		// the same provider makes the posture probes (health, rollback armability,
		// counters) work for it, and makes an apply to agt_local fail where it
		// should - at the plane, not at "no transport configured". With
		// -agent-rpc-loopback the apply path crosses the same mTLS gRPC boundary a
		// remote agent would use; the plane pointer is never handed to the API.
		cfg.Planes = api.DataPlaneProviderFunc(func(a api.Agent) (platform.DataPlane, error) {
			if a.ID != local.ID {
				return nil, fmt.Errorf("no agent transport is configured for agent %s (%s)", a.ID, a.OS)
			}
			if remotePlane != nil {
				return remotePlane, nil
			}
			if plane == nil {
				return nil, fmt.Errorf("no local data plane is available on %s; the host was not changed", runtime.GOOS)
			}
			return plane, nil
		})
		if remotePlane != nil {
			cfg.Stats = api.AgentStatsFunc(func(ctx context.Context, a api.Agent) (platform.Stats, error) {
				return remotePlane.GetStats(ctx)
			})
		} else if statsFn != nil {
			cfg.Stats = api.AgentStatsFunc(statsFn)
		}
		if trafficFn != nil {
			cfg.Traffic = api.AgentTrafficFunc(trafficFn)
		}
		go heartbeatLocal(ctx, store, local)
		if runtime.GOOS == "linux" {
			source := linux.NewJournalLogSource(local.ID)
			if opts.journalctlPath != "" {
				source.Path = opts.journalctlPath
			}
			var dropped atomic.Uint64
			cfg.LogDropped = func() uint64 { return dropped.Load() }
			startKernelLogIngest(ctx, log, storePort, source, local.ID, &dropped)
		}
		// This process is the console *and* the filtered host: a policy that
		// admits nothing on the listener port would cut the screen being used to
		// fix it, so the API refuses that apply before touching the ruleset.
		cfg.ManagementPorts = listenerPorts(opts.addr)
		if plane != nil {
			// L4 must be runnable for a local host, otherwise the API's dry-run
			// gate makes every apply unreachable. Linux asks the real nft parser;
			// Windows validates the filter plan because the userland backend has
			// no kernel-side dry-run.
			cfg.DryRun = localDryRunner{linux: localLinux, wfp: localWFP}
		}
		localPlaneReady = plane != nil
		log.Info("local agent enrolled", "agent", local.ID, "hostname", local.Hostname,
			"managementPorts", cfg.ManagementPorts, "dataPlane", runtime.GOOS, "ready", localPlaneReady)
	}

	server, err := api.New(cfg)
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
	storeKind := "memory"
	if opts.dataDir != "" {
		storeKind = "file"
	}
	log.Info("management API listening", "addr", ln.Addr().String(), "tls", opts.tlsEnabled(),
		"administrator", admin.Username, "store", storeKind)
	log.Info("dashboard served", "path", "/ui")
	if opts.dataDir == "" {
		log.Warn("the store is in memory: users, policies and the audit chain are lost on restart")
	} else {
		log.Info("durable store enabled", "path", filepath.Join(opts.dataDir, "store.json"))
	}
	if !localPlaneReady {
		log.Warn("no local data plane is ready and no agent transport is wired: applies are refused and no host is changed")
	}
	if opts.probeURL == "" {
		log.Warn("no -probe-url configured: the safe-apply probe cannot run, so every apply is refused")
	}
	if !opts.tlsEnabled() {
		log.Warn("plaintext HTTP on a loopback address; the session cookie is Secure, so use bearer mode (X-CrossGuard-Auth-Mode: bearer) for local clients")
	}

	srv := server.HTTPServer(ln.Addr().String())
	if opts.tlsEnabled() {
		// Same floor as api.ServeTLS; sharing TLSConfig keeps a second
		// server from quietly speaking TLS 1.2.
		tlsCfg := api.TLSConfig()
		if opts.clientCA != "" {
			bundle, rerr := os.ReadFile(opts.clientCA)
			if rerr != nil {
				return fmt.Errorf("read client CA %s: %w", opts.clientCA, rerr)
			}
			tlsCfg, rerr = api.TLSConfigWithClientCA(bundle)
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
func enrollLocal(ctx context.Context, store *api.MemoryStore) (api.Agent, error) {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "local"
	}
	now := time.Now().UTC()
	a := api.Agent{
		ID:         "agt_local",
		Hostname:   host,
		OS:         localTarget(),
		Version:    "dev",
		Status:     api.AgentOnline,
		LastSeen:   now,
		EnrolledAt: now,
	}
	// Re-enrolling on every start must not erase what the local host is
	// actually running: appliedVersion/fingerprint are the dashboard's drift
	// evidence, not enrollment metadata.
	if prev, perr := store.AgentByID(ctx, a.ID); perr == nil {
		a.AppliedVersion = prev.AppliedVersion
		a.RulesetFingerprint = prev.RulesetFingerprint
		a.RulesetChecksum = prev.RulesetChecksum
		a.PolicyID = prev.PolicyID
		if !prev.EnrolledAt.IsZero() {
			a.EnrolledAt = prev.EnrolledAt
		}
	}
	if err := store.UpsertAgent(ctx, a); err != nil {
		return api.Agent{}, fmt.Errorf("enroll local agent: %w", err)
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
func heartbeatLocal(ctx context.Context, store *api.MemoryStore, a api.Agent) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			// One locked mutation, not read-modify-write: an apply completing
			// between the read and the write must not be overwritten by a stale
			// enrollment-time copy.
			_ = store.TouchAgent(context.Background(), a.ID, now.UTC(), api.AgentOnline)
		}
	}
}

// bootstrapAdmin creates the first administrator. There is no default account and
// no default password: an API with an assumed credential is worse than one that
// refuses to start.
func bootstrapAdmin(ctx context.Context, store api.Store, username, password string, now func() time.Time) (api.User, error) {
	// Only a first start needs a password. A restart with an existing account
	// reaches the reuse branch in serve without ever hashing an empty string.
	if len(password) < minAdminPasswordLen {
		return api.User{}, fmt.Errorf("bootstrap administrator password must be at least %d characters on first start (pass -admin-password or set %s)",
			minAdminPasswordLen, adminPasswordEnv)
	}
	hash, err := api.HashPassword(password)
	if err != nil {
		return api.User{}, err
	}
	user := api.User{
		ID:           api.NewID("usr"),
		Username:     strings.TrimSpace(username),
		PasswordHash: hash,
		Role:         api.RoleAdmin,
		CreatedAt:    now().UTC(),
	}
	if err := store.CreateUser(ctx, user); err != nil {
		return api.User{}, fmt.Errorf("create bootstrap administrator: %w", err)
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
	if u.Scheme == "http" && !api.IsLoopback(u.Host) {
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

// httpProbe is the probe implementation used by `serverfw serve`: one GET, any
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
	req.Header.Set("User-Agent", "serverfw-probe/1")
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

// localDryRunner is the L4 runner for the single-node deployment. Linux runs the
// real `nft --check` the agent would run; Windows validates that the compiled
// policy can be encoded into WFP filters, which is the strongest check possible
// without a privileged WFP engine.
type localDryRunner struct {
	linux *linux.NftPlane
	wfp   *windows.WfpPlane
}

// DryRun implements api.AgentDryRunner.
func (d localDryRunner) DryRun(ctx context.Context, a api.Agent, p platform.CompiledPolicy) (api.DryRunReport, error) {
	start := time.Now()
	rep := api.DryRunReport{AgentID: a.ID, Target: a.OS, CheckedAt: time.Now().UTC()}
	switch {
	case d.linux != nil:
		res, err := d.linux.DryRun(ctx, p)
		rep.DurationMs = time.Since(start).Milliseconds()
		rep.OK = err == nil
		if err != nil {
			rep.Output = err.Error()
			return rep, err
		}
		rep.Output = "nft --check accepted the candidate; script=" + res.ScriptChecksum
		return rep, nil
	case d.wfp != nil:
		n, err := windows.ValidateCompiledPolicy(p)
		rep.DurationMs = time.Since(start).Milliseconds()
		rep.OK = err == nil
		if err != nil {
			rep.Output = err.Error()
			return rep, err
		}
		rep.Output = fmt.Sprintf("userland WFP filter plan: %d filters; runtime unchanged (no kernel dry-run available)", n)
		return rep, nil
	default:
		err := errors.New("no local dry-run runner is available")
		rep.DurationMs = time.Since(start).Milliseconds()
		rep.Output = err.Error()
		return rep, err
	}
}

// localListenerProbe is the agent-side half of the management-channel probe. The
// authoritative check is still the external -probe-url; this one proves that the
// listener this process serves is reachable from the host itself after the
// candidate is live, which is exactly the closed loop ApplyPolicy requires.
//
// A wildcard bind is probed through loopback: dialing 0.0.0.0 is not portable.
func localListenerProbe(addr string) platform.ProbeFunc {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return func(context.Context) error {
			return fmt.Errorf("management listener address %q cannot be probed: %w", addr, err)
		}
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	target := net.JoinHostPort(host, port)
	return func(ctx context.Context) error {
		d := net.Dialer{Timeout: 2 * time.Second}
		conn, derr := d.DialContext(ctx, "tcp", target)
		if derr != nil {
			return fmt.Errorf("management listener %s is unreachable: %w", target, derr)
		}
		_ = conn.Close()
		return nil
	}
}

// listenerPorts extracts the numeric port of a listen address. It returns nil
// for an address without a usable port, which turns the self-lockout guard off
// rather than guessing a port and refusing every apply.
func listenerPorts(addr string) []int {
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil
	}
	return []int{port}
}

// planeHardening maps the console's profile onto the renderer's view. The two
// types are deliberately separate (the management plane must not depend on the
// data plane's package), so the mapping lives at the wiring point and a new
// field is forced to be considered here.
func planeHardening(h api.Hardening) linux.Hardening {
	ports := make([]int, len(h.BruteForce.Ports))
	copy(ports, h.BruteForce.Ports)
	return linux.Hardening{
		InvalidDrop:    h.InvalidDrop,
		SynRate:        h.SynRate,
		SynBurst:       h.SynBurst,
		SourceRate:     h.SourceRate,
		SourceBurst:    h.SourceBurst,
		SourceMaxConns: h.SourceMaxConns,
		IcmpRate:       h.IcmpRate,
		IcmpBurst:      h.IcmpBurst,
		UDPRate:        h.UDPRate,
		UDPBurst:       h.UDPBurst,
		HTTPRate:       h.HTTPRate,
		HTTPBurst:      h.HTTPBurst,
		MalformedDrop:  h.MalformedDrop,
		BruteForce: linux.BruteForce{
			Enabled:           h.BruteForce.Enabled,
			Ports:             ports,
			AttemptsPerMinute: h.BruteForce.AttemptsPerMinute,
			BanSeconds:        h.BruteForce.BanSeconds,
			MaxEntries:        h.BruteForce.MaxEntries,
		},
	}
}

// noAgentTransport is the DataPlaneProvider of a build with no agent transport.
//
// Refusing here is the point: the API can create, validate and audit policies, but
// an apply that has nowhere to go reports "no agent transport" per agent instead of
// returning a success for a host that was never contacted.
type noAgentTransport struct{}

// DataPlane implements api.DataPlaneProvider.
func (noAgentTransport) DataPlane(a api.Agent) (platform.DataPlane, error) {
	return nil, fmt.Errorf("no agent transport is configured for agent %s (%s): the policy was not applied", a.ID, a.OS)
}
