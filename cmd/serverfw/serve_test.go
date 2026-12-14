package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/api"
	"github.com/crossguard/crossguard/internal/platform"
)

// bootstrapPassword is long enough for serveOptions.validate, so the happy path
// and the refusal tests are held to the same floor.
const bootstrapPassword = "correct-horse-battery-staple"

// serveOptionsForTest is a valid plaintext loopback configuration bound to ln.
func serveOptionsForTest(ln net.Listener) serveOptions {
	return serveOptions{
		addr:          "127.0.0.1:0",
		insecureHTTP:  true,
		adminUser:     "ops",
		adminPassword: bootstrapPassword,
		probeTimeout:  time.Second,
		sessionTTL:    time.Hour,
		listener:      ln,
	}
}

// TestRunServeRefusesUnsafeConfiguration pins the refusals that keep a management
// API from starting in a state nobody would want: no default account, no plaintext
// on a routable interface, no TLS without a key.
func TestRunServeRefusesUnsafeConfiguration(t *testing.T) {
	long := strings.Repeat("p", minAdminPasswordLen)
	cases := []struct {
		name string
		args []string
		want string
		// exit lets the two bootstrap-password cases fail after the store is
		// opened instead of during flag validation. That is the price of a
		// restart without a plaintext credential on disk; both still refuse to
		// start and still name the missing input.
		exit int
	}{
		{"no administrator password", []string{"-admin-user", "ops", "-insecure-http"}, "-admin-password", exitFailure},
		{"short administrator password", []string{"-admin-user", "ops", "-insecure-http", "-admin-password", "short"}, "at least", exitFailure},
		{"no administrator user", []string{"-insecure-http", "-admin-password", long}, "-admin-user", exitUsage},
		{"certificate without key", []string{"-admin-user", "ops", "-admin-password", long, "-tls-cert", "cert.pem"}, "-tls-key", exitUsage},
		{"plaintext without opt-in", []string{"-admin-user", "ops", "-admin-password", long}, "TLS is required", exitUsage},
		{"plaintext on a routable address", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http", "-addr", "0.0.0.0:8443",
		}, "loopback", exitUsage},
		// ":8443" has no host and binds every interface; treating it as loopback
		// would make the plaintext opt-in a fail-open.
		{"plaintext on an empty host", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http", "-addr", ":8443",
		}, "loopback", exitUsage},
		{"plaintext probe on an empty host", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http", "-probe-url", "http://:8080/healthz",
		}, "loopback", exitUsage},
		{"plaintext probe on a routable host", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http", "-probe-url", "http://agent.example.com/healthz",
		}, "loopback", exitUsage},
		{"bad syslog format", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http",
			"-syslog", "udp://127.0.0.1:514", "-syslog-format", "json",
		}, "format", exitUsage},
		{"syslog tls without port", []string{
			"-admin-user", "ops", "-admin-password", long, "-insecure-http",
			"-syslog", "tls://siem",
		}, "address", exitUsage},
		{"unknown flag", []string{"-nope"}, "flag provided but not defined", exitUsage},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The environment fallback must not silently satisfy the requirement.
			t.Setenv(adminPasswordEnv, "")
			code, stdout, stderr := invoke(t, append([]string{"serve"}, tc.args...)...)
			wantExit := tc.exit
			if wantExit == 0 {
				wantExit = exitUsage
			}
			if code != wantExit {
				t.Fatalf("exit=%d, want %d (stderr: %s)", code, wantExit, stderr)
			}
			if stdout != "" {
				t.Fatalf("a refused start must not write to stdout, got %q", stdout)
			}
			if !strings.Contains(stderr, tc.want) {
				t.Fatalf("stderr %q does not mention %q", stderr, tc.want)
			}
		})
	}
}

// TestServeReadsPasswordFromEnv covers the recommended deployment: the password
// comes from the environment rather than the process list.
func TestServeReadsPasswordFromEnv(t *testing.T) {
	t.Setenv(adminPasswordEnv, bootstrapPassword)
	opts := serveOptionsForTest(nil)
	opts.adminPassword = os.Getenv(adminPasswordEnv)
	if err := opts.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

// TestServeOptionsValidate exercises the accepted configurations directly, so a
// refusal cannot hide behind flag parsing.
func TestServeOptionsValidate(t *testing.T) {
	t.Run("loopback plaintext", func(t *testing.T) {
		opts := serveOptionsForTest(nil)
		if err := opts.validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if opts.tlsEnabled() {
			t.Fatal("tlsEnabled() = true without a certificate")
		}
	})
	t.Run("tls", func(t *testing.T) {
		opts := serveOptionsForTest(nil)
		opts.insecureHTTP = false
		opts.certFile, opts.keyFile = "cert.pem", "key.pem"
		if err := opts.validate(); err != nil {
			t.Fatalf("validate: %v", err)
		}
		if !opts.tlsEnabled() {
			t.Fatal("tlsEnabled() = false with a certificate and key")
		}
	})
	t.Run("empty address", func(t *testing.T) {
		opts := serveOptionsForTest(nil)
		opts.addr = "  "
		if err := opts.validate(); err == nil {
			t.Fatal("validate accepted an empty -addr")
		}
	})
	t.Run("negative session ttl", func(t *testing.T) {
		opts := serveOptionsForTest(nil)
		opts.sessionTTL = -time.Second
		if err := opts.validate(); err == nil {
			t.Fatal("validate accepted a negative -session-ttl")
		}
	})
	t.Run("malformed probe url", func(t *testing.T) {
		opts := serveOptionsForTest(nil)
		opts.probeURL = "https://"
		if err := opts.validate(); err == nil {
			t.Fatal("validate accepted a probe URL without a host")
		}
	})
}

// TestServeExposesTheManagementAPI runs the real command against a loopback
// listener and drives the documented flow: refuse anonymous callers, log in, create
// a policy from the shipped example, verify the audit chain, and be refused by the
// dry-run gate on apply.
//
// It also pins the honesty of the wiring: the startup log says the store is in
// memory and that no agent transport exists, because those two facts are what an
// operator most needs to know before trusting the output.
func TestServeExposesTheManagementAPI(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	opts := serveOptionsForTest(ln)
	var logs bytes.Buffer
	opts.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, opts) }()

	base := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	waitForManagement(t, client, base+"/api/v1/policies")

	// Anonymous callers get the JSON error envelope, never the mux's text default.
	status, body := doJSON(t, client, http.MethodGet, base+"/api/v1/policies", nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("anonymous list = %d, want %d (body %v)", status, http.StatusUnauthorized, body)
	}
	if code := errorCode(t, body); code != api.CodeUnauthenticated {
		t.Fatalf("anonymous refusal code = %q, want %q", code, api.CodeUnauthenticated)
	}
	// Bearer mode is the way in over plaintext: the session cookie is Secure, so a
	// browser would not send it back on http.
	status, body = doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login",
		map[string]string{api.AuthModeHeader: api.AuthModeBearer},
		map[string]any{"username": "ops", "password": bootstrapPassword})
	if status != http.StatusOK {
		t.Fatalf("login = %d, want %d (body %v)", status, http.StatusOK, body)
	}
	token, _ := body["token"].(string)
	if token == "" {
		t.Fatalf("bearer login returned no token: %v", body)
	}
	auth := map[string]string{"Authorization": "Bearer " + token}

	// The example policy is created through the API, exactly as an operator would.
	doc, err := os.ReadFile(filepath.Join("..", "..", "examples", "linux-baseline.json"))
	if err != nil {
		t.Fatalf("read example policy: %v", err)
	}
	status, body = doJSON(t, client, http.MethodPost, base+"/api/v1/policies", auth,
		map[string]any{"document": json.RawMessage(doc), "targets": []string{"linux"}})
	if status != http.StatusCreated {
		t.Fatalf("create policy = %d, want %d (body %v)", status, http.StatusCreated, body)
	}
	policy, _ := body["policy"].(map[string]any)
	id, _ := policy["id"].(string)
	if id == "" {
		t.Fatalf("created policy has no id: %v", body)
	}

	// Every mutation above is covered by the audit chain, and the chain verifies.
	status, body = doJSON(t, client, http.MethodGet, base+"/api/v1/audit/verify", auth, nil)
	if status != http.StatusOK {
		t.Fatalf("audit verify = %d, want %d (body %v)", status, http.StatusOK, body)
	}
	if ok, _ := body["ok"].(bool); !ok {
		t.Fatalf("audit chain does not verify after a create: %v", body)
	}

	// L4 is not wired in this build, so the dry-run is a 503 instead of a skip.
	status, body = doJSON(t, client, http.MethodPost, base+"/api/v1/policies/"+id+"/dry-run", auth,
		map[string]any{"agentIds": []string{"agent-1"}})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("dry-run = %d, want %d (body %v)", status, http.StatusServiceUnavailable, body)
	}
	if code := errorCode(t, body); code != api.CodeNotConfigured {
		t.Fatalf("dry-run code = %q, want %q", code, api.CodeNotConfigured)
	}

	// The dry-run gate refuses the apply: 423 with a refusal code, no host touched.
	status, body = doJSON(t, client, http.MethodPost, base+"/api/v1/policies/"+id+"/apply", auth,
		map[string]any{"agentIds": []string{"agent-1"}})
	if status != http.StatusLocked {
		t.Fatalf("apply = %d, want %d (body %v)", status, http.StatusLocked, body)
	}
	if code := errorCode(t, body); code != api.RefusalDryRunRequired {
		t.Fatalf("apply refusal code = %q, want %q", code, api.RefusalDryRunRequired)
	}

	// Cancelling the context is SIGINT: serve drains and returns nil.
	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("serve returned %v after cancellation, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop within the shutdown grace period")
	}
	if logged := logs.String(); !strings.Contains(logged, "in memory") || !strings.Contains(logged, "no agent transport") {
		t.Fatalf("startup log does not disclose the ephemeral store and missing transport:\n%s", logged)
	}
}

// TestServeRestartsWithoutABootstrapPassword pins the deployment property the
// systemd unit relies on: the bootstrap credential is a one-time input, not a
// permanent file on disk. Once the durable store holds the administrator, a
// restart with -admin-user and no password must come up normally.
func TestServeRestartsWithoutABootstrapPassword(t *testing.T) {
	dir := t.TempDir()
	store, err := api.OpenFileStore(filepath.Join(dir, "store.json"), nil)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	hash, err := api.HashPassword(bootstrapPassword)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := store.CreateUser(context.Background(), api.User{
		ID: "usr_restart", Username: "ops", PasswordHash: hash, Role: api.RoleAdmin, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("create administrator: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	opts := serveOptionsForTest(ln)
	opts.dataDir = dir
	opts.adminPassword = ""
	opts.logger = slog.New(slog.NewTextHandler(io.Discard, nil))

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, opts) }()

	client := &http.Client{Timeout: 5 * time.Second}
	waitForManagement(t, client, "http://"+ln.Addr().String()+"/api/v1/policies")
	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("serve returned %v after cancellation, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

// waitForManagement polls until the listener answers; the goroutine that calls
// serve has to bind and build the store first.
func waitForManagement(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("management API never became reachable at %s", url)
}

// doJSON sends one request, decodes the JSON body, and fails the test on anything
// that is not JSON — the API's single-envelope promise is part of the contract.
func doJSON(t *testing.T, client *http.Client, method, url string, hdr map[string]string, payload any) (int, map[string]any) {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: body is not JSON (%q): %v", method, url, raw, err)
		}
	}
	return resp.StatusCode, out
}

// errorCode extracts the machine-readable code from the error envelope
// ({"error":{"code":...}}) and fails the test when there is none: a client must
// never have to parse prose to learn what went wrong.
func errorCode(t *testing.T, body map[string]any) string {
	t.Helper()
	env, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("response carries no error envelope: %v", body)
	}
	code, _ := env["code"].(string)
	if code == "" {
		t.Fatalf("error envelope carries no code: %v", env)
	}
	return code
}

// TestParseProbeURL pins the probe transport rules: HTTPS anywhere, plaintext only
// against loopback.
func TestParseProbeURL(t *testing.T) {
	ok := []string{
		"https://agent.example.com:9443/healthz",
		"http://127.0.0.1:8080/healthz",
		"http://localhost:8080/healthz",
	}
	for _, raw := range ok {
		if _, err := parseProbeURL(raw); err != nil {
			t.Errorf("parseProbeURL(%q) = %v, want success", raw, err)
		}
	}
	bad := []string{
		"ftp://agent.example.com/healthz",
		"http://agent.example.com/healthz",
		"https://",
		"agent.example.com/healthz",
	}
	for _, raw := range bad {
		if _, err := parseProbeURL(raw); err == nil {
			t.Errorf("parseProbeURL(%q) succeeded, want refusal", raw)
		}
	}
}

// TestUnconfiguredProbeAlwaysFails: with no -probe-url the API still starts (policy
// authoring and audit must not depend on a probe), but the probe step can never
// report success, so no apply is ever confirmed by a guess.
func TestUnconfiguredProbeAlwaysFails(t *testing.T) {
	probe, err := newProbe("  ", time.Second)
	if err != nil {
		t.Fatalf("newProbe(\"\") = %v, want a failing probe and no error", err)
	}
	if err := probe.Probe(context.Background()); err == nil {
		t.Fatal("the unconfigured probe reported success")
	}
	if _, err := newProbe("http://agent.example.com/healthz", time.Second); err == nil {
		t.Fatal("newProbe accepted a cleartext non-loopback URL")
	}
}

// TestHTTPProbeClassifiesTheResponse: any 2xx is success, everything else is a
// failed precondition. A redirect counts as failure because a proxy answering is
// not evidence that the agent's management channel is reachable.
func TestHTTPProbeClassifiesTheResponse(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("probe used %s, want GET", r.Method)
		}
		if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "serverfw-probe/") {
			t.Errorf("probe User-Agent = %q", ua)
		}
		code := int(status.Load())
		if code == http.StatusFound {
			http.Redirect(w, r, "/elsewhere", code)
			return
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	probe, err := newProbe(srv.URL, 2*time.Second)
	if err != nil {
		t.Fatalf("newProbe: %v", err)
	}
	if err := probe.Probe(context.Background()); err != nil {
		t.Fatalf("2xx probe = %v, want success", err)
	}
	for _, code := range []int{http.StatusFound, http.StatusServiceUnavailable} {
		status.Store(int32(code))
		if err := probe.Probe(context.Background()); err == nil {
			t.Fatalf("probe with status %d succeeded, want failure", code)
		}
	}
}

// TestNoAgentTransportRefuses: the shipped DataPlaneProvider must never invent a
// data plane, and its error names the agent so an audit row is actionable.
func TestNoAgentTransportRefuses(t *testing.T) {
	plane, err := noAgentTransport{}.DataPlane(api.Agent{ID: "agent-7", OS: platform.TargetLinux})
	if err == nil {
		t.Fatalf("DataPlane returned a data plane (%v); this build has no transport", plane)
	}
	if !strings.Contains(err.Error(), "agent-7") || !strings.Contains(err.Error(), "not applied") {
		t.Fatalf("refusal %q does not name the agent and the outcome", err)
	}
}

// TestBootstrapAdminIsAnAdministrator: the first account must be able to do
// everything, otherwise a fresh deployment cannot be configured at all.
func TestBootstrapAdminIsAnAdministrator(t *testing.T) {
	store := api.NewMemoryStore(nil)
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	user, err := bootstrapAdmin(context.Background(), store, "  ops  ", bootstrapPassword,
		func() time.Time { return now })
	if err != nil {
		t.Fatalf("bootstrapAdmin: %v", err)
	}
	if user.Username != "ops" {
		t.Fatalf("Username = %q, want the trimmed %q", user.Username, "ops")
	}
	if user.Role != api.RoleAdmin {
		t.Fatalf("Role = %q, want %q", user.Role, api.RoleAdmin)
	}
	if !strings.HasPrefix(user.ID, "usr") {
		t.Fatalf("ID = %q, want a usr-prefixed identifier", user.ID)
	}
	if !user.CreatedAt.Equal(now) {
		t.Fatalf("CreatedAt = %v, want %v", user.CreatedAt, now)
	}
	// The stored credential must be a hash that verifies, never the password.
	if user.PasswordHash == bootstrapPassword {
		t.Fatal("PasswordHash holds the plaintext password")
	}
	ok, err := api.VerifyPassword(user.PasswordHash, bootstrapPassword)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword = (%v, %v), want (true, nil)", ok, err)
	}
	stored, err := store.UserByUsername(context.Background(), "ops")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if stored.ID != user.ID {
		t.Fatalf("stored user ID = %q, want %q", stored.ID, user.ID)
	}
}

// TestServeLocalAgentEnrollsTheHost covers the single-node deployment: the
// console host is also the filtered host, so it enrolls itself, exposes its
// service surface (empty until a policy is confirmed) and turns on the
// management-port lockout guard.
func TestServeLocalAgentEnrollsTheHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	opts := serveOptionsForTest(ln)
	opts.addr = ln.Addr().String()
	opts.localAgent = true
	// A writable data dir lets the Windows branch reach the WFP provider check
	// instead of failing at the ProgramData mkdir, and exercises the durable
	// store path on every OS.
	opts.dataDir = t.TempDir()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, opts) }()

	base := "http://" + ln.Addr().String()
	client := &http.Client{Timeout: 5 * time.Second}
	waitForManagement(t, client, base+"/api/v1/policies")

	status, body := doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login",
		map[string]string{api.AuthModeHeader: api.AuthModeBearer},
		map[string]any{"username": "ops", "password": bootstrapPassword})
	if status != http.StatusOK {
		t.Fatalf("login = %d %v", status, body)
	}
	token, _ := body["token"].(string)
	auth := map[string]string{"Authorization": "Bearer " + token}

	status, body = doJSON(t, client, http.MethodGet, base+"/api/v1/agents", auth, nil)
	if status != http.StatusOK {
		t.Fatalf("agents = %d %v", status, body)
	}
	items, _ := body["items"].([]any)
	found := false
	for _, it := range items {
		if row, ok := it.(map[string]any); ok && row["id"] == "agt_local" {
			found = true
		}
	}
	if !found {
		t.Fatalf("local agent was not enrolled: %v", body)
	}

	status, body = doJSON(t, client, http.MethodGet, base+"/api/v1/exposure", auth, nil)
	if status != http.StatusOK {
		t.Fatalf("exposure = %d %v", status, body)
	}
	rows, _ := body["agents"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["agentId"] != "agt_local" {
		t.Fatalf("exposure rows = %v", rows)
	}

	cancel()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("serve stopped with %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestOrDash(t *testing.T) {
	if orDash("") != "\u2014" || orDash("x") != "x" {
		t.Fatal("orDash")
	}
}

func TestSyslogTLSConfigEdges(t *testing.T) {
	if c, err := (serveOptions{syslogAddr: "tcp://127.0.0.1:514"}).syslogTLSConfig(); err != nil || c != nil {
		t.Fatalf("plain syslog = %v, %v", c, err)
	}
	if _, err := (serveOptions{syslogAddr: "tcp://127.0.0.1:514", syslogCA: "x"}).syslogTLSConfig(); err == nil {
		t.Fatal("TLS material with plaintext syslog must be refused")
	}
	if _, err := (serveOptions{syslogAddr: "tls://127.0.0.1:6514", syslogCert: "x"}).syslogTLSConfig(); err == nil {
		t.Fatal("cert without key must be refused")
	}
	if _, err := (serveOptions{syslogAddr: "tls://127.0.0.1:6514", syslogCA: filepath.Join(t.TempDir(), "missing")}).syslogTLSConfig(); err == nil {
		t.Fatal("missing CA must be refused")
	}
}
