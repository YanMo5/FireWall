package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// validDocJSON renders the smallest policy document that passes L1-L3 under name.
// It is built as a map so a test can see the wire shape the API stores.
func validDocJSON(t *testing.T, name string) []byte {
	t.Helper()
	doc := map[string]any{
		"apiVersion": "firewall/v1",
		"kind":       "Policy",
		"metadata":   map[string]any{"name": name, "version": 1},
		"spec": map[string]any{
			"defaultAction": "deny",
			"rules": []any{
				map[string]any{
					"id": "allow-ssh", "priority": 100, "direction": "inbound",
					"action": "allow", "protocol": "tcp",
					"source": "10.0.0.0/8", "destination": "any", "port": "22",
				},
				map[string]any{
					"id": "allow-https", "priority": 110, "direction": "inbound",
					"action": "allow", "protocol": "tcp",
					"source": "any", "destination": "any", "port": "443",
				},
			},
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal policy document: %v", err)
	}
	return b
}

// seedValidatedPolicy stores a policy whose current version has a passing L4 record
// and whose status is dry_run_ok, i.e. the only state an apply may start from.
func seedValidatedPolicy(t *testing.T, st Store, name string, dryRunAgents ...string) Policy {
	t.Helper()
	ctx := context.Background()
	p := seedPolicy(t, st, name)
	res, apiErr := runGates([]byte(p.Document))
	if apiErr != nil {
		t.Fatalf("seed validated policy %q: %v", name, apiErr)
	}
	val := Validation{
		Layers: []string{LayerL1, LayerL2, LayerL3, LayerL4}, OK: true,
		Checksum: res.Checksum, Fingerprint: res.Fingerprint, RunAt: time.Now().UTC(),
		Report: string(mustJSON(map[string]any{"dryRuns": seededDryRuns(dryRunAgents)})),
	}
	if err := st.RecordValidation(ctx, p.ID, p.Version, val); err != nil {
		t.Fatalf("seed validated policy %q: record validation: %v", name, err)
	}
	if err := st.SetPolicyStatus(ctx, p.ID, p.Status, PolicyDryRunOK); err != nil {
		t.Fatalf("seed validated policy %q: set status: %v", name, err)
	}
	p.Status = PolicyDryRunOK
	return p
}

// testEnv is a running API over an in-memory store.
type testEnv struct {
	t      *testing.T
	srv    *Server
	store  *MemoryStore
	base   string
	client *http.Client
}

const testPassword = "correct horse battery staple"

func newTestEnv(t *testing.T, tweak func(*Config)) *testEnv {
	t.Helper()
	store := NewMemoryStore(nil)
	ctx := context.Background()
	for _, u := range []struct {
		id, name string
		role     Role
	}{
		{"usr_admin", "admin", RoleAdmin},
		{"usr_auditor", "auditor", RoleAuditor},
		{"usr_viewer", "viewer", RoleViewer},
	} {
		hash, err := HashPassword(testPassword)
		if err != nil {
			t.Fatalf("hash password: %v", err)
		}
		if err := store.CreateUser(ctx, User{ID: u.id, Username: u.name, PasswordHash: hash, Role: u.role}); err != nil {
			t.Fatalf("create user %s: %v", u.name, err)
		}
	}

	cfg := Config{
		Store: store,
		Planes: DataPlaneProviderFunc(func(a Agent) (platform.DataPlane, error) {
			return nil, fmt.Errorf("no data plane wired for %s", a.ID)
		}),
		Probe:        platform.ProbeFunc(func(context.Context) error { return nil }),
		RequestLimit: RateLimit{PerSecond: 1000, Burst: 1000},
		LoginLimit:   RateLimit{PerSecond: 1000, Burst: 1000},
	}
	if tweak != nil {
		tweak(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{t: t, srv: srv, store: store, base: ts.URL, client: ts.Client()}
}

// call performs one request. body is marshalled as JSON when non-nil.
func (e *testEnv) call(method, path string, body any, token string) (int, map[string]any) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal request: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.base+path, rdr)
	if err != nil {
		e.t.Fatalf("build request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	out := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("%s %s: body is not JSON (%s): %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, out
}

// login authenticates over bearer mode and returns the token.
func (e *testEnv) login(username, password string) (int, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(loginRequest{Username: username, Password: password})
	req, err := http.NewRequest(http.MethodPost, e.base+"/api/v1/auth/login", bytes.NewReader(b))
	if err != nil {
		e.t.Fatalf("build login: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(AuthModeHeader, AuthModeBearer)
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

// loginAs logs in as an arbitrary account and returns its bearer token.
func (e *testEnv) loginAs(t *testing.T, username, password string) string {
	t.Helper()
	status, body := e.login(username, password)
	if status != http.StatusOK {
		t.Fatalf("login as %s: %d %v", username, status, body)
	}
	tok, _ := body["token"].(string)
	if tok == "" {
		t.Fatalf("login as %s returned no token", username)
	}
	return tok
}

// token logs in and fails the test when the API refuses.
func (e *testEnv) token(username string) string {
	e.t.Helper()
	status, body := e.login(username, testPassword)
	if status != http.StatusOK {
		e.t.Fatalf("login as %s: status %d, body %v", username, status, body)
	}
	tok, _ := body["token"].(string)
	if tok == "" {
		e.t.Fatalf("login as %s returned no bearer token: %v", username, body)
	}
	return tok
}

// errOf returns the error object of an error envelope.
func errOf(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	inner, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("response has no error envelope: %v", body)
	}
	return inner
}

func codeOf(t *testing.T, body map[string]any) string {
	t.Helper()
	code, _ := errOf(t, body)["code"].(string)
	return code
}

func messageOf(t *testing.T, body map[string]any) string {
	t.Helper()
	msg, _ := errOf(t, body)["message"].(string)
	return msg
}

// mustMap returns body[key] as an object, failing the test when it is missing.
func mustMap(t *testing.T, body map[string]any, key string) map[string]any {
	t.Helper()
	m, ok := body[key].(map[string]any)
	if !ok {
		t.Fatalf("response has no %q object: %v", key, body)
	}
	return m
}

// seedVersion2 advances p to version 2 with a passing L4 record, which is the state
// a second apply starts from.
func seedVersion2(t *testing.T, st Store, p Policy, dryRunAgents ...string) Policy {
	t.Helper()
	ctx := context.Background()
	next := p
	next.Version, next.Status = 2, PolicyDraft
	next.Document = string(validDocJSON(t, p.Name))
	res, apiErr := runGates([]byte(next.Document))
	if apiErr != nil {
		t.Fatalf("seed v2: %v", apiErr)
	}
	next.Checksum, next.SemanticFingerprint = res.Checksum, res.Fingerprint
	if err := st.UpdatePolicy(ctx, next, newVersionRow(next, res, "alice", time.Now().UTC())); err != nil {
		t.Fatalf("seed v2: update: %v", err)
	}
	val := Validation{
		Layers: []string{LayerL1, LayerL2, LayerL3, LayerL4}, OK: true,
		Checksum: res.Checksum, Fingerprint: res.Fingerprint, RunAt: time.Now().UTC(),
		Report: string(mustJSON(map[string]any{"dryRuns": seededDryRuns(dryRunAgents)})),
	}
	if err := st.RecordValidation(ctx, next.ID, 2, val); err != nil {
		t.Fatalf("seed v2: record validation: %v", err)
	}
	if err := st.SetPolicyStatus(ctx, next.ID, PolicyDraft, PolicyDryRunOK); err != nil {
		t.Fatalf("seed v2: set status: %v", err)
	}
	next.Status = PolicyDryRunOK
	return next
}

func TestHTTPAuthSessionLifecycle(t *testing.T) {
	env := newTestEnv(t, nil)

	// No credential: the envelope, not a 302 to a login page.
	if status, body := env.call(http.MethodGet, "/api/v1/policies", nil, ""); status != http.StatusUnauthorized ||
		codeOf(t, body) != CodeUnauthenticated {
		t.Fatalf("anonymous read = %d %v; want 401 %s", status, body, CodeUnauthenticated)
	}

	status, wrong := env.login("admin", "definitely-not-the-password")
	if status != http.StatusUnauthorized || codeOf(t, wrong) != CodeUnauthenticated {
		t.Fatalf("wrong password = %d %v; want 401", status, wrong)
	}
	_, unknown := env.login("nobody", testPassword)
	if messageOf(t, unknown) != messageOf(t, wrong) {
		t.Fatalf("unknown user and wrong password must be indistinguishable: %q vs %q",
			messageOf(t, unknown), messageOf(t, wrong))
	}

	tok := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/auth/session", nil, tok)
	if status != http.StatusOK {
		t.Fatalf("session = %d %v", status, body)
	}
	if body["role"] != string(RoleAdmin) || body["authMode"] != "bearer" {
		t.Fatalf("session body = %v; want role admin over bearer", body)
	}
	if perms, _ := body["permissions"].([]any); len(perms) == 0 {
		t.Fatalf("session body carries no permissions: %v", body)
	}

	if status, body := env.call(http.MethodPost, "/api/v1/auth/logout", nil, tok); status != http.StatusNoContent {
		t.Fatalf("logout = %d %v; want 204", status, body)
	}
	if status, body := env.call(http.MethodGet, "/api/v1/auth/session", nil, tok); status != http.StatusUnauthorized {
		t.Fatalf("a revoked token still works: %d %v", status, body)
	}

	// Every attempt is in the trail, failures included.
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: ActionLogin, Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var failed int
	for _, r := range rows {
		if r.Outcome == OutcomeFailed {
			failed++
		}
	}
	if failed != 2 {
		t.Fatalf("audit holds %d failed logins, want 2 (wrong password + unknown user)", failed)
	}
}

func TestHTTPPolicyLifecycle(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	viewer := env.token("viewer")
	doc := validDocJSON(t, "web-tier")

	// A viewer may read but not write.
	if status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(doc)}, viewer); status != http.StatusForbidden ||
		codeOf(t, body) != CodeForbidden {
		t.Fatalf("viewer create = %d %v; want 403 %s", status, body, CodeForbidden)
	}

	status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(doc)}, admin)
	if status != http.StatusCreated {
		t.Fatalf("create = %d %v; want 201", status, body)
	}
	pol := mustMap(t, body, "policy")
	id, _ := pol["id"].(string)
	if id == "" {
		t.Fatalf("created policy has no id: %v", pol)
	}
	if pol["status"] != string(PolicyDraft) {
		t.Fatalf("a new policy must be draft, got %v", pol["status"])
	}
	checksum, _ := pol["checksum"].(string)
	if checksum == "" {
		t.Fatalf("a new policy must carry the document checksum: %v", pol)
	}

	// The same document twice is a name conflict, not a second policy.
	if status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(doc)}, admin); status != http.StatusConflict {
		t.Fatalf("duplicate create = %d %v; want 409", status, body)
	}

	status, body = env.call(http.MethodGet, "/api/v1/policies/"+id, nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("get = %d %v", status, body)
	}
	if versions, _ := body["versions"].([]any); len(versions) != 1 {
		t.Fatalf("a freshly created policy has %d versions, want 1", len(versions))
	}

	// The optimistic lock: the first update wins, the second one is stale.
	status, body = env.call(http.MethodPut, "/api/v1/policies/"+id,
		map[string]any{"document": json.RawMessage(doc), "expectedVersion": 1}, admin)
	if status != http.StatusOK {
		t.Fatalf("update = %d %v; want 200", status, body)
	}
	if v := mustMap(t, body, "policy")["version"]; v != float64(2) {
		t.Fatalf("updated policy version = %v, want 2", v)
	}
	// The document metadata version must move with the policy row; otherwise
	// nft log prefixes and /logs report version 1 forever.
	if v := mustMap(t, mustMap(t, body, "document"), "metadata")["version"]; v != float64(2) {
		t.Fatalf("updated document metadata version = %v, want 2", v)
	}
	status, body = env.call(http.MethodPut, "/api/v1/policies/"+id,
		map[string]any{"document": json.RawMessage(doc), "expectedVersion": 1}, admin)
	if status != http.StatusConflict || codeOf(t, body) != CodeConflict {
		t.Fatalf("stale update = %d %v; want 409 %s", status, body, CodeConflict)
	}

	// Validate runs L1-L3 and moves the head to validated.
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+id+"/validate", nil, admin)
	if status != http.StatusOK {
		t.Fatalf("validate = %d %v", status, body)
	}
	if body["status"] != string(PolicyValidated) {
		t.Fatalf("validate left status %v, want validated", body["status"])
	}
	if layers, _ := body["validation"].(map[string]any)["layers"].([]any); len(layers) < 3 {
		t.Fatalf("validation layers = %v, want at least L1-L3", body["validation"])
	}

	// Apply before L4 is refused with 423 and the refusal names the missing gate.
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+id+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusLocked || codeOf(t, body) != RefusalDryRunRequired {
		t.Fatalf("apply without dry-run = %d %v; want 423 %s", status, body, RefusalDryRunRequired)
	}

	// The gate runs are audited even though they change nothing.
	rows, _, err := env.store.ListAudit(context.Background(),
		AuditFilter{Action: ActionPolicyValidate, Limit: 20})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("validate wrote no audit row: a gate run must be attributable")
	}
	if rows[0].ActorName != "admin" || rows[0].Outcome != OutcomeSucceeded {
		t.Fatalf("validate audit row = %+v; want admin/succeeded", rows[0])
	}

	// An auditor can read the trail and verify the chain; the chain must hold
	// after everything above.
	auditor := env.token("auditor")
	status, body = env.call(http.MethodGet, "/api/v1/audit/verify", nil, auditor)
	if status != http.StatusOK || body["ok"] != true {
		t.Fatalf("audit verify = %d %v; want ok", status, body)
	}
	status, body = env.call(http.MethodGet, "/api/v1/audit?action="+ActionPolicyCreate, nil, auditor)
	if status != http.StatusOK {
		t.Fatalf("audit list = %d %v", status, body)
	}
	items, _ := body["items"].([]any)
	if len(items) == 0 {
		t.Fatalf("audit list carries no %s row: %v", ActionPolicyCreate, body)
	}

	// A viewer may not read the audit trail at all.
	if status, body := env.call(http.MethodGet, "/api/v1/audit", nil, viewer); status != http.StatusForbidden {
		t.Fatalf("viewer audit read = %d %v; want 403", status, body)
	}
}

// fakeApplier stands in for platform.Engine: the management plane only ever sees
// Applier, so a test can drive every branch without a data plane.
type fakeApplier struct {
	res         platform.ApplyResult
	applyErr    error
	rollbackErr error
	rollbacks   []string
}

func (f *fakeApplier) Apply(ctx context.Context, p platform.CompiledPolicy) (platform.ApplyResult, error) {
	return f.res, f.applyErr
}

func (f *fakeApplier) Rollback(ctx context.Context, version string) error {
	f.rollbacks = append(f.rollbacks, version)
	return f.rollbackErr
}

// fakeFactory hands out one applier per agent id.
type fakeFactory struct {
	byAgent map[string]*fakeApplier
	err     error
}

func (f fakeFactory) ApplierFor(ctx context.Context, a Agent) (Applier, error) {
	if f.err != nil {
		return nil, f.err
	}
	ap, ok := f.byAgent[a.ID]
	if !ok {
		return nil, fmt.Errorf("no fake applier for %s", a.ID)
	}
	return ap, nil
}

// appliedOK is the ApplyResult of an engine that ran every phase cleanly.
func appliedOK(ticket string) platform.ApplyResult {
	return platform.ApplyResult{
		TicketID:    ticket,
		Fingerprint: "sha256:abc",
		Phases: []platform.Phase{
			{Name: "prepare"}, {Name: "apply"}, {Name: "probe"}, {Name: "confirm"},
		},
	}
}

// seededDryRuns renders the L4 payload handleDryRun would have stored for the
// named agents: one passing report each. Apply refuses an agent that is not in
// this set, so a seed that claims a passing dry-run must claim real coverage.
func seededDryRuns(ids []string) []DryRunReport {
	out := make([]DryRunReport, 0, len(ids))
	for _, id := range ids {
		out = append(out, DryRunReport{AgentID: id, OK: true, Output: "seeded dry-run", CheckedAt: time.Now().UTC()})
	}
	return out
}

// seedAgent enrolls one agent with a fresh heartbeat unless it is offline.
func seedAgent(t *testing.T, env *testEnv, id string, os platform.Target, status AgentStatus, applied int) Agent {
	t.Helper()
	a := Agent{
		ID: id, Hostname: id, OS: os, Status: status, AppliedVersion: applied,
		LastSeen: env.srv.now(),
	}
	if status == AgentOffline {
		a.LastSeen = env.srv.now().Add(-time.Hour)
	}
	if err := env.store.UpsertAgent(context.Background(), a); err != nil {
		t.Fatalf("seed agent %s: %v", id, err)
	}
	return a
}

func TestHTTPApplyRefusesOfflineAgent(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_off")
	seedAgent(t, env, "agt_off", platform.TargetLinux, AgentOffline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_off"}}, admin)
	if status != http.StatusLocked || codeOf(t, body) != CodeSafetyPrecondition {
		t.Fatalf("apply to an offline agent = %d %v; want 423 %s", status, body, CodeSafetyPrecondition)
	}
	if msg := messageOf(t, body); !strings.Contains(msg, "offline") {
		t.Fatalf("refusal message %q does not say why", msg)
	}

	// Nothing was attempted, so the head must still be dry_run_ok, not applying.
	head, err := env.store.PolicyByID(context.Background(), pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyDryRunOK {
		t.Fatalf("policy status after a refusal = %s, want dry_run_ok", head.Status)
	}
	if _, err := env.store.AgentPolicy(context.Background(), "agt_off", pol.ID); err == nil {
		t.Fatal("a refused apply must not record an assignment")
	}
}

func TestHTTPApplyStaleVersion(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}, "version": pol.Version + 5}, admin)
	if status != http.StatusLocked || codeOf(t, body) != RefusalStaleVersion {
		t.Fatalf("apply of a stale version = %d %v; want 423 %s", status, body, RefusalStaleVersion)
	}
	if msg := messageOf(t, body); !strings.Contains(msg, "re-read") {
		t.Fatalf("stale-version message %q does not tell the operator what to do", msg)
	}
}

func TestHTTPApplySucceeds(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	ap := &fakeApplier{res: appliedOK("tkt_1")}
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{"agt_1": ap}}
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}, "reason": "roll out web tier"}, admin)
	if status != http.StatusOK {
		t.Fatalf("apply = %d %v; want 200", status, body)
	}
	if body["state"] != ApplyStateApplied {
		t.Fatalf("apply state = %v, want %s", body["state"], ApplyStateApplied)
	}
	agents, _ := body["agents"].([]any)
	if len(agents) != 1 {
		t.Fatalf("report has %d agents, want 1", len(agents))
	}
	one, _ := agents[0].(map[string]any)
	if one["state"] != AgentStateApplied || one["ticketId"] != "tkt_1" {
		t.Fatalf("agent outcome = %v; want applied with the ticket id", one)
	}

	ctx := context.Background()
	head, err := env.store.PolicyByID(ctx, pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyApplied {
		t.Fatalf("head status = %s, want applied", head.Status)
	}
	assign, err := env.store.AgentPolicy(ctx, "agt_1", pol.ID)
	if err != nil {
		t.Fatalf("assignment: %v", err)
	}
	if assign.Status != AssignmentApplied || assign.Version != 1 || assign.AppliedAt == nil {
		t.Fatalf("assignment = %+v; want applied v1 with a timestamp", assign)
	}

	// The completion row must be in the chain, with the reason the operator gave.
	rows, _, err := env.store.ListAudit(ctx, AuditFilter{Action: ActionPolicyApply, Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var started, done int
	for _, r := range rows {
		switch r.Outcome {
		case OutcomeStarted:
			started++
		case OutcomeSucceeded:
			done++
			if !strings.Contains(r.Detail, "roll out web tier") {
				t.Fatalf("completion row lost the reason: %s", r.Detail)
			}
		}
	}
	if started != 1 || done != 1 {
		t.Fatalf("apply audit rows = %d started / %d succeeded, want 1/1", started, done)
	}
	if res, err := env.store.VerifyAudit(ctx); err != nil || !res.OK {
		t.Fatalf("audit chain after apply = %+v, %v", res, err)
	}
}

// twoAgentEnv seeds policy v2 (so a rollback has a version to return to) and two
// online agents, one applier per agent.
func twoAgentEnv(t *testing.T, tweak func(*Config)) (*testEnv, Policy, *fakeApplier, *fakeApplier) {
	t.Helper()
	env := newTestEnv(t, tweak)
	pol := seedVersion2(t, env.store, seedValidatedPolicy(t, env.store, "web-tier", "agt_1", "agt_2"), "agt_1", "agt_2")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 1)
	seedAgent(t, env, "agt_2", platform.TargetWindows, AgentOnline, 1)
	okApplier := &fakeApplier{res: appliedOK("tkt_1")}
	refusing := &fakeApplier{
		res:      platform.ApplyResult{TicketID: "tkt_2", Phases: []platform.Phase{{Name: "prepare"}}},
		applyErr: platform.ErrRollbackNotArmed,
	}
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{
		"agt_1": okApplier,
		"agt_2": refusing,
	}}
	return env, pol, okApplier, refusing
}

func TestHTTPApplyMidFleetAbortRollsBack(t *testing.T) {
	env, pol, okApplier, _ := twoAgentEnv(t, nil)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1", "agt_2"}}, admin)
	if status != http.StatusLocked {
		t.Fatalf("mid-fleet refusal = %d %v; want 423", status, body)
	}
	details := mustMap(t, body, "error")
	report, _ := details["details"].(map[string]any)
	if report["state"] != ApplyStateAborted {
		t.Fatalf("report state = %v, want %s (the whole apply was undone)", report["state"], ApplyStateAborted)
	}
	rolled, _ := report["autoRolledBack"].([]any)
	if len(rolled) != 1 || rolled[0] != "agt_1" {
		t.Fatalf("autoRolledBack = %v, want [agt_1]", report["autoRolledBack"])
	}
	if len(okApplier.rollbacks) != 1 || okApplier.rollbacks[0] != "1" {
		t.Fatalf("rollback targets = %v, want the agent's previous version 1", okApplier.rollbacks)
	}

	ctx := context.Background()
	assign, err := env.store.AgentPolicy(ctx, "agt_1", pol.ID)
	if err != nil {
		t.Fatalf("assignment: %v", err)
	}
	if assign.Status != AssignmentRolledBack {
		t.Fatalf("assignment status = %s, want rolled_back", assign.Status)
	}
	head, _ := env.store.PolicyByID(ctx, pol.ID)
	if head.Status != PolicyAborted {
		t.Fatalf("head status = %s, want aborted", head.Status)
	}
}

func TestHTTPApplyPartialWhenAutoRollbackDisabled(t *testing.T) {
	off := false
	env, pol, okApplier, _ := twoAgentEnv(t, func(c *Config) {
		c.AutoRollbackOnPartialApply = &off
	})
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1", "agt_2"}}, admin)
	if status != http.StatusLocked || codeOf(t, body) != CodeSafetyPrecondition {
		t.Fatalf("partial apply = %d %v; want 423 %s", status, body, CodeSafetyPrecondition)
	}
	report, _ := errOf(t, body)["details"].(map[string]any)
	if report["state"] != ApplyStatePartial {
		t.Fatalf("report state = %v, want %s", report["state"], ApplyStatePartial)
	}
	if len(okApplier.rollbacks) != 0 {
		t.Fatalf("auto-rollback ran although it was disabled: %v", okApplier.rollbacks)
	}
	if msg := messageOf(t, body); !strings.Contains(msg, "partially") {
		t.Fatalf("partial message %q does not say the fleet disagrees", msg)
	}

	ctx := context.Background()
	assign, err := env.store.AgentPolicy(ctx, "agt_1", pol.ID)
	if err != nil {
		t.Fatalf("assignment: %v", err)
	}
	if assign.Status != AssignmentApplied {
		t.Fatalf("assignment status = %s, want applied (left as-is)", assign.Status)
	}
	head, _ := env.store.PolicyByID(ctx, pol.ID)
	if head.Status != PolicyAborted {
		t.Fatalf("head status = %s, want aborted", head.Status)
	}
}

// fakeDryRun is the L4 runner: the management plane never imports a real agent.
type fakeDryRun struct{ err error }

func (f fakeDryRun) DryRun(ctx context.Context, a Agent, p platform.CompiledPolicy) (DryRunReport, error) {
	if f.err != nil {
		return DryRunReport{}, f.err
	}
	return DryRunReport{AgentID: a.ID, Target: a.OS, OK: true, Output: "nft -c: 2 rules", DurationMs: 3}, nil
}

func TestHTTPDryRunGate(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.DryRun = fakeDryRun{} })
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier"))}, admin)
	if status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	id := mustMap(t, body, "policy")["id"].(string)
	if status, body := env.call(http.MethodPost, "/api/v1/policies/"+id+"/validate", nil, admin); status != http.StatusOK {
		t.Fatalf("validate = %d %v", status, body)
	}

	// An agent that rejects the ruleset keeps the policy out of dry_run_ok: L4 is
	// the whole point of the gate.
	env.srv.cfg.DryRun = fakeDryRun{err: errors.New("nft -c: syntax error at line 4")}
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+id+"/dry-run",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusUnprocessableEntity || codeOf(t, body) != CodeValidationFailed {
		t.Fatalf("failing dry-run = %d %v; want 422 %s", status, body, CodeValidationFailed)
	}
	head, err := env.store.PolicyByID(context.Background(), id)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyValidated {
		t.Fatalf("a failed dry-run moved the head to %s, want validated", head.Status)
	}

	env.srv.cfg.DryRun = fakeDryRun{}
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+id+"/dry-run",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusOK {
		t.Fatalf("dry-run = %d %v; want 200", status, body)
	}
	if body["status"] != string(PolicyDryRunOK) {
		t.Fatalf("dry-run left status %v, want dry_run_ok", body["status"])
	}
	runs, _ := body["dryRuns"].([]any)
	if len(runs) != 1 || runs[0].(map[string]any)["ok"] != true {
		t.Fatalf("dryRuns = %v; want one passing agent report", body["dryRuns"])
	}

	// Gate runs are audited: a dry-run is a change to the policy's trust state.
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: ActionPolicyDryRun, Limit: 20})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("dry-run audit rows = %d, want 2 (one failure, one success)", len(rows))
	}
}

func TestHTTPNotConfiguredCapabilities(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/dry-run",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusServiceUnavailable || codeOf(t, body) != CodeNotConfigured {
		t.Fatalf("dry-run without a runner = %d %v; want 503 %s", status, body, CodeNotConfigured)
	}
	if msg := messageOf(t, body); !strings.Contains(msg, "L4") {
		t.Fatalf("message %q does not name the missing capability", msg)
	}

	status, body = env.call(http.MethodGet, "/api/v1/agents/agt_1/stats", nil, admin)
	if status != http.StatusServiceUnavailable || codeOf(t, body) != CodeNotConfigured {
		t.Fatalf("stats without a provider = %d %v; want 503 %s", status, body, CodeNotConfigured)
	}
}

func TestHTTPAuditTamperDetected(t *testing.T) {
	env := newTestEnv(t, nil)
	env.token("admin")
	auditor := env.token("auditor")

	status, body := env.call(http.MethodGet, "/api/v1/audit/verify", nil, auditor)
	if status != http.StatusOK || body["ok"] != true {
		t.Fatalf("verify on an intact chain = %d %v; want ok", status, body)
	}

	// Rewrite the detail of a sealed row: verification must catch it, and answer
	// 200 with ok=false rather than an error status.
	env.store.mu.Lock()
	env.store.audit[1].Detail = `{"tampered":true}`
	env.store.mu.Unlock()

	status, body = env.call(http.MethodGet, "/api/v1/audit/verify", nil, auditor)
	if status != http.StatusOK {
		t.Fatalf("verify on a broken chain = %d %v; want 200 with ok=false", status, body)
	}
	if body["ok"] != false {
		t.Fatalf("verify did not notice the tampered row: %v", body)
	}
	if seq, _ := body["firstBrokenSeq"].(float64); seq != 2 {
		t.Fatalf("firstBrokenSeq = %v, want 2", body["firstBrokenSeq"])
	}
}

func TestHTTPBadInputs(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")

	cases := []struct {
		name, method, path string
		body               any
		wantStatus         int
		wantCode           string
	}{
		{"inverted log window", http.MethodGet,
			"/api/v1/logs?from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", nil,
			http.StatusBadRequest, CodeInvalidArgument},
		{"unparseable audit window", http.MethodGet, "/api/v1/audit?from=yesterday", nil,
			http.StatusBadRequest, CodeInvalidArgument},
		{"bad cursor", http.MethodGet, "/api/v1/policies?cursor=not-base64%21", nil,
			http.StatusBadRequest, CodeInvalidArgument},
		{"unknown field", http.MethodPost, "/api/v1/policies",
			map[string]any{"document": json.RawMessage(`{}`), "surprise": true},
			http.StatusBadRequest, CodeInvalidArgument},
		{"empty document", http.MethodPost, "/api/v1/policies", map[string]any{},
			http.StatusBadRequest, CodeInvalidArgument},
		{"unknown policy", http.MethodGet, "/api/v1/policies/pol_missing", nil,
			http.StatusNotFound, CodeNotFound},
		{"unknown route", http.MethodGet, "/api/v1/nope", nil,
			http.StatusNotFound, CodeNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := env.call(tc.method, tc.path, tc.body, admin)
			if status != tc.wantStatus || codeOf(t, body) != tc.wantCode {
				t.Fatalf("%s %s = %d %v; want %d %s",
					tc.method, tc.path, status, body, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestHTTPRateLimited(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.RequestLimit = RateLimit{PerSecond: 1, Burst: 1} })
	admin := env.token("admin")

	var limited bool
	for i := 0; i < 6; i++ {
		status, body := env.call(http.MethodGet, "/api/v1/policies", nil, admin)
		if status == http.StatusTooManyRequests {
			if codeOf(t, body) != CodeRateLimited {
				t.Fatalf("429 body = %v; want code %s", body, CodeRateLimited)
			}
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("a 1 rps bucket never produced a 429 after 6 requests")
	}
}

// TestHTTPCookieModeCSRF covers the browser path: the credential is an HttpOnly
// Secure cookie, so a state-changing request must also carry the CSRF header.
func TestHTTPCookieModeCSRF(t *testing.T) {
	env := newTestEnv(t, nil)
	// The session cookie is Secure, so a real cookie client must talk TLS.
	ts := httptest.NewTLSServer(env.srv.routes())
	defer ts.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	client := ts.Client()
	client.Jar = jar

	do := func(method, path string, body any, csrf string) (int, map[string]any, *http.Response) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if csrf != "" {
			req.Header.Set(CSRFHeader, csrf)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		out := map[string]any{}
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out, resp
	}

	loginBody := map[string]string{"username": "admin", "password": testPassword}
	status, body, resp := do(http.MethodPost, "/api/v1/auth/login", loginBody, "")
	if status != http.StatusOK {
		t.Fatalf("cookie login = %d %v", status, body)
	}
	if tok, _ := body["token"].(string); tok != "" {
		t.Fatal("cookie mode must not hand the credential to JavaScript")
	}
	csrf, _ := body["csrfToken"].(string)
	if csrf == "" {
		t.Fatalf("cookie login returned no csrf token: %v", body)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("cookie login set no %s cookie: %v", SessionCookie, resp.Cookies())
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie is not HttpOnly+Secure+SameSite=Strict: %+v", cookie)
	}

	status, body, _ = do(http.MethodGet, "/api/v1/auth/session", nil, "")
	if status != http.StatusOK || body["authMode"] != "cookie" {
		t.Fatalf("cookie session = %d %v; want 200 in cookie mode", status, body)
	}

	doc := map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier"))}
	status, body, _ = do(http.MethodPost, "/api/v1/policies", doc, "")
	if status != http.StatusForbidden || codeOf(t, body) != CodeCSRF {
		t.Fatalf("cookie mutation without a CSRF header = %d %v; want 403 %s", status, body, CodeCSRF)
	}
	status, body, _ = do(http.MethodPost, "/api/v1/policies", doc, csrf)
	if status != http.StatusCreated {
		t.Fatalf("cookie mutation with the CSRF header = %d %v; want 201", status, body)
	}
}

// TestTLSConfigPinsTheFloor pins AI_CONTEXT.md 8.1 at the configuration level: the
// management plane refuses TLS 1.2 and below by runtime configuration, and every
// server it builds (ServeTLS, or cmd/serverfw serve) uses this one config so the
// floor cannot be lowered in one place and not the other.
func TestTLSConfigPinsTheFloor(t *testing.T) {
	cfg := TLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want tls.VersionTLS13 (%#x)", cfg.MinVersion, tls.VersionTLS13)
	}
	if got := strings.Join(cfg.NextProtos, ","); got != "h2,http/1.1" {
		t.Fatalf("NextProtos = %q, want %q", got, "h2,http/1.1")
	}
	// A hand-built config must not be what ServeTLS uses: assert httpServer itself
	// installs none, so ServeTLS stays the only place that sets the floor.
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := (&Server{cfg: Config{}, log: quiet, now: time.Now}).httpServer("127.0.0.1:0")
	if srv.TLSConfig != nil {
		t.Fatalf("httpServer installed TLSConfig %v; ServeTLS must be the only place that does", srv.TLSConfig)
	}
}

// TestIsLoopback pins the fail-closed host list. The empty host is the important
// case: net.Listen("tcp", ":8443") binds every interface, so a plaintext listener
// there would be exactly the exposure -insecure-http is supposed to avoid.
func TestIsLoopback(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8443":    true,
		"localhost:8443":    true,
		"[::1]:8443":        true,
		"::1:8443":          true,
		":8443":             false,
		"0.0.0.0:8443":      false,
		"[::]:8443":         false,
		"192.168.1.10:80":   false,
		"agent.example:443": false,
	}
	for addr, want := range cases {
		if got := IsLoopback(addr); got != want {
			t.Errorf("IsLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}
