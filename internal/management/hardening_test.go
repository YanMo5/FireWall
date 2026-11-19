package management

// Regression tests for the hardening pass of the management plane. Each test
// names the invariant it pins, because every one of these was a live defect that
// the previous suite did not cover: they are behaviour bugs, not compile bugs.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// TestUnauthenticatedFloodCannotGrowAuditWithoutBound pins the per-denial audit
// budget: a credential-free flood used to append one audit row per request.
func TestUnauthenticatedFloodCannotGrowAuditWithoutBound(t *testing.T) {
	env := newTestEnv(t, nil)
	const attempts = 200
	for i := 0; i < attempts; i++ {
		status, _ := env.call(http.MethodGet, "/api/v1/policies", nil, "bogus-token")
		if status != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i, status)
		}
	}
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: ActionAuthDenied, Limit: 1000})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("no denial row at all: the trail must still record the first attempts")
	}
	// The budget is 5/s with a burst of 50; the exact count depends on timing, so
	// the assertion is on the bound, which is the property that matters.
	if len(rows) > 120 {
		t.Fatalf("audit rows for %d rejected requests = %d; the denial budget did not hold", attempts, len(rows))
	}
}

// TestClientSuppliedRequestIDCannotShapeTheTrail pins the character set of the
// correlation id, which lands in every audit row.
func TestClientSuppliedRequestIDCannotShapeTheTrail(t *testing.T) {
	env := newTestEnv(t, nil)
	tok := env.token("admin")

	do := func(id string) string {
		req, err := http.NewRequest(http.MethodGet, env.base+"/api/v1/policies", nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		req.Header.Set(RequestIDHeader, id)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Header.Get(RequestIDHeader)
	}

	invalid := "bad id with spaces"
	if got := do(invalid); got == invalid {
		t.Fatalf("request id %q was accepted verbatim", got)
	}
	if got := do(invalid); len(got) != 64 {
		t.Fatalf("rejected id was not replaced by a generated token: %q", got)
	}
	if got := do("trace-123.abc"); got != "trace-123.abc" {
		t.Fatalf("valid request id was not echoed: %q", got)
	}
}

// TestUpdatePolicyOnAppliedHeadDemotesAtomically pins that PUT on a non-draft
// head is one atomic write: it used to commit the version and then fail the CAS
// with 500.
func TestUpdatePolicyOnAppliedHeadDemotesAtomically(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{"agt_1": {res: appliedOK("tkt_1")}}}
	admin := env.token("admin")

	if status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}}, admin); status != http.StatusOK {
		t.Fatalf("apply = %d %v; want 200", status, body)
	}

	status, body := env.call(http.MethodPut, "/api/v1/policies/"+pol.ID,
		map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier")), "expectedVersion": 1}, admin)
	if status != http.StatusOK {
		t.Fatalf("update of an applied policy = %d %v; want 200", status, body)
	}
	head, err := env.store.PolicyByID(context.Background(), pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Version != 2 || head.Status != PolicyDraft {
		t.Fatalf("head = v%d %s, want v2 draft", head.Version, head.Status)
	}
}

// TestApplyRefusesAgentOutsideDryRun pins that one host's L4 evidence does not
// authorise the rest of the fleet.
func TestApplyRefusesAgentOutsideDryRun(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	seedAgent(t, env, "agt_2", platform.TargetWindows, AgentOnline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1", "agt_2"}}, admin)
	if status != http.StatusLocked || codeOf(t, body) != RefusalDryRunRequired {
		t.Fatalf("apply beyond the dry-run set = %d %v; want 423 %s", status, body, RefusalDryRunRequired)
	}
	head, err := env.store.PolicyByID(context.Background(), pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyDryRunOK {
		t.Fatalf("status after a refused apply = %s, want dry_run_ok", head.Status)
	}
}

// TestRollbackThatOnlyPartlySucceedsIsRefused pins that a fleet which no longer
// agrees is reported as 423 and is not marked rolled back.
func TestRollbackThatOnlyPartlySucceedsIsRefused(t *testing.T) {
	env, pol, _, _ := twoAgentEnv(t, nil)
	ctx := context.Background()
	if err := env.store.SetPolicyStatus(ctx, pol.ID, PolicyDryRunOK, PolicyApplying); err != nil {
		t.Fatalf("set applying: %v", err)
	}
	if err := env.store.SetPolicyStatus(ctx, pol.ID, PolicyApplying, PolicyApplied); err != nil {
		t.Fatalf("set applied: %v", err)
	}
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{
		"agt_1": {res: appliedOK("tkt_1")},
		"agt_2": {res: appliedOK("tkt_2"), rollbackErr: errors.New("snapshot missing")},
	}}
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/rollback",
		map[string]any{"version": 1, "agentIds": []string{"agt_1", "agt_2"}}, admin)
	if status != http.StatusLocked {
		t.Fatalf("partial rollback = %d %v; want 423", status, body)
	}
	head, err := env.store.PolicyByID(ctx, pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status == PolicyRolledBack {
		t.Fatal("a partial rollback marked the policy rolled_back")
	}
}

// TestAuditChainDetectsTailTruncation pins the check a pure prev-hash walk cannot
// make: rows removed from the end leave a chain that still verifies.
func TestAuditChainDetectsTailTruncation(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := env.store.AppendAudit(ctx, AuditEntry{Action: "test.action", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	if res, err := env.store.VerifyAudit(ctx); err != nil || !res.OK {
		t.Fatalf("fresh chain = %+v, %v", res, err)
	}

	env.store.mu.Lock()
	env.store.audit = env.store.audit[:len(env.store.audit)-2]
	env.store.mu.Unlock()

	res, err := env.store.VerifyAudit(ctx)
	if err != nil {
		t.Fatalf("verify after truncation: %v", err)
	}
	if res.OK {
		t.Fatal("tail truncation was not detected")
	}
	if res.Detail == "" {
		t.Fatal("truncation was reported without an explanation")
	}
}

// TestLoginLockoutIsPerAccount pins the brake against a spray spread over many
// source addresses, which the per-IP limiter cannot see.
func TestLoginLockoutIsPerAccount(t *testing.T) {
	env := newTestEnv(t, nil)
	for i := 0; i < loginMaxFails; i++ {
		if status, _ := env.login("admin", "wrong password"); status != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i, status)
		}
	}
	status, body := env.login("admin", testPassword)
	if status != http.StatusTooManyRequests {
		t.Fatalf("correct password during a lockout = %d %v; want 429", status, body)
	}
	// The brake is per account: an unrelated operator must still be able to work.
	if status, body := env.login("viewer", testPassword); status != http.StatusOK {
		t.Fatalf("unrelated account = %d %v; want 200", status, body)
	}
}

// TestDemotedRoleTakesEffectOnTheNextRequest pins that the session carries
// identity, not authority.
func TestDemotedRoleTakesEffectOnTheNextRequest(t *testing.T) {
	env := newTestEnv(t, nil)
	tok := env.token("admin")
	if status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier"))}, tok); status != http.StatusCreated {
		t.Fatalf("create as admin = %d %v", status, body)
	}

	env.store.mu.Lock()
	u := env.store.users["admin"]
	u.Role = RoleViewer
	env.store.users["admin"] = u
	env.store.mu.Unlock()

	status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier-2"))}, tok)
	if status != http.StatusForbidden {
		t.Fatalf("demoted admin = %d %v; want 403 without re-login", status, body)
	}
}

// TestChunkedDryRunKeepsTheAgentFilter pins that a chunked request body is decoded:
// skipping it silently widened a targeted dry-run to the whole fleet.
func TestChunkedDryRunKeepsTheAgentFilter(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.DryRun = fakeDryRun{} })
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	seedAgent(t, env, "agt_2", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": json.RawMessage(validDocJSON(t, "web-tier"))}, admin)
	if status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	id := mustMap(t, body, "policy")["id"].(string)

	payload, err := json.Marshal(map[string]any{"agentIds": []string{"agt_1"}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, env.base+"/api/v1/policies/"+id+"/dry-run",
		io.NopCloser(bytes.NewReader(payload)))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.ContentLength = -1 // what a chunked request looks like to the handler.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+admin)
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunked dry-run = %d %s", resp.StatusCode, raw)
	}
	var out dryRunResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.DryRuns) != 1 || out.DryRuns[0].AgentID != "agt_1" {
		t.Fatalf("dryRuns = %+v; want exactly agt_1 (the agentIds in the body were dropped)", out.DryRuns)
	}
}

// TestRedundantRuleIsAWarningNotABlock pins that a dead rule is reported but does
// not refuse a policy: two overlapping deny rules are a normal way to write one,
// and rejecting them turned a style hint into a publish wall.
func TestRedundantRuleIsAWarningNotABlock(t *testing.T) {
	var p policy.Policy
	if err := json.Unmarshal(validDocJSON(t, "web-tier"), &p); err != nil {
		t.Fatalf("decode valid doc: %v", err)
	}
	p.Spec.Rules = []policy.Rule{
		{ID: "deny-all", Priority: 10, Direction: "inbound", Action: "deny",
			Protocol: "any", Source: "any", Destination: "any", Port: "any"},
		{ID: "deny-tenant", Priority: 20, Direction: "inbound", Action: "deny",
			Protocol: "tcp", Source: "10.0.0.0/8", Destination: "any", Port: "443"},
	}
	doc, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	res, apiErr := runGates(doc)
	if apiErr != nil {
		t.Fatalf("a redundant rule must not refuse the document: %v", apiErr)
	}
	if !res.OK() {
		t.Fatalf("gate result is not OK: %+v", res.Violations)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("the dead rule must still be reported as a warning")
	}
	if res.Warnings[0].Code != policy.CodeRedundantRule {
		t.Fatalf("warning code = %s, want %s", res.Warnings[0].Code, policy.CodeRedundantRule)
	}
}

// TestAgentTrafficEndpoint pins the monitoring read: a live sample is returned as
// the platform wire shape, an unconfigured deployment says so instead of drawing an
// empty graph, and an unknown agent is still a 404.
func TestAgentTrafficEndpoint(t *testing.T) {
	sample := platform.Traffic{
		At:         "2026-01-01T00:00:00Z",
		Interfaces: []platform.InterfaceTraffic{{Name: "eth0", RxBytes: 2048, RxBytesPerSecond: 1024}},
		Totals:     platform.TrafficTotals{RxBytes: 2048, RxBytesPerSecond: 1024},
	}
	env := newTestEnv(t, func(c *Config) {
		c.Traffic = AgentTrafficFunc(func(context.Context, Agent) (platform.Traffic, error) {
			return sample, nil
		})
	})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	viewer := env.token("viewer")

	status, body := env.call(http.MethodGet, "/api/v1/agents/agt_1/traffic", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("traffic = %d %v; want 200", status, body)
	}
	ifaces, _ := body["interfaces"].([]any)
	if len(ifaces) != 1 {
		t.Fatalf("interfaces = %v, want one", body["interfaces"])
	}
	one, _ := ifaces[0].(map[string]any)
	if one["name"] != "eth0" || one["rxBytesPerSecond"] != float64(1024) {
		t.Fatalf("interface = %v", one)
	}
	totals, _ := body["totals"].(map[string]any)
	if totals["rxBytesPerSecond"] != float64(1024) {
		t.Fatalf("totals = %v", totals)
	}

	if status, _ := env.call(http.MethodGet, "/api/v1/agents/nope/traffic", nil, viewer); status != http.StatusNotFound {
		t.Fatalf("unknown agent = %d, want 404", status)
	}

	plain := newTestEnv(t, nil)
	seedAgent(t, plain, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := plain.token("admin")
	status, body = plain.call(http.MethodGet, "/api/v1/agents/agt_1/traffic", nil, admin)
	if status != http.StatusServiceUnavailable || codeOf(t, body) != CodeNotConfigured {
		t.Fatalf("unconfigured traffic = %d %v; want 503 %s", status, body, CodeNotConfigured)
	}
}

// TestTrafficOverviewAggregates pins the fleet roll-up: a failing or offline host
// is a row with a reason, not a failed request, and it is counted as "dropped" so
// "3 of 5 reporting" cannot read as "the other two are idle".
func TestTrafficOverviewAggregates(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.Traffic = AgentTrafficFunc(func(_ context.Context, a Agent) (platform.Traffic, error) {
			if a.ID == "agt_bad" {
				return platform.Traffic{}, errors.New("agent wedged")
			}
			return platform.Traffic{Totals: platform.TrafficTotals{
				RxBytesPerSecond: 1000, TxBytesPerSecond: 500, RxPacketsPerSecond: 10,
				AllowedPackets: 7, DeniedPackets: 3,
			}}, nil
		})
	})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	seedAgent(t, env, "agt_bad", platform.TargetLinux, AgentOnline, 0)
	seedAgent(t, env, "agt_off", platform.TargetWindows, AgentOffline, 0)
	viewer := env.token("viewer")

	status, body := env.call(http.MethodGet, "/api/v1/traffic", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("overview = %d %v; want 200", status, body)
	}
	fleet, _ := body["fleet"].(map[string]any)
	if fleet["agents"] != float64(3) || fleet["reporting"] != float64(1) || fleet["dropped"] != float64(2) {
		t.Fatalf("fleet counters = %v", fleet)
	}
	if fleet["rxBytesPerSecond"] != float64(1000) || fleet["txBytesPerSecond"] != float64(500) {
		t.Fatalf("fleet rates = %v", fleet)
	}
	if fleet["allowedPackets"] != float64(7) || fleet["deniedPackets"] != float64(3) {
		t.Fatalf("fleet verdicts = %v", fleet)
	}

	rows, _ := body["agents"].([]any)
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	withError := 0
	for _, r := range rows {
		row, _ := r.(map[string]any)
		if _, has := row["error"]; has {
			withError++
		}
	}
	if withError != 2 {
		t.Fatalf("rows with an error = %d, want 2 (wedged + offline)", withError)
	}
}

// TestTrafficOverviewRequiresASampler pins the 503 answer: an unconfigured
// deployment must not render an empty graph that looks like a quiet fleet.
func TestTrafficOverviewRequiresASampler(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/traffic", nil, admin)
	if status != http.StatusServiceUnavailable || codeOf(t, body) != CodeNotConfigured {
		t.Fatalf("unconfigured overview = %d %v; want 503 %s", status, body, CodeNotConfigured)
	}
}

// TestDashboardAssetsAreServed pins the big screen: the page and its two assets are
// public static files, the page's CSP allows only same-origin script and style, and
// a viewer's browser needs no credential to load the shell (the data call does).
func TestDashboardAssetsAreServed(t *testing.T) {
	env := newTestEnv(t, nil)
	cases := []struct{ path, ctype, want string }{
		{"/ui", "text/html", "CrossGuard"},
		{"/ui/app.css", "text/css", "--bg"},
		{"/ui/app.js", "javascript", "POLL_MS"},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, env.base+tc.path, nil)
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s = %d, want 200", tc.path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, tc.ctype) {
			t.Fatalf("%s content type = %q, want %q", tc.path, ct, tc.ctype)
		}
		if !strings.Contains(string(raw), tc.want) {
			t.Fatalf("%s body does not contain %q", tc.path, tc.want)
		}
		if tc.path == "/ui" {
			csp := resp.Header.Get("Content-Security-Policy")
			if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
				t.Fatalf("dashboard CSP = %q; want a same-origin-only policy", csp)
			}
		}
	}
}
