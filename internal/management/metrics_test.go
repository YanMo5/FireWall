package management

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

func getRaw(t *testing.T, env *testEnv, path, token string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, env.base+path, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header
}

// TestMetricsFollowThePrometheusFormat pins the scrape contract: text/plain 0.0.4,
// one HELP/TYPE pair per family, and the posture values the alert rules key on.
func TestMetricsFollowThePrometheusFormat(t *testing.T) {
	env := postureEnv(t, &fakePlane{armErr: platform.ErrRollbackNotArmed})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	status, body, hdr := getRaw(t, env, "/api/v1/metrics", admin)
	if status != http.StatusOK {
		t.Fatalf("metrics = %d %s", status, body)
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("content type = %q", ct)
	}
	for _, want := range []string{
		"# TYPE crossguard_posture_control_state gauge",
		"crossguard_posture_control_warn{id=\"tls\"} 1",
		"crossguard_audit_chain_ok 1",
		"crossguard_agents_total 1",
		"# TYPE crossguard_policies gauge",
		"crossguard_agent_probe{agent=\"agt_1\",hostname=\"agt_1\",probe=\"rollback\"} 2",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics body is missing %q:\n%s", want, body)
		}
	}
}

// TestMetricsRequiresCredential pins that the exporter is not an open book.
func TestMetricsRequiresCredential(t *testing.T) {
	env := postureEnv(t, &fakePlane{})
	if status, _, _ := getRaw(t, env, "/api/v1/metrics", ""); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metrics = %d, want 401", status)
	}
}

// TestProbesReportLivenessAndReadiness pins the two probe semantics.
func TestProbesReportLivenessAndReadiness(t *testing.T) {
	env := postureEnv(t, &fakePlane{})
	if status, body, _ := getRaw(t, env, "/healthz", ""); status != http.StatusOK || !strings.Contains(body, "ok") {
		t.Fatalf("healthz = %d %q", status, body)
	}
	if status, body, _ := getRaw(t, env, "/readyz", ""); status != http.StatusOK || !strings.Contains(body, "ready") {
		t.Fatalf("readyz = %d %q", status, body)
	}

	// Break the chain: readiness must fail closed, not report ready.
	if _, err := env.store.AppendAudit(context.Background(), AuditEntry{Action: "t", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	env.store.mu.Lock()
	env.store.audit = env.store.audit[:len(env.store.audit)-1]
	env.store.mu.Unlock()
	if status, body, _ := getRaw(t, env, "/readyz", ""); status != http.StatusServiceUnavailable || !strings.Contains(body, "audit") {
		t.Fatalf("readyz on a broken chain = %d %q", status, body)
	}
	if status, _, _ := getRaw(t, env, "/healthz", ""); status != http.StatusOK {
		t.Fatalf("healthz must stay 200 while the process is up, got %d", status)
	}
}
