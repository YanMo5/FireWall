package api

import (
	"context"
	"net/http"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

func TestOpsSummaryComputesScoreAndAlerts(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.TLS = true
		c.MTLS = true
	})
	pol := seedAppliedPolicy(t, env, "web-tier", baselineDoc(t, "web-tier"))
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 1)
	if err := env.store.UpsertAgentPolicy(context.Background(), AgentPolicy{
		AgentID: "agt_1", PolicyID: pol.ID, Version: pol.Version,
		Status: AssignmentApplied, UpdatedAt: env.srv.now(),
	}); err != nil {
		t.Fatalf("assignment: %v", err)
	}
	viewer := env.token("viewer")

	status, body := env.call(http.MethodGet, "/api/v1/ops/summary", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("summary = %d %v", status, body)
	}
	sec, _ := body["security"].(map[string]any)
	if sec["configured"] != true {
		t.Fatalf("configured = %v, want true", sec["configured"])
	}
	if sec["score"] == nil || sec["grade"] == nil {
		t.Fatalf("score/grade missing: %v", sec)
	}
	baseline, _ := sec["baseline"].(map[string]any)
	total := 0
	for _, v := range baseline {
		total += int(v.(float64))
	}
	if total != 23 {
		t.Fatalf("baseline summary totals %d, want 23", total)
	}
	if sec["anySource"] != float64(2) {
		t.Fatalf("anySource = %v, want 2 (https + mysql)", sec["anySource"])
	}
	fleet, _ := body["fleet"].(map[string]any)
	if fleet["agents"] != float64(1) || fleet["online"] != float64(1) {
		t.Fatalf("fleet = %v", fleet)
	}
	alerts, _ := body["alerts"].([]any)
	if len(alerts) == 0 {
		t.Fatal("public database and open service should raise alerts")
	}
	first := alerts[0].(map[string]any)
	if first["severity"] != "critical" {
		t.Fatalf("alerts must sort critical first: %v", alerts)
	}
}

func TestOpsSummaryWithoutPolicyIsNotConfigured(t *testing.T) {
	env := newTestEnv(t, nil)
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	viewer := env.token("viewer")
	status, body := env.call(http.MethodGet, "/api/v1/ops/summary", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("summary = %d %v", status, body)
	}
	sec, _ := body["security"].(map[string]any)
	if sec["configured"] != false || sec["score"] != float64(0) || sec["grade"] != "未配置" {
		t.Fatalf("unconfigured summary = %v", sec)
	}
	alerts, _ := body["alerts"].([]any)
	found := false
	for _, a := range alerts {
		if row, ok := a.(map[string]any); ok && row["title"] == "尚未应用策略" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing 'no policy applied' alert: %v", alerts)
	}
}
