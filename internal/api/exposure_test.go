package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

// servicesDoc is a server-firewall document: no hand-written rules at all, just
// the catalog and a declared management channel.
func servicesDoc(t *testing.T, name string) []byte {
	t.Helper()
	doc := map[string]any{
		"apiVersion": "firewall/v1",
		"kind":       "Policy",
		"metadata":   map[string]any{"name": name, "version": 1},
		"spec": map[string]any{
			"defaultAction": "deny",
			"services": []any{
				map[string]any{"name": "ssh", "priority": 100, "protocol": "tcp", "port": "22",
					"allowFrom": []string{"10.0.0.0/8"}, "log": true},
				map[string]any{"name": "https", "priority": 110, "protocol": "tcp", "port": "443",
					"allowFrom": []string{"any"}},
			},
			"management": []any{
				map[string]any{"name": "ssh", "protocol": "tcp", "port": "22", "source": "10.1.2.3"},
			},
		},
	}
	return mustMarshal(t, doc)
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// TestExposureReportsConfirmedServiceCatalog pins that the exposure surface comes
// from the confirmed version, lists services with their sources, and counts the
// ones open to every source.
func TestExposureReportsConfirmedServiceCatalog(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	now := env.srv.now()
	res, apiErr := runGates(servicesDoc(t, "web-tier"))
	if apiErr != nil {
		t.Fatalf("services document refused: %v (%v)", apiErr, apiErr.Details)
	}
	p := newPolicyRow(res, defaultTargets(), "alice", now)
	if err := env.store.CreatePolicy(ctx, p, newVersionRow(p, res, "alice", now)); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	seedAgent(t, env, "agt_local", platform.TargetLinux, AgentOnline, 1)
	if err := env.store.UpsertAgentPolicy(ctx, AgentPolicy{
		AgentID: "agt_local", PolicyID: p.ID, Version: p.Version, Status: AssignmentApplied, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("assignment: %v", err)
	}

	admin := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/exposure", nil, admin)
	if status != http.StatusOK {
		t.Fatalf("exposure = %d %v", status, body)
	}
	agents, _ := body["agents"].([]any)
	if len(agents) != 1 {
		t.Fatalf("agents = %v, want one row", body["agents"])
	}
	row := agents[0].(map[string]any)
	services, _ := row["services"].([]any)
	if len(services) != 2 {
		t.Fatalf("services = %v, want ssh and https", row["services"])
	}
	first := services[0].(map[string]any)
	if first["name"] != "ssh" || first["port"] != "22" || first["protocol"] != "tcp" {
		t.Fatalf("first service = %v", first)
	}
	sources, _ := first["allowFrom"].([]any)
	if len(sources) != 1 || sources[0] != "10.0.0.0/8" {
		t.Fatalf("ssh sources = %v", first["allowFrom"])
	}
	summary, _ := body["summary"].(map[string]any)
	if summary["services"] != float64(2) || summary["anySource"] != float64(1) || summary["agents"] != float64(1) {
		t.Fatalf("summary = %v", summary)
	}
}

// TestExposureDoesNotInventData: a host with no confirmed version is reported as
// a note, never as "zero exposure", and a viewer may read the surface.
func TestExposureDoesNotInventData(t *testing.T) {
	env := newTestEnv(t, nil)
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	viewer := env.token("viewer")
	status, body := env.call(http.MethodGet, "/api/v1/exposure", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("exposure = %d %v", status, body)
	}
	row := body["agents"].([]any)[0].(map[string]any)
	if row["note"] == "" || row["note"] == nil {
		t.Fatalf("unassigned host must explain itself, got %v", row)
	}
	if services, _ := row["services"].([]any); len(services) != 0 {
		t.Fatalf("unassigned host must not list services: %v", services)
	}
	if s := body["summary"].(map[string]any); s["services"] != float64(0) {
		t.Fatalf("summary = %v", s)
	}
}

// TestTrafficOverviewReportsMissingSamples exercises the two paths the console
// depends on: a deployment with a sampler and no agents says so explicitly, and a
// failed sample is a row with an error rather than a zero that reads as "idle".
func TestTrafficOverviewReportsMissingSamples(t *testing.T) {
	env := newTestEnv(t, nil)
	sampled := AgentTrafficFunc(func(ctx context.Context, a Agent) (platform.Traffic, error) {
		return platform.Traffic{}, errors.New("sampler down")
	})
	env.srv.cfg.Traffic = sampled
	admin := env.token("admin")

	status, body := env.call(http.MethodGet, "/api/v1/traffic", nil, admin)
	if status != http.StatusOK || body["note"] == nil {
		t.Fatalf("empty fleet = %d %v; want 200 with a note", status, body)
	}

	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	status, body = env.call(http.MethodGet, "/api/v1/traffic", nil, admin)
	if status != http.StatusOK {
		t.Fatalf("traffic = %d %v", status, body)
	}
	fleet, _ := body["fleet"].(map[string]any)
	if fleet["dropped"] != float64(1) || fleet["reporting"] != float64(0) {
		t.Fatalf("fleet = %v; a failed sample must be counted as dropped", fleet)
	}
	rows, _ := body["agents"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["error"] == nil {
		t.Fatalf("agent row = %v; want an error", rows)
	}
}
