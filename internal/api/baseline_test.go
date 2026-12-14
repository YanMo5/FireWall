package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

// baselineDoc is a deployed server policy with one deliberate mistake: MySQL is
// exposed to every source.
func baselineDoc(t *testing.T, name string) []byte {
	t.Helper()
	doc := map[string]any{
		"apiVersion": "firewall/v1",
		"kind":       "Policy",
		"metadata":   map[string]any{"name": name, "version": 1},
		"spec": map[string]any{
			"defaultAction": "deny",
			"services": []any{
				map[string]any{"name": "https", "priority": 100, "protocol": "tcp", "port": "443",
					"allowFrom": []string{"any"}},
				map[string]any{"name": "mysql", "priority": 110, "protocol": "tcp", "port": "3306",
					"allowFrom": []string{"any"}},
			},
		},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func seedAppliedPolicy(t *testing.T, env *testEnv, name string, doc []byte) Policy {
	t.Helper()
	ctx := context.Background()
	res, apiErr := runGates(doc)
	if apiErr != nil {
		t.Fatalf("gates refused %s: %v (%v)", name, apiErr, apiErr.Details)
	}
	now := env.srv.now()
	p := newPolicyRow(res, defaultTargets(), "alice", now)
	if err := env.store.CreatePolicy(ctx, p, newVersionRow(p, res, "alice", now)); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := env.store.SetPolicyStatus(ctx, p.ID, p.Status, PolicyDryRunOK); err != nil {
		t.Fatalf("dry_run_ok: %v", err)
	}
	if err := env.store.SetPolicyStatus(ctx, p.ID, PolicyDryRunOK, PolicyApplying); err != nil {
		t.Fatalf("applying: %v", err)
	}
	if err := env.store.SetPolicyStatus(ctx, p.ID, PolicyApplying, PolicyApplied); err != nil {
		t.Fatalf("applied: %v", err)
	}
	p.Status = PolicyApplied
	return p
}

// TestBaselineBoardIsTwentyThreeItemsAndFindings pins the compliance view: the
// board has all 23 rows, the public database turns the exposure item off, and the
// finding explains exactly which service did it.
func TestBaselineBoardIsTwentyThreeItemsAndFindings(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.TLS = true
		c.MTLS = true
	})
	seedAppliedPolicy(t, env, "web-tier", baselineDoc(t, "web-tier"))
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 1)
	viewer := env.token("viewer")

	status, body := env.call(http.MethodGet, "/api/v1/baseline", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("baseline = %d %v", status, body)
	}
	items, _ := body["items"].([]any)
	if len(items) != 23 {
		t.Fatalf("items = %d, want 23", len(items))
	}
	var item2 map[string]any
	for _, it := range items {
		row := it.(map[string]any)
		if row["id"] == "2" {
			item2 = row
		}
	}
	if item2 == nil || item2["status"] != "off" {
		t.Fatalf("item 2 = %v, want off for a public database", item2)
	}
	findings, _ := body["findings"].([]any)
	if len(findings) == 0 {
		t.Fatal("public database produced no finding")
	}
	first := findings[0].(map[string]any)
	if first["code"] != "public-database-port" || first["severity"] != "high" {
		t.Fatalf("finding = %v", first)
	}
	summary, _ := body["summary"].(map[string]any)
	if summary["off"] == nil || summary["external"] == nil {
		t.Fatalf("summary = %v", summary)
	}
}

// TestRuleAuditFindsZeroHitRules drives the monthly audit with a synthetic
// sample: one of the two compiled rules has hits, the other is reported unused.
func TestRuleAuditFindsZeroHitRules(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 1)
	ctx := context.Background()
	if err := env.store.UpsertAgentPolicy(ctx, AgentPolicy{
		AgentID: "agt_1", PolicyID: pol.ID, Version: pol.Version,
		Status: AssignmentApplied, UpdatedAt: env.srv.now(),
	}); err != nil {
		t.Fatalf("assignment: %v", err)
	}
	env.srv.cfg.Traffic = AgentTrafficFunc(func(context.Context, Agent) (platform.Traffic, error) {
		return platform.Traffic{Rules: []platform.RuleTraffic{
			{RuleID: "allow-ssh", Action: "accept", Packets: 12},
		}}, nil
	})
	admin := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/rules/audit", nil, admin)
	if status != http.StatusOK {
		t.Fatalf("audit = %d %v", status, body)
	}
	rows, _ := body["agents"].([]any)
	if len(rows) != 1 {
		t.Fatalf("agents = %v", rows)
	}
	row := rows[0].(map[string]any)
	if row["checked"] != float64(2) {
		t.Fatalf("checked = %v, want 2", row["checked"])
	}
	unused, _ := row["unused"].([]any)
	if len(unused) != 1 || unused[0].(map[string]any)["ruleId"] != "allow-https" {
		t.Fatalf("unused = %v, want allow-https", unused)
	}
	summary, _ := body["summary"].(map[string]any)
	if summary["unused"] != float64(1) {
		t.Fatalf("summary = %v", summary)
	}
}

// TestRuleAuditDoesNotInventZeroHits: no sampler means "cannot answer", not
// "every rule is unused".
func TestRuleAuditDoesNotInventZeroHits(t *testing.T) {
	env := newTestEnv(t, nil)
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/rules/audit", nil, admin)
	if status != http.StatusOK || body["note"] == nil {
		t.Fatalf("audit = %d %v; want 200 with a note", status, body)
	}
}
