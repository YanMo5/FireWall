package api

import (
	"context"
	"testing"
	"time"
)

func findModule(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	mods, _ := body["modules"].([]any)
	for _, m := range mods {
		row, _ := m.(map[string]any)
		if row["id"] == id {
			return row
		}
	}
	t.Fatalf("module %s not found in %v", id, body)
	return nil
}

func TestProtectionModulesCoverAllTwentyThree(t *testing.T) {
	env := newTestEnv(t, nil)
	viewer := env.token("viewer")
	status, body := env.call("GET", "/api/v1/protection/modules", nil, viewer)
	if status != 200 {
		t.Fatalf("modules = %d %v", status, body)
	}
	mods, _ := body["modules"].([]any)
	if len(mods) != 23 {
		t.Fatalf("modules = %d, want 23", len(mods))
	}
	ips := findModule(t, body, "11")
	if ips["status"] != "external" || ips["manualRequired"] != true {
		t.Fatalf("IPS module = %v", ips)
	}
	if ips["verification"] != "pending" {
		t.Fatalf("IPS verification = %v, want pending", ips["verification"])
	}
	summary, _ := body["summary"].(map[string]any)
	if summary["manualPending"] == float64(0) {
		t.Fatalf("manual queue should be non-empty: %v", summary)
	}

	status, detail := env.call("GET", "/api/v1/protection/modules/11", nil, viewer)
	if status != 200 {
		t.Fatalf("module detail = %d %v", status, detail)
	}
	checks, _ := detail["checks"].([]any)
	if len(checks) == 0 {
		t.Fatal("module page must carry a manual checklist")
	}
}

func TestProtectionVerifyIsAuditedAndRoleGated(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	viewer := env.token("viewer")

	status, _ := env.call("POST", "/api/v1/protection/modules/11/verify", map[string]any{
		"decision": "confirmed", "note": "已核对 IPS 传感器与特征库，告警链路正常",
	}, viewer)
	if status != 403 {
		t.Fatalf("viewer verify = %d, want 403", status)
	}

	status, body := env.call("POST", "/api/v1/protection/modules/11/verify", map[string]any{
		"decision": "confirmed", "note": "短",
	}, admin)
	if status != 422 {
		t.Fatalf("short note = %d %v, want 422", status, body)
	}

	status, body = env.call("POST", "/api/v1/protection/modules/11/verify", map[string]any{
		"decision": "confirmed", "note": "已核对 IPS 传感器与特征库，告警链路正常",
	}, admin)
	if status != 200 {
		t.Fatalf("confirm = %d %v", status, body)
	}
	if body["verification"] != "confirmed" {
		t.Fatalf("verification = %v, want confirmed", body["verification"])
	}
	history, _ := body["history"].([]any)
	if len(history) != 1 {
		t.Fatalf("history = %v", history)
	}

	audit, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: "protection.verify", Limit: 10})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	// The route is now fail-closed: a started row precedes the verification and a
	// succeeded row follows it. Both must name the module.
	if len(audit) != 2 || audit[0].ResourceID != "11" || audit[1].ResourceID != "11" {
		t.Fatalf("verification audit = %v", audit)
	}
	if audit[0].Outcome != OutcomeStarted || audit[1].Outcome != OutcomeSucceeded {
		t.Fatalf("verification audit outcomes = %q/%q", audit[0].Outcome, audit[1].Outcome)
	}
}

func TestProtectionVerificationGoesStaleWhenEvidenceChanges(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	now := env.srv.now()
	if err := env.store.PutVerification(ctx, Verification{
		ID: "ver_old", ModuleID: "1", Decision: VerificationConfirmed,
		Note: "旧证据的人工复核", EvidenceHash: "sha256:old",
		CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("seed verification: %v", err)
	}
	status, body := env.call("GET", "/api/v1/protection/modules/1", nil, env.token("viewer"))
	if status != 200 {
		t.Fatalf("module = %d %v", status, body)
	}
	if body["verification"] != "stale" {
		t.Fatalf("verification = %v, want stale", body["verification"])
	}
	hist, _ := body["history"].([]any)
	if len(hist) != 1 {
		t.Fatalf("history = %v", hist)
	}
	row := hist[0].(map[string]any)
	if row["stale"] != true {
		t.Fatalf("history row = %v", row)
	}
}

func TestVerificationsSurviveSnapshot(t *testing.T) {
	m := NewMemoryStore(nil)
	ctx := context.Background()
	row := Verification{
		ID: "ver_1", ModuleID: "9", Decision: VerificationConfirmed,
		Note: "快照持久化测试", EvidenceHash: "sha256:x",
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := m.PutVerification(ctx, row); err != nil {
		t.Fatalf("put: %v", err)
	}
	data, err := m.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	loaded, err := LoadSnapshot(data, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got, err := loaded.ListVerifications(ctx, "9")
	if err != nil || len(got) != 1 || got[0].ID != "ver_1" {
		t.Fatalf("round-trip = %v, %v", got, err)
	}
}
