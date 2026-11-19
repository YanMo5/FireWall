package management

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestHardeningIsEditableAndAudited pins the console contract: an admin can read
// and weaken the profile, the response names what is off, and the change leaves an
// audit row that says which protection was disabled.
func TestHardeningIsEditableAndAudited(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")

	status, body := env.call(http.MethodGet, "/api/v1/hardening", nil, admin)
	if status != http.StatusOK || body["disabledCount"] != float64(0) {
		t.Fatalf("get = %d %v", status, body)
	}

	// An unenforceable profile is refused, not silently stored.
	bad := map[string]any{"invalidDrop": true, "synRatePerSecond": 100, "synBurst": 0,
		"sourceRatePerSecond": 50, "sourceBurst": 100, "sourceMaxConns": 200}
	if status, body := env.call(http.MethodPut, "/api/v1/hardening", bad, admin); status != http.StatusUnprocessableEntity {
		t.Fatalf("invalid profile = %d %v, want 422", status, body)
	}

	good := map[string]any{"invalidDrop": true, "synRatePerSecond": 0, "synBurst": 0,
		"sourceRatePerSecond": 50, "sourceBurst": 100, "sourceMaxConns": 200}
	status, body = env.call(http.MethodPut, "/api/v1/hardening", good, admin)
	if status != http.StatusOK {
		t.Fatalf("put = %d %v", status, body)
	}
	off, _ := body["disabled"].([]any)
	if len(off) != 1 || off[0] != "syn-rate" {
		t.Fatalf("disabled = %v", body["disabled"])
	}
	if body["updatedBy"] != "admin" {
		t.Fatalf("updatedBy = %v", body["updatedBy"])
	}

	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: "hardening.update", Limit: 10})
	if err != nil || len(rows) == 0 {
		t.Fatalf("no hardening.update audit row: %v %v", rows, err)
	}
	found := false
	for _, row := range rows {
		if strings.Contains(row.Detail, "syn-rate") && row.ActorName == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit row does not name the disabled protection: %+v", rows)
	}

	// The stored value is what the next read returns.
	if status, body := env.call(http.MethodGet, "/api/v1/hardening", nil, admin); status != http.StatusOK || body["synRatePerSecond"] != float64(0) {
		t.Fatalf("reload = %d %v", status, body)
	}
}

// TestHardeningRequiresAdmin pins that a viewer cannot weaken a host's protection.
func TestHardeningRequiresAdmin(t *testing.T) {
	env := newTestEnv(t, nil)
	viewer := env.token("viewer")
	if status, _ := env.call(http.MethodGet, "/api/v1/hardening", nil, viewer); status != http.StatusForbidden {
		t.Fatalf("viewer get = %d, want 403", status)
	}
	if status, _ := env.call(http.MethodPut, "/api/v1/hardening", map[string]any{"invalidDrop": false}, viewer); status != http.StatusForbidden {
		t.Fatalf("viewer put = %d, want 403", status)
	}
}
