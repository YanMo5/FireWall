package management

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

const otherPassword = "another-strong-password"

// TestUserLifecycleAndImmediateEffect pins the whole identity path: create, log in,
// demote (403 on the very next request), disable (401), revoke (401).
func TestUserLifecycleAndImmediateEffect(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")

	status, body := env.call(http.MethodPost, "/api/v1/users",
		map[string]any{"username": "ops1", "password": otherPassword, "role": "admin"}, admin)
	if status != http.StatusCreated {
		t.Fatalf("create user = %d %v", status, body)
	}
	id := body["id"].(string)

	tok := env.loginAs(t, "ops1", otherPassword)
	if status, body := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": map[string]any{}}, tok); status != http.StatusBadRequest && status != http.StatusUnprocessableEntity {
		t.Fatalf("new admin should reach the policy handler, got %d %v", status, body)
	}

	// Demotion must bite on the next request, and must revoke the session.
	status, body = env.call(http.MethodPatch, "/api/v1/users/"+id, map[string]any{"role": "viewer"}, admin)
	if status != http.StatusOK || body["revokedSessions"].(float64) < 1 {
		t.Fatalf("demote = %d %v", status, body)
	}
	if status, _ := env.call(http.MethodPost, "/api/v1/policies",
		map[string]any{"document": map[string]any{}}, tok); status != http.StatusUnauthorized {
		t.Fatalf("revoked session still works: %d", status)
	}

	// A disabled account cannot sign in at all.
	if status, _ := env.call(http.MethodPatch, "/api/v1/users/"+id, map[string]any{"disabled": true}, admin); status != http.StatusOK {
		t.Fatalf("disable = %d", status)
	}
	if st, _ := env.login("ops1", otherPassword); st != http.StatusUnauthorized {
		t.Fatalf("disabled account login = %d, want 401", st)
	}
}

// TestIdentityGuards pins the two ways an operator could lock the deployment out.
func TestIdentityGuards(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	users, err := env.store.ListUsers(context.Background())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var adminID string
	for _, u := range users {
		if u.Username == "admin" {
			adminID = u.ID
		}
	}
	if status, body := env.call(http.MethodPatch, "/api/v1/users/"+adminID, map[string]any{"role": "viewer"}, admin); status != http.StatusConflict {
		t.Fatalf("demoting the last admin = %d %v, want 409", status, body)
	}
	if status, body := env.call(http.MethodDelete, "/api/v1/users/"+adminID, nil, admin); status != http.StatusConflict {
		t.Fatalf("deleting yourself = %d %v, want 409", status, body)
	}

	// A viewer must not be able to manage identities at all.
	viewer := env.token("viewer")
	if status, body := env.call(http.MethodPost, "/api/v1/users",
		map[string]any{"username": "x", "password": otherPassword, "role": "viewer"}, viewer); status != http.StatusForbidden {
		t.Fatalf("viewer create user = %d %v", status, body)
	}
}

// TestIdentityIsAudited pins that identity changes leave a row with the actor.
func TestIdentityIsAudited(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	if status, body := env.call(http.MethodPost, "/api/v1/users",
		map[string]any{"username": "audited1", "password": otherPassword, "role": "viewer"}, admin); status != http.StatusCreated {
		t.Fatalf("create = %d %v", status, body)
	}
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: ActionUserCreate, Limit: 10})
	if err != nil || len(rows) == 0 {
		t.Fatalf("no user.create audit row: %v %v", rows, err)
	}
	if rows[0].ActorName != "admin" {
		t.Fatalf("audit row lacks the actor: %+v", rows[0])
	}
	// The route writes a "started" row before the handler and a completion row
	// after it; the target name lands in the completion row's detail.
	found := false
	for _, row := range rows {
		if row.ResourceID == "audited1" && strings.Contains(row.Detail, "viewer") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit row names the created account and its role: %+v", rows)
	}
}
