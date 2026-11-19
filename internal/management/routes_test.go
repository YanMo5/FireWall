package management

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

// TestRouteTableMetadata pins the invariants the router relies on. The table is the
// only place a route can be registered, so these checks cover every endpoint at once:
// a new route with no permission or no audit action cannot slip in.
func TestRouteTableMetadata(t *testing.T) {
	admin := make(map[Permission]bool)
	for _, p := range Permissions(RoleAdmin) {
		admin[p] = true
	}

	seen := make(map[string]bool)
	authenticatedOnly := map[string]bool{"GET /api/v1/auth/session": true, "POST /api/v1/auth/logout": true}
	for _, rt := range (&Server{}).routeTable() {
		if !strings.HasPrefix(rt.pattern, "/api/v1/") && !strings.Contains(rt.pattern, " /api/v1/") {
			t.Errorf("route %q is not under /api/v1/", rt.pattern)
		}
		if rt.handler == nil {
			t.Errorf("route %q has no handler", rt.pattern)
		}
		if seen[rt.pattern] {
			t.Errorf("route %q is registered twice", rt.pattern)
		}
		seen[rt.pattern] = true

		if rt.meta.public && rt.pattern != "POST /api/v1/auth/login" {
			t.Errorf("route %q is public; only login may be", rt.pattern)
		}
		if !rt.meta.public && rt.meta.perm == "" && !authenticatedOnly[rt.pattern] {
			t.Errorf("route %q has no permission and is not one of the two authenticated-only routes", rt.pattern)
		}
		if rt.meta.perm != "" && !admin[rt.meta.perm] {
			t.Errorf("route %q requires %q, which no role holds", rt.pattern, rt.meta.perm)
		}
		if rt.meta.action != "" && rt.meta.resourceType == "" {
			t.Errorf("route %q audits %q without a resource type", rt.pattern, rt.meta.action)
		}
		// Every mutation must be attributable: the generic middleware writes the row,
		// or the handler does it itself with operation-specific detail.
		method := strings.Fields(rt.pattern)[0]
		if !isSafeMethod(method) && rt.meta.action == "" {
			t.Errorf("mutating route %q has no audit action", rt.pattern)
		}
		if rt.meta.selfAudited && rt.meta.action == "" {
			t.Errorf("route %q is self-audited but declares no action", rt.pattern)
		}
		if rt.meta.selfAudited && !rt.meta.public && rt.meta.perm == "" {
			t.Errorf("route %q is self-audited yet requires no permission", rt.pattern)
		}
	}
}

// TestHTTPAuthorizationMatrix drives RBAC over HTTP. The 403-vs-404 distinction is
// deliberate: authorization runs before resource lookup, so a forbidden caller
// cannot learn whether a policy id exists.
func TestHTTPAuthorizationMatrix(t *testing.T) {
	env := newTestEnv(t, nil)
	admin := env.token("admin")
	auditor := env.token("auditor")
	viewer := env.token("viewer")

	cases := []struct {
		name, token, method, path string
		wantStatus                int
	}{
		{"viewer reads policies", viewer, http.MethodGet, "/api/v1/policies", http.StatusOK},
		{"viewer writes policies", viewer, http.MethodPost, "/api/v1/policies", http.StatusForbidden},
		{"viewer validates", viewer, http.MethodPost, "/api/v1/policies/pol_x/validate", http.StatusForbidden},
		{"viewer applies", viewer, http.MethodPost, "/api/v1/policies/pol_x/apply", http.StatusForbidden},
		{"viewer rolls back", viewer, http.MethodPost, "/api/v1/policies/pol_x/rollback", http.StatusForbidden},
		{"viewer reads agents", viewer, http.MethodGet, "/api/v1/agents", http.StatusOK},
		{"viewer reads logs", viewer, http.MethodGet, "/api/v1/logs", http.StatusOK},
		{"viewer reads audit", viewer, http.MethodGet, "/api/v1/audit", http.StatusForbidden},
		{"viewer verifies audit", viewer, http.MethodGet, "/api/v1/audit/verify", http.StatusForbidden},

		{"auditor reads audit", auditor, http.MethodGet, "/api/v1/audit", http.StatusOK},
		{"auditor verifies audit", auditor, http.MethodGet, "/api/v1/audit/verify", http.StatusOK},
		{"auditor reads policies", auditor, http.MethodGet, "/api/v1/policies", http.StatusOK},
		{"auditor writes policies", auditor, http.MethodPost, "/api/v1/policies", http.StatusForbidden},
		{"auditor applies", auditor, http.MethodPost, "/api/v1/policies/pol_x/apply", http.StatusForbidden},

		{"admin reaches a missing policy", admin, http.MethodPost, "/api/v1/policies/pol_x/apply", http.StatusNotFound},
		{"admin rolls back a missing policy", admin, http.MethodPost, "/api/v1/policies/pol_x/rollback", http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Rollback decodes its body before it loads the policy, so even the
			// "missing policy" case has to carry a valid version to reach the lookup.
			var body any = map[string]any{}
			if strings.HasSuffix(tc.path, "/rollback") {
				body = map[string]any{"version": 1}
			}
			status, resp := env.call(tc.method, tc.path, body, tc.token)
			if status != tc.wantStatus {
				t.Fatalf("%s %s as %s = %d %v; want %d",
					tc.method, tc.path, tc.name, status, resp, tc.wantStatus)
			}
			if status == http.StatusForbidden && codeOf(t, resp) != CodeForbidden {
				t.Fatalf("403 body = %v; want code %s", resp, CodeForbidden)
			}
		})
	}

	// A refusal is itself auditable: the middleware writes it with the caller's id.
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Outcome: OutcomeDenied, Limit: 50})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("no denied row was written for the forbidden requests")
	}
	if rows[0].ActorName != "viewer" && rows[0].ActorName != "auditor" {
		t.Fatalf("denied row actor = %q, want the caller's username", rows[0].ActorName)
	}
}

func TestHTTPRollback(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier")
	admin := env.token("admin")

	// A policy that was never applied has nothing to roll back to.
	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/rollback",
		map[string]any{"version": 1}, admin)
	if status != http.StatusConflict || codeOf(t, body) != CodeConflict {
		t.Fatalf("rollback of a %s policy = %d %v; want 409 %s", pol.Status, status, body, CodeConflict)
	}

	ctx := context.Background()
	if err := env.store.SetPolicyStatus(ctx, pol.ID, PolicyDryRunOK, PolicyApplying); err != nil {
		t.Fatalf("set applying: %v", err)
	}
	if err := env.store.SetPolicyStatus(ctx, pol.ID, PolicyApplying, PolicyApplied); err != nil {
		t.Fatalf("set applied: %v", err)
	}
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 2)
	ap := &fakeApplier{}
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{"agt_1": ap}}

	// A version that was never stored must be refused before anything is contacted.
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/rollback",
		map[string]any{"version": 9, "agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusNotFound || codeOf(t, body) != CodeNotFound {
		t.Fatalf("rollback to a missing version = %d %v; want 404", status, body)
	}
	if len(ap.rollbacks) != 0 {
		t.Fatalf("a refused rollback contacted the agent: %v", ap.rollbacks)
	}

	status, body = env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/rollback",
		map[string]any{"version": 1, "agentIds": []string{"agt_1"}, "reason": "bad rules"}, admin)
	if status != http.StatusOK {
		t.Fatalf("rollback = %d %v; want 200", status, body)
	}
	if len(ap.rollbacks) != 1 || ap.rollbacks[0] != "1" {
		t.Fatalf("rollbacks = %v, want one restore of version 1", ap.rollbacks)
	}
	if body["version"] != float64(1) {
		t.Fatalf("rollback response version = %v, want 1", body["version"])
	}
	results, _ := body["results"].([]any)
	if len(results) != 1 || results[0].(map[string]any)["ok"] != true {
		t.Fatalf("rollback results = %v; want one ok agent", body["results"])
	}
	head, err := env.store.PolicyByID(ctx, pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyRolledBack {
		t.Fatalf("head status = %s, want rolled_back", head.Status)
	}
	assign, err := env.store.AgentPolicy(ctx, "agt_1", pol.ID)
	if err != nil {
		t.Fatalf("assignment: %v", err)
	}
	if assign.Status != AssignmentRolledBack {
		t.Fatalf("assignment status = %s, want rolled_back", assign.Status)
	}

	rows, _, err := env.store.ListAudit(ctx, AuditFilter{Action: ActionPolicyRollback, Limit: 20})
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
		}
	}
	if started != 1 || done != 1 {
		t.Fatalf("rollback audit rows = %d started / %d succeeded, want 1/1", started, done)
	}
	if res, err := env.store.VerifyAudit(ctx); err != nil || !res.OK {
		t.Fatalf("audit chain after rollback = %+v, %v", res, err)
	}
}

// readAPIDoc returns the operator-facing API document. Two tests keep it honest:
// the endpoint table must cover every route, and the RBAC table must match Matrix().
func readAPIDoc(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "management-api.md"))
	if err != nil {
		t.Fatalf("read docs/management-api.md: %v", err)
	}
	return string(raw)
}

// TestEveryRouteIsDocumented: an endpoint that is not in the operator document is
// invisible to whoever is on call, so documentation coverage is part of the contract.
func TestEveryRouteIsDocumented(t *testing.T) {
	doc := readAPIDoc(t)
	lines := strings.Split(doc, "\n")
	for _, rt := range (&Server{}).routeTable() {
		method, path, ok := strings.Cut(rt.pattern, " ")
		if !ok {
			t.Fatalf("route %q has no method", rt.pattern)
		}
		found := false
		for _, line := range lines {
			if strings.Contains(line, "`"+method+"`") && strings.Contains(line, "`"+path+"`") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route %q is not documented: docs/management-api.md needs a row with `%s` and `%s`",
				rt.pattern, method, path)
		}
	}
}

// TestRBACMatrixMatchesDocumentation parses the table between the rbac markers and
// compares it with Matrix(): the document tells an operator what a role may do, the
// code is what the API enforces, and a permission added to one but not the other is
// a security bug in whichever direction it drifts.
func TestRBACMatrixMatchesDocumentation(t *testing.T) {
	doc := readAPIDoc(t)
	const begin, end = "<!-- rbac:begin -->", "<!-- rbac:end -->"
	start := strings.Index(doc, begin)
	stop := strings.Index(doc, end)
	if start < 0 || stop < start {
		t.Fatalf("docs/management-api.md is missing the %q/%q markers", begin, end)
	}

	roles := Roles()
	var header []string
	rows := make(map[Permission]map[Role]bool, len(roles)*4)
	for _, line := range strings.Split(doc[start+len(begin):stop], "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if header == nil {
			header = cells
			continue
		}
		if len(cells) != len(header) || strings.HasPrefix(cells[0], "---") {
			continue
		}
		perm := Permission(strings.Trim(cells[0], "`"))
		if perm == "" {
			t.Fatalf("documented row %q has no permission name", line)
		}
		if _, dup := rows[perm]; dup {
			t.Fatalf("permission %q is documented twice", perm)
		}
		granted := make(map[Role]bool, len(roles))
		for i, role := range roles {
			switch cells[i+1] {
			case "✓":
				granted[role] = true
			case "-":
			default:
				t.Fatalf("cell for %q/%q is %q, want ✓ or -", perm, role, cells[i+1])
			}
		}
		rows[perm] = granted
	}

	if len(header) != len(roles)+1 {
		t.Fatalf("RBAC table has %d columns, want one permission column plus %d roles: %v",
			len(header), len(roles), header)
	}
	for i, role := range roles {
		if header[i+1] != string(role) {
			t.Fatalf("RBAC column %d is %q, want role %q (columns follow Roles() order)", i+1, header[i+1], role)
		}
	}

	all := []Permission{
		PermPolicyRead, PermPolicyWrite, PermPolicyValidate, PermPolicyApply,
		PermPolicyRollback, PermAgentRead, PermLogRead, PermAuditRead,
	}
	if len(rows) != len(all) {
		t.Errorf("documented %d permissions, want %d: %v", len(rows), len(all), rows)
	}
	for _, perm := range all {
		granted, ok := rows[perm]
		if !ok {
			t.Errorf("permission %q is not documented", perm)
			continue
		}
		for _, role := range roles {
			if want := Can(role, perm); granted[role] != want {
				t.Errorf("%s/%s: doc says %v, Matrix says %v", role, perm, granted[role], want)
			}
		}
	}
}
