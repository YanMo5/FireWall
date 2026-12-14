package api

import (
	"context"
	"testing"
)

func TestVerifyAuditCacheInvalidatesOnAppend(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	if _, err := st.AppendAudit(ctx, AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if v, err := st.VerifyAudit(ctx); err != nil || !v.OK || v.Entries != 1 {
		t.Fatalf("first verify = %+v, %v", v, err)
	}
	if _, err := st.AppendAudit(ctx, AuditEntry{Action: "second", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if v, err := st.VerifyAudit(ctx); err != nil || !v.OK || v.Entries != 2 {
		t.Fatalf("cached verify must invalidate on append: %+v, %v", v, err)
	}
}

func TestLoginAuditCarriesAuthenticatedActor(t *testing.T) {
	env := newTestEnv(t, nil)
	_ = env.token("admin")
	user, err := env.store.UserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatalf("admin: %v", err)
	}
	rows, _, err := env.store.ListAudit(context.Background(), AuditFilter{Action: ActionLogin, Outcome: OutcomeSucceeded, Limit: 10})
	if err != nil || len(rows) == 0 {
		t.Fatalf("login audit rows = %d, %v", len(rows), err)
	}
	row := rows[0]
	if row.ActorID != user.ID || row.ActorRole != RoleAdmin || row.StatusCode != 200 || row.ResourceID != user.ID {
		t.Fatalf("successful login audit = %+v; want actor=%s role=admin status=200 resource=%s", row, user.ID, user.ID)
	}
}

func TestAuditFiltersAndCount(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	rows := []AuditEntry{
		{Action: ActionLogin, Outcome: OutcomeFailed, ActorName: "alice", ActorRole: RoleAdmin, SourceIP: "10.0.0.1", RequestID: "req-1", Path: "/api/v1/auth/login", Method: "POST", StatusCode: 401},
		{Action: ActionLogin, Outcome: OutcomeSucceeded, ActorName: "alice", ActorRole: RoleAdmin, SourceIP: "10.0.0.2", RequestID: "req-2", Path: "/api/v1/auth/login", Method: "POST", StatusCode: 200},
		{Action: ActionPolicyApply, Outcome: OutcomeStarted, ActorName: "bob", ActorRole: RoleAdmin, SourceIP: "10.0.0.1", RequestID: "req-3", Path: "/api/v1/policies/pol_1/apply", Method: "POST", StatusCode: 202},
	}
	for _, row := range rows {
		if _, err := st.AppendAudit(ctx, row); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	cases := []struct {
		name string
		f    AuditFilter
		want int64
	}{
		{"by request id", AuditFilter{RequestID: "req-2"}, 1},
		{"by source", AuditFilter{SourceIP: "10.0.0.1"}, 2},
		{"by path", AuditFilter{Path: "/api/v1/auth/login"}, 2},
		{"by status", AuditFilter{StatusCode: 401}, 1},
		{"by role", AuditFilter{ActorRole: RoleAdmin}, 3},
		{"by method", AuditFilter{Method: "POST"}, 3},
	}
	for _, tc := range cases {
		n, err := st.CountAudit(ctx, tc.f)
		if err != nil || n != tc.want {
			t.Fatalf("%s count = %d, %v; want %d", tc.name, n, err, tc.want)
		}
	}

	desc, next, err := st.ListAudit(ctx, AuditFilter{Descending: true, Limit: 1})
	if err != nil || len(desc) != 1 || desc[0].RequestID != "req-3" || next == "" {
		t.Fatalf("descending first page = %+v, %v, next=%q; want req-3", desc, err, next)
	}
	page2, next2, err := st.ListAudit(ctx, AuditFilter{Descending: true, Limit: 1, Cursor: next})
	if err != nil || len(page2) != 1 || page2[0].RequestID != "req-2" || next2 == "" {
		t.Fatalf("descending second page = %+v, %v, next=%q; want req-2", page2, err, next2)
	}
	page3, next3, err := st.ListAudit(ctx, AuditFilter{Descending: true, Limit: 1, Cursor: next2})
	if err != nil || len(page3) != 1 || page3[0].RequestID != "req-1" || next3 != "" {
		t.Fatalf("descending third page = %+v, %v, next=%q; want req-1 and no next", page3, err, next3)
	}
}
