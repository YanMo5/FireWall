package api

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// seedPolicy gates a document and stores it as version 1, exactly like
// handleCreatePolicy does, without going through HTTP.
func seedPolicy(t *testing.T, st Store, name string) Policy {
	t.Helper()
	res, apiErr := runGates(validDocJSON(t, name))
	if apiErr != nil {
		t.Fatalf("seed policy %q: gates refused a valid document: %v (%v)", name, apiErr, apiErr.Details)
	}
	now := time.Now().UTC()
	p := newPolicyRow(res, defaultTargets(), "alice", now)
	if err := st.CreatePolicy(context.Background(), p, newVersionRow(p, res, "alice", now)); err != nil {
		t.Fatalf("seed policy %q: %v", name, err)
	}
	return p
}

func TestMemoryStoreCreateUserIsUnique(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	u := User{ID: "usr_1", Username: "alice", PasswordHash: "hash", Role: RoleAdmin}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := st.CreateUser(ctx, User{ID: "usr_2", Username: "alice", Role: RoleViewer}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate username must be ErrConflict, got %v", err)
	}
	got, err := st.UserByUsername(ctx, "alice")
	if err != nil || got.ID != "usr_1" {
		t.Fatalf("UserByUsername = %+v, %v", got, err)
	}
	if got.CreatedAt.IsZero() {
		t.Fatal("CreateUser must stamp CreatedAt")
	}
	if _, err := st.UserByUsername(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user must be ErrNotFound, got %v", err)
	}
}

func TestMemoryStoreMarkLogin(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	if err := st.CreateUser(ctx, User{ID: "usr_1", Username: "alice", Role: RoleAdmin}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	if err := st.MarkLogin(ctx, "usr_1", at); err != nil {
		t.Fatalf("mark login: %v", err)
	}
	u, _ := st.UserByUsername(ctx, "alice")
	if u.LastLoginAt == nil || !u.LastLoginAt.Equal(at) {
		t.Fatalf("LastLoginAt = %v, want %v", u.LastLoginAt, at)
	}
	if err := st.MarkLogin(ctx, "usr_missing", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mark login for an unknown id must be ErrNotFound, got %v", err)
	}
}

func TestMemoryStorePolicyLifecycle(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	st := NewMemoryStore(nil)
	p := seedPolicy(t, st, "web-tier")

	// A name is unique across policies: two rows named web-tier would make
	// "apply the policy called web-tier" ambiguous.
	dup := p
	dup.ID, dup.Version = "pol_dup", 1
	if err := st.CreatePolicy(ctx, dup, PolicyVersion{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name must be ErrConflict, got %v", err)
	}

	// Version numbers are gapless: a new policy starts at 1.
	skipped := p
	skipped.ID, skipped.Version = "pol_skipped", 2
	if err := st.CreatePolicy(ctx, skipped, PolicyVersion{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("creating at version 2 must be ErrConflict, got %v", err)
	}

	// A lost update is refused rather than silently overwriting version 1.
	next := p
	next.Version, next.Status = 2, PolicyValidated
	next.UpdatedAt = time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := st.UpdatePolicy(ctx, next, PolicyVersion{}); err != nil {
		t.Fatalf("update to v2: %v", err)
	}
	if err := st.UpdatePolicy(ctx, next, PolicyVersion{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("rewriting v2 must be ErrConflict, got %v", err)
	}

	head, err := st.PolicyByID(ctx, p.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Version != 2 || head.Status != PolicyValidated {
		t.Fatalf("head = v%d/%s, want v2/validated", head.Version, head.Status)
	}
	if !head.UpdatedAt.Equal(at) {
		t.Fatalf("UpdatedAt = %v, want the value the caller wrote %v", head.UpdatedAt, at)
	}
	byName, err := st.PolicyByName(ctx, "web-tier")
	if err != nil || byName.ID != p.ID {
		t.Fatalf("PolicyByName = %+v, %v", byName, err)
	}
	if _, err := st.PolicyByName(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown name must be ErrNotFound, got %v", err)
	}

	// The gate order is enforced by the store, not by a handler remembering to
	// check: "applied" is unreachable straight from "validated".
	if err := st.SetPolicyStatus(ctx, p.ID, PolicyValidated, PolicyApplied); !errors.Is(err, ErrConflict) {
		t.Fatalf("validated -> applied must be refused, got %v", err)
	}
	if err := st.SetPolicyStatus(ctx, p.ID, PolicyDryRunOK, PolicyDraft); err == nil {
		t.Fatal("a transition whose from-status is not the current one must fail")
	}
	if err := st.SetPolicyStatus(ctx, p.ID, PolicyValidated, PolicyDryRunOK); err != nil {
		t.Fatalf("validated -> dry_run_ok: %v", err)
	}

	// The validation report is stored against the exact version, which is what
	// makes "this checksum passed L4" an auditable fact rather than a memory.
	val := Validation{Layers: []string{LayerL1, LayerL4}, OK: true, Checksum: "sha256:abc"}
	if err := st.RecordValidation(ctx, p.ID, 2, val); err != nil {
		t.Fatalf("record validation: %v", err)
	}
	if err := st.RecordValidation(ctx, p.ID, 9, val); !errors.Is(err, ErrNotFound) {
		t.Fatalf("validation for a missing version must be ErrNotFound, got %v", err)
	}
	v2, err := st.PolicyVersion(ctx, p.ID, 2)
	if err != nil {
		t.Fatalf("policy version 2: %v", err)
	}
	var stored Validation
	if err := json.Unmarshal([]byte(v2.Validation), &stored); err != nil {
		t.Fatalf("stored validation is not JSON (%q): %v", v2.Validation, err)
	}
	if !stored.OK || stored.Checksum != "sha256:abc" || stored.RunAt.IsZero() {
		t.Fatalf("stored validation = %+v", stored)
	}

	versions, err := st.ListPolicyVersions(ctx, p.ID)
	if err != nil {
		t.Fatalf("list versions: %v", err)
	}
	if len(versions) != 2 || versions[0].Version != 2 || versions[1].Version != 1 {
		t.Fatalf("versions must be newest first, got %+v", versions)
	}
}

func TestMemoryStoreListPoliciesPages(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	for _, name := range []string{"alpha", "beta", "gamma"} {
		seedPolicy(t, st, name)
	}

	page1, cursor, err := st.ListPolicies(ctx, PolicyFilter{Limit: 2})
	if err != nil {
		t.Fatalf("page 1: %v", err)
	}
	if len(page1) != 2 || cursor == "" {
		t.Fatalf("page 1 = %d rows, cursor %q; want 2 rows and a cursor", len(page1), cursor)
	}
	page2, cursor2, err := st.ListPolicies(ctx, PolicyFilter{Limit: 2, Cursor: cursor})
	if err != nil {
		t.Fatalf("page 2: %v", err)
	}
	if len(page2) != 1 || cursor2 != "" {
		t.Fatalf("page 2 = %d rows, cursor %q; want 1 row and no cursor", len(page2), cursor2)
	}
	if page1[0].ID == page2[0].ID {
		t.Fatal("paging returned the same row twice")
	}
	if _, _, err := st.ListPolicies(ctx, PolicyFilter{Cursor: "not-base64!"}); err == nil {
		t.Fatal("an invalid cursor must be an error, not a silent restart from the beginning")
	}

	byName, _, err := st.ListPolicies(ctx, PolicyFilter{Name: "BET"})
	if err != nil || len(byName) != 1 || byName[0].Name != "beta" {
		t.Fatalf("name filter = %+v, %v; want the single beta policy", byName, err)
	}
}

func TestTouchAgentPreservesApplyEvidence(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	a := Agent{
		ID: "agt_local", Hostname: "h", OS: platform.TargetLinux, Status: AgentOnline,
		AppliedVersion: 7, RulesetFingerprint: "sha256:abc", RulesetChecksum: "sha256:def",
		PolicyID: "pol_x", EnrolledAt: time.Now().UTC(),
	}
	if err := st.UpsertAgent(ctx, a); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := st.TouchAgent(ctx, a.ID, a.EnrolledAt.Add(time.Minute), AgentOffline); err != nil {
		t.Fatalf("touch: %v", err)
	}
	got, err := st.AgentByID(ctx, a.ID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got.AppliedVersion != 7 || got.RulesetFingerprint != "sha256:abc" || got.PolicyID != "pol_x" {
		t.Fatalf("heartbeat erased apply evidence: %+v", got)
	}
	if got.Status != AgentOffline {
		t.Fatalf("status = %q, want offline", got.Status)
	}
	if err := st.TouchAgent(ctx, "missing", time.Now(), AgentOnline); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch missing = %v, want ErrNotFound", err)
	}
}

func TestMemoryStoreAgentsAndAssignments(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	seedPolicy(t, st, "web-tier")

	for _, a := range []Agent{
		{ID: "agt_b", Hostname: "b", OS: platform.TargetWindows, Status: AgentOnline},
		{ID: "agt_a", Hostname: "a", OS: platform.TargetLinux, Status: AgentOnline},
	} {
		if err := st.UpsertAgent(ctx, a); err != nil {
			t.Fatalf("upsert agent %s: %v", a.ID, err)
		}
	}
	agents, err := st.ListAgents(ctx)
	if err != nil || len(agents) != 2 || agents[0].ID != "agt_a" {
		t.Fatalf("ListAgents = %+v, %v; want agt_a first", agents, err)
	}
	if _, err := st.AgentByID(ctx, "agt_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown agent must be ErrNotFound, got %v", err)
	}
	if err := st.UpsertAgentPolicy(ctx, AgentPolicy{AgentID: "agt_missing", PolicyID: "pol_x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("assignment for an unknown agent must be ErrNotFound, got %v", err)
	}

	ap := AgentPolicy{AgentID: "agt_a", PolicyID: "pol_1", Version: 3, Status: AssignmentApplied}
	if err := st.UpsertAgentPolicy(ctx, ap); err != nil {
		t.Fatalf("upsert assignment: %v", err)
	}
	got, err := st.AgentPolicy(ctx, "agt_a", "pol_1")
	if err != nil || got.Version != 3 {
		t.Fatalf("AgentPolicy = %+v, %v", got, err)
	}
	ap.Version = 4
	if err := st.UpsertAgentPolicy(ctx, ap); err != nil {
		t.Fatalf("re-upsert assignment: %v", err)
	}
	rows, err := st.ListAgentPolicies(ctx, "agt_a")
	if err != nil || len(rows) != 1 || rows[0].Version != 4 {
		t.Fatalf("ListAgentPolicies = %+v, %v; want one row at v4", rows, err)
	}
	if _, err := st.AgentPolicy(ctx, "agt_a", "pol_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing assignment must be ErrNotFound, got %v", err)
	}
}

func TestMemoryStoreLogsFiltersAndPaging(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	base := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	entries := []LogEntry{
		{LogEvent: platform.LogEvent{Timestamp: base.Format(time.RFC3339), AgentID: "agt_a", Policy: "web", Action: "deny", RuleID: "r1"}},
		{LogEvent: platform.LogEvent{Timestamp: base.Add(time.Minute).Format(time.RFC3339), AgentID: "agt_a", Policy: "web", Action: "allow", RuleID: "r2"}},
		{LogEvent: platform.LogEvent{Timestamp: base.Add(2 * time.Minute).Format(time.RFC3339), AgentID: "agt_b", Policy: "db", Action: "deny", RuleID: "r3"}},
		{LogEvent: platform.LogEvent{Timestamp: "not-a-timestamp", AgentID: "agt_b", Policy: "db", Action: "deny"}},
	}
	if err := st.AppendLogs(ctx, entries); err != nil {
		t.Fatalf("append logs: %v", err)
	}
	all, _, err := st.ListLogs(ctx, LogFilter{})
	if err != nil || len(all) != 4 {
		t.Fatalf("unfiltered = %d rows, %v; want 4", len(all), err)
	}
	for i, e := range all {
		if e.ID != int64(i+1) {
			t.Fatalf("log %d has id %d; AppendLogs must assign increasing ids", i, e.ID)
		}
	}

	if byAgent, _, _ := st.ListLogs(ctx, LogFilter{AgentID: "agt_a"}); len(byAgent) != 2 {
		t.Fatalf("agent filter returned %d rows, want 2", len(byAgent))
	}
	if byAction, _, _ := st.ListLogs(ctx, LogFilter{Action: "DENY"}); len(byAction) != 3 {
		t.Fatalf("action filter must be case-insensitive: got %d rows, want 3", len(byAction))
	}

	// The window excludes the unparseable row: it cannot be proven to fall inside.
	if windowed, _, _ := st.ListLogs(ctx, LogFilter{From: base, To: base.Add(time.Minute)}); len(windowed) != 2 {
		t.Fatalf("window filter returned %d rows, want 2", len(windowed))
	}

	page1, cursor, _ := st.ListLogs(ctx, LogFilter{Limit: 3})
	page2, cursor2, _ := st.ListLogs(ctx, LogFilter{Limit: 3, Cursor: cursor})
	if len(page1) != 3 || len(page2) != 1 || cursor2 != "" {
		t.Fatalf("paging = %d/%d rows, trailing cursor %q", len(page1), len(page2), cursor2)
	}
	if page1[0].ID == page2[0].ID {
		t.Fatal("paging returned the same row twice")
	}
}

func TestMemoryStoreAuditChainIsConcurrencySafe(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)

	const writers, perWriter = 8, 10
	var wg sync.WaitGroup
	wg.Add(writers)
	for w := 0; w < writers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, err := st.AppendAudit(ctx, AuditEntry{
					Action: ActionPolicyUpdate, ResourceType: "policy", ResourceID: "pol_1",
					Outcome: OutcomeSucceeded, ActorID: "usr_1", ActorName: "alice", ActorRole: RoleAdmin,
				}); err != nil {
					t.Errorf("append audit: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	res, err := st.VerifyAudit(ctx)
	if err != nil {
		t.Fatalf("verify audit: %v", err)
	}
	if !res.OK || res.Entries != writers*perWriter {
		t.Fatalf("chain = %+v, want %d verifiable entries", res, writers*perWriter)
	}

	rows, _, err := st.ListAudit(ctx, AuditFilter{Limit: 200})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for i, e := range rows {
		if e.Seq != int64(i+1) {
			t.Fatalf("row %d has seq %d: the chain must be gapless and ordered", i, e.Seq)
		}
		if e.PrevHash == e.Hash {
			t.Fatalf("row %d links to itself; the prev_hash was not sealed", e.Seq)
		}
	}
}

func TestVerifyChainDetectsTampering(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	for i := 0; i < 5; i++ {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: ActionPolicyApply, Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	// An edited row no longer matches its own hash.
	st.audit[2].Outcome = OutcomeAborted
	res, err := st.VerifyAudit(ctx)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if res.OK {
		t.Fatal("editing a row must break the chain")
	}
	if res.FirstBrokenSeq != 3 {
		t.Fatalf("FirstBrokenSeq = %d, want 3", res.FirstBrokenSeq)
	}

	// A deleted row breaks the link even though every remaining hash is valid.
	fresh := NewMemoryStore(nil)
	for i := 0; i < 5; i++ {
		if _, err := fresh.AppendAudit(ctx, AuditEntry{Action: ActionPolicyApply, Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	fresh.audit = append(fresh.audit[:2], fresh.audit[3:]...)
	if res, _ := fresh.VerifyAudit(ctx); res.OK {
		t.Fatal("deleting a row must break the chain")
	}
}
