package management

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// The store contract. Every backend must pass this suite unchanged; that is what
// makes "swap MemoryStore for PostgreSQL" a one-line change instead of a rewrite.
// It is deliberately written against the Store port only, so a backend cannot
// special-case the tests.
//
// Run it against a new backend by adding one entry to backends below.
var backends = []struct {
	name string
	open func(t *testing.T) Store
}{
	{"memory", func(t *testing.T) Store { return NewMemoryStore(nil) }},
	{"file", func(t *testing.T) Store {
		s, err := OpenFileStore(filepath.Join(t.TempDir(), "state", "store.json"), nil)
		if err != nil {
			t.Fatalf("open file store: %v", err)
		}
		return s
	}},
}

func TestStoreContract(t *testing.T) {
	for _, b := range backends {
		t.Run(b.name, func(t *testing.T) {
			runStoreContract(t, b.open(t))
		})
	}
}

func runStoreContract(t *testing.T, st Store) {
	ctx := context.Background()
	now := time.Now().UTC()

	// Users: create, duplicate refused, lookup by name and id.
	hash, err := HashPassword("a-long-enough-password")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	u := User{ID: "u1", Username: "alice", PasswordHash: hash, Role: RoleAdmin, CreatedAt: now}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := st.CreateUser(ctx, u); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate user = %v, want ErrConflict", err)
	}
	if got, err := st.UserByID(ctx, "u1"); err != nil || got.Username != "alice" {
		t.Fatalf("user by id = %+v, %v", got, err)
	}
	if _, err := st.UserByID(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user = %v, want ErrNotFound", err)
	}

	// Policies: version gaplessness and the status transition table.
	p := Policy{ID: "p1", Name: "web", Version: 1, Status: PolicyDraft, CreatedAt: now, UpdatedAt: now}
	if err := st.CreatePolicy(ctx, p, PolicyVersion{PolicyID: "p1", Version: 1}); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	if err := st.CreatePolicy(ctx, p, PolicyVersion{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate policy = %v, want ErrConflict", err)
	}
	next := p
	next.Version = 3 // skips 2
	if err := st.UpdatePolicy(ctx, next, PolicyVersion{PolicyID: "p1", Version: 3}); !errors.Is(err, ErrConflict) {
		t.Fatalf("skipped version = %v, want ErrConflict", err)
	}
	if err := st.SetPolicyStatus(ctx, "p1", PolicyDryRunOK, PolicyApplying); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale CAS = %v, want ErrConflict", err)
	}
	if err := st.SetPolicyStatus(ctx, "p1", PolicyDraft, PolicyValidated); err != nil {
		t.Fatalf("valid transition refused: %v", err)
	}
	if err := st.SetPolicyStatus(ctx, "p1", PolicyValidated, PolicyApplied); !errors.Is(err, ErrConflict) {
		t.Fatalf("illegal edge = %v, want ErrConflict", err)
	}

	// Audit: chain integrity is a property of the backend, not of the caller.
	for i := 0; i < 4; i++ {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: "contract", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("append audit %d: %v", i, err)
		}
	}
	v, err := st.VerifyAudit(ctx)
	if err != nil || !v.OK || v.Entries != 4 {
		t.Fatalf("audit verify = %+v, %v", v, err)
	}
}
