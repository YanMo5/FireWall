package management

import (
	"context"
	"path/filepath"
	"testing"
)

// TestFileStoreSurvivesReopen is the durability drill in miniature: write through
// the file store, close it, open a second instance on the same file, and require
// the data and the chain to come back.
func TestFileStoreSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "store.json")

	first, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	hash, _ := HashPassword("a-long-enough-password")
	if err := first.CreateUser(ctx, User{ID: "u1", Username: "alice", PasswordHash: hash, Role: RoleViewer}); err != nil {
		t.Fatalf("user: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := first.AppendAudit(ctx, AuditEntry{Action: "test", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("audit: %v", err)
		}
	}

	second, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := second.UserByUsername(ctx, "alice"); err != nil {
		t.Fatalf("user lost across reopen: %v", err)
	}
	if v, _ := second.VerifyAudit(ctx); !v.OK || v.Entries != 4 {
		t.Fatalf("chain after reopen = %+v", v)
	}
	if _, err := second.AppendAudit(ctx, AuditEntry{Action: "after", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
	third, _ := OpenFileStore(path, nil)
	if v, _ := third.VerifyAudit(ctx); !v.OK || v.Entries != 5 {
		t.Fatalf("chain after second reopen = %+v", v)
	}
}

// TestSnapshotKeepsCredentials is the regression for the crash drill's finding: a
// naive snapshot dropped every credential because User.PasswordHash is json:"-",
// so a restarted node accepted the accounts but nobody could sign in.
func TestSnapshotKeepsCredentials(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "store.json")
	first, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	const password = "a-long-enough-password"
	hash, _ := HashPassword(password)
	if err := first.CreateUser(ctx, User{ID: "u1", Username: "alice", PasswordHash: hash, Role: RoleAdmin}); err != nil {
		t.Fatalf("create: %v", err)
	}
	second, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	u, err := second.UserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("user lost: %v", err)
	}
	if u.PasswordHash == "" {
		t.Fatal("credential not persisted: every account would fail to sign in after a restart")
	}
	if ok, verr := VerifyPassword(u.PasswordHash, password); verr != nil || !ok {
		t.Fatalf("reloaded credential does not verify: ok=%t err=%v", ok, verr)
	}
}
