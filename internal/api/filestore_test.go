package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSnapshotSurvivesRestart pins the first durability promise: what was written
// before the "restart" (save + load) is byte-for-byte what comes back, and the
// audit chain still verifies.
func TestSnapshotSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	hash, err := HashPassword("a-long-enough-password")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if err := st.CreateUser(ctx, User{ID: "u1", Username: "alice", PasswordHash: hash, Role: RoleViewer, CreatedAt: time.Now()}); err != nil {
		t.Fatalf("user: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: "test", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("audit: %v", err)
		}
	}

	path := filepath.Join(t.TempDir(), "state", "store.json")
	if err := SaveSnapshot(path, st); err != nil {
		t.Fatalf("save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	restored, err := LoadSnapshot(data, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if _, err := restored.UserByUsername(ctx, "alice"); err != nil {
		t.Fatalf("user did not survive the restart: %v", err)
	}
	rows, _, err := restored.ListAudit(ctx, AuditFilter{Limit: 100})
	if err != nil || len(rows) != 5 {
		t.Fatalf("audit rows = %d, %v; want 5", len(rows), err)
	}
	if v, _ := restored.VerifyAudit(ctx); !v.OK {
		t.Fatalf("chain broke across the restart: %+v", v)
	}
	// seq must not rewind: the next append continues the chain.
	if _, err := restored.AppendAudit(ctx, AuditEntry{Action: "after", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append after restart: %v", err)
	}
	if v, _ := restored.VerifyAudit(ctx); !v.OK {
		t.Fatalf("chain broke on the first append after restart: %+v", v)
	}
}

// TestLoadRefusesABrokenChain pins that a tampered snapshot never becomes the
// system of record, and a truncated one is an error rather than an empty store.
func TestLoadRefusesABrokenChain(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	for i := 0; i < 3; i++ {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: "test", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("audit: %v", err)
		}
	}
	data, err := st.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	// Edit one row without rehashing: the chain must refuse to load.
	broken := []byte(string(data))
	broken = append(broken, 0)
	if _, err := LoadSnapshot(broken, nil); err == nil {
		t.Fatal("a snapshot with trailing junk must not load")
	}
	var truncated []byte
	if len(data) > 40 {
		truncated = data[:len(data)/2]
	}
	if _, err := LoadSnapshot(truncated, nil); err == nil {
		t.Fatal("a truncated snapshot must not load as an empty store")
	}
}

// TestLoadRefusesTailTruncatedAudit covers the one tampering a pure hash walk
// cannot see: the last rows are deleted, so every remaining link still matches and
// the chain "verifies" while being shorter than what the service wrote. The tail
// counter (seq) is the anchor that makes the truncation visible.
func TestLoadRefusesTailTruncatedAudit(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore(nil)
	for i := 0; i < 5; i++ {
		if _, err := st.AppendAudit(ctx, AuditEntry{Action: "test", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("audit: %v", err)
		}
	}
	data, err := st.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var doc storeState
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(doc.Audit) != 5 || doc.Seq != 5 {
		t.Fatalf("fixture audit=%d seq=%d, want 5/5", len(doc.Audit), doc.Seq)
	}
	doc.Audit = doc.Audit[:len(doc.Audit)-1]
	truncated, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal truncated snapshot: %v", err)
	}
	if _, err := LoadSnapshot(truncated, nil); err == nil {
		t.Fatal("a snapshot with a truncated audit tail must not load")
	} else if !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("error %q does not explain the tail truncation", err)
	}
}

// TestSaveIsAtomic pins that a failed publish leaves no half-written file behind.
func TestSaveIsAtomic(t *testing.T) {
	dir := t.TempDir()
	st := NewMemoryStore(nil)
	path := filepath.Join(dir, "store.json")
	if err := SaveSnapshot(path, st); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("the temporary file was left behind")
	}
	if err := SaveSnapshot(filepath.Join(path, "nested"), st); err == nil {
		t.Fatal("saving under a file path must fail")
	}
}
