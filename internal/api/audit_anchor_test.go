package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAuditHeadRejectsMissingWitness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "test", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := os.Remove(path + AuditHeadSuffix); err != nil {
		t.Fatalf("remove head: %v", err)
	}
	if _, err := OpenFileStore(path, nil); err == nil {
		t.Fatal("a store without an audit head must not load")
	}
}

func TestAuditHeadRejectsRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read old store: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "second", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	// Replace the store with the older snapshot but leave the newer witness.
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatalf("restore old store: %v", err)
	}
	if _, err := OpenFileStore(path, nil); err == nil {
		t.Fatal("an older store with a newer audit head must not load")
	}
}

func TestAuditHeadMACRejectsTamper(t *testing.T) {
	t.Setenv(AuditHeadKeyEnv, "test-audit-head-key")
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	headPath := path + AuditHeadSuffix
	raw, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	var head auditHead
	if err := json.Unmarshal(raw, &head); err != nil {
		t.Fatalf("decode head: %v", err)
	}
	head.MAC = "deadbeef"
	tampered, _ := json.Marshal(head)
	if err := os.WriteFile(headPath, tampered, 0o600); err != nil {
		t.Fatalf("write head: %v", err)
	}
	if _, err := OpenFileStore(path, nil); err == nil {
		t.Fatal("a tampered MAC head must not load")
	}
}

func TestAuditHeadRecoversPendingAfterCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "second", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	headPath := path + AuditHeadSuffix
	pendingPath := headPath + ".next"
	if err := os.Rename(headPath, pendingPath); err != nil {
		t.Fatalf("simulate crash: %v", err)
	}
	// A process crash between the store rename and the head promotion leaves
	// exactly this shape: store ahead, head missing, matching .next.
	if _, err := OpenFileStore(path, nil); err != nil {
		t.Fatalf("pending head was not recovered: %v", err)
	}
	if _, err := os.Stat(headPath); err != nil {
		t.Fatalf("head was not promoted: %v", err)
	}
	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("pending head was left behind: %v", err)
	}
}

func TestSaveSnapshotHeadMatchesSnapshotUnderConcurrentAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	store := NewMemoryStore(nil)
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "seed", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = store.AppendAudit(context.Background(), AuditEntry{Action: "race", Outcome: OutcomeSucceeded})
		}
	}()
	if err := SaveSnapshot(path, store); err != nil {
		t.Fatalf("save: %v", err)
	}
	wg.Wait()
	// The snapshot may be older than the final in-memory chain, but its head
	// must match the bytes that were written.
	if _, err := OpenFileStore(path, nil); err != nil {
		t.Fatalf("snapshot head does not match snapshot: %v", err)
	}
}

func TestResealAuditHeadAfterKeyActivation(t *testing.T) {
	t.Setenv(AuditHeadKeyEnv, "")
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	t.Setenv(AuditHeadKeyEnv, "rekey-secret")
	if err := ResealAuditHead(path, store.MemoryStore); err != nil {
		t.Fatalf("reseal: %v", err)
	}
	if _, err := OpenFileStore(path, nil); err != nil {
		t.Fatalf("store does not load after rekey: %v", err)
	}
}

func TestAuditSealExistingHeadIsNotOverwritten(t *testing.T) {
	// The CLI test covers the command; this pins the API-level rule that a
	// mismatching head is a refusal, not a re-seal.
	t.Setenv(AuditHeadKeyEnv, "test-audit-head-key")
	path := filepath.Join(t.TempDir(), "store.json")
	store, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), AuditEntry{Action: "first", Outcome: OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	headPath := path + AuditHeadSuffix
	var head auditHead
	raw, _ := os.ReadFile(headPath)
	_ = json.Unmarshal(raw, &head)
	head.Seq++
	tampered, _ := json.Marshal(head)
	_ = os.WriteFile(headPath, tampered, 0o600)
	if err := VerifyAuditHead(path, store.MemoryStore); err == nil {
		t.Fatal("mismatching head must be refused")
	}
}
