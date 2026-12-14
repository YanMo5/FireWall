package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/api"
)

// TestBackupRefusesWhatItCannotVerify: a missing store and a broken audit chain
// must not produce a file that looks like a backup.
func TestBackupRefusesWhatItCannotVerify(t *testing.T) {
	if code, _, stderr := invoke(t, "backup"); code != exitUsage || !strings.Contains(stderr, "-data-dir") {
		t.Fatalf("backup without -data-dir = %d %q", code, stderr)
	}
	if code, _, stderr := invoke(t, "backup", "-data-dir", t.TempDir()); code != exitFailure || !strings.Contains(stderr, "store.json") {
		t.Fatalf("backup of an empty dir = %d %q, want a read failure", code, stderr)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	bad := []byte(`{"users":{},"audit":[{"seq":1,"hash":"deadbeef"}]}`)
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatalf("write bad store: %v", err)
	}
	if code, _, stderr := invoke(t, "backup", "-data-dir", dir); code != exitFailure || !strings.Contains(stderr, "audit") {
		t.Fatalf("backup of a broken chain = %d %q, want a verification refusal", code, stderr)
	}

	// A tail-truncated trail still passes the prev-hash walk (every remaining
	// link is intact). The backup command must refuse it too, otherwise an
	// operator can archive a snapshot that silently lost its newest audit rows.
	tailDir := t.TempDir()
	tailStore, err := api.OpenFileStore(filepath.Join(tailDir, "store.json"), nil)
	if err != nil {
		t.Fatalf("open tail store: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := tailStore.AppendAudit(context.Background(), api.AuditEntry{Action: "test", Outcome: "succeeded"}); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(tailDir, "store.json"))
	if err != nil {
		t.Fatalf("read tail store: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode tail store: %v", err)
	}
	var audit []json.RawMessage
	if err := json.Unmarshal(doc["audit"], &audit); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	audit = audit[:len(audit)-1]
	doc["audit"], _ = json.Marshal(audit)
	truncated, _ := json.Marshal(doc)
	if err := os.WriteFile(filepath.Join(tailDir, "store.json"), truncated, 0o600); err != nil {
		t.Fatalf("write truncated store: %v", err)
	}
	dest := filepath.Join(tailDir, "backup.json")
	if code, _, stderr := invoke(t, "backup", "-data-dir", tailDir, "-o", dest); code != exitFailure || !strings.Contains(stderr, "shorter") {
		t.Fatalf("backup of a tail-truncated trail = %d %q, want a truncation refusal", code, stderr)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("a refused backup must not leave a file behind")
	}
}

// TestBackupWritesAVerifiableCopy: the copy must load and its chain must verify,
// because a backup nobody can restore is worse than no backup.
func TestBackupWritesAVerifiableCopy(t *testing.T) {
	dir := t.TempDir()
	store, err := api.OpenFileStore(filepath.Join(dir, "store.json"), nil)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := store.CreateUser(context.Background(), api.User{
		ID: "usr_1", Username: "alice", PasswordHash: "hash", Role: api.RoleAdmin,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	dest := filepath.Join(dir, "backup.json")
	code, stdout, stderr := invoke(t, "backup", "-data-dir", dir, "-o", dest)
	if code != exitOK {
		t.Fatalf("backup = %d %s %s", code, stdout, stderr)
	}
	var rep backupReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("report is not JSON: %v (%s)", err, stdout)
	}
	if !rep.OK || !rep.AuditOK || rep.Path != dest || rep.AuditEntries != 0 || len(rep.Checksum) != 64 {
		t.Fatalf("report = %+v", rep)
	}
	if _, err := os.Stat(dest + api.AuditHeadSuffix); err != nil {
		t.Fatalf("backup has no audit-head sidecar: %v", err)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	restored, err := api.LoadSnapshot(raw, nil)
	if err != nil {
		t.Fatalf("backup does not load: %v", err)
	}
	if _, err := restored.UserByUsername(context.Background(), "alice"); err != nil {
		t.Fatalf("backup lost the account: %v", err)
	}
	if v, err := restored.VerifyAudit(context.Background()); err != nil || !v.OK {
		t.Fatalf("backup chain does not verify: %+v %v", v, err)
	}
}
