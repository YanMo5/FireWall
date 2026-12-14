package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/api"
)

func TestAuditSealMigratesMissingHead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	store, err := api.OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), api.AuditEntry{Action: "test", Outcome: api.OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := os.Remove(path + api.AuditHeadSuffix); err != nil {
		t.Fatalf("remove head: %v", err)
	}
	code, stdout, stderr := invoke(t, "audit-seal", "-data-dir", dir)
	if code != exitOK {
		t.Fatalf("audit-seal = %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(path + api.AuditHeadSuffix); err != nil {
		t.Fatalf("head was not recreated: %v", err)
	}
	if _, err := api.OpenFileStore(path, nil); err != nil {
		t.Fatalf("store does not load after seal: %v", err)
	}
}

func TestAuditSealRefusesToOverwriteMismatchingHead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.json")
	store, err := api.OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := store.AppendAudit(context.Background(), api.AuditEntry{Action: "test", Outcome: api.OutcomeSucceeded}); err != nil {
		t.Fatalf("append: %v", err)
	}
	headPath := path + api.AuditHeadSuffix
	raw, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	raw = []byte(strings.Replace(string(raw), "\"seq\":", "\"seq\":1", 1))
	if err := os.WriteFile(headPath, raw, 0o600); err != nil {
		t.Fatalf("tamper head: %v", err)
	}
	code, _, stderr := invoke(t, "audit-seal", "-data-dir", dir)
	if code != exitFailure || !strings.Contains(stderr, "refusing") {
		t.Fatalf("audit-seal = %d %q, want refusal", code, stderr)
	}
}
