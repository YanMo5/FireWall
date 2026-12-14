package api

import (
	"context"
	"testing"
	"time"
)

func TestFileStorePersistsValidation(t *testing.T) {
	path := t.TempDir() + "/store.json"
	st, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	now := time.Now().UTC()
	p := Policy{ID: "pol_val", Name: "val-test", Version: 1, Status: PolicyDraft, Document: `{}`, Checksum: "sha256:x", CreatedAt: now, UpdatedAt: now}
	v := PolicyVersion{ID: "ver_val", PolicyID: p.ID, Version: 1, Document: p.Document, Checksum: p.Checksum, CreatedAt: now}
	if err := st.CreatePolicy(context.Background(), p, v); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := st.RecordValidation(context.Background(), p.ID, 1, Validation{Layers: []string{"L1"}, OK: true, Report: `{"ok":true}`}); err != nil {
		t.Fatalf("record validation: %v", err)
	}
	reopened, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := reopened.PolicyVersion(context.Background(), p.ID, 1)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if got.Validation == "" {
		t.Fatal("validation was not persisted across restart")
	}
}

func TestSnapshotPersistsPolicyDocumentAndValidation(t *testing.T) {
	now := time.Now().UTC()
	st := NewMemoryStore(nil)
	p := Policy{
		ID: "pol_doc", Name: "doc-test", Version: 1, Status: PolicyDraft,
		Document: `{"apiVersion":"firewall/v1","kind":"Policy"}`,
		Checksum: "sha256:doc", CreatedBy: "admin", CreatedAt: now, UpdatedAt: now,
	}
	v := PolicyVersion{
		ID: "ver_doc", PolicyID: p.ID, Version: 1, Document: p.Document,
		Checksum: p.Checksum, Validation: `{"layers":["L1","L2"]}`,
		CreatedBy: "admin", CreatedAt: now,
	}
	if err := st.CreatePolicy(context.Background(), p, v); err != nil {
		t.Fatalf("create policy: %v", err)
	}
	raw, err := st.Snapshot()
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	loaded, err := LoadSnapshot(raw, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got, err := loaded.PolicyByID(context.Background(), p.ID)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	if got.Document != p.Document {
		t.Fatalf("head document = %q, want %q", got.Document, p.Document)
	}
	ver, err := loaded.PolicyVersion(context.Background(), p.ID, 1)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if ver.Document != p.Document || ver.Validation != v.Validation {
		t.Fatalf("version = %+v, want document/validation preserved", ver)
	}
}
