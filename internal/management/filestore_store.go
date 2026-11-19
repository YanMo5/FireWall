package management

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"
)

// FileStore is the single-node durable store: the in-memory store plus a snapshot
// written after every successful mutation.
//
// Write ordering matters. The in-memory change happens first, then the snapshot is
// published atomically (temp + fsync + rename). A crash between the two loses the
// last mutation but never corrupts the state that did reach disk, and the audit
// chain on disk always verifies. Rewriting the whole document per mutation is
// O(state); it is the right trade for a single node and the PostgreSQL backend
// replaces it when a driver is available (ADR-0004).
type FileStore struct {
	*MemoryStore
	path string
	mu   sync.Mutex
}

// OpenFileStore loads the snapshot at path, or starts empty when it does not exist.
// A snapshot that fails verification is an error: silently starting empty would
// look like "no policies" and invite an operator to republish.
func OpenFileStore(path string, now func() time.Time) (*FileStore, error) {
	s := &FileStore{MemoryStore: NewMemoryStore(now), path: path}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("management: read store %s: %w", path, err)
	}
	loaded, err := LoadSnapshot(data, now)
	if err != nil {
		return nil, err
	}
	s.MemoryStore = loaded
	return s, nil
}

// save publishes the current state. Callers hold no lock; save serialises itself.
func (s *FileStore) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SaveSnapshot(s.path, s.MemoryStore)
}

// Path reports where the snapshot lives (logged at start-up, shown by /readyz).
func (s *FileStore) Path() string { return s.path }

// ---- mutators: memory first, then disk ----

func (s *FileStore) CreateUser(ctx context.Context, u User) error {
	if err := s.MemoryStore.CreateUser(ctx, u); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) UpdateUser(ctx context.Context, u User) error {
	if err := s.MemoryStore.UpdateUser(ctx, u); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) DeleteUser(ctx context.Context, id string) error {
	if err := s.MemoryStore.DeleteUser(ctx, id); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) MarkLogin(ctx context.Context, userID string, at time.Time) error {
	if err := s.MemoryStore.MarkLogin(ctx, userID, at); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) CreatePolicy(ctx context.Context, p Policy, v PolicyVersion) error {
	if err := s.MemoryStore.CreatePolicy(ctx, p, v); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) UpdatePolicy(ctx context.Context, p Policy, v PolicyVersion) error {
	if err := s.MemoryStore.UpdatePolicy(ctx, p, v); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) SetPolicyStatus(ctx context.Context, id string, from, to PolicyStatus) error {
	if err := s.MemoryStore.SetPolicyStatus(ctx, id, from, to); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) RecordValidation(ctx context.Context, policyID string, version int, v Validation) error {
	if err := s.MemoryStore.RecordValidation(ctx, policyID, version, v); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) UpsertAgent(ctx context.Context, a Agent) error {
	if err := s.MemoryStore.UpsertAgent(ctx, a); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) UpsertAgentPolicy(ctx context.Context, ap AgentPolicy) error {
	if err := s.MemoryStore.UpsertAgentPolicy(ctx, ap); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) AppendLogs(ctx context.Context, entries []LogEntry) error {
	if err := s.MemoryStore.AppendLogs(ctx, entries); err != nil {
		return err
	}
	return s.save()
}

func (s *FileStore) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	row, err := s.MemoryStore.AppendAudit(ctx, e)
	if err != nil {
		return AuditEntry{}, err
	}
	if serr := s.save(); serr != nil {
		return AuditEntry{}, fmt.Errorf("management: audit row committed in memory but not on disk: %w", serr)
	}
	return row, nil
}

var _ Store = (*FileStore)(nil)

// SetHardening persists the protection profile like every other mutation: the
// next start-up must read back exactly what the operator saved.
func (s *FileStore) SetHardening(ctx context.Context, h Hardening) error {
	if err := s.MemoryStore.SetHardening(ctx, h); err != nil {
		return err
	}
	return s.save()
}
