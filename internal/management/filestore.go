package management

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// storeState is the on-disk image of a MemoryStore. It is a plain JSON document so
// an operator can inspect it and a future PostgreSQL migration can be written
// against the same field names.
type storeState struct {
	Users       map[string]fileUser               `json:"users"`
	Policies    map[string]Policy                 `json:"policies"`
	Versions    map[string][]PolicyVersion        `json:"versions"`
	Agents      map[string]Agent                  `json:"agents"`
	Assignments map[string]map[string]AgentPolicy `json:"assignments"`
	Logs        []LogEntry                        `json:"logs"`
	Audit       []AuditEntry                      `json:"audit"`
	Hardening   *Hardening                        `json:"hardening,omitempty"`
	Seq         int64                             `json:"seq"`
	LogSeq      int64                             `json:"logSeq"`
}

// Snapshot serialises the whole store. Callers must not mutate the result.
func (m *MemoryStore) Snapshot() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := m.hardening
	st := storeState{
		Users: toFileUsers(m.users), Policies: m.policies, Versions: m.versions,
		Agents: m.agents, Assignments: m.assignments,
		Logs: m.logs, Audit: m.audit, Seq: m.seq, LogSeq: m.logSeq,
	}
	st.Hardening = &h
	return json.Marshal(st)
}

// LoadSnapshot rebuilds a store from a snapshot and verifies the audit chain before
// handing it out: a snapshot that does not verify must not silently become the
// system of record.
func LoadSnapshot(data []byte, now func() time.Time) (*MemoryStore, error) {
	var st storeState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("management: decode snapshot: %w", err)
	}
	m := NewMemoryStore(now)
	m.users = fromFileUsers(st.Users)
	if st.Policies != nil {
		m.policies = st.Policies
	}
	if st.Versions != nil {
		m.versions = st.Versions
	}
	if st.Agents != nil {
		m.agents = st.Agents
	}
	if st.Assignments != nil {
		m.assignments = st.Assignments
	}
	m.logs, m.audit, m.seq, m.logSeq = st.Logs, st.Audit, st.Seq, st.LogSeq
	// A snapshot written before the profile existed must fall back to the safe
	// defaults, never to "everything disabled".
	if st.Hardening != nil {
		m.hardening = *st.Hardening
	}
	if v := VerifyChain(m.audit); !v.OK {
		return nil, fmt.Errorf("management: snapshot audit chain is broken: %s", v.Detail)
	}
	return m, nil
}

// SaveSnapshot writes the store to path atomically: a crash either leaves the old
// file or the new one, never a half-written document.
func SaveSnapshot(path string, m *MemoryStore) error {
	data, err := m.Snapshot()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("management: create state dir: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("management: open snapshot: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("management: write snapshot: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("management: fsync snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("management: close snapshot: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("management: publish snapshot: %w", err)
	}
	return nil
}

// fileUser is the on-disk shape of an account.
//
// User.PasswordHash is tagged json:"-" so the API can never leak it - which also
// means a snapshot built from User would silently drop the credential and leave
// every account unauthenticatable after a restart (found by the crash drill).
// The disk shape therefore carries the hash explicitly.
type fileUser struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	PasswordHash string     `json:"passwordHash"`
	Role         Role       `json:"role"`
	MFAEnabled   bool       `json:"mfaEnabled"`
	Disabled     bool       `json:"disabled"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastLoginAt  *time.Time `json:"lastLoginAt,omitempty"`
}

func toFileUsers(in map[string]User) map[string]fileUser {
	out := make(map[string]fileUser, len(in))
	for name, u := range in {
		out[name] = fileUser{
			ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash,
			Role: u.Role, MFAEnabled: u.MFAEnabled, Disabled: u.Disabled,
			CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt,
		}
	}
	return out
}

func fromFileUsers(in map[string]fileUser) map[string]User {
	out := make(map[string]User, len(in))
	for name, f := range in {
		out[name] = User{
			ID: f.ID, Username: f.Username, PasswordHash: f.PasswordHash,
			Role: f.Role, MFAEnabled: f.MFAEnabled, Disabled: f.Disabled,
			CreatedAt: f.CreatedAt, LastLoginAt: f.LastLoginAt,
		}
	}
	return out
}
