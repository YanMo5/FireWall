package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// filePolicy keeps the head document on disk. Policy.Document is json:"-" so the
// API list does not return every document; without this wrapper a restart loads a
// policy head with an empty document and every validate/dry-run/apply fails.
type filePolicy struct {
	Policy
	Document string `json:"document"`
}

// filePolicyVersion keeps the immutable document and its gate validation report.
// Both are json:"-" on the API type for the same reason.
type filePolicyVersion struct {
	PolicyVersion
	Document   string `json:"document"`
	Validation string `json:"validation,omitempty"`
}

func toFilePolicies(in map[string]Policy) map[string]filePolicy {
	out := make(map[string]filePolicy, len(in))
	for id, p := range in {
		out[id] = filePolicy{Policy: p, Document: p.Document}
	}
	return out
}

func fromFilePolicies(in map[string]filePolicy) map[string]Policy {
	out := make(map[string]Policy, len(in))
	for id, f := range in {
		p := f.Policy
		p.Document = f.Document
		out[id] = p
	}
	return out
}

func toFilePolicyVersions(in map[string][]PolicyVersion) map[string][]filePolicyVersion {
	out := make(map[string][]filePolicyVersion, len(in))
	for id, rows := range in {
		converted := make([]filePolicyVersion, 0, len(rows))
		for _, v := range rows {
			converted = append(converted, filePolicyVersion{
				PolicyVersion: v, Document: v.Document, Validation: v.Validation,
			})
		}
		out[id] = converted
	}
	return out
}

func fromFilePolicyVersions(in map[string][]filePolicyVersion) map[string][]PolicyVersion {
	out := make(map[string][]PolicyVersion, len(in))
	for id, rows := range in {
		converted := make([]PolicyVersion, 0, len(rows))
		for _, f := range rows {
			v := f.PolicyVersion
			v.Document = f.Document
			v.Validation = f.Validation
			converted = append(converted, v)
		}
		out[id] = converted
	}
	return out
}

// storeState is the on-disk image of a MemoryStore. It is a plain JSON document so
// an operator can inspect it and a future PostgreSQL migration can be written
// against the same field names.
type storeState struct {
	Users         map[string]fileUser               `json:"users"`
	Policies      map[string]filePolicy             `json:"policies"`
	Versions      map[string][]filePolicyVersion    `json:"versions"`
	Agents        map[string]Agent                  `json:"agents"`
	Assignments   map[string]map[string]AgentPolicy `json:"assignments"`
	Logs          []LogEntry                        `json:"logs"`
	Audit         []AuditEntry                      `json:"audit"`
	Verifications []Verification                    `json:"verifications,omitempty"`
	Hardening     *Hardening                        `json:"hardening,omitempty"`
	Seq           int64                             `json:"seq"`
	LogSeq        int64                             `json:"logSeq"`
}

// Snapshot serialises the whole store. Callers must not mutate the result.
func (m *MemoryStore) Snapshot() ([]byte, error) {
	raw, _, err := m.snapshotWithHead()
	return raw, err
}

// snapshotWithHead captures the store and its witness under one read lock. If
// SaveSnapshot took the head after releasing the lock, a concurrent append could
// publish a head ahead of the bytes it just wrote, and the next start would refuse
// a perfectly good store.
func (m *MemoryStore) snapshotWithHead() ([]byte, auditHead, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := m.hardening
	st := storeState{
		Users: toFileUsers(m.users), Policies: toFilePolicies(m.policies), Versions: toFilePolicyVersions(m.versions),
		Agents: m.agents, Assignments: m.assignments,
		Logs: m.logs, Audit: m.audit, Verifications: m.verifications,
		Seq: m.seq, LogSeq: m.logSeq,
	}
	st.Hardening = &h
	raw, err := json.Marshal(st)
	if err != nil {
		return nil, auditHead{}, err
	}
	head := auditHead{Seq: m.seq, Entries: int64(len(m.audit)), UpdatedAt: time.Now().UTC()}
	if len(m.audit) > 0 {
		head.Hash = m.audit[len(m.audit)-1].Hash
	}
	head.MAC = auditHeadMAC(head)
	return raw, head, nil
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
		m.policies = fromFilePolicies(st.Policies)
	}
	if st.Versions != nil {
		m.versions = fromFilePolicyVersions(st.Versions)
	}
	if st.Agents != nil {
		m.agents = st.Agents
	}
	if st.Assignments != nil {
		m.assignments = st.Assignments
	}
	m.logs, m.audit, m.seq, m.logSeq = st.Logs, st.Audit, st.Seq, st.LogSeq
	m.verifications = st.Verifications
	// A snapshot written before the profile existed must fall back to the safe
	// defaults, never to "everything disabled".
	if st.Hardening != nil {
		m.hardening = *st.Hardening
		// A snapshot written by an older build has fewer fields. Copying it
		// verbatim would silently disable every protection added since, so the
		// missing fields are filled from the safe defaults while every explicit
		// choice the operator made about the older fields is preserved.
		if m.hardening.ProfileVersion < HardeningProfileVersion {
			d := DefaultHardening()
			if m.hardening.ProfileVersion == 0 {
				m.hardening.BruteForce = d.BruteForce
			}
			if m.hardening.ProfileVersion < 3 {
				m.hardening.IcmpRate, m.hardening.IcmpBurst = d.IcmpRate, d.IcmpBurst
				m.hardening.UDPRate, m.hardening.UDPBurst = d.UDPRate, d.UDPBurst
				m.hardening.HTTPRate, m.hardening.HTTPBurst = d.HTTPRate, d.HTTPBurst
				m.hardening.MalformedDrop = d.MalformedDrop
			}
			m.hardening.ProfileVersion = HardeningProfileVersion
		}
	}
	// VerifyAudit (not just VerifyChain) so a snapshot whose tail rows were
	// removed is refused: the hash walk alone cannot see a clean truncation, and
	// accepting it would silently replace the real trail with a shorter one.
	if v := verifyAuditRows(m.audit, m.seq); !v.OK {
		return nil, fmt.Errorf("management: snapshot audit chain is broken: %s", v.Detail)
	}
	return m, nil
}

// SaveSnapshot writes the store to path atomically: a crash either leaves the old
// file or the new one, never a half-written document.
func SaveSnapshot(path string, m *MemoryStore) error {
	data, head, err := m.snapshotWithHead()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("management: create state dir: %w", err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("management: open snapshot: %w", err)
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("management: chmod snapshot: %w", err)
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
	// Publish the witness to .next before the store, then promote it after the
	// store rename. A crash between the two renames leaves a matching pending
	// head that VerifyAuditHead can promote; a stale pending head is ignored when
	// the current head matches the store.
	if err := writeAuditHeadPending(path, head); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		_ = os.Remove(auditHeadPendingPath(path))
		return fmt.Errorf("management: publish snapshot: %w", err)
	}
	if err := promoteAuditHead(path); err != nil {
		return err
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
