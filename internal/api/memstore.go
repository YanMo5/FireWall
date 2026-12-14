package api

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// MemoryStore is the in-memory Store implementation: used by tests and by
// single-node installs where the audit trail is shipped to a SIEM.
//
// It is deliberately strict about the two invariants the PostgreSQL schema enforces
// in SQL: policy names are unique, and a policy status may only move along an edge of
// transitions. A test that passes here therefore passes on the real store, not just
// on a friendlier one.
type MemoryStore struct {
	mu       sync.RWMutex
	now      func() time.Time
	users    map[string]User
	policies map[string]Policy
	// versions is keyed by policy id; index i holds version i+1.
	versions map[string][]PolicyVersion
	agents   map[string]Agent
	// assignments is agentID -> policyID -> row.
	assignments   map[string]map[string]AgentPolicy
	logs          []LogEntry
	audit         []AuditEntry
	verifications []Verification
	// hardening defaults to "everything on"; a fresh store never starts weakened.
	hardening Hardening
	seq       int64
	logSeq    int64
	// auditVerify caches the last full verification. Dashboard/readiness probes
	// ask for it repeatedly; without this the chain is re-hashed every 5s. The
	// cache is keyed by (seq, len), both of which change on append.
	auditVerify      AuditVerify
	auditVerifySeq   int64
	auditVerifyLen   int
	auditVerifyValid bool
}

// MemoryStore satisfies the port.
var _ Store = (*MemoryStore)(nil)

// NewMemoryStore builds an empty store. now may be nil (time.Now is used).
func NewMemoryStore(now func() time.Time) *MemoryStore {
	if now == nil {
		now = time.Now
	}
	return &MemoryStore{
		now:         now,
		hardening:   DefaultHardening(),
		users:       make(map[string]User),
		policies:    make(map[string]Policy),
		versions:    make(map[string][]PolicyVersion),
		agents:      make(map[string]Agent),
		assignments: make(map[string]map[string]AgentPolicy),
	}
}

// transitions lists the allowed policy status edges. "applied" is unreachable
// except from "applying", and "applying" only from a state that has passed L4: the
// state machine, not the handlers, is what enforces the gate order.
var transitions = map[PolicyStatus][]PolicyStatus{
	PolicyDraft:      {PolicyValidated, PolicyDryRunOK, PolicyDraft},
	PolicyValidated:  {PolicyDryRunOK, PolicyValidated, PolicyDraft},
	PolicyDryRunOK:   {PolicyApplying, PolicyDryRunOK, PolicyDraft},
	PolicyApplying:   {PolicyApplied, PolicyAborted, PolicyApplying},
	PolicyApplied:    {PolicyRolledBack, PolicyDraft, PolicyApplied},
	PolicyAborted:    {PolicyApplying, PolicyDryRunOK, PolicyRolledBack, PolicyDraft, PolicyAborted},
	PolicyRolledBack: {PolicyApplying, PolicyDryRunOK, PolicyDraft, PolicyRolledBack},
}

// canTransition reports whether from->to is a legal status change.
func canTransition(from, to PolicyStatus) bool {
	if from == to {
		return true
	}
	for _, allowed := range transitions[from] {
		if allowed == to {
			return true
		}
	}
	return false
}

// cursor encoding. Offsets are fine for an in-memory store; the PostgreSQL
// implementation uses a keyset cursor and the API contract ("an opaque string you
// pass back") is identical.
func encodeCursor(offset int) string {
	if offset <= 0 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func decodeCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, invalidArg("invalid cursor")
	}
	n, err := strconv.Atoi(string(raw))
	if err != nil || n < 0 {
		return 0, invalidArg("invalid cursor")
	}
	return n, nil
}

// clonePolicy copies a row so callers cannot mutate stored state through the slices
// it contains.
func clonePolicy(p Policy) Policy {
	if p.Targets != nil {
		p.Targets = append([]platform.Target{}, p.Targets...)
	}
	return p
}

// CreateUser implements Store.
func (m *MemoryStore) CreateUser(ctx context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[u.Username]; ok {
		return fmt.Errorf("%w: user %q already exists", ErrConflict, u.Username)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = m.now()
	}
	m.users[u.Username] = u
	return nil
}

// UserByUsername implements Store.
func (m *MemoryStore) UserByUsername(ctx context.Context, username string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[username]
	if !ok {
		// The caller must still burn a password verification to keep the timing
		// indistinguishable from a wrong password; that is handleLogin's job.
		return User{}, fmt.Errorf("%w: user %q", ErrNotFound, username)
	}
	return u, nil
}

// Hardening implements Store.
func (m *MemoryStore) Hardening(ctx context.Context) (Hardening, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hardening, nil
}

// SetHardening implements Store. The profile is validated here as well as in the
// handler: a backend that accepts an unenforceable profile would silently weaken
// every host that reads it.
func (m *MemoryStore) SetHardening(ctx context.Context, h Hardening) error {
	if err := h.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hardening = h
	return nil
}

// PutVerification implements Store. The record is append-only; a changed
// judgement is a new row.
func (m *MemoryStore) PutVerification(ctx context.Context, v Verification) error {
	if v.ID == "" || v.ModuleID == "" || v.Decision == "" {
		return fmt.Errorf("%w: verification id, module and decision are required", ErrConflict)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifications = append(m.verifications, v)
	return nil
}

// ListVerifications implements Store. Rows are newest first; an empty moduleID
// returns the whole trail (used by the module list and the manual queue).
func (m *MemoryStore) ListVerifications(ctx context.Context, moduleID string) ([]Verification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Verification, 0, len(m.verifications))
	for _, v := range m.verifications {
		if moduleID == "" || v.ModuleID == moduleID {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

// UserByID implements Store.
func (m *MemoryStore) UserByID(ctx context.Context, id string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, u := range m.users {
		if u.ID == id {
			return u, nil
		}
	}
	return User{}, fmt.Errorf("%w: user id %q", ErrNotFound, id)
}

// ListUsers implements Store. Rows are sorted by username so a client's view is
// stable across calls.
func (m *MemoryStore) ListUsers(ctx context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// UpdateUser implements Store. The username is immutable (it keys the store and
// the audit trail), so a rename is refused rather than silently forking history.
func (m *MemoryStore) UpdateUser(ctx context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, cur := range m.users {
		if cur.ID != u.ID {
			continue
		}
		if name != u.Username {
			return fmt.Errorf("%w: user %q cannot be renamed to %q", ErrConflict, name, u.Username)
		}
		if !u.Role.Valid() {
			return fmt.Errorf("%w: unknown role %q", ErrConflict, u.Role)
		}
		m.users[name] = u
		return nil
	}
	return fmt.Errorf("%w: user id %q", ErrNotFound, u.ID)
}

// DeleteUser implements Store.
func (m *MemoryStore) DeleteUser(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, u := range m.users {
		if u.ID == id {
			delete(m.users, name)
			return nil
		}
	}
	return fmt.Errorf("%w: user id %q", ErrNotFound, id)
}

// MarkLogin implements Store.
func (m *MemoryStore) MarkLogin(ctx context.Context, userID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, u := range m.users {
		if u.ID == userID {
			t := at
			u.LastLoginAt = &t
			m.users[name] = u
			return nil
		}
	}
	return fmt.Errorf("%w: user %q", ErrNotFound, userID)
}

// ListPolicies implements Store. Rows are sorted by name then id so paging is
// stable across calls.
func (m *MemoryStore) ListPolicies(ctx context.Context, f PolicyFilter) ([]Policy, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	name := strings.ToLower(strings.TrimSpace(f.Name))
	all := make([]Policy, 0, len(m.policies))
	for _, p := range m.policies {
		if f.Status != "" && p.Status != f.Status {
			continue
		}
		if name != "" && !strings.Contains(strings.ToLower(p.Name), name) {
			continue
		}
		all = append(all, clonePolicy(p))
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Name != all[j].Name {
			return all[i].Name < all[j].Name
		}
		return all[i].ID < all[j].ID
	})
	return pagePolicies(all, f.Limit, f.Cursor)
}

// pagePolicies slices one page and returns the cursor of the next one.
func pagePolicies(all []Policy, limit int, cursor string) ([]Policy, string, error) {
	offset, err := decodeCursor(cursor)
	if err != nil {
		return nil, "", err
	}
	if limit <= 0 {
		limit = 50
	}
	if offset >= len(all) {
		return []Policy{}, "", nil
	}
	end := offset + limit
	next := ""
	if end < len(all) {
		next = encodeCursor(end)
	} else {
		end = len(all)
	}
	return all[offset:end], next, nil
}

// PolicyByID implements Store.
func (m *MemoryStore) PolicyByID(ctx context.Context, id string) (Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.policies[id]
	if !ok {
		return Policy{}, fmt.Errorf("%w: policy %q", ErrNotFound, id)
	}
	return clonePolicy(p), nil
}

// PolicyByName implements Store.
func (m *MemoryStore) PolicyByName(ctx context.Context, name string) (Policy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.policies {
		if p.Name == name {
			return clonePolicy(p), nil
		}
	}
	return Policy{}, fmt.Errorf("%w: policy %q", ErrNotFound, name)
}

// CreatePolicy implements Store.
func (m *MemoryStore) CreatePolicy(ctx context.Context, p Policy, v PolicyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policies[p.ID]; ok {
		return fmt.Errorf("%w: policy id %q already exists", ErrConflict, p.ID)
	}
	for _, existing := range m.policies {
		if existing.Name == p.Name {
			return fmt.Errorf("%w: policy name %q is already used by %s", ErrConflict, p.Name, existing.ID)
		}
	}
	if p.Version != 1 {
		return fmt.Errorf("%w: a new policy starts at version 1, got %d", ErrConflict, p.Version)
	}
	v.Version = 1
	v.PolicyID = p.ID
	m.policies[p.ID] = clonePolicy(p)
	m.versions[p.ID] = []PolicyVersion{v}
	return nil
}

// UpdatePolicy implements Store.
func (m *MemoryStore) UpdatePolicy(ctx context.Context, p Policy, v PolicyVersion) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.policies[p.ID]
	if !ok {
		return fmt.Errorf("%w: policy %q", ErrNotFound, p.ID)
	}
	if p.Version != cur.Version+1 {
		// A lost update: someone else advanced the head between the read and the
		// write. Refusing is the only option that keeps version numbers gapless.
		return fmt.Errorf("%w: policy %q is at version %d, cannot write version %d",
			ErrConflict, p.ID, cur.Version, p.Version)
	}
	// The status carried by the new head must be a legal successor of the stored
	// one. Doing this here, in the same critical section as the write, is what
	// lets the handler demote and append atomically.
	if !canTransition(cur.Status, p.Status) {
		return fmt.Errorf("%w: policy %q cannot move from %s to %s while writing version %d",
			ErrConflict, p.ID, cur.Status, p.Status, p.Version)
	}
	for _, existing := range m.policies {
		if existing.Name == p.Name && existing.ID != p.ID {
			return fmt.Errorf("%w: policy name %q is already used by %s", ErrConflict, p.Name, existing.ID)
		}
	}
	v.Version = p.Version
	v.PolicyID = p.ID
	m.policies[p.ID] = clonePolicy(p)
	m.versions[p.ID] = append(m.versions[p.ID], v)
	return nil
}

// SetPolicyStatus implements Store.
func (m *MemoryStore) SetPolicyStatus(ctx context.Context, id string, from, to PolicyStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.policies[id]
	if !ok {
		return fmt.Errorf("%w: policy %q", ErrNotFound, id)
	}
	if cur.Status != from {
		return fmt.Errorf("%w: policy %q is %s, expected %s", ErrConflict, id, cur.Status, from)
	}
	if !canTransition(from, to) {
		return fmt.Errorf("%w: policy %q cannot move from %s to %s", ErrConflict, id, from, to)
	}
	cur.Status = to
	cur.UpdatedAt = m.now()
	m.policies[id] = cur
	return nil
}

// RecordValidation implements Store.
func (m *MemoryStore) RecordValidation(ctx context.Context, policyID string, version int, v Validation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows, ok := m.versions[policyID]
	if !ok || version < 1 || version > len(rows) {
		return fmt.Errorf("%w: policy %q version %d", ErrNotFound, policyID, version)
	}
	if v.RunAt.IsZero() {
		v.RunAt = m.now()
	}
	rows[version-1].Validation = string(mustJSON(v))
	return nil
}

// PolicyVersion implements Store.
func (m *MemoryStore) PolicyVersion(ctx context.Context, policyID string, version int) (PolicyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rows, ok := m.versions[policyID]
	if !ok || version < 1 || version > len(rows) {
		return PolicyVersion{}, fmt.Errorf("%w: policy %q version %d", ErrNotFound, policyID, version)
	}
	return rows[version-1], nil
}

// ListPolicyVersions implements Store. Newest first: the head is what callers look
// at, and the history is read to answer "what changed".
func (m *MemoryStore) ListPolicyVersions(ctx context.Context, policyID string) ([]PolicyVersion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rows, ok := m.versions[policyID]
	if !ok {
		return nil, fmt.Errorf("%w: policy %q", ErrNotFound, policyID)
	}
	out := make([]PolicyVersion, 0, len(rows))
	for i := len(rows) - 1; i >= 0; i-- {
		out = append(out, rows[i])
	}
	return out, nil
}

// ListAgents implements Store.
func (m *MemoryStore) ListAgents(ctx context.Context) ([]Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Agent, 0, len(m.agents))
	for _, a := range m.agents {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// AgentByID implements Store.
func (m *MemoryStore) AgentByID(ctx context.Context, id string) (Agent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.agents[id]
	if !ok {
		return Agent{}, fmt.Errorf("%w: agent %q", ErrNotFound, id)
	}
	return a, nil
}

// UpsertAgent records a heartbeat. It is not part of Store because the REST API
// never writes agent rows; the ingest listener does.
// TouchAgent updates only liveness fields. Heartbeat must not write an
// enrollment-time copy of the row back over apply evidence written by the API.
func (m *MemoryStore) TouchAgent(ctx context.Context, id string, at time.Time, status AgentStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.agents[id]
	if !ok {
		return ErrNotFound
	}
	a.LastSeen = at
	a.Status = status
	m.agents[id] = a
	return nil
}

func (m *MemoryStore) UpsertAgent(ctx context.Context, a Agent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.EnrolledAt.IsZero() {
		a.EnrolledAt = m.now()
	}
	m.agents[a.ID] = a
	return nil
}

// UpsertAgentPolicy implements Store.
func (m *MemoryStore) UpsertAgentPolicy(ctx context.Context, ap AgentPolicy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.agents[ap.AgentID]; !ok {
		return fmt.Errorf("%w: agent %q", ErrNotFound, ap.AgentID)
	}
	if byPolicy, ok := m.assignments[ap.AgentID]; ok {
		byPolicy[ap.PolicyID] = ap
		return nil
	}
	m.assignments[ap.AgentID] = map[string]AgentPolicy{ap.PolicyID: ap}
	return nil
}

// AgentPolicy implements Store.
func (m *MemoryStore) AgentPolicy(ctx context.Context, agentID, policyID string) (AgentPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ap, ok := m.assignments[agentID][policyID]
	if !ok {
		return AgentPolicy{}, fmt.Errorf("%w: assignment %s -> %s", ErrNotFound, agentID, policyID)
	}
	return ap, nil
}

// ListAgentPolicies implements Store.
func (m *MemoryStore) ListAgentPolicies(ctx context.Context, agentID string) ([]AgentPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AgentPolicy, 0, len(m.assignments[agentID]))
	for _, ap := range m.assignments[agentID] {
		out = append(out, ap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PolicyID < out[j].PolicyID })
	return out, nil
}

// AppendLogs implements Store. IDs are assigned here so an ingest retry cannot
// reorder already-stored verdicts.
const maxLogEntries = 10000

func (m *MemoryStore) AppendLogs(ctx context.Context, entries []LogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(entries) > maxLogEntries {
		entries = entries[len(entries)-maxLogEntries:]
	}
	for _, e := range entries {
		m.logSeq++
		e.ID = m.logSeq
		m.logs = append(m.logs, e)
	}
	if len(m.logs) > maxLogEntries {
		m.logs = append([]LogEntry(nil), m.logs[len(m.logs)-maxLogEntries:]...)
	}
	return nil
}

// ListLogs implements Store.
func (m *MemoryStore) ListLogs(ctx context.Context, f LogFilter) ([]LogEntry, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	filtered := make([]LogEntry, 0, len(m.logs))
	for _, e := range m.logs {
		if f.AgentID != "" && e.AgentID != f.AgentID {
			continue
		}
		if f.Policy != "" && e.Policy != f.Policy {
			continue
		}
		if f.Action != "" && !strings.EqualFold(e.Action, f.Action) {
			continue
		}
		if f.RuleID != "" && e.RuleID != f.RuleID {
			continue
		}
		if !f.From.IsZero() || !f.To.IsZero() {
			ts, err := time.Parse(time.RFC3339, e.Timestamp)
			if err != nil {
				// An unparseable timestamp cannot be proven to be inside the
				// window, so it is excluded rather than guessed at.
				continue
			}
			if !f.From.IsZero() && ts.Before(f.From) {
				continue
			}
			if !f.To.IsZero() && ts.After(f.To) {
				continue
			}
		}
		filtered = append(filtered, e)
	}
	offset, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if offset >= len(filtered) {
		return []LogEntry{}, "", nil
	}
	end := offset + limit
	next := ""
	if end < len(filtered) {
		next = encodeCursor(end)
	} else {
		end = len(filtered)
	}
	return filtered[offset:end], next, nil
}

// AppendAudit implements Store. The chain is sealed under the write lock, so two
// concurrent requests cannot both claim the same sequence number.
func (m *MemoryStore) AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var prev AuditEntry
	if n := len(m.audit); n > 0 {
		prev = m.audit[n-1]
	}
	m.seq++
	sealed := sealAudit(e, prev, m.seq, m.now(), newResourceID("aud"))
	m.audit = append(m.audit, sealed)
	return sealed, nil
}

// auditMatches applies the read-only audit filters in one place so ListAudit and
// CountAudit cannot disagree about what a filter means.
func auditMatches(e AuditEntry, f AuditFilter) bool {
	if f.Actor != "" && !strings.EqualFold(e.ActorName, f.Actor) && e.ActorID != f.Actor {
		return false
	}
	if f.ActorRole != "" && e.ActorRole != f.ActorRole {
		return false
	}
	if f.Action != "" && e.Action != f.Action {
		return false
	}
	if f.Outcome != "" && e.Outcome != f.Outcome {
		return false
	}
	if f.Resource != "" && e.ResourceType != f.Resource && e.ResourceID != f.Resource {
		return false
	}
	if f.Method != "" && e.Method != f.Method {
		return false
	}
	if f.Path != "" && e.Path != f.Path {
		return false
	}
	if f.RequestID != "" && e.RequestID != f.RequestID {
		return false
	}
	if f.SourceIP != "" && e.SourceIP != f.SourceIP {
		return false
	}
	if f.StatusCode != 0 && e.StatusCode != f.StatusCode {
		return false
	}
	if !f.From.IsZero() && e.Time.Before(f.From) {
		return false
	}
	if !f.To.IsZero() && e.Time.After(f.To) {
		return false
	}
	return true
}

// ListAudit implements Store.
func (m *MemoryStore) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	filtered := make([]AuditEntry, 0, len(m.audit))
	for _, e := range m.audit {
		if auditMatches(e, f) {
			filtered = append(filtered, e)
		}
	}
	offset, err := decodeCursor(f.Cursor)
	if err != nil {
		return nil, "", err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}

	if f.Descending {
		// Newest-first pagination cannot use an offset: a new row shifts every
		// page. The cursor is the last seq of the previous page; the next page is
		// "rows with a smaller seq", which is stable under concurrent appends.
		if f.Cursor != "" {
			cutoff := int64(offset)
			kept := make([]AuditEntry, 0, len(filtered))
			for _, e := range filtered {
				if e.Seq < cutoff {
					kept = append(kept, e)
				}
			}
			filtered = kept
		}
		for i, j := 0, len(filtered)-1; i < j; i, j = i+1, j-1 {
			filtered[i], filtered[j] = filtered[j], filtered[i]
		}
		if len(filtered) == 0 {
			return []AuditEntry{}, "", nil
		}
		end := limit
		if end > len(filtered) {
			end = len(filtered)
		}
		next := ""
		if end < len(filtered) {
			next = encodeCursor(int(filtered[end-1].Seq))
		}
		return filtered[:end], next, nil
	}

	if offset >= len(filtered) {
		return []AuditEntry{}, "", nil
	}
	end := offset + limit
	next := ""
	if end < len(filtered) {
		next = encodeCursor(end)
	} else {
		end = len(filtered)
	}
	return filtered[offset:end], next, nil
}

// CountAudit returns the exact number of rows matching the filter. Posture and
// metrics must not use a truncated page as a count: under a flood, 500 would be
// reported as "500 denied" regardless of the real number.
func (m *MemoryStore) CountAudit(ctx context.Context, f AuditFilter) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var n int64
	for _, e := range m.audit {
		if auditMatches(e, f) {
			n++
		}
	}
	return n, nil
}

// VerifyAudit implements Store by walking the whole chain, not just the requested
// page: a break before the window is exactly what an attacker would hide.
func (m *MemoryStore) VerifyAudit(ctx context.Context) (AuditVerify, error) {
	m.mu.RLock()
	if m.auditVerifyValid && m.auditVerifySeq == m.seq && m.auditVerifyLen == len(m.audit) {
		res := m.auditVerify
		m.mu.RUnlock()
		return res, nil
	}
	rows := make([]AuditEntry, len(m.audit))
	copy(rows, m.audit)
	appended := m.seq
	m.mu.RUnlock()

	res := verifyAuditRows(rows, appended)
	m.mu.Lock()
	if m.seq == appended && len(m.audit) == len(rows) {
		m.auditVerify = res
		m.auditVerifySeq = appended
		m.auditVerifyLen = len(rows)
		m.auditVerifyValid = true
	}
	m.mu.Unlock()
	return res, nil
}

// verifyAuditRows verifies both halves of the audit trail's integrity:
//
//   - the hash chain itself (a deleted/reordered/edited row breaks a link), and
//   - the trail length against the counter of appended rows. seq counts every row
//     this store ever appended and never decreases, so a trail shorter than seq
//     means rows were removed from the tail - the one form of tampering a pure
//     prev-hash walk cannot see.
//
// It is shared by the live store and by LoadSnapshot because a restart must not
// launder a truncated trail into a "valid" one: the loaded snapshot would then
// become the system of record with a shorter chain than the service had written.
func verifyAuditRows(rows []AuditEntry, appended int64) AuditVerify {
	res := VerifyChain(rows)
	if res.OK && int64(len(rows)) != appended {
		return AuditVerify{
			OK:             false,
			Entries:        int64(len(rows)),
			FirstBrokenSeq: int64(len(rows)) + 1,
			Detail:         "the trail is shorter than the number of rows this store appended: rows were removed from the tail",
		}
	}
	return res
}
