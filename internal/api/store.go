package api

import (
	"context"
	"errors"
	"time"
)

// Store errors. Handlers map them through httpError, so a missing row becomes a
// 404 and a duplicate policy name a 409 without inspecting driver text.
var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
)

// PolicyFilter selects a page of policies.
type PolicyFilter struct {
	Name   string
	Status PolicyStatus
	Limit  int
	Cursor string
}

// LogFilter selects a page of data-plane log records.
type LogFilter struct {
	AgentID string
	Policy  string
	Action  string
	RuleID  string
	From    time.Time
	To      time.Time
	Limit   int
	Cursor  string
}

// AuditFilter selects a page of audit records. Audit is append-only: there is no
// update or delete method anywhere in this interface, by design.
type AuditFilter struct {
	Actor      string
	ActorRole  Role
	Action     string
	Outcome    string
	Resource   string
	Method     string
	Path       string
	RequestID  string
	SourceIP   string
	StatusCode int
	From       time.Time
	To         time.Time
	Descending bool
	Limit      int
	Cursor     string
}

// AuditVerify is the result of walking the audit hash chain.
type AuditVerify struct {
	OK             bool   `json:"ok"`
	Entries        int64  `json:"entries"`
	FirstBrokenSeq int64  `json:"firstBrokenSeq,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

// Store is the persistence port. Both implementations (memory for tests and
// single-node installs, PostgreSQL for the enterprise deployment) must satisfy
// the same contract; storeContract exercises it.
//
// AppendAudit owns the hash chain: the caller supplies the payload, the store
// assigns Seq/PrevHash/Hash atomically. That is what makes the chain verifiable
// even under concurrent writers, and it keeps the chaining rule in one place.
type Store interface {
	// Users.
	CreateUser(ctx context.Context, u User) error
	UserByUsername(ctx context.Context, username string) (User, error)
	UserByID(ctx context.Context, id string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
	// UpdateUser replaces the editable fields (role, disabled, MFA flag) of an
	// existing account. It must not create a user and must refuse a rename.
	UpdateUser(ctx context.Context, u User) error
	DeleteUser(ctx context.Context, id string) error
	MarkLogin(ctx context.Context, userID string, at time.Time) error

	// Policies.
	ListPolicies(ctx context.Context, f PolicyFilter) ([]Policy, string, error)
	PolicyByID(ctx context.Context, id string) (Policy, error)
	PolicyByName(ctx context.Context, name string) (Policy, error)
	// CreatePolicy writes the head row and version 1 in one transaction.
	CreatePolicy(ctx context.Context, p Policy, v PolicyVersion) error
	// UpdatePolicy appends a new version and advances the head in one step. It must
	// apply p.Status through the transition table (a version bump always demotes
	// to draft) and must fail with ErrConflict if p.Version is not cur.Version+1 in
	// the store (lost update).
	UpdatePolicy(ctx context.Context, p Policy, v PolicyVersion) error
	// SetPolicyStatus records a lifecycle transition; from is the expected
	// current status so two racing transitions cannot both win.
	SetPolicyStatus(ctx context.Context, id string, from, to PolicyStatus) error
	// RecordValidation stores the gate report of one version.
	RecordValidation(ctx context.Context, policyID string, version int, v Validation) error
	PolicyVersion(ctx context.Context, policyID string, version int) (PolicyVersion, error)
	ListPolicyVersions(ctx context.Context, policyID string) ([]PolicyVersion, error)

	// Agents.
	ListAgents(ctx context.Context) ([]Agent, error)
	AgentByID(ctx context.Context, id string) (Agent, error)
	UpsertAgent(ctx context.Context, a Agent) error
	UpsertAgentPolicy(ctx context.Context, ap AgentPolicy) error
	AgentPolicy(ctx context.Context, agentID, policyID string) (AgentPolicy, error)
	ListAgentPolicies(ctx context.Context, agentID string) ([]AgentPolicy, error)

	// Logs (write path is used by the agent ingest listener, not by the REST API).
	AppendLogs(ctx context.Context, entries []LogEntry) error
	ListLogs(ctx context.Context, f LogFilter) ([]LogEntry, string, error)

	// Hardening is the host-level protection profile (one per deployment today).
	Hardening(ctx context.Context) (Hardening, error)
	SetHardening(ctx context.Context, h Hardening) error

	// Verification is the append-only manual second-line review of a protection
	// module. There is deliberately no update/delete: a changed judgement is a new
	// row, and the audit trail keeps both.
	PutVerification(ctx context.Context, v Verification) error
	ListVerifications(ctx context.Context, moduleID string) ([]Verification, error)

	// Audit.
	AppendAudit(ctx context.Context, e AuditEntry) (AuditEntry, error)
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, string, error)
	CountAudit(ctx context.Context, f AuditFilter) (int64, error)
	VerifyAudit(ctx context.Context) (AuditVerify, error)
}

// Validation is the stored result of the L1-L4 gate run for one version.
// It is what makes "validated" an auditable fact rather than a memory of a
// previous request.
type Validation struct {
	Layers      []string  `json:"layers"`
	OK          bool      `json:"ok"`
	Checksum    string    `json:"checksum"`
	Fingerprint string    `json:"fingerprint"`
	Report      string    `json:"report,omitempty"`
	RunAt       time.Time `json:"runAt"`
}
