// Package api implements the CrossGuard management-plane REST API
// (AI_CONTEXT.md section 8): authentication, RBAC, policy lifecycle (L1-L4 gates),
// the safe-apply orchestration, agent inventory, log/audit retrieval.
//
// Two red lines bound this package:
//
//  1. It must never reach a data plane. The only way it can change a host is
//     Applier, which platform.Engine satisfies; calling ApplyPolicy directly is
//     impossible from here because no interface in this package exposes it (see
//     internal/archtest and docs/adr/0003-management-apply-orchestration.md).
//  2. A failed safety precondition is a 423, never a 500: the operator must be
//     told that "the rollback is not armed" or "the management channel is
//     unreachable", because both are actionable and the host is still intact.
package api

import (
	"fmt"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// Role is an RBAC role. The names match AI_CONTEXT.md 8.1 (管理员/审计员/只读用户).
type Role string

// The three shipped roles. Least privilege is expressed in matrix(), not here.
const (
	RoleAdmin   Role = "admin"
	RoleAuditor Role = "auditor"
	RoleViewer  Role = "viewer"
)

// Valid reports whether r is a role this build understands.
func (r Role) Valid() bool { return r == RoleAdmin || r == RoleAuditor || r == RoleViewer }

// String implements fmt.Stringer.
func (r Role) String() string { return string(r) }

// ParseRole validates an externally supplied role name (bootstrap, migrations).
func ParseRole(s string) (Role, error) {
	r := Role(strings.ToLower(strings.TrimSpace(s)))
	if !r.Valid() {
		return "", fmt.Errorf("management: unknown role %q (want admin, auditor or viewer)", s)
	}
	return r, nil
}

// Permission is one action on one resource class. Permissions are the unit the
// route table grants; roles are only bags of permissions.
type Permission string

// Permissions used by the route table.
const (
	PermPolicyRead     Permission = "policy:read"
	PermPolicyWrite    Permission = "policy:write"
	PermPolicyValidate Permission = "policy:validate"
	PermPolicyApply    Permission = "policy:apply"
	PermPolicyRollback Permission = "policy:rollback"
	PermAgentRead      Permission = "agent:read"
	PermLogRead        Permission = "log:read"
	PermAuditRead      Permission = "audit:read"
	// PermUserManage covers the identity surface (create/disable/delete users and
	// revoke their sessions). Admin only: an auditor may read the trail but must
	// not be able to mint identities.
	PermUserManage Permission = "user:manage"
)

// User is a management-plane principal.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"` // never serialised, never logged
	Role         Role   `json:"role"`
	MFAEnabled   bool   `json:"mfaEnabled"`
	// Disabled accounts keep their row (and their audit history) but cannot
	// authenticate. Deleting a user is a separate, rarer decision.
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt,omitempty"`
}

// PolicyStatus is the lifecycle state of a policy. The transitions that are
// allowed are listed in transitions, which is what makes "applied" unreachable
// without a validation run.
type PolicyStatus string

// Policy lifecycle states.
const (
	PolicyDraft      PolicyStatus = "draft"       // stored, never validated
	PolicyValidated  PolicyStatus = "validated"   // L1-L3 passed
	PolicyDryRunOK   PolicyStatus = "dry_run_ok"  // L1-L4 passed
	PolicyApplying   PolicyStatus = "applying"    // safe apply in flight
	PolicyApplied    PolicyStatus = "applied"     // confirmed on every target agent
	PolicyAborted    PolicyStatus = "aborted"     // safe apply refused; rollback armed/restored
	PolicyRolledBack PolicyStatus = "rolled_back" // operator restored an earlier version
)

// Terminal reports whether a further apply needs a new version first.
//
// The three end states of the documented lifecycle: applied, aborted and rolled
// back. "applying" is deliberately not terminal (a stale row must be repairable)
// and neither is "draft" (it has not been gated yet).
func (s PolicyStatus) Terminal() bool {
	return s == PolicyApplied || s == PolicyRolledBack || s == PolicyAborted
}

// Policy is the aggregate head: the current version plus its gate results.
type Policy struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	Version int          `json:"version"`
	Status  PolicyStatus `json:"status"`
	// Document is the exact JSON document of the current version. It is kept in
	// the row so a read never has to join policy_versions.
	Document            string            `json:"-"`
	Checksum            string            `json:"checksum"`
	SemanticFingerprint string            `json:"semanticFingerprint"`
	Targets             []platform.Target `json:"targets"`
	DefaultAction       string            `json:"defaultAction,omitempty"`
	RuleCount           int               `json:"ruleCount,omitempty"`
	CreatedBy           string            `json:"createdBy"`
	CreatedAt           time.Time         `json:"createdAt"`
	UpdatedAt           time.Time         `json:"updatedAt"`
}

// PolicyVersion is an immutable, checksummed snapshot. semantic_fingerprint is
// mandatory here: drift detection compares the agent's reported fingerprint with
// this column, not with a recomputation, so the value must survive forever.
type PolicyVersion struct {
	ID                  string    `json:"id"`
	PolicyID            string    `json:"policyId"`
	Version             int       `json:"version"`
	Document            string    `json:"-"`
	Checksum            string    `json:"checksum"`
	SemanticFingerprint string    `json:"semanticFingerprint"`
	CreatedBy           string    `json:"createdBy"`
	CreatedAt           time.Time `json:"createdAt"`
	// Validation holds the gate report of the run that approved this version
	// (empty for versions created but never validated).
	Validation string `json:"-"`
}

// AgentStatus mirrors the heartbeat state pushed by the agent.
type AgentStatus string

// Agent health states.
const (
	AgentOnline   AgentStatus = "online"
	AgentOffline  AgentStatus = "offline"
	AgentDegraded AgentStatus = "degraded"
)

// Agent is an enrolled data-plane host.
type Agent struct {
	ID       string          `json:"id"`
	Hostname string          `json:"hostname"`
	OS       platform.Target `json:"os"`
	Version  string          `json:"version"`
	Status   AgentStatus     `json:"status"`
	LastSeen time.Time       `json:"lastSeen"`
	// AppliedVersion is the version the agent claims to run; RulesetFingerprint
	// and RulesetChecksum are the hashes it reports for the live ruleset.
	AppliedVersion     int       `json:"appliedVersion"`
	RulesetFingerprint string    `json:"rulesetFingerprint"`
	RulesetChecksum    string    `json:"rulesetChecksum"`
	PolicyID           string    `json:"policyId,omitempty"`
	EnrolledAt         time.Time `json:"enrolledAt"`
}

// AssignmentStatus is the state of one (agent, policy) pair.
type AssignmentStatus string

// Assignment states.
const (
	AssignmentPending    AssignmentStatus = "pending"
	AssignmentApplied    AssignmentStatus = "applied"
	AssignmentAborted    AssignmentStatus = "aborted"
	AssignmentRolledBack AssignmentStatus = "rolled_back"
)

// AgentPolicy records which version an agent is expected to run.
type AgentPolicy struct {
	AgentID             string           `json:"agentId"`
	PolicyID            string           `json:"policyId"`
	Version             int              `json:"version"`
	Status              AssignmentStatus `json:"status"`
	Checksum            string           `json:"checksum"`
	SemanticFingerprint string           `json:"semanticFingerprint"`
	AppliedAt           *time.Time       `json:"appliedAt,omitempty"`
	UpdatedAt           time.Time        `json:"updatedAt"`
}

// LogEntry is one data-plane verdict record (AI_CONTEXT.md 9.2). The field names
// come from platform.LogEvent so the agent, the API and the SIEM feed agree.
type LogEntry struct {
	ID int64 `json:"id"`
	platform.LogEvent
}

// AuditEntry is one tamper-evident management-plane record. The core fields
// (actor, action, resource, outcome, source IP, request id, hashes) are
// mandatory for HTTP rows; method/path/status are optional for non-HTTP events
// such as engine phases, where there is no HTTP request to describe.
type AuditEntry struct {
	Seq          int64     `json:"seq"`
	ID           string    `json:"id"`
	Time         time.Time `json:"timestamp"`
	ActorID      string    `json:"actorId"`
	ActorName    string    `json:"actorUsername"`
	ActorRole    Role      `json:"actorRole"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resourceType"`
	ResourceID   string    `json:"resourceId"`
	Outcome      string    `json:"outcome"`
	Method       string    `json:"method,omitempty"`
	Path         string    `json:"path,omitempty"`
	StatusCode   int       `json:"statusCode,omitempty"`
	SourceIP     string    `json:"sourceIp"`
	UserAgent    string    `json:"userAgent,omitempty"`
	RequestID    string    `json:"requestId"`
	Detail       string    `json:"detail,omitempty"`
	PrevHash     string    `json:"prevHash"`
	Hash         string    `json:"hash"`
}

// Audit outcomes. "started" exists so an apply that hangs mid-probe is still
// visible in the trail: the completion row is written when it ends, not before.
const (
	OutcomeStarted   = "started"
	OutcomeSucceeded = "succeeded"
	OutcomeFailed    = "failed"
	OutcomeAborted   = "aborted"
	OutcomeDenied    = "denied"
)

// Audit actions. Stable strings: SIEM correlation rules key on them.
const (
	ActionLogin            = "auth.login"
	ActionLogout           = "auth.logout"
	ActionPolicyCreate     = "policy.create"
	ActionPolicyUpdate     = "policy.update"
	ActionPolicyValidate   = "policy.validate"
	ActionPolicyDryRun     = "policy.dry_run"
	ActionPolicyApply      = "policy.apply"
	ActionPolicyApplyPhase = "policy.apply.phase"
	ActionPolicyRollback   = "policy.rollback"
	ActionAuditRead        = "audit.read"
	ActionUserCreate       = "user.create"
	ActionUserUpdate       = "user.update"
	ActionUserDelete       = "user.delete"
	ActionUserRevoke       = "user.revoke_sessions"
)

// VerificationDecision is the operator's second-line judgement on one protection
// module. It is intentionally separate from the automated status: "external" can
// never become "enforced" just because someone clicked confirm.
type VerificationDecision string

const (
	// VerificationConfirmed means the operator checked the evidence and accepts it.
	VerificationConfirmed VerificationDecision = "confirmed"
	// VerificationRejected means the check failed or the risk is not accepted.
	VerificationRejected VerificationDecision = "rejected"
)

// Verification is an append-only manual review record. EvidenceHash ties the
// judgement to the exact automated evidence that was reviewed; when the evidence
// changes the record becomes stale instead of silently blessing the new state.
type Verification struct {
	ID           string               `json:"id"`
	ModuleID     string               `json:"moduleId"`
	Decision     VerificationDecision `json:"decision"`
	Note         string               `json:"note"`
	ActorID      string               `json:"actorId"`
	ActorName    string               `json:"actorUsername"`
	EvidenceHash string               `json:"evidenceHash"`
	CreatedAt    time.Time            `json:"createdAt"`
	ExpiresAt    time.Time            `json:"expiresAt"`
}
