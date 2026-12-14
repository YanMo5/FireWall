// Package platform defines the DataPlane abstraction that separates the policy
// engine from Linux (nftables) and Windows (WFP callout) implementations, and
// the safe-apply state machine that makes "prepare -> apply -> probe ->
// confirm/abort" a code-enforced precondition instead of an operational habit.
//
// Red line (AI_CONTEXT.md 7, 12.2): ApplyPolicy must never be called directly.
// Enforcement is twofold and both halves are tested:
//  1. runtime: ApplyPolicy requires a SafetyTicket notarised by Engine.Apply
//     (see SafetyTicket below and notarize in guard.go); a hand-built ticket
//     is rejected with ErrApplyWithoutArm;
//  2. static: internal/archtest fails the build if any caller outside this
//     package invokes ApplyPolicy.
package platform

// Target identifies a platform backend.
type Target string

// Supported compilation targets.
const (
	TargetLinux   Target = "linux"
	TargetWindows Target = "windows"
)

// Verdicts used inside a compiled policy. They stay platform neutral so that a
// fingerprint can be compared across targets.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
)

// CompiledRule is one platform rule after normalisation. Linux renderers emit
// rules in slice order; the WFP compiler fills Weight so the driver keeps the
// same relative order.
type CompiledRule struct {
	ID          string `json:"id"`
	Priority    int    `json:"priority"`
	Direction   string `json:"direction"`
	Action      string `json:"action"`
	Protocol    string `json:"protocol"`
	Source      string `json:"source"`      // masked IPv4 CIDR or 0.0.0.0/0
	Destination string `json:"destination"` // masked IPv4 CIDR or 0.0.0.0/0
	PortAny     bool   `json:"portAny"`
	PortMin     int    `json:"portMin,omitempty"`
	PortMax     int    `json:"portMax,omitempty"`
	Process     string `json:"process,omitempty"`
	Log         bool   `json:"log"`
	Weight      uint64 `json:"weight,omitempty"`
}

// CompiledService is one service-catalog entry as it appears in the artefact.
//
// It is descriptive metadata for the console and for `serverfw compile`:
// enforcement is the generated CompiledRule entries, not this list. It is
// therefore excluded from SemanticFingerprint, which describes packet verdicts.
type CompiledService struct {
	Name     string   `json:"name"`
	Protocol string   `json:"protocol"`
	PortMin  int      `json:"portMin"`
	PortMax  int      `json:"portMax,omitempty"`
	Sources  []string `json:"allowFrom"`
	Log      bool     `json:"log,omitempty"`
}

// CompiledPolicy is the artefact produced by the compiler and consumed by a
// DataPlane. SemanticFingerprint covers the semantic content only, so two
// targets that implement the same semantics produce the same fingerprint; G3
// asserts exactly that in CI.
type CompiledPolicy struct {
	PolicyName string         `json:"policyName"`
	Version    int            `json:"version"`
	Platform   Target         `json:"platform"`
	Default    string         `json:"defaultAction"`
	Stateful   bool           `json:"statefulAcceptEstablished"`
	Rules      []CompiledRule `json:"rules"`
	// Services is the server service catalog of the source document. It is
	// informational: the rules above are what the data plane enforces.
	Services []CompiledService `json:"services,omitempty"`
	// SemanticFingerprint is "sha256:<hex>"; empty means "not compiled".
	SemanticFingerprint string `json:"semanticFingerprint"`
	// SourceChecksum is the sha256 of the canonical policy document, used for
	// drift detection between the agent and the management plane.
	SourceChecksum string `json:"sourceChecksum"`
}

// ArmEvidence is the proof returned by an agent that a rollback path is armed
// and would restore connectivity without operator action.
//
// It is also the payload of a SafetyTicket, so it names every artefact an
// operator needs to audit or intervene by hand: the restore file the timer will
// load (RollbackRef), the timer that will load it (TimerUnit), the exact
// candidate that may be loaded next (CandidateRef) and the pre-apply state kept
// for audit (SnapshotRef).
type ArmEvidence struct {
	Armed       bool      `json:"armed"`
	Mechanism   string    `json:"mechanism"`
	FireAt      TimeStamp `json:"fireAt"`
	RollbackRef string    `json:"rollbackRef"`
	// TimerUnit is the armed timer resource (e.g. "nft-rollback.timer"). The
	// name is stable by design: a runbook must be able to stop it without
	// first looking up an ID.
	TimerUnit string `json:"timerUnit,omitempty"`
	// CandidateRef is the file that ApplyPolicy will load. It is recorded so the
	// ticket cannot silently authorise a different artefact.
	CandidateRef string `json:"candidateRef,omitempty"`
	// SnapshotRef is the audit copy of the ruleset captured before the change.
	SnapshotRef string `json:"snapshotRef,omitempty"`
}

// SafetyTicket is minted by Engine.Apply from ArmEvidence. Agents treat it as
// opaque and only pass it to RequireArmedTicket and to their own bookkeeping.
type SafetyTicket struct {
	ID          string      `json:"id"`
	Fingerprint string      `json:"fingerprint"`
	PolicyName  string      `json:"policyName"`
	Version     int         `json:"version"`
	Platform    Target      `json:"platform"`
	Evidence    ArmEvidence `json:"evidence"`
}

// Stats is the minimal runtime counter set exposed by an agent.
type Stats struct {
	PolicyName    string `json:"policyName"`
	Version       int    `json:"version"`
	PacketsSeen   uint64 `json:"packetsSeen"`
	PacketsAllow  uint64 `json:"packetsAllow"`
	PacketsDeny   uint64 `json:"packetsDeny"`
	RulesLoaded   int    `json:"rulesLoaded"`
	LastReloadUTC string `json:"lastReloadUtc,omitempty"`
}

// LogEvent is the unified JSON log record (AI_CONTEXT.md 9.2).
type LogEvent struct {
	Timestamp string `json:"timestamp"`
	AgentID   string `json:"agent_id"`
	Policy    string `json:"policy"`
	Version   int    `json:"version"`
	RuleID    string `json:"rule_id"`
	Action    string `json:"action"`
	Direction string `json:"direction"`
	Proto     string `json:"proto"`
	Src       string `json:"src"`
	Dst       string `json:"dst"`
	Sport     int    `json:"sport"`
	Dport     int    `json:"dport"`
	Process   string `json:"process,omitempty"`
	User      string `json:"user,omitempty"`
}

// DataPlane is the platform abstraction. Every implementation MUST begin
// ApplyPolicy with RequireArmedTicket and MUST NOT disarm the rollback timer in
// AbortApply.
type DataPlane interface {
	// PrepareSafeApply arms the rollback path and returns evidence. It must not
	// change the active ruleset.
	PrepareSafeApply(ctx Context, p CompiledPolicy) (ArmEvidence, error)
	// ApplyPolicy loads the compiled policy. Callable only with a notarised
	// ticket; see RequireArmedTicket.
	ApplyPolicy(ctx Context, t SafetyTicket, p CompiledPolicy) error
	// ProbeManagementReachability verifies the management channel is still
	// reachable after the new ruleset is live.
	ProbeManagementReachability(ctx Context, t SafetyTicket) error
	// ConfirmApply disarms the armed rollback (stop timer / commit transaction).
	ConfirmApply(ctx Context, t SafetyTicket) error
	// AbortApply keeps the rollback armed and reports why the apply was
	// abandoned. It must never disarm the timer.
	AbortApply(ctx Context, t SafetyTicket, cause error) error
	// Rollback restores a previously confirmed version.
	Rollback(ctx Context, version string) error
	GetStats(ctx Context) (Stats, error)
	HealthCheck(ctx Context) error
	StreamLogs(ctx Context) (<-chan LogEvent, error)
}
