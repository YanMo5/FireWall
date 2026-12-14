package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// Refusal codes produced by this layer, before any agent is asked anything. They
// follow the "<layer>.<condition>" shape used by the agents' own refusal codes, so
// a client can branch on the prefix.
const (
	// RefusalAgentOffline means the management channel is not reachable now: the
	// agent has not checked in recently, so a probe could not succeed either.
	RefusalAgentOffline = "management.agent_offline"
	// RefusalDryRunRequired means L4 has not been run for the current version.
	RefusalDryRunRequired = "management.dry_run_required"
	// RefusalStaleVersion means the caller's version is not the stored head.
	RefusalStaleVersion = "management.stale_version"
	// RefusalApplyInFlight means another apply for the same policy is running.
	RefusalApplyInFlight = "management.apply_in_flight"
	// RefusalLockoutRisk means the candidate ruleset would cut the management
	// listener this process is serving on. The apply is refused before a host is
	// touched, so the operator keeps the console they would have lost.
	RefusalLockoutRisk = "management.lockout_risk"
)

// Applier is the only interface through which the API can change a host.
//
// It exposes Apply and Rollback and nothing else. In particular it does not expose
// ApplyPolicy, PrepareSafeApply or ConfirmApply: those belong to the orchestration
// that platform.Engine already implements, and a management-plane handler must not
// be able to reorder them. platform.Engine satisfies Applier as-is.
type Applier interface {
	Apply(ctx context.Context, p platform.CompiledPolicy) (platform.ApplyResult, error)
	Rollback(ctx context.Context, version string) error
}

// ApplierFactory builds an Applier for one agent. Implementations substitute a fake
// in tests; production always uses an engineFactory, so every agent write goes
// through platform.Engine.
type ApplierFactory interface {
	ApplierFor(ctx context.Context, a Agent) (Applier, error)
}

type engineFactoryConfig struct {
	planes       DataPlaneProvider
	probe        platform.Probe
	probeTimeout time.Duration
	ticketTTL    time.Duration
	audit        func(context.Context, Agent, platform.AuditEvent)
}

type engineFactory struct{ cfg engineFactoryConfig }

// newEngineFactory validates the wiring once, at start-up, so a misconfigured
// deployment fails fast instead of at the first apply.
func newEngineFactory(cfg engineFactoryConfig) (*engineFactory, error) {
	if cfg.planes == nil {
		return nil, errors.New("management: data plane provider is required")
	}
	if cfg.probe == nil {
		return nil, platform.ErrNoProbe
	}
	return &engineFactory{cfg: cfg}, nil
}

// ApplierFor implements ApplierFactory. The returned engine captures ctx so the
// phase audit events it emits carry the actor and request id of the request that
// triggered them.
func (f *engineFactory) ApplierFor(ctx context.Context, a Agent) (Applier, error) {
	plane, err := f.cfg.planes.DataPlane(a)
	if err != nil {
		return nil, fmt.Errorf("management: data plane for agent %s: %w", a.ID, err)
	}
	opts := platform.Options{
		Probe:        f.cfg.probe,
		ProbeTimeout: f.cfg.probeTimeout,
		TicketTTL:    f.cfg.ticketTTL,
	}
	if f.cfg.audit != nil {
		audit := f.cfg.audit
		agent := a
		opts.Audit = func(ev platform.AuditEvent) { audit(ctx, agent, ev) }
	}
	return platform.NewEngine(plane, opts)
}

// keyedMutex serialises work per key. Two operators pressing Apply on the same
// policy must not interleave their Prepare/Confirm sequences.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]bool
}

func newKeyedMutex() *keyedMutex { return &keyedMutex{locks: make(map[string]bool)} }

// tryLock reports whether the key was free.
func (k *keyedMutex) tryLock(key string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.locks[key] {
		return false
	}
	k.locks[key] = true
	return true
}

// Agent operation states reported to the caller.
const (
	AgentStateApplied    = "applied"     // confirmed: new ruleset live, rollback disarmed
	AgentStateAborted    = "aborted"     // refused after arming: host unchanged or still armed
	AgentStateRolledBack = "rolled_back" // auto-rollback restored the previous version
	AgentStateFailed     = "failed"      // unexpected failure, host state unknown
	AgentStateSkipped    = "skipped"     // precondition failed, nothing was attempted
)

// Policy operation states reported to the caller.
const (
	ApplyStateApplied = "applied"
	ApplyStateAborted = "aborted"
	ApplyStatePartial = "partially_applied"
	ApplyStateFailed  = "failed"
)

// AgentApplyOutcome is one agent's result inside an apply report.
type AgentApplyOutcome struct {
	AgentID     string           `json:"agentId"`
	Platform    platform.Target  `json:"platform"`
	State       string           `json:"state"`
	Phase       string           `json:"phase"`
	TicketID    string           `json:"ticketId,omitempty"`
	Fingerprint string           `json:"semanticFingerprint,omitempty"`
	Phases      []platform.Phase `json:"phases,omitempty"`
	RefusalCode string           `json:"refusalCode,omitempty"`
	Error       string           `json:"error,omitempty"`
	DurationMs  int64            `json:"durationMs"`
}

// ApplyReport is the response body of POST /policies/{id}/apply and the payload of
// the completion audit row. It is also the details of a 423 response, which is why
// it carries the per-agent phase list: the operator must be able to see the exact
// step that refused, not just a status code.
type ApplyReport struct {
	PolicyID   string              `json:"policyId"`
	PolicyName string              `json:"policyName"`
	Version    int                 `json:"version"`
	State      string              `json:"state"`
	RequestID  string              `json:"requestId,omitempty"`
	Agents     []AgentApplyOutcome `json:"agents"`
	// RollbackArmed lists agents whose rollback is still armed: they will restore
	// the previous ruleset on their own if the operator does not intervene.
	RollbackArmed []string `json:"rollbackArmed,omitempty"`
	// AutoRolledBack lists agents this API restored after a later agent refused.
	AutoRolledBack []string `json:"autoRolledBack,omitempty"`
}

// applied reports whether every targeted agent confirmed.
func (r ApplyReport) applied() bool {
	ok := len(r.Agents) > 0
	for _, a := range r.Agents {
		if a.State != AgentStateApplied {
			ok = false
		}
	}
	return ok
}

// appliedPair remembers a confirmed applier so a later partial failure can restore
// it without re-resolving the plane.
type appliedPair struct {
	agent   Agent
	applier Applier
}

// applyToAgents runs the safe-apply sequence for every targeted agent.
//
// The sequence itself lives in platform.Engine and is not duplicated here: this
// function only decides *when* to ask, records the outcome, and rolls back agents
// that succeeded before a later one refused. The rule it enforces is the one from
// AI_CONTEXT.md 10.2: no agent is left in an unknown state, and if any agent
// refuses, the ones already changed are returned to their previous version.
func (s *Server) applyToAgents(ctx context.Context, p Policy, agents []Agent, requestID string) (ApplyReport, error) {
	rep := ApplyReport{
		PolicyID:   p.ID,
		PolicyName: p.Name,
		Version:    p.Version,
		RequestID:  requestID,
		Agents:     make([]AgentApplyOutcome, 0, len(agents)),
	}
	pol, err := decodePolicyDocument([]byte(p.Document))
	if err != nil {
		// A stored document that no longer decodes is an integrity fault, not a
		// user error: refuse loudly instead of applying whatever parses.
		return rep, internalErr(fmt.Errorf("stored document of %s v%d is not decodable: %w", p.ID, p.Version, err))
	}
	confirmed := make([]appliedPair, 0, len(agents))
	var refused, failed int

	for _, a := range agents {
		out := AgentApplyOutcome{AgentID: a.ID, Platform: a.OS, State: AgentStateSkipped}
		start := s.now()
		if why := s.unreachableReason(a); why != "" {
			out.RefusalCode = RefusalAgentOffline
			out.Error = why
			rep.Agents = append(rep.Agents, out)
			refused++
			continue
		}
		cp, err := compiler.Compile(a.OS, pol)
		if err != nil {
			out.State = AgentStateFailed
			out.Error = fmt.Sprintf("compile for %s: %v", a.OS, err)
			rep.Agents = append(rep.Agents, out)
			failed++
			continue
		}
		applier, err := s.appliers.ApplierFor(ctx, a)
		if err != nil {
			out.State = AgentStateFailed
			out.Error = err.Error()
			rep.Agents = append(rep.Agents, out)
			failed++
			continue
		}
		res, applyErr := applier.Apply(ctx, cp)
		out.Phases = res.Phases
		out.TicketID = res.TicketID
		out.Fingerprint = res.Fingerprint
		out.Phase = lastPhase(res.Phases)
		out.DurationMs = s.now().Sub(start).Milliseconds()
		switch {
		case applyErr == nil && res.Succeeded():
			out.State = AgentStateApplied
			// Persist what the agent now runs. Without this the next /agents
			// read still says appliedVersion=0 and the dashboard looks drifted
			// even though the kernel accepted the ruleset.
			a.AppliedVersion = p.Version
			a.RulesetFingerprint = res.Fingerprint
			a.PolicyID = p.ID
			a.LastSeen = s.now()
			if uerr := s.store.UpsertAgent(ctx, a); uerr != nil {
				s.log.ErrorContext(ctx, "management: applied agent metadata not stored",
					"agent", a.ID, "policy", p.ID, "error", uerr)
			}
			confirmed = append(confirmed, appliedPair{agent: a, applier: applier})
		case isSafetyRefusal(applyErr):
			out.State = AgentStateAborted
			out.RefusalCode = refusalCodeOf(applyErr)
			if out.RefusalCode == "" {
				out.RefusalCode = "platform.safety_refused"
			}
			out.Error = applyErr.Error()
			// Every abort path leaves the rollback armed, so the host heals
			// itself; the operator still has to verify, hence the explicit list.
			rep.RollbackArmed = append(rep.RollbackArmed, a.ID)
			refused++
		default:
			out.State = AgentStateFailed
			out.Error = describeApplyFailure(res, applyErr)
			failed++
		}
		s.recordAssignment(ctx, a, p, out)
		rep.Agents = append(rep.Agents, out)
	}

	// Undo what already succeeded, newest first: a partial fleet change is worse
	// than no change at all, because the two halves no longer agree.
	if s.autoRollback && len(confirmed) > 0 && (refused > 0 || failed > 0) {
		for i := len(confirmed) - 1; i >= 0; i-- {
			c := confirmed[i]
			target := rollbackTarget(p, c.agent)
			if target <= 0 {
				// No confirmed previous version: the armed timer is the rollback.
				continue
			}
			if err := c.applier.Rollback(ctx, strconv.Itoa(target)); err != nil {
				s.log.ErrorContext(ctx, "management: auto-rollback failed",
					"agent", c.agent.ID, "policy", p.ID, "target", target, "error", err)
				continue
			}
			rep.AutoRolledBack = append(rep.AutoRolledBack, c.agent.ID)
			markOutcome(&rep, c.agent.ID, AgentStateRolledBack)
			s.recordAssignment(ctx, c.agent, p, AgentApplyOutcome{
				AgentID: c.agent.ID, Platform: c.agent.OS, State: AgentStateRolledBack,
			})
		}
	}

	rep.State = finalState(rep.Agents, refused, failed)
	return rep, nil
}

// finalState collapses per-agent outcomes into the policy-level state.
func finalState(agents []AgentApplyOutcome, refused, failed int) string {
	applied := 0
	for _, a := range agents {
		if a.State == AgentStateApplied {
			applied++
		}
	}
	switch {
	case applied == len(agents) && len(agents) > 0:
		return ApplyStateApplied
	case applied > 0:
		return ApplyStatePartial
	case refused > 0:
		return ApplyStateAborted
	default:
		return ApplyStateFailed
	}
}

// markOutcome rewrites one agent's state in place.
func markOutcome(rep *ApplyReport, agentID, state string) {
	for i := range rep.Agents {
		if rep.Agents[i].AgentID == agentID {
			rep.Agents[i].State = state
			return
		}
	}
}

// isSafetyRefusal reports whether err is a failed safety precondition, i.e. one of
// the cases that must surface as 423 rather than 500.
//
// ErrConfirmFailed is included explicitly even though platform.StatusOf maps it to
// 500: at that point the candidate is live and the rollback timer will restore the
// previous ruleset, so the host is safe and the operator must be told the change did
// not stick. Reporting it as an internal error would hide a recoverable refusal.
func isSafetyRefusal(err error) bool {
	if err == nil {
		return false
	}
	if platform.StatusOf(err) == http.StatusLocked {
		return true
	}
	return errors.Is(err, platform.ErrConfirmFailed)
}

// describeApplyFailure explains a failure that is not a safety refusal.
func describeApplyFailure(res platform.ApplyResult, err error) string {
	if err == nil {
		return "engine reported no error but the phase list is incomplete: host state unknown"
	}
	return err.Error()
}

// checkListenerLockout is the console-side half of ADR-0006 S1. The probe is
// mandatory but it can only notice the lockout after the candidate is live; the
// console already knows which port it is serving on, so it can refuse a policy
// that admits nothing there while the host is still running the old ruleset.
//
// It reads the stored document rather than the requested body: the document is
// what the gates approved and what the host would receive.
func (s *Server) checkListenerLockout(p Policy) *Error {
	if len(s.cfg.ManagementPorts) == 0 {
		return nil
	}
	pol, err := decodePolicyDocument([]byte(p.Document))
	if err != nil {
		return nil // integrity is verified before this point; a bad row is not a lockout
	}
	if vs := policy.CheckListenerPorts(pol, s.cfg.ManagementPorts); len(vs) > 0 {
		return applyRefusal(RefusalLockoutRisk, "%s", vs[0].Message).WithDetails(vs)
	}
	return nil
}

// unreachableReason returns "" when the agent can be expected to answer a probe now.
//
// This is the API-side half of the 423 contract: if the management channel is
// already known to be down, the correct answer is "unreachable", not a partial
// apply that leaves the probe to discover it. A degraded agent is still attempted:
// degraded means one subsystem complains, not that the channel is gone.
func (s *Server) unreachableReason(a Agent) string {
	if a.Status == AgentOffline {
		return fmt.Sprintf("agent %s is offline (last seen %s)", a.ID, stampTime(a.LastSeen, s.now()))
	}
	if !a.LastSeen.IsZero() {
		if age := s.now().Sub(a.LastSeen); age > s.agentStale {
			return fmt.Sprintf("agent %s last checked in %s ago, beyond the %s staleness budget",
				a.ID, age.Truncate(time.Second), s.agentStale)
		}
	}
	return ""
}

// stampTime renders a time for a human-readable message.
func stampTime(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return now.Sub(t).Truncate(time.Second).String() + " ago"
}

// recordAssignment persists what the API attempted for one (agent, policy) pair.
// A store failure is logged, not returned: the apply already happened, and failing
// the request would misrepresent the host's state.
func (s *Server) recordAssignment(ctx context.Context, a Agent, p Policy, out AgentApplyOutcome) {
	ap := AgentPolicy{
		AgentID:             a.ID,
		PolicyID:            p.ID,
		Version:             p.Version,
		Status:              AssignmentPending,
		Checksum:            p.Checksum,
		SemanticFingerprint: p.SemanticFingerprint,
		UpdatedAt:           s.now(),
	}
	switch out.State {
	case AgentStateApplied:
		ap.Status = AssignmentApplied
		now := s.now()
		ap.AppliedAt = &now
	case AgentStateAborted:
		ap.Status = AssignmentAborted
	case AgentStateRolledBack:
		ap.Status = AssignmentRolledBack
	}
	if err := s.store.UpsertAgentPolicy(ctx, ap); err != nil {
		s.log.WarnContext(ctx, "management: record agent assignment failed",
			"agent", a.ID, "policy", p.ID, "error", err)
	}
}

// rollbackTarget picks the version to restore on one agent: what it was running
// before, or the previous policy version when the agent reports nothing.
func rollbackTarget(p Policy, a Agent) int {
	if a.AppliedVersion > 0 && a.AppliedVersion != p.Version {
		return a.AppliedVersion
	}
	if p.Version > 1 {
		return p.Version - 1
	}
	// Version 1 has nothing to go back to: the armed timer, not this call, is what
	// restores the host, so the caller must not issue an empty rollback.
	return 0
}

// lastPhase returns the name of the furthest phase an agent reached. An empty
// result means the agent was never contacted.
func lastPhase(phases []platform.Phase) string {
	if len(phases) == 0 {
		return ""
	}
	return phases[len(phases)-1].Name
}

// refusalCodeOf extracts the agent-side refusal code from an error, if the agent
// reported one. Agents wrap their refusals so the code survives the RPC boundary.
func refusalCodeOf(err error) string {
	type coded interface{ Code() string }
	var c coded
	if errors.As(err, &c) {
		return c.Code()
	}
	return ""
}

// unlock releases the key.
func (k *keyedMutex) unlock(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.locks, key)
}
