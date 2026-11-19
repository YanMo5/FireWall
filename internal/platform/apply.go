package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Apply runs the mandated sequence and refuses to skip a step:
//
//	PrepareSafeApply (arm rollback) -> ApplyPolicy -> probe -> ConfirmApply
//
// Any failure after ApplyPolicy leaves the rollback armed via AbortApply.
func (e *Engine) Apply(ctx context.Context, p CompiledPolicy) (ApplyResult, error) {
	res := ApplyResult{Fingerprint: p.SemanticFingerprint}
	if strings.TrimSpace(p.SemanticFingerprint) == "" {
		return res, ErrUnfingerprinted
	}

	// 1. Arm the rollback path and prove it is armed.
	start := e.clock()
	evidence, err := e.plane.PrepareSafeApply(ctx, p)
	ph := Phase{Name: "PrepareSafeApply", Started: TimeStamp(start), Duration: e.clock().Sub(start).Milliseconds()}
	if err != nil {
		ph.Err = err.Error()
	}
	res.Phases = append(res.Phases, ph)
	e.emit(AuditEvent{
		Time: TimeStamp(start), Phase: ph.Name, Policy: p.PolicyName, Version: p.Version,
		Detail: fmt.Sprintf("armed=%t mechanism=%q fireAt=%s", evidence.Armed, evidence.Mechanism,
			evidence.FireAt.Time().UTC().Format(time.RFC3339)),
		Err: ph.Err,
	})
	if err != nil {
		return res, fmt.Errorf("prepare safe apply: %w", err)
	}
	if !evidence.Armed {
		return res, fmt.Errorf("%w: agent returned unarmed evidence", ErrRollbackNotArmed)
	}

	ticket := SafetyTicket{
		ID:          newTicketID(),
		Fingerprint: p.SemanticFingerprint,
		PolicyName:  p.PolicyName,
		Version:     p.Version,
		Platform:    p.Platform,
		Evidence:    evidence,
	}
	notarize(ticket, e.ticketTTL)

	e.mu.Lock()
	e.active[ticket.ID] = ticket
	e.mu.Unlock()
	res.TicketID = ticket.ID
	// The ticket is single-use; releasing it here also cleans the registry on
	// every exit path.
	defer func() {
		release(ticket.ID)
		e.mu.Lock()
		delete(e.active, ticket.ID)
		e.mu.Unlock()
	}()

	// 2. Load the candidate ruleset. The agent re-checks the ticket, so a
	// non-Engine caller cannot reach this point.
	if err := e.plane.ApplyPolicy(ctx, ticket, p); err != nil {
		e.fail(&res, "ApplyPolicy", err)
		_ = e.plane.AbortApply(ctx, ticket, err)
		return res, fmt.Errorf("apply policy: %w", err)
	}
	res.Phases = append(res.Phases, Phase{Name: "ApplyPolicy", Started: e.stamp()})

	// 3. Probe the management channel from outside the modified data path.
	probeCtx, cancel := context.WithTimeout(ctx, e.probeTimeout)
	defer cancel()
	probeStart := e.clock()
	if err := e.plane.ProbeManagementReachability(probeCtx, ticket); err != nil {
		e.abortOnProbeFailure(ctx, ticket, &res, probeStart, fmt.Errorf("agent probe: %w", err))
		return res, fmt.Errorf("%w: agent probe: %v", ErrProbeFailed, err)
	}
	if err := e.probe.Probe(probeCtx); err != nil {
		e.abortOnProbeFailure(ctx, ticket, &res, probeStart, fmt.Errorf("external probe: %w", err))
		return res, fmt.Errorf("%w: external probe: %v", ErrProbeFailed, err)
	}
	res.Phases = append(res.Phases, Phase{Name: "Probe", Started: TimeStamp(probeStart), Duration: e.clock().Sub(probeStart).Milliseconds()})
	e.emit(AuditEvent{Phase: "Probe", TicketID: ticket.ID, Policy: p.PolicyName, Version: p.Version,
		Detail: "management channel reachable"})

	// 4. Disarm the rollback only after the probe succeeded.
	if err := e.plane.ConfirmApply(ctx, ticket); err != nil {
		e.fail(&res, "ConfirmApply", err)
		// Two %w so callers can test for both the phase failure and the agent's
		// specific refusal (e.g. linuxagent's disarm_unverified code).
		return res, fmt.Errorf("%w: %w", ErrConfirmFailed, err)
	}
	res.Phases = append(res.Phases, Phase{Name: "ConfirmApply", Started: e.stamp()})
	e.emit(AuditEvent{Phase: "ConfirmApply", TicketID: ticket.ID, Policy: p.PolicyName, Version: p.Version,
		Detail: "rollback disarmed"})
	return res, nil
}

func (e *Engine) abortOnProbeFailure(ctx context.Context, t SafetyTicket, res *ApplyResult, start time.Time, cause error) {
	res.Phases = append(res.Phases, Phase{Name: "Probe", Started: TimeStamp(start), Duration: e.clock().Sub(start).Milliseconds(), Err: cause.Error()})
	e.emit(AuditEvent{Time: TimeStamp(start), Phase: "Probe", TicketID: t.ID, Err: cause.Error()})
	if err := e.plane.AbortApply(ctx, t, cause); err != nil {
		e.fail(res, "AbortApply", err)
		return
	}
	res.Phases = append(res.Phases, Phase{Name: "AbortApply", Started: e.stamp()})
	e.emit(AuditEvent{Phase: "AbortApply", TicketID: t.ID, Detail: "rollback left armed: " + cause.Error()})
}

// Rollback restores a previously confirmed version.
func (e *Engine) Rollback(ctx context.Context, version string) error {
	if strings.TrimSpace(version) == "" {
		return errors.New("platform: rollback target version is required")
	}
	e.emit(AuditEvent{Phase: "Rollback", Detail: "target=" + version})
	return e.plane.Rollback(ctx, version)
}

// Stats proxies the agent counters.
func (e *Engine) Stats(ctx context.Context) (Stats, error) { return e.plane.GetStats(ctx) }

// HealthCheck proxies the agent health check.
func (e *Engine) HealthCheck(ctx context.Context) error { return e.plane.HealthCheck(ctx) }

// StreamLogs proxies the agent log stream.
func (e *Engine) StreamLogs(ctx context.Context) (<-chan LogEvent, error) {
	return e.plane.StreamLogs(ctx)
}

// ActiveTickets lists notarised tickets currently in flight (audit/debug aid).
func (e *Engine) ActiveTickets() []SafetyTicket {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]SafetyTicket, 0, len(e.active))
	for _, t := range e.active {
		out = append(out, t)
	}
	return out
}

// fail records a failed phase on the result and in the audit trail. Append the
// phase to the result too: ApplyResult.Succeeded must never report true for an
// apply that failed, or a caller would treat a rolled-back host as converged.
func (e *Engine) fail(res *ApplyResult, name string, cause error) {
	ph := Phase{Name: name, Started: e.stamp(), Err: cause.Error()}
	res.Phases = append(res.Phases, ph)
	e.emit(AuditEvent{Time: ph.Started, Phase: ph.Name, Err: ph.Err})
}

func (e *Engine) stamp() TimeStamp { return TimeStamp(e.clock()) }

func (e *Engine) emit(ev AuditEvent) {
	if e.audit == nil {
		return
	}
	if ev.Time.Time().IsZero() {
		ev.Time = e.stamp()
	}
	e.audit(ev)
}
