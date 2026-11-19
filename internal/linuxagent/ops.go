package linuxagent

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// ApplyPolicy loads the candidate ruleset (step 4). It refuses to run without a
// notarised ticket, which makes "no direct ApplyPolicy" a property of the code
// rather than of the documentation. It also re-checks the armed timer
// immediately before the load: between step 3 and step 4 an operator (or a
// systemd restart) can stop the unit, and loading then would be an unprotected
// change.
func (n *NftPlane) ApplyPolicy(ctx context.Context, t platform.SafetyTicket, p platform.CompiledPolicy) error {
	if err := platform.RequireArmedTicket(t, p); err != nil {
		return err
	}
	sess, ok := n.view()
	if !ok {
		return refuse(CodeNotArmed, ErrNotArmed, "no session for fingerprint %s", p.SemanticFingerprint)
	}
	if sess.fingerprint != p.SemanticFingerprint {
		return refuse(CodeNotArmed, ErrNotArmed,
			"session fingerprint %s does not match policy fingerprint %s", sess.fingerprint, p.SemanticFingerprint)
	}
	if sess.state != StateArmed {
		return refuse(CodeNotArmed, ErrNotArmed, "session state is %q, want %q", sess.state, StateArmed)
	}

	if active, err := n.timerActive(ctx); err != nil || !active {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"%s is not active immediately before the load (%v)", RollbackTimer, err)
	}

	if _, err := n.run(ctx, n.nft, "--file", sess.candidate); err != nil {
		return refuse(CodeLoadFailed, fmt.Errorf("linuxagent: loading candidate ruleset failed: %w", err), "")
	}

	n.mu.Lock()
	if n.pending != nil {
		n.pending.ticketID = t.ID
		_ = n.pending.advance(StateLoaded)
	}
	n.last = platform.Stats{
		PolicyName:    p.PolicyName,
		Version:       p.Version,
		RulesLoaded:   len(p.Rules),
		LastReloadUTC: n.clock().UTC().Format(time.RFC3339),
	}
	n.mu.Unlock()
	return nil
}

// ProbeManagementReachability performs the agent-side half of step 5. The
// engine additionally probes from outside the host (the authoritative check).
// Success latches StateProbed, which is what authorises step 6.
func (n *NftPlane) ProbeManagementReachability(ctx context.Context, t platform.SafetyTicket) error {
	sess, ok := n.view()
	if !ok {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder, "no session in flight")
	}
	if sess.state != StateLoaded {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder,
			"session state is %q, want %q", sess.state, StateLoaded)
	}
	if t.Fingerprint != "" && t.Fingerprint != sess.fingerprint {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder,
			"ticket fingerprint %s does not match session %s", t.Fingerprint, sess.fingerprint)
	}
	if n.probe == nil {
		return fmt.Errorf("linuxagent: no management probe configured; refusing to declare the apply safe")
	}
	if err := n.probe(ctx); err != nil {
		return fmt.Errorf("linuxagent: management channel unreachable after apply: %w", err)
	}
	n.mu.Lock()
	if n.pending != nil {
		n.pending.probedAt = n.clock()
		_ = n.pending.advance(StateProbed)
	}
	n.mu.Unlock()
	return nil
}

// ConfirmApply is step 6: disarm the rollback now that management is provably
// reachable. It refuses unless the probe latched StateProbed, so calling it
// straight after ApplyPolicy is a code-level error, not a judgment call.
func (n *NftPlane) ConfirmApply(ctx context.Context, t platform.SafetyTicket) error {
	sess, ok := n.view()
	if !ok {
		return refuse(CodeNoSession, ErrNoSession, "confirm for ticket %q", t.ID)
	}
	if sess.state != StateProbed {
		return refuse(CodeConfirmBeforeProbe, ErrConfirmBeforeProbe,
			"session state is %q, want %q", sess.state, StateProbed)
	}
	if sess.ticketID == "" || sess.ticketID != t.ID {
		return refuse(CodeNoSession, ErrNoSession,
			"confirm for unknown ticket %q (session ticket %q)", t.ID, sess.ticketID)
	}

	if err := n.disarmTimer(ctx); err != nil {
		return refuse(CodeDisarmFailed, platform.ErrRollbackNotArmed,
			"stopping %s failed: %v", RollbackTimer, err)
	}
	// Verify, do not assume: a stop that did not take leaves the host on a timer
	// the operator now believes is gone.
	if active, err := n.timerActive(ctx); err != nil || active {
		return refuse(CodeDisarmUnverified, ErrDisarmUnverified,
			"%s is still active (%v)", RollbackTimer, err)
	}

	n.mu.Lock()
	if n.pending != nil {
		_ = n.pending.advance(StateConfirmed)
	}
	n.mu.Unlock()
	return nil
}

// AbortApply deliberately keeps the rollback armed. Stopping the timer here
// would delete the only automatic path back to a manageable host.
func (n *NftPlane) AbortApply(ctx context.Context, t platform.SafetyTicket, cause error) error {
	n.mu.Lock()
	sess := n.pending
	if sess != nil {
		if cause != nil {
			sess.lastErr = cause.Error()
		}
		_ = sess.advance(StateAborted)
	}
	n.mu.Unlock()
	if sess == nil {
		return refuse(CodeNoSession, ErrNoSession, "abort for unknown ticket %q", t.ID)
	}
	if n.immediateRestore {
		if _, err := n.run(ctx, n.systemctl, "start", RollbackService); err != nil {
			return fmt.Errorf("linuxagent: immediate restore failed (timer remains armed): %w", err)
		}
	}
	return nil
}

// ValidateRollbackArmability re-verifies, on demand, that the pending session can
// still be rolled back. Used by health checks and by the CLI before a manual
// apply. It proves three things: the timer is active, the restore file is still
// loadable, and the session has not already been disarmed.
func (n *NftPlane) ValidateRollbackArmability(ctx context.Context) error {
	sess, ok := n.view()
	if !ok {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "no session in flight")
	}
	switch sess.state {
	case StateArmed, StateLoaded, StateProbed, StateAborted:
		// StateAborted keeps the timer armed on purpose: it is still a valid net.
	default:
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "session state is %q", sess.state)
	}
	active, err := n.timerActive(ctx)
	if err != nil {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "cannot query %s: %v", RollbackTimer, err)
	}
	if !active {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "%s is not active", RollbackTimer)
	}
	if _, err := n.run(ctx, n.nft, "--check", "--file", sess.rollback); err != nil {
		return refuse(CodeRollbackUnloadable, platform.ErrRollbackNotArmed,
			"%s is not loadable: %v", filepath.Base(sess.rollback), err)
	}
	return nil
}

// Rollback restores rollback.nft and disarms the timer, then verifies the timer
// is really gone.
func (n *NftPlane) Rollback(ctx context.Context, version string) error {
	sess, ok := n.view()
	if !ok || sess.rollback == "" {
		return refuse(CodeNoSession, ErrNoSession, "no rollback snapshot for version %q", version)
	}
	if _, err := n.run(ctx, n.nft, "--file", sess.rollback); err != nil {
		return refuse(CodeLoadFailed, fmt.Errorf("linuxagent: rollback load failed: %w", err), "")
	}
	if err := n.disarmTimer(ctx); err != nil {
		return refuse(CodeDisarmFailed, platform.ErrRollbackNotArmed, "rollback disarm failed: %v", err)
	}
	if active, err := n.timerActive(ctx); err != nil || active {
		return refuse(CodeDisarmUnverified, ErrDisarmUnverified, "rollback timer still active (%v)", err)
	}
	n.mu.Lock()
	if n.pending != nil {
		_ = n.pending.advance(StateRolledBack)
	}
	n.mu.Unlock()
	return nil
}

// CheckDrift compares the live ruleset fingerprint with the expected one
// (AI_CONTEXT.md 13.3 item 5).
//
// The fingerprint is read from the rule comment written by Render into
// MarkerChain; that comment is the only copy that survives the load. A missing
// marker is reported as drift, not as "unmanaged, ignore": on a host where
// CrossGuard last confirmed a policy, its absence means somebody replaced the
// table.
func (n *NftPlane) CheckDrift(ctx context.Context, expected string) error {
	listing, err := n.run(ctx, n.nft, "list", "ruleset")
	if err != nil {
		return fmt.Errorf("linuxagent: cannot list ruleset: %w", err)
	}
	got, err := ParseFingerprint(listing)
	if err != nil {
		return fmt.Errorf("linuxagent: ruleset drift detected: %w", err)
	}
	if got != expected {
		return fmt.Errorf("linuxagent: ruleset drift detected: live %s != expected %s", got, expected)
	}
	return nil
}

// GetStats returns the counters cached at the last successful load.
func (n *NftPlane) GetStats(_ context.Context) (platform.Stats, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.last, nil
}

// HealthCheck verifies the CrossGuard table is present in the kernel and that
// the agent is not silently missing an armed timer.
func (n *NftPlane) HealthCheck(ctx context.Context) error {
	tables, err := n.run(ctx, n.nft, "list", "tables")
	if err != nil {
		return fmt.Errorf("linuxagent: health check failed: %w", err)
	}
	if !strings.Contains(tables, "table inet "+TableName) {
		return fmt.Errorf("linuxagent: table inet %s is absent; the host is not under CrossGuard enforcement", TableName)
	}
	if active, _ := n.timerActive(ctx); active {
		n.mu.Lock()
		tracked := n.pending != nil
		n.mu.Unlock()
		if !tracked {
			return fmt.Errorf("linuxagent: %s is armed but no session is tracked; an apply was interrupted, verify the live ruleset then `systemctl stop %s`", RollbackTimer, RollbackTimer)
		}
	}
	return nil
}

// StreamLogs returns the unified JSON log channel.
func (n *NftPlane) StreamLogs(_ context.Context) (<-chan platform.LogEvent, error) {
	return n.logs, nil
}

// Emit publishes one log event without blocking the data path. Consumers write
// the JSON lines to journald/syslog/auditd (AI_CONTEXT.md 9.2).
func (n *NftPlane) Emit(ev platform.LogEvent) bool {
	select {
	case n.logs <- ev:
		return true
	default:
		return false
	}
}
