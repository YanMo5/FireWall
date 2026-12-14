package linux

import (
	"context"
	"fmt"
	"log/slog"
	"os"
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
//
// The file on disk is re-derived from the policy and compared byte for byte:
// whatever passed the syntax check in step 1 has to be exactly what the kernel is
// asked to load now.
func (n *NftPlane) ApplyPolicy(ctx context.Context, t platform.SafetyTicket, p platform.CompiledPolicy) error {
	// The ticket gate comes first: a forged or replayed ticket must not run a
	// single command, so nothing may happen before it is consumed.
	if err := platform.RequireArmedTicket(t, p); err != nil {
		return err
	}

	// prepareMu also guards the load. A concurrent PrepareSafeApply rewrites
	// candidate.nft, and a load that raced it would either read a different
	// artefact than the one it verified (caught by the byte comparison below) or
	// install a candidate nobody armed a timer for.
	n.prepareMu.Lock()
	defer n.prepareMu.Unlock()

	// A load and an operator rollback must never interleave: both rewrite the
	// live ruleset, and only one of them may decide what is running.
	n.runtimeMu.Lock()
	defer n.runtimeMu.Unlock()

	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeNotArmed, ErrNotArmed, "no session for fingerprint %s", p.SemanticFingerprint)
	}
	state, fp, candidate, script := sess.state, sess.fingerprint, sess.candidate, sess.candidateScript
	n.mu.Unlock()

	if fp != p.SemanticFingerprint {
		return refuse(CodeNotArmed, ErrNotArmed,
			"session fingerprint %s does not match policy fingerprint %s", fp, p.SemanticFingerprint)
	}
	if state != StateArmed {
		return refuse(CodeNotArmed, ErrNotArmed, "session state is %q, want %q", state, StateArmed)
	}

	if active, err := n.timerActive(ctx); err != nil || !active {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"%s is not active immediately before the load (%v)", RollbackTimer, err)
	}

	if script == "" {
		return refuse(CodeCandidateMismatch,
			fmt.Errorf("linuxagent: no rendered candidate is recorded for this session"), "")
	}
	want := script
	onDisk, err := os.ReadFile(candidate)
	if err != nil {
		return refuse(CodeLoadFailed, fmt.Errorf("linuxagent: read %s: %w", filepath.Base(candidate), err), "")
	}
	if string(onDisk) != want {
		return refuse(CodeCandidateMismatch,
			fmt.Errorf("linuxagent: %s changed after it was checked, refusing to load it", filepath.Base(candidate)), "")
	}

	if _, err := n.run(ctx, n.nft, "--file", candidate); err != nil {
		return refuse(CodeLoadFailed, fmt.Errorf("linuxagent: loading candidate ruleset failed: %w", err), "")
	}

	n.mu.Lock()
	if n.pending == nil {
		n.mu.Unlock()
		return refuse(CodeNotArmed, ErrNotArmed, "the session disappeared during the load")
	}
	// The ruleset is live from here on. Record that even if the state machine
	// refuses the edge, so a later rollback still knows the candidate may be
	// running.
	n.pending.loaded = true
	n.pending.ticketID = t.ID
	if err := n.pending.advance(StateLoaded); err != nil {
		n.pending.lastErr = "loaded but the session could not record it: " + err.Error()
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
	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder, "no session in flight")
	}
	state, fp := sess.state, sess.fingerprint
	n.mu.Unlock()

	if state != StateLoaded {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder,
			"session state is %q, want %q", state, StateLoaded)
	}
	if t.Fingerprint != "" && t.Fingerprint != fp {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder,
			"ticket fingerprint %s does not match session %s", t.Fingerprint, fp)
	}
	if n.probe == nil {
		return fmt.Errorf("linuxagent: no management probe configured; refusing to declare the apply safe")
	}
	if err := n.probe(ctx); err != nil {
		return fmt.Errorf("linuxagent: management channel unreachable after apply: %w", err)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == nil {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder, "the session disappeared during the probe")
	}
	n.pending.probedAt = n.clock()
	if err := n.pending.advance(StateProbed); err != nil {
		return refuse(CodeProbeOutOfOrder, ErrProbeOutOfOrder, "probe succeeded but the session cannot record it: %v", err)
	}
	return nil
}

// ConfirmApply is step 6: disarm the rollback now that management is provably
// reachable. It refuses unless the probe latched StateProbed, so calling it
// straight after ApplyPolicy is a code-level error, not a judgment call.
func (n *NftPlane) ConfirmApply(ctx context.Context, t platform.SafetyTicket) error {
	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeNoSession, ErrNoSession, "confirm for ticket %q", t.ID)
	}
	state, ticketID := sess.state, sess.ticketID
	n.mu.Unlock()

	if state != StateProbed {
		return refuse(CodeConfirmBeforeProbe, ErrConfirmBeforeProbe,
			"session state is %q, want %q", state, StateProbed)
	}
	if ticketID == "" || ticketID != t.ID {
		return refuse(CodeNoSession, ErrNoSession,
			"confirm for unknown ticket %q (session ticket %q)", t.ID, ticketID)
	}

	// Stage the boot-persistent copy while the rollback is still armed. A
	// persistence failure here leaves the timer in place and aborts the confirm;
	// writing only after disarm would make a disk-full error unrecoverable.
	if err := n.stageApplied(sess); err != nil {
		return fmt.Errorf("linuxagent: persist applied ruleset before confirm: %w", err)
	}
	n.runtimeMu.Lock()
	err := n.disarmTimer(ctx)
	n.runtimeMu.Unlock()
	if err != nil {
		n.discardPendingApplied()
		return refuse(CodeDisarmFailed, platform.ErrRollbackNotArmed,
			"stopping %s failed: %v", RollbackTimer, err)
	}
	// Verify, do not assume: a stop that did not take leaves the host on a timer
	// the operator now believes is gone.
	if active, err := n.timerActive(ctx); err != nil || active {
		n.discardPendingApplied()
		return refuse(CodeDisarmUnverified, ErrDisarmUnverified,
			"%s is still active (%v)", RollbackTimer, err)
	}
	// The marker is written after a verified disarm and before the promote. A
	// crash on either side leaves either the old durable pair or a recoverable
	// confirmed pair, never an unconfirmed .next from a later rollback.
	if err := n.markAppliedConfirmed(); err != nil {
		slog.Error("linuxagent: could not mark applied ruleset confirmed", "error", err, "path", n.appliedPath)
	}
	if err := n.promoteApplied(); err != nil {
		// The rules are live and confirmed, but the boot copy is not. Keep the
		// .next pair for manual recovery and make the failure visible instead of
		// reporting a clean confirm.
		slog.Error("linuxagent: confirmed ruleset was not promoted for boot restore", "error", err, "path", n.appliedPath)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending != nil {
		n.pending.timerArmed = false
		if err := n.pending.advance(StateConfirmed); err != nil {
			n.pending.lastErr = "confirmed but the session could not record it: " + err.Error()
		}
	}
	return nil
}

// AbortApply deliberately keeps the rollback armed. Stopping the timer here
// would delete the only automatic path back to a manageable host.
//
// It is bound to the ticket it was called with: an abort that belongs to another
// apply must not decide the fate of this one's session.
func (n *NftPlane) AbortApply(ctx context.Context, t platform.SafetyTicket, cause error) error {
	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeNoSession, ErrNoSession, "abort for ticket %q", t.ID)
	}
	// Before the load the session has no ticket id yet (the apply never named
	// itself), so only a session that already recorded a different one is a
	// mismatch.
	if sess.ticketID != "" && sess.ticketID != t.ID {
		n.mu.Unlock()
		return refuse(CodeNoSession, ErrNoSession,
			"abort for ticket %q, but the in-flight session belongs to ticket %q", t.ID, sess.ticketID)
	}
	if cause != nil {
		sess.lastErr = cause.Error()
	}
	if err := sess.advance(StateAborted); err != nil {
		sess.lastErr = "aborted but the session could not record it: " + err.Error()
	}
	n.mu.Unlock()

	if n.immediateRestore {
		n.runtimeMu.Lock()
		defer n.runtimeMu.Unlock()
		if _, err := n.run(ctx, n.systemctl, "start", RollbackService); err != nil {
			return fmt.Errorf("linuxagent: immediate restore failed (timer remains armed): %w", err)
		}
	}
	n.discardPendingApplied()
	return nil
}

// ValidateRollbackArmability re-verifies, on demand, that the pending session can
// still be rolled back. Used by health checks and by the CLI before a manual
// apply. It proves three things: the timer is active, the restore file is still
// loadable, and the session has not already been disarmed.
func (n *NftPlane) ValidateRollbackArmability(ctx context.Context) error {
	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "no session in flight")
	}
	state, rollback := sess.state, sess.rollback
	n.mu.Unlock()

	switch state {
	case StateArmed, StateLoaded, StateProbed, StateAborted:
		// StateAborted keeps the timer armed on purpose: it is still a valid net.
	default:
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "session state is %q", state)
	}
	active, err := n.timerActive(ctx)
	if err != nil {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "cannot query %s: %v", RollbackTimer, err)
	}
	if !active {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed, "%s is not active", RollbackTimer)
	}
	if _, err := n.run(ctx, n.nft, "--check", "--file", rollback); err != nil {
		return refuse(CodeRollbackUnloadable, platform.ErrRollbackNotArmed,
			"%s is not loadable: %v", filepath.Base(rollback), err)
	}
	return nil
}

// Rollback restores the session's frozen restore point and disarms the timer,
// then verifies both: the timer must be gone, and - when the restore point
// carried a fingerprint - the live ruleset must be the one it described.
//
// The version argument is deliberately not used to synthesise a ruleset: the only
// artefact that can bring the host back is the restore point captured before the
// session started, so the caller is told the truth about what was restored
// instead of being asked to trust that "version 3" was re-rendered.
func (n *NftPlane) Rollback(ctx context.Context, version string) error {
	// Same order as ApplyPolicy: prepareMu, then runtimeMu.
	n.prepareMu.Lock()
	defer n.prepareMu.Unlock()

	n.runtimeMu.Lock()
	defer n.runtimeMu.Unlock()

	n.mu.Lock()
	sess := n.pending
	if sess == nil {
		n.mu.Unlock()
		return refuse(CodeNoSession, ErrNoSession, "no rollback snapshot for version %q", version)
	}
	rollback, snapshotFP := sess.rollback, sess.snapshotFP
	n.mu.Unlock()

	if strings.TrimSpace(rollback) == "" {
		return refuse(CodeNoSession, ErrNoSession, "no rollback snapshot for version %q", version)
	}
	if _, err := n.run(ctx, n.nft, "--file", rollback); err != nil {
		return refuse(CodeLoadFailed, fmt.Errorf("linuxagent: rollback load failed: %w", err), "")
	}
	if err := n.disarmTimer(ctx); err != nil {
		return refuse(CodeDisarmFailed, platform.ErrRollbackNotArmed, "rollback disarm failed: %v", err)
	}
	if active, err := n.timerActive(ctx); err != nil || active {
		return refuse(CodeDisarmUnverified, ErrDisarmUnverified, "rollback timer still active (%v)", err)
	}
	if snapshotFP != "" {
		live, err := n.liveFingerprint(ctx)
		if err != nil {
			return refuse(CodeLoadFailed,
				fmt.Errorf("linuxagent: cannot verify the restored ruleset: %w", err), "")
		}
		if live != snapshotFP {
			return refuse(CodeLoadFailed,
				fmt.Errorf("linuxagent: restored ruleset is %s but the snapshot was %s", live, snapshotFP), "")
		}
	}

	n.mu.Lock()
	if n.pending != nil {
		n.pending.timerArmed = false
		if err := n.pending.advance(StateRolledBack); err != nil {
			n.pending.lastErr = "rolled back but the session could not record it: " + err.Error()
		}
	}
	n.mu.Unlock()
	n.discardApplied()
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
	got, err := n.liveFingerprint(ctx)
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
	active, err := n.timerActive(ctx)
	if err != nil {
		// "Cannot tell" is not "not armed": an unqueryable timer is a health
		// problem of its own.
		return fmt.Errorf("linuxagent: cannot determine whether %s is armed: %w", RollbackTimer, err)
	}
	if active {
		n.mu.Lock()
		tracked := n.pending != nil
		n.mu.Unlock()
		if !tracked {
			return fmt.Errorf("linuxagent: %s is armed but no session is tracked; an apply was interrupted, verify the live ruleset then stop the unit with systemctl", RollbackTimer)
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
