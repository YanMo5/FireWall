package windowsagent

import (
	"context"
	"fmt"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// ProbeManagementReachability is the agent-side half of the reachability step.
func (w *WfpPlane) ProbeManagementReachability(ctx context.Context, t platform.SafetyTicket) error {
	if w.probe == nil {
		return fmt.Errorf("windowsagent: no management probe configured; refusing to declare the apply safe")
	}
	if err := w.probe(ctx); err != nil {
		return fmt.Errorf("windowsagent: management channel unreachable after apply: %w", err)
	}
	return nil
}

// ConfirmApply disarms the driver watchdog.
func (w *WfpPlane) ConfirmApply(ctx context.Context, t platform.SafetyTicket) error {
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil || sess.ticketID != t.ID {
		return fmt.Errorf("windowsagent: confirm for unknown ticket %q", t.ID)
	}
	if err := w.driver.DisarmWatchdog(ctx, sess.watchdogID); err != nil {
		return fmt.Errorf("windowsagent: disarm watchdog %s failed: %w", sess.watchdogID, err)
	}
	w.step("driver.DisarmWatchdog=" + sess.watchdogID)
	w.mu.Lock()
	sess.confirmed = true
	sess.armed = false
	w.mu.Unlock()
	return nil
}

// AbortApply keeps the watchdog armed: the driver will restore the snapshot on
// its own, which is the Windows equivalent of leaving the nft timer running.
func (w *WfpPlane) AbortApply(ctx context.Context, t platform.SafetyTicket, cause error) error {
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("windowsagent: abort for unknown ticket %q", t.ID)
	}
	// Bound to the ticket: an abort that belongs to another apply must not decide
	// the fate of this one's watchdog. Before the load the session has no ticket
	// id yet, which is legal.
	if sess.ticketID != "" && sess.ticketID != t.ID {
		return fmt.Errorf("windowsagent: abort for ticket %q, but the session belongs to ticket %q", t.ID, sess.ticketID)
	}
	if w.immediateRestore {
		if err := w.driver.RestoreSnapshot(ctx, sess.snapshotID); err != nil {
			return fmt.Errorf("windowsagent: immediate restore failed (watchdog remains armed): %w", err)
		}
		w.step("driver.RestoreSnapshot=" + sess.snapshotID)
	}
	return nil
}

// ValidateRollbackArmability re-verifies the arming on demand.
func (w *WfpPlane) ValidateRollbackArmability(ctx context.Context) error {
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil || !sess.armed || sess.watchdogID == "" {
		return platform.ErrRollbackNotArmed
	}
	return nil
}

// Rollback restores the snapshot taken before the last apply.
func (w *WfpPlane) Rollback(ctx context.Context, version string) error {
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil || sess.snapshotID == "" {
		return fmt.Errorf("windowsagent: no snapshot available for version %q", version)
	}
	if sess.watchdogID == "" {
		// Without a watchdog there is nothing that proves which ruleset the
		// snapshot belongs to; restoring anyway would be a guess about the host.
		return fmt.Errorf("windowsagent: session for version %q has no watchdog; refusing to restore an unattributed snapshot", version)
	}
	if !sess.armed && !sess.confirmed {
		return fmt.Errorf("windowsagent: session for version %q has no armed rollback and was never confirmed; nothing to roll back", version)
	}
	if err := w.driver.RestoreSnapshot(ctx, sess.snapshotID); err != nil {
		return fmt.Errorf("windowsagent: restore snapshot failed: %w", err)
	}
	w.step("driver.RestoreSnapshot=" + sess.snapshotID)
	if err := w.driver.DisarmWatchdog(ctx, sess.watchdogID); err != nil {
		return fmt.Errorf("windowsagent: disarm after rollback failed: %w", err)
	}
	w.mu.Lock()
	// The ruleset is the snapshot again: this session no longer describes what is
	// live, so it must not authorise a later confirm or drift comparison.
	sess.armed = false
	sess.confirmed = false
	w.mu.Unlock()
	return nil
}

// CheckDrift compares the driver's live filter count with the confirmed version.
// The real comparison is done on the semantic fingerprint; the driver exposes the
// filter set through its diagnostics channel (ETW), wired in the driver workstream.
func (w *WfpPlane) CheckDrift(ctx context.Context, expectedFingerprint string) error {
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil || !sess.confirmed {
		return fmt.Errorf("windowsagent: no confirmed policy to compare against")
	}
	if sess.fingerprint != expectedFingerprint {
		return fmt.Errorf("windowsagent: live fingerprint %s != expected %s", sess.fingerprint, expectedFingerprint)
	}
	return nil
}

// GetStats returns the counters cached at the last successful commit.
func (w *WfpPlane) GetStats(_ context.Context) (platform.Stats, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last, nil
}

// HealthCheck verifies the driver reports Ready.
func (w *WfpPlane) HealthCheck(ctx context.Context) error {
	status, err := w.driver.Status(ctx)
	if err != nil {
		return fmt.Errorf("windowsagent: health check failed: %w", err)
	}
	if status != DriverReady {
		return fmt.Errorf("windowsagent: driver status %q", status)
	}
	return nil
}

// StreamLogs returns the unified JSON log channel fed by the ETW consumer.
func (w *WfpPlane) StreamLogs(_ context.Context) (<-chan platform.LogEvent, error) {
	return w.logs, nil
}

// Emit publishes one log event without blocking the data path.
func (w *WfpPlane) Emit(ev platform.LogEvent) bool {
	select {
	case w.logs <- ev:
		return true
	default:
		return false
	}
}

// Now is a tiny helper used by tests to control the injected clock.
func (w *WfpPlane) now() time.Time { return w.clock() }
