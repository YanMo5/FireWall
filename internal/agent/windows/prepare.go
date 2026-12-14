package windows

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// PrepareSafeApply verifies the driver is switchable, snapshots the live filters,
// and arms the driver watchdog. No filter changes yet.
func (w *WfpPlane) PrepareSafeApply(ctx context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	status, err := w.driver.Status(ctx)
	if err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("windowsagent: driver status unavailable: %w", err)
	}
	w.step("driver.Status=" + string(status))
	if status != DriverReady {
		return platform.ArmEvidence{}, fmt.Errorf("%w: driver status %q (a safe switch is impossible)", platform.ErrRollbackNotArmed, status)
	}
	// The userland WFP backend needs the default action as well as the rules;
	// InstallFilters only receives the rule slice. Drivers that do not implement
	// the optional stager (the fake driver, the future kernel ABI) ignore this.
	if st, ok := w.driver.(interface{ StagePolicy(platform.CompiledPolicy) }); ok {
		st.StagePolicy(p)
	}

	// A previous watchdog that is still armed owns the only restore point for the
	// ruleset in front of us. Arming a second one would leave the first with no
	// owner, and it would restore a stale snapshot minutes later - the same
	// "baseline moved onto the candidate" failure the Linux agent had.
	w.mu.Lock()
	prev := w.pending
	w.mu.Unlock()
	if prev != nil && prev.armed && !prev.confirmed {
		return platform.ArmEvidence{}, fmt.Errorf("%w: a previous apply is still armed (watchdog %s); confirm, abort or let it restore before preparing another",
			platform.ErrRollbackNotArmed, prev.watchdogID)
	}

	snapshotID, filters, err := w.driver.SnapshotFilters(ctx)
	if err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("windowsagent: cannot snapshot live filters: %w", err)
	}
	w.step(fmt.Sprintf("driver.SnapshotFilters=%s(%d)", snapshotID, filters))
	if snapshotID == "" {
		return platform.ArmEvidence{}, errors.New("windowsagent: driver returned an empty snapshot ID; no restore point")
	}

	fireAt := w.clock().Add(w.armDuration)
	watchdogID, err := w.driver.ArmWatchdog(ctx, snapshotID, w.armDuration)
	if err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("%w: arming the driver watchdog failed: %v", platform.ErrRollbackNotArmed, err)
	}
	w.step("driver.ArmWatchdog=" + watchdogID)
	if watchdogID == "" {
		return platform.ArmEvidence{}, fmt.Errorf("%w: driver returned an empty watchdog ID", platform.ErrRollbackNotArmed)
	}

	w.mu.Lock()
	w.pending = &session{snapshotID: snapshotID, watchdogID: watchdogID, fingerprint: p.SemanticFingerprint, version: p.Version, armed: true}
	w.mu.Unlock()

	return platform.ArmEvidence{
		Armed:       true,
		Mechanism:   fmt.Sprintf("wfp driver watchdog (auto-restore snapshot after %s)", w.armDuration),
		FireAt:      platform.TimeStamp(fireAt),
		RollbackRef: snapshotID,
	}, nil
}

// ApplyPolicy installs the filters inside one driver transaction.
func (w *WfpPlane) ApplyPolicy(ctx context.Context, t platform.SafetyTicket, p platform.CompiledPolicy) error {
	if err := platform.RequireArmedTicket(t, p); err != nil {
		return err
	}
	w.mu.Lock()
	sess := w.pending
	w.mu.Unlock()
	if sess == nil || sess.fingerprint != p.SemanticFingerprint {
		return fmt.Errorf("windowsagent: no armed session for fingerprint %s", p.SemanticFingerprint)
	}

	tx, err := w.driver.BeginTransaction(ctx)
	if err != nil {
		return fmt.Errorf("windowsagent: begin transaction: %w", err)
	}
	w.step("driver.BeginTransaction=" + tx)
	if err := w.driver.InstallFilters(ctx, tx, p.Rules); err != nil {
		_ = w.driver.AbortTransaction(ctx, tx)
		return fmt.Errorf("windowsagent: install filters failed: %w", err)
	}
	w.step(fmt.Sprintf("driver.InstallFilters=%d", len(p.Rules)))
	if err := w.driver.CommitTransaction(ctx, tx); err != nil {
		_ = w.driver.AbortTransaction(ctx, tx)
		return fmt.Errorf("windowsagent: commit transaction failed: %w", err)
	}
	w.step("driver.CommitTransaction=" + tx)

	w.mu.Lock()
	sess.ticketID = t.ID
	sess.transaction = tx
	w.last = platform.Stats{
		PolicyName:    p.PolicyName,
		Version:       p.Version,
		RulesLoaded:   len(p.Rules),
		LastReloadUTC: w.clock().UTC().Format(time.RFC3339),
	}
	w.mu.Unlock()
	return nil
}
