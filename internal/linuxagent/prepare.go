package linuxagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// PrepareSafeApply runs steps 1-3 of the mandated protocol and returns the
// evidence that becomes the SafetyTicket payload. It never changes the active
// ruleset: the only runtime effect is a transient timer that is verified active
// before this function returns.
//
// Ordering is enforced twice: here (1 -> 2 -> 2b -> 3) and by the session state
// machine, which refuses ApplyPolicy until the session is StateArmed.
func (n *NftPlane) PrepareSafeApply(ctx context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	if strings.TrimSpace(p.SemanticFingerprint) == "" {
		return platform.ArmEvidence{}, platform.ErrUnfingerprinted
	}

	// One in-flight apply per host. Without this, two concurrent prepares would
	// both write candidate.nft/rollback.nft and fight over one transient unit.
	n.prepareMu.Lock()
	defer n.prepareMu.Unlock()

	// Idempotency and single-flight:
	//   same candidate + live timer -> replay the evidence, run nothing;
	//   different candidate         -> refuse, the other timer is still the net.
	if ev, done, err := n.reuseArmed(ctx, p); done {
		return ev, err
	}

	sess := &session{
		policyName:  p.PolicyName,
		version:     p.Version,
		fingerprint: p.SemanticFingerprint,
		candidate:   filepath.Join(n.dir, CandidateFile),
		rollback:    filepath.Join(n.dir, RollbackFile),
		snapshot:    filepath.Join(n.dir, SnapshotFile),
	}
	n.mu.Lock()
	n.pending = sess
	n.mu.Unlock()

	ev, err := n.prepare(ctx, sess, p)
	if err != nil {
		n.abandon(sess, err)
		return platform.ArmEvidence{}, err
	}
	return ev, nil
}

// prepare is the protocol body. A failure here must leave the runtime exactly
// as it was: the only mutation performed before this function succeeds is the
// creation of the transient timer, and it is verified active before returning.
func (n *NftPlane) prepare(ctx context.Context, sess *session, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	script, err := Render(p)
	if err != nil {
		return platform.ArmEvidence{}, err
	}
	if err := os.MkdirAll(n.dir, 0o750); err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: create work dir %s: %w", n.dir, err)
	}
	if err := writeFileAtomic(sess.candidate, []byte(script)); err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: write candidate: %w", err)
	}
	n.advance(sess, StateCandidateChecked)

	// 1. Syntax and kernel-compatibility preflight. No runtime change.
	if _, err := n.run(ctx, n.nft, "--check", "--file", sess.candidate); err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: nft --check rejected the candidate: %w", err)
	}

	// 2. Capture the live state as the restore point, and refuse to arm against
	// nothing: restoring an empty ruleset would be fail-open.
	live, err := n.run(ctx, n.nft, "list", "ruleset")
	if err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: cannot capture current ruleset: %w", err)
	}
	if strings.TrimSpace(live) == "" {
		return platform.ArmEvidence{}, errors.New("linuxagent: live ruleset is empty; refusing to arm a rollback that would restore an empty (fail-open) ruleset")
	}
	if err := writeFileAtomic(sess.snapshot, []byte(live)); err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: write %s: %w", filepath.Base(sess.snapshot), err)
	}

	// The restore file must load while the candidate's table still exists, so it
	// is a scoped destroy+recreate of the CrossGuard table rather than a raw
	// dump: `nft -f` of a dump re-adds existing tables and fails with
	// "File exists", leaving the candidate live and the "rollback" fictional.
	scoped, err := n.run(ctx, n.nft, "list", "table", "inet", TableName)
	if err != nil {
		if !isMissingTable(err) {
			return platform.ArmEvidence{}, refuse(CodeRollbackCapture, ErrRollbackUnloadable,
				"cannot capture table inet %s for the restore point: %v", TableName, err)
		}
		// First install: rolling back means "remove what we are about to add".
		scoped = ""
	}
	if err := writeFileAtomic(sess.rollback, []byte(buildRollbackScript(scoped, n.clock()))); err != nil {
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: write %s: %w", filepath.Base(sess.rollback), err)
	}

	// 2b. Prove the restore file is loadable BEFORE arming it. Discovering that
	// it is not, five minutes after the apply, is the outage this protocol
	// exists to prevent.
	if _, err := n.run(ctx, n.nft, "--check", "--file", sess.rollback); err != nil {
		return platform.ArmEvidence{}, refuse(CodeRollbackUnloadable, ErrRollbackUnloadable,
			"the kernel rejects %s: %v", filepath.Base(sess.rollback), err)
	}
	n.advance(sess, StateSnapshotCaptured)

	// 3. Arm the timer BEFORE anything is loaded.
	fireAt := n.clock().Add(n.armDuration)
	if _, err := n.run(ctx, n.systemdRun, "--unit="+RollbackUnit, "--on-active="+formatOnActive(n.armDuration), n.nft, "--file", sess.rollback); err != nil {
		if active, _ := n.timerActive(ctx); active {
			return platform.ArmEvidence{}, refuse(CodeStaleTimer, ErrStaleTimer,
				"%s is already armed by an earlier, unconfirmed apply; verify the live ruleset, run `systemctl stop %s`, then retry: %v",
				RollbackTimer, RollbackTimer, err)
		}
		return platform.ArmEvidence{}, fmt.Errorf("linuxagent: arming rollback timer failed: %w", err)
	}

	// Prove the arm took effect: a timer that was never created is not a safety
	// net, so "armed" is a verified fact, not an intention.
	state, err := n.run(ctx, n.systemctl, "is-active", RollbackTimer)
	if err != nil {
		return platform.ArmEvidence{}, refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"cannot query %s: %v", RollbackTimer, err)
	}
	if got := strings.TrimSpace(state); got != "active" {
		return platform.ArmEvidence{}, refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"%s state is %q, want \"active\"", RollbackTimer, got)
	}

	n.mu.Lock()
	sess.armedAt, sess.fireAt = n.clock(), fireAt
	_ = sess.advance(StateArmed)
	ev := sess.evidence()
	n.mu.Unlock()

	ev.Mechanism = fmt.Sprintf("systemd-run --unit=%s --on-active=%s %s --file %s",
		RollbackUnit, formatOnActive(n.armDuration), n.nft, filepath.Base(sess.rollback))
	return ev, nil
}

// advance applies a state transition under the lock. Illegal edges are
// impossible here because the caller is protocol code; the state machine still
// records the assertion rather than trusting the call order.
func (n *NftPlane) advance(s *session, next SessionState) {
	n.mu.Lock()
	defer n.mu.Unlock()
	_ = s.advance(next)
}

// abandon records a failed prepare. A session that may own a live timer is kept
// visible so that AbortApply/ValidateRollbackArmability can still reach it;
// anything else is forgotten, so a failure never wedges the agent.
func (n *NftPlane) abandon(s *session, cause error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if s == nil || n.pending != s {
		return
	}
	s.lastErr = cause.Error()
	switch s.state {
	case StateArmed, StateLoaded, StateProbed:
		// The timer may be live: keep the session, do not hide an armed rollback.
	default:
		n.pending = nil
	}
}

// clearSession forgets s if it is still the current session.
func (n *NftPlane) clearSession(s *session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == s {
		n.pending = nil
	}
}

// reuseArmed implements idempotency:
//
//   - same fingerprint and a live timer: return the existing evidence without
//     running a single command, so a retried prepare cannot stack timers;
//   - same fingerprint but the window is nearly over: re-arm rather than hand
//     out a ticket that could be confirmed after the timer fired;
//   - different fingerprint: refuse, because the other candidate owns the only
//     armed net.
func (n *NftPlane) reuseArmed(ctx context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, bool, error) {
	n.mu.Lock()
	s := n.pending
	if s == nil {
		n.mu.Unlock()
		return platform.ArmEvidence{}, false, nil
	}
	state, fp, fireAt := s.state, s.fingerprint, s.fireAt
	policyName, version := s.policyName, s.version
	ev := s.evidence()
	n.mu.Unlock()

	if state.terminal() {
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}
	if fp != p.SemanticFingerprint {
		return platform.ArmEvidence{}, true, refuse(CodePendingSession, ErrPendingSession,
			"policy %q v%d (%s) is still in flight in state %q; confirm or abort it before preparing another candidate",
			policyName, version, fp, state)
	}

	active, err := n.timerActive(ctx)
	if err != nil {
		return platform.ArmEvidence{}, true, fmt.Errorf("linuxagent: cannot determine whether %s is still armed: %w", RollbackTimer, err)
	}
	if !active {
		// The timer already fired or was stopped: this session is history.
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}
	if remaining := time.Until(fireAt); remaining < n.minArmRemaining() {
		if err := n.disarmTimer(ctx); err != nil {
			return platform.ArmEvidence{}, true, fmt.Errorf("linuxagent: cannot re-arm %s: %w", RollbackTimer, err)
		}
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}
	return ev, true, nil
}

// timerActive reports whether the rollback timer is currently armed. systemctl
// exits non-zero for inactive/failed units while still printing the state, so
// the output is authoritative and the exit status is not.
func (n *NftPlane) timerActive(ctx context.Context) (bool, error) {
	out, err := n.run(ctx, n.systemctl, "is-active", RollbackTimer)
	state := strings.TrimSpace(out)
	if err != nil {
		return state == "active", nil
	}
	switch state {
	case "active", "activating":
		return true, nil
	case "inactive", "failed", "deactivating", "":
		return false, nil
	default:
		return false, fmt.Errorf("linuxagent: unexpected %s state %q", RollbackTimer, state)
	}
}

// disarmTimer stops the timer and clears a leftover failed service unit. It does
// not verify the result: callers that need proof call timerActive afterwards.
func (n *NftPlane) disarmTimer(ctx context.Context) error {
	if _, err := n.run(ctx, n.systemctl, "stop", RollbackTimer); err != nil {
		return err
	}
	// A failed transient unit stays in "failed" state and would pollute the next
	// arm; clearing it is best-effort and must not fail the caller.
	_, _ = n.run(ctx, n.systemctl, "reset-failed", RollbackService)
	return nil
}

// minArmRemaining is the shortest remaining window a replayed prepare may hand
// out. Below it the ticket races the automatic rollback, so the agent re-arms.
func (n *NftPlane) minArmRemaining() time.Duration {
	d := n.armDuration / 10
	if d < 30*time.Second {
		d = 30 * time.Second
	}
	if d > n.armDuration {
		d = n.armDuration
	}
	return d
}

// buildRollbackScript renders the file the armed timer loads.
//
// It is deliberately not a raw `nft list ruleset` dump: re-loading a dump
// re-adds tables that still exist and fails with "File exists", so the timer
// would restore nothing. `destroy table` is the non-strict delete (no error when
// the table is absent, nft >= 0.9.6), and combining it with the scoped snapshot
// in one file keeps the restore a single atomic nft transaction.
//
// `flush ruleset` is never emitted: it is the one statement that can leave the
// host with an empty, policy-free ruleset.
func buildRollbackScript(scoped string, capturedAt time.Time) string {
	var b strings.Builder
	b.WriteString("# CrossGuard rollback ruleset - restore point captured at " +
		capturedAt.UTC().Format(time.RFC3339) + "\n")
	b.WriteString("# Loaded by the armed transient timer as one atomic nft transaction.\n")
	b.WriteString("# Scope: table inet " + TableName + " only. Never a global flush, and never\n")
	b.WriteString("# an empty file: restoring nothing is fail-open.\n")
	b.WriteString("destroy table inet " + TableName + "\n")
	if s := strings.TrimSpace(scoped); s != "" {
		b.WriteString(s)
		b.WriteString("\n")
	}
	return b.String()
}

// isMissingTable distinguishes "the table is not there yet" from a capture
// failure. Treating any error as "absent" would silently arm an incomplete
// restore point.
func isMissingTable(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist")
}

// formatOnActive renders a duration the way systemd expects ("5min", "90s").
func formatOnActive(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dmin", int(d/time.Minute))
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}

// writeFileAtomic writes via a temporary file plus rename so a crash mid-write
// cannot leave a truncated rollback.nft that fails exactly when it is needed.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
