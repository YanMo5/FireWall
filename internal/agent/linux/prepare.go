package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// PrepareSafeApply runs steps 1-3 of the mandated protocol and returns the
// evidence that becomes the SafetyTicket payload. It never changes the active
// ruleset: the only runtime effect is a transient timer that is verified active
// before this function returns.
//
// The restore point is captured once per session and never re-captured. That
// invariant is what makes a retry after a failed probe safe: the timer keeps
// restoring the ruleset that preceded the whole session, not the candidate that
// the session is currently trying to install.
func (n *NftPlane) PrepareSafeApply(ctx context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	if strings.TrimSpace(p.SemanticFingerprint) == "" {
		return platform.ArmEvidence{}, platform.ErrUnfingerprinted
	}

	// One in-flight apply per host. Without this, two concurrent prepares would
	// both write candidate.nft and fight over one transient unit.
	n.prepareMu.Lock()
	defer n.prepareMu.Unlock()

	// A live session owns the restore point and the timer; a new candidate may
	// reuse both, but it may not replace them.
	if ev, handled, err := n.claimSession(ctx, p); handled {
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

// claimSession decides whether an existing session can host this candidate.
//
// It never rewrites rollback.nft: the restore point describes the ruleset that
// preceded the session, and re-capturing it while a candidate is live would
// baseline the "rollback" on the very ruleset the operator may be trying to
// escape. A different policy is therefore allowed to reuse an armed session,
// while the restore file stays frozen.
func (n *NftPlane) claimSession(ctx context.Context, p platform.CompiledPolicy) (platform.ArmEvidence, bool, error) {
	n.mu.Lock()
	s := n.pending
	if s == nil {
		n.mu.Unlock()
		return platform.ArmEvidence{}, false, nil
	}
	state, fp, fireAt, loaded := s.state, s.fingerprint, s.fireAt, s.loaded
	n.mu.Unlock()

	if state.terminal() {
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}

	active, err := n.timerActive(ctx)
	if err != nil {
		return platform.ArmEvidence{}, true, err
	}
	if !active {
		// No timer: it fired (restoring the host) or someone stopped it. If the
		// candidate it guarded is still live, the host is running an unconfirmed
		// ruleset with no net at all; stacking a fresh window on top would hide
		// that instead of reporting it.
		if loaded {
			if live, lerr := n.liveFingerprint(ctx); lerr == nil && live == fp {
				return platform.ArmEvidence{}, true, refuse(CodeStaleTimer, ErrStaleTimer,
					"the candidate %s is still live while its rollback timer is no longer armed; "+
						"restore it with 'nft --file %s' (or restart the agent) before preparing another policy",
					fp, filepath.Base(s.rollback))
			}
		}
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}

	if fireAt.IsZero() {
		// An armed unit with no recorded deadline cannot be turned into evidence
		// anyone can verify; drop the session instead of handing out a guess.
		n.clearSession(s)
		return platform.ArmEvidence{}, false, nil
	}

	if remaining := fireAt.Sub(n.clock()); remaining < n.minArmRemaining() {
		// Extend the window on the same restore point: disarm, prove the retained
		// file is still loadable, re-arm. No re-snapshot, no new baseline.
		if err := n.disarmTimer(ctx); err != nil {
			return platform.ArmEvidence{}, true, fmt.Errorf("linuxagent: cannot re-arm %s: %w", RollbackTimer, err)
		}
		if _, err := n.run(ctx, n.nft, "--check", "--file", s.rollback); err != nil {
			return platform.ArmEvidence{}, true, refuse(CodeRollbackUnloadable, ErrRollbackUnloadable,
				"the retained restore point %s is no longer loadable: %v", filepath.Base(s.rollback), err)
		}
		if err := n.armTimer(ctx, s); err != nil {
			return platform.ArmEvidence{}, true, err
		}
	}

	if p.SemanticFingerprint != fp {
		// Only the candidate changes. rollback.nft is deliberately untouched.
		if err := n.writeCandidate(ctx, s, p); err != nil {
			return platform.ArmEvidence{}, true, err
		}
	}

	n.mu.Lock()
	if n.pending != s {
		n.mu.Unlock()
		return platform.ArmEvidence{}, true, refuse(CodePendingSession, ErrPendingSession,
			"the in-flight session changed while preparing another candidate")
	}
	s.policyName, s.version, s.fingerprint = p.PolicyName, p.Version, p.SemanticFingerprint
	s.loaded = false
	s.probedAt = time.Time{}
	s.ticketID = ""
	s.lastErr = ""
	if err := s.advance(StateArmed); err != nil {
		n.mu.Unlock()
		return platform.ArmEvidence{}, true, refuse(CodePendingSession, ErrPendingSession,
			"session state %q cannot accept a new candidate: %v", state, err)
	}
	ev := s.evidence()
	n.mu.Unlock()
	return ev, true, nil
}

// prepare is the protocol body for a fresh session. A failure here must leave the
// runtime exactly as it was: the only mutation performed before this function
// succeeds is the creation of the transient timer, and it is verified active
// before returning.
func (n *NftPlane) prepare(ctx context.Context, sess *session, p platform.CompiledPolicy) (platform.ArmEvidence, error) {
	// 1. Render, write and syntax-check the candidate. No runtime change.
	if err := n.writeCandidate(ctx, sess, p); err != nil {
		return platform.ArmEvidence{}, err
	}
	if err := n.advance(sess, StateCandidateChecked); err != nil {
		return platform.ArmEvidence{}, refuse(CodeNoSession, ErrNoSession, "candidate-checked: %v", err)
	}

	// 2. Capture the live state as the restore point, and refuse to arm against
	//    nothing: restoring an empty ruleset would be fail-open.
	if err := n.captureRestorePoint(ctx, sess); err != nil {
		return platform.ArmEvidence{}, err
	}
	if err := n.advance(sess, StateSnapshotCaptured); err != nil {
		return platform.ArmEvidence{}, refuse(CodeNoSession, ErrNoSession, "snapshot-captured: %v", err)
	}

	// 2b. Prove the restore file is loadable BEFORE arming it. Discovering that
	//     it is not, five minutes after the apply, is the outage this protocol
	//     exists to prevent.
	if _, err := n.run(ctx, n.nft, "--check", "--file", sess.rollback); err != nil {
		return platform.ArmEvidence{}, refuse(CodeRollbackUnloadable, ErrRollbackUnloadable,
			"the kernel rejects %s: %v", filepath.Base(sess.rollback), err)
	}

	// 3. Arm the timer BEFORE anything is loaded.
	if err := n.armTimer(ctx, sess); err != nil {
		return platform.ArmEvidence{}, err
	}

	n.mu.Lock()
	ev := sess.evidence()
	n.mu.Unlock()
	ev.Mechanism = fmt.Sprintf("systemd-run --unit=%s --on-active=%s %s --file %s",
		RollbackUnit, formatOnActive(n.armDuration), n.nft, filepath.Base(sess.rollback))
	return ev, nil
}

// writeCandidate renders p, writes candidate.nft atomically, records its digest
// and proves the kernel accepts it. It does not touch the state machine: callers
// decide which state the session has reached.
func (n *NftPlane) writeCandidate(ctx context.Context, sess *session, p platform.CompiledPolicy) error {
	script, err := RenderWithOptions(p, n.profile(), n.renderOptions())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(n.dir, 0o750); err != nil {
		return fmt.Errorf("linuxagent: create work dir %s: %w", n.dir, err)
	}
	if err := writeFileAtomic(sess.candidate, []byte(script)); err != nil {
		return fmt.Errorf("linuxagent: write candidate: %w", err)
	}
	n.mu.Lock()
	sess.candidateHash = sha256Hex(script)
	sess.candidateScript = script
	n.mu.Unlock()

	if _, err := n.run(ctx, n.nft, "--check", "--file", sess.candidate); err != nil {
		return fmt.Errorf("linuxagent: nft --check rejected the candidate: %w", err)
	}
	return nil
}

// captureRestorePoint records the pre-session ruleset. It is called once per
// session: the file it writes is the only thing the armed timer will ever load.
func (n *NftPlane) captureRestorePoint(ctx context.Context, sess *session) error {
	live, err := n.run(ctx, n.nft, "list", "ruleset")
	if err != nil {
		return fmt.Errorf("linuxagent: cannot capture current ruleset: %w", err)
	}
	if strings.TrimSpace(live) == "" {
		return errors.New("linuxagent: live ruleset is empty; refusing to arm a rollback that would restore an empty (fail-open) ruleset")
	}
	if err := writeFileAtomic(sess.snapshot, []byte(live)); err != nil {
		return fmt.Errorf("linuxagent: write %s: %w", filepath.Base(sess.snapshot), err)
	}

	// The restore file must load while the candidate's table still exists, so it
	// is a scoped destroy+recreate of the CrossGuard table rather than a raw
	// dump: reloading a dump re-adds existing tables and fails with
	// "File exists", leaving the candidate live and the "rollback" fictional.
	scoped, err := n.run(ctx, n.nft, "list", "table", "inet", TableName)
	if err != nil {
		if !isMissingTable(err) {
			return refuse(CodeRollbackCapture, ErrRollbackUnloadable,
				"cannot capture table inet %s for the restore point: %v", TableName, err)
		}
		// First install: rolling back means "remove what we are about to add".
		scoped = ""
	}
	if err := writeFileAtomic(sess.rollback, []byte(buildRollbackScript(scoped, n.clock()))); err != nil {
		return fmt.Errorf("linuxagent: write %s: %w", filepath.Base(sess.rollback), err)
	}

	// The marker inside the full listing is the fingerprint the restore would
	// bring back; Rollback uses it to verify the restore actually happened.
	snapshotFP, _ := ParseFingerprint(live)
	n.mu.Lock()
	sess.rollbackCaptured = true
	sess.baselineAt = n.clock()
	sess.snapshotFP = snapshotFP
	n.mu.Unlock()
	return nil
}

// armTimer starts the transient unit and verifies it is active. "Armed" is a
// verified fact, never an intention.
func (n *NftPlane) armTimer(ctx context.Context, sess *session) error {
	fireAt := n.clock().Add(n.armDuration)
	if _, err := n.run(ctx, n.systemdRun, "--unit="+RollbackUnit, "--on-active="+formatOnActive(n.armDuration), n.nft, "--file", sess.rollback); err != nil {
		if active, _ := n.timerActive(ctx); active {
			return refuse(CodeStaleTimer, ErrStaleTimer,
				"%s is already armed by an earlier, unconfirmed apply; verify the live ruleset, run 'systemctl stop %s', then retry: %v",
				RollbackTimer, RollbackTimer, err)
		}
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"arming %s failed: %v", RollbackTimer, err)
	}

	// Until the verification below succeeds the session must count as owning a
	// possible timer: a failed check must not make an armed unit invisible.
	n.mu.Lock()
	sess.timerArmed = true
	n.mu.Unlock()

	state, err := n.run(ctx, n.systemctl, "is-active", RollbackTimer)
	if err != nil {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"cannot query %s: %v", RollbackTimer, err)
	}
	if got := strings.TrimSpace(state); got != "active" {
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"%s state is %q, want active", RollbackTimer, got)
	}

	n.mu.Lock()
	sess.armedAt, sess.fireAt = n.clock(), fireAt
	if err := sess.advance(StateArmed); err != nil {
		n.mu.Unlock()
		return refuse(CodeNotArmed, platform.ErrRollbackNotArmed,
			"timer armed but the session cannot record it: %v", err)
	}
	n.mu.Unlock()
	return nil
}

// advance applies a state transition under the lock and returns the refusal
// instead of discarding it: a rejected edge means the protocol ran out of order,
// which the caller has to see.
func (n *NftPlane) advance(s *session, next SessionState) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return s.advance(next)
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
	// The state may lag the runtime (the arm was issued, the verification
	// failed), so the timer flag - not the state - decides whether this session
	// may still own an armed rollback.
	if s.timerArmed {
		_ = s.advance(StateAborted)
		return
	}
	n.pending = nil
}

// clearSession forgets s if it is still the current session.
func (n *NftPlane) clearSession(s *session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == s {
		n.pending = nil
	}
}

// timerActive reports whether the rollback timer is currently armed. systemctl
// exits non-zero for inactive/failed units while still printing the state, so the
// output is authoritative and the exit status is not. A query that produced no
// state at all is an error, never "not armed": the two must not be confused by a
// caller that is deciding whether it is safe to load a ruleset.
func (n *NftPlane) timerActive(ctx context.Context) (bool, error) {
	out, err := n.run(ctx, n.systemctl, "is-active", RollbackTimer)
	state := strings.TrimSpace(out)
	switch state {
	case "active", "activating":
		return true, nil
	case "inactive", "failed", "deactivating", "":
		if err != nil && state == "" {
			return false, fmt.Errorf("linuxagent: cannot query %s: %w", RollbackTimer, err)
		}
		return false, nil
	default:
		return false, fmt.Errorf("linuxagent: unexpected %s state %q", RollbackTimer, state)
	}
}

// disarmTimer stops the timer and clears a leftover failed service unit. It does
// not verify the result: callers that need proof call timerActive afterwards.
func (n *NftPlane) disarmTimer(ctx context.Context) error {
	if _, err := n.run(ctx, n.systemctl, "stop", RollbackTimer); err != nil {
		// A transient unit created by systemd-run is removed from systemd when it
		// stops, so stopping an already-stopped timer fails with
		// "Unit nft-rollback.timer not loaded" (exit 5). The state is what
		// matters, not the exit status: a rollback after a confirmed apply hit
		// exactly this and used to report "rollback failed" on a healthy host.
		active, qerr := n.timerActive(ctx)
		if qerr != nil {
			return err
		}
		if active {
			return err
		}
	}
	// A failed transient unit stays in "failed" state and would pollute the next
	// arm; clearing it is best-effort and must not fail the caller.
	_, _ = n.run(ctx, n.systemctl, "reset-failed", RollbackService)
	return nil
}

// minArmRemaining is the shortest remaining window a replayed prepare may hand
// out. Below it the ticket races the automatic rollback, so the agent extends the
// window on the same restore point.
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

// liveFingerprint reads the marker the kernel kept from the loaded ruleset.
func (n *NftPlane) liveFingerprint(ctx context.Context) (string, error) {
	listing, err := n.run(ctx, n.nft, "list", "ruleset")
	if err != nil {
		return "", fmt.Errorf("linuxagent: cannot list ruleset: %w", err)
	}
	return ParseFingerprint(listing)
}

// buildRollbackScript renders the file the armed timer loads.
//
// It is deliberately not a raw nft list ruleset dump: re-loading a dump re-adds
// tables that still exist and fails with "File exists", so the timer would
// restore nothing. A non-strict table delete (no error when the table is absent,
// nft >= 0.9.6) combined with the scoped snapshot in one file keeps the restore a
// single atomic nft transaction.
//
// A wholesale flush is never emitted: it is the one statement that can leave the
// host with an empty, policy-free ruleset.
func buildRollbackScript(scoped string, capturedAt time.Time) string {
	var b strings.Builder
	b.WriteString("# CrossGuard rollback ruleset - restore point captured at ")
	b.WriteString(capturedAt.UTC().Format(time.RFC3339))
	b.WriteString("\n")
	b.WriteString("# Loaded by the armed transient timer as one atomic nft transaction.\n")
	b.WriteString("# Scope: table inet " + TableName + " only. Never a global flush, and never\n")
	b.WriteString("# an empty file: restoring nothing is fail-open.\n")
	b.WriteString("destroy table inet " + TableName + "\n")
	if s := strings.TrimSpace(scoped); s != "" {
		b.WriteString(stripCounterValues(s))
		b.WriteString("\n")
	}
	return b.String()
}

// counterValuesRE matches the numeric counter nft prints ("counter packets 12 bytes
// 840"). The numbers are only loadable by the version that printed them, and
// restoring a hit count is meaningless, so the restore file keeps the bare
// "counter" statement instead.
var counterValuesRE = regexp.MustCompile(`counter packets [0-9]+ bytes [0-9]+`)

func stripCounterValues(s string) string {
	return counterValuesRE.ReplaceAllString(s, "counter")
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

// sha256Hex is the digest recorded for a candidate artefact.
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
