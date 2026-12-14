package linux

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// countPrefix counts how many recorded steps start with prefix.
func countPrefix(steps []string, prefix string) int {
	n := 0
	for _, s := range steps {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

func newPlaneWith(t *testing.T, r Runner, mutate func(*Options)) *NftPlane {
	t.Helper()
	opts := Options{
		Runner:         r,
		WorkDir:        t.TempDir(),
		NftPath:        "nft",
		SystemdRunPath: "systemd-run",
		SystemctlPath:  "systemctl",
		ArmDuration:    5 * time.Minute,
		Probe:          platform.ProbeFunc(func(context.Context) error { return nil }),
	}
	if mutate != nil {
		mutate(&opts)
	}
	p, err := NewNftPlane(opts)
	if err != nil {
		t.Fatalf("NewNftPlane: %v", err)
	}
	return p
}

// TestRollbackScriptIsScopedAtomicRestore pins the restore artefact contract:
// it destroys and re-creates only the CrossGuard table, it carries the captured
// rules, and it never contains the one statement that can leave the host with an
// empty (fail-open) ruleset.
func TestRollbackScriptIsScopedAtomicRestore(t *testing.T) {
	script := buildRollbackScript("table inet cg {\n\tchain input {\n\t}\n}", time.Unix(0, 0))
	if !strings.Contains(script, "destroy table inet cg") {
		t.Fatalf("restore must destroy the CrossGuard table first:\n%s", script)
	}
	if !strings.Contains(script, "table inet cg {") {
		t.Fatalf("restore must contain the captured table:\n%s", script)
	}
	if strings.Contains(script, "flush ruleset") {
		t.Fatalf("restore must never flush the whole ruleset:\n%s", script)
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.Contains(line, "flush") {
			t.Fatalf("no statement may flush the ruleset: %q", line)
		}
	}
	if idx := strings.Index(script, "destroy table"); idx > strings.Index(script, "table inet cg {") {
		t.Fatalf("destroy must precede the snapshot:\n%s", script)
	}

	// First install: there is nothing to restore, so the file still removes what
	// the apply adds instead of being empty.
	empty := buildRollbackScript("   \n", time.Unix(0, 0))
	if strings.TrimSpace(empty) == "" || !strings.Contains(empty, "destroy table inet cg") {
		t.Fatalf("an absent table must still yield a scoped restore:\n%s", empty)
	}
}

// TestPrepareRefusesUnloadableRollback is a G2 failure injection: the restore
// file the timer would load is rejected by the kernel. Arming it anyway is the
// classic "rollback that fails exactly when needed", so the prepare must stop
// before anything is armed or loaded.
func TestPrepareRefusesUnloadableRollback(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "nft" && len(args) == 3 && args[0] == "--check" && strings.HasSuffix(args[2], RollbackFile) {
			return "Error: Could not process rule: Operation not supported", errors.New("exit status 1")
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)

	_, err := plane.PrepareSafeApply(context.Background(), cp)
	if !errors.Is(err, ErrRollbackUnloadable) {
		t.Fatalf("expected ErrRollbackUnloadable, got %v", err)
	}
	if code := RefusalCode(err); code != CodeRollbackUnloadable {
		t.Fatalf("refusal code = %q, want %q", code, CodeRollbackUnloadable)
	}
	steps := plane.Steps()
	if countPrefix(steps, "systemd-run") != 0 {
		t.Fatalf("nothing may be armed when the restore file is unloadable: %v", steps)
	}
	if stepIndex(steps, "nft --file") >= 0 {
		t.Fatalf("no ruleset may be loaded: %v", steps)
	}
	if _, ok := plane.Session(); ok {
		t.Fatal("a failed prepare must not leave an in-flight session")
	}
}

// TestConfirmBeforeProbeIsRefused is a G2 failure injection for the ordering
// rule that must never be relaxed: step 6 before step 5. With the probe latch,
// ConfirmApply after PrepareSafeApply is refused by the state machine, not by a
// caller's promise to probe first.
func TestConfirmBeforeProbeIsRefused(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)

	if _, err := plane.PrepareSafeApply(context.Background(), cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	ticket, ok := plane.Session()
	if !ok || ticket.State != StateArmed {
		t.Fatalf("session after prepare = %+v", ticket)
	}
	if ticket.TimerUnit != RollbackTimer || ticket.RollbackPath == "" || ticket.Fingerprint != cp.SemanticFingerprint {
		t.Fatalf("the ticket must name the timer, restore file and fingerprint: %+v", ticket)
	}

	err := plane.ConfirmApply(context.Background(), platform.SafetyTicket{ID: "t-1", Fingerprint: cp.SemanticFingerprint})
	if !errors.Is(err, ErrConfirmBeforeProbe) {
		t.Fatalf("expected ErrConfirmBeforeProbe, got %v", err)
	}
	if code := RefusalCode(err); code != CodeConfirmBeforeProbe {
		t.Fatalf("refusal code = %q, want %q", code, CodeConfirmBeforeProbe)
	}
	if countPrefix(plane.Steps(), "systemctl stop") != 0 {
		t.Fatalf("a refused confirm must not touch the timer: %v", plane.Steps())
	}
	if got, _ := plane.Session(); got.State != StateArmed {
		t.Fatalf("the session must stay armed, got %q", got.State)
	}
}

// TestConfirmAfterFailedProbeKeepsTimerArmed covers the end-to-end path: the
// candidate is live, both probes fail, the engine aborts, and the timer stays
// armed as the only way back. A later confirm must still be refused.
func TestConfirmAfterFailedProbeKeepsTimerArmed(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return errors.New("management unreachable") })

	_, err := e.Apply(context.Background(), cp)
	if !errors.Is(err, platform.ErrProbeFailed) {
		t.Fatalf("expected ErrProbeFailed, got %v", err)
	}
	if countPrefix(plane.Steps(), "systemctl stop") != 0 {
		t.Fatalf("the rollback timer must stay armed after a failed probe: %v", plane.Steps())
	}
	sess, ok := plane.Session()
	if !ok || sess.State != StateAborted {
		t.Fatalf("session after abort = %+v (ok=%t)", sess, ok)
	}
	if err := plane.ConfirmApply(context.Background(), platform.SafetyTicket{ID: "t-2"}); !errors.Is(err, ErrConfirmBeforeProbe) {
		t.Fatalf("confirm after abort must be refused, got %v", err)
	}
	if err := plane.ValidateRollbackArmability(context.Background()); err != nil {
		t.Fatalf("an aborted session must still expose a verifiable rollback: %v", err)
	}
}

// TestPrepareIsIdempotentForSameCandidate is a G2 failure injection for retried
// prepares (a flapping management plane retries the publish): the second call
// must replay the armed session instead of stacking a second timer over the same
// unit name.
func TestPrepareIsIdempotentForSameCandidate(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	ctx := context.Background()

	first, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("first prepare: %v", err)
	}
	second, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("second prepare must be a no-op, got %v", err)
	}
	if first.RollbackRef != second.RollbackRef || !first.FireAt.Time().Equal(second.FireAt.Time()) {
		t.Fatalf("replayed evidence differs: %+v vs %+v", first, second)
	}
	steps := plane.Steps()
	if got := countPrefix(steps, "systemd-run"); got != 1 {
		t.Fatalf("expected exactly one arm, got %d: %v", got, steps)
	}
	if got := countPrefix(steps, "nft list ruleset"); got != 1 {
		t.Fatalf("a replayed prepare must not re-snapshot, got %d: %v", got, steps)
	}
}

// TestSecondCandidateReusesTheRestorePoint is the G2 case for a corrected
// republish after a refused apply: a different candidate may reuse an armed
// session, but it must never replace the restore point the timer points at.
// Re-capturing there would baseline the "rollback" on the candidate the operator
// is trying to escape.
func TestSecondCandidateReusesTheRestorePoint(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	ctx := context.Background()

	first, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	rollbackPath := filepath.Join(plane.dir, RollbackFile)
	before, err := os.ReadFile(rollbackPath)
	if err != nil {
		t.Fatalf("read restore point: %v", err)
	}

	other := cp
	other.SemanticFingerprint = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	other.Version = cp.Version + 1
	second, err := plane.PrepareSafeApply(ctx, other)
	if err != nil {
		t.Fatalf("a corrected candidate must be able to reuse the armed session: %v", err)
	}
	if !second.Armed {
		t.Fatalf("reused evidence is not armed: %+v", second)
	}
	if second.RollbackRef != first.RollbackRef {
		t.Fatalf("restore point moved: %q -> %q", first.RollbackRef, second.RollbackRef)
	}

	steps := plane.Steps()
	if got := countPrefix(steps, "nft list ruleset"); got != 1 {
		t.Fatalf("the restore point was re-captured (%d listings): %v", got, steps)
	}
	if got := countPrefix(steps, "systemd-run"); got != 1 {
		t.Fatalf("the window was re-armed although it was still long: %v", steps)
	}
	after, err := os.ReadFile(rollbackPath)
	if err != nil {
		t.Fatalf("read restore point: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("rollback.nft was rewritten for the second candidate: %s", after)
	}
	ticket, ok := plane.Session()
	if !ok || ticket.Fingerprint != other.SemanticFingerprint {
		t.Fatalf("session did not adopt the new candidate: %+v (ok=%t)", ticket, ok)
	}
}

// TestRearmKeepsTheBaseline is the G2 case for a window that is nearly over: the
// agent extends the timer on the same restore point instead of snapshotting the
// live (possibly bad) candidate as the new "restore" state.
func TestRearmKeepsTheBaseline(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	now := time.Now()
	plane := newPlaneWith(t, r, func(o *Options) {
		o.Clock = func() time.Time { return now }
	})
	ctx := context.Background()

	first, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	rollbackPath := filepath.Join(plane.dir, RollbackFile)
	before, err := os.ReadFile(rollbackPath)
	if err != nil {
		t.Fatalf("read restore point: %v", err)
	}

	// One second left: below minArmRemaining, so the window is extended.
	now = now.Add(DefaultArmDuration - time.Second)
	second, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("re-arm: %v", err)
	}
	if !second.Armed {
		t.Fatalf("re-armed evidence is not armed: %+v", second)
	}
	if !second.FireAt.Time().After(first.FireAt.Time()) {
		t.Fatalf("the window was not extended: %s -> %s", first.FireAt.Time(), second.FireAt.Time())
	}
	steps := plane.Steps()
	if got := countPrefix(steps, "systemd-run"); got != 2 {
		t.Fatalf("expected exactly two arms, got %d: %v", got, steps)
	}
	if got := countPrefix(steps, "nft list ruleset"); got != 1 {
		t.Fatalf("re-arming must not re-snapshot, got %d listings: %v", got, steps)
	}
	after, err := os.ReadFile(rollbackPath)
	if err != nil {
		t.Fatalf("read restore point: %v", err)
	}
	if string(after) != string(before) {
		t.Fatalf("re-arming rewrote the restore point: %s", after)
	}
}

// TestAbortedSessionAcceptsACorrectedPolicy pins recovery: after a failed probe
// the timer still guards the pre-session ruleset, so a corrected policy must be
// publishable instead of being refused until the timer fires.
func TestAbortedSessionAcceptsACorrectedPolicy(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return errors.New("management unreachable") })
	ctx := context.Background()

	if _, err := e.Apply(ctx, cp); !errors.Is(err, platform.ErrProbeFailed) {
		t.Fatalf("expected the probe to fail, got %v", err)
	}
	if sess, ok := plane.Session(); !ok || sess.State != StateAborted {
		t.Fatalf("session after abort = %+v (ok=%t)", sess, ok)
	}

	corrected := cp
	corrected.SemanticFingerprint = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	ev, err := plane.PrepareSafeApply(ctx, corrected)
	if err != nil {
		t.Fatalf("a corrected policy must be preparable after an abort: %v", err)
	}
	if !ev.Armed {
		t.Fatalf("the reused session must report an armed rollback: %+v", ev)
	}
}

// TestLiveCandidateWithoutATimerIsRefused covers the case the timer fired (or was
// stopped) while the candidate it guarded is still live: another window must not
// be stacked on top of an unconfirmed ruleset with no net.
func TestLiveCandidateWithoutATimerIsRefused(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	var mu sync.Mutex
	timerActive := true
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			mu.Lock()
			on := timerActive
			mu.Unlock()
			if on {
				return "active\n", nil
			}
			return "inactive\n", nil
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return errors.New("management unreachable") })
	ctx := context.Background()

	if _, err := e.Apply(ctx, cp); !errors.Is(err, platform.ErrProbeFailed) {
		t.Fatalf("expected the probe to fail, got %v", err)
	}
	mu.Lock()
	timerActive = false // the timer fired; the fake listing still shows the candidate live
	mu.Unlock()

	other := cp
	other.SemanticFingerprint = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	_, err := plane.PrepareSafeApply(ctx, other)
	if !errors.Is(err, ErrStaleTimer) {
		t.Fatalf("a live candidate with no armed timer must be reported, got %v", err)
	}
}

// TestStaleTimerIsDiagnosedNotOverwritten is a G2 failure injection for a crash
// after step 3: the transient unit exists, the agent has no session, and arming
// again fails. The agent must say so and point at the runbook command instead of
// reporting a generic systemd error.
func TestStaleTimerIsDiagnosedNotOverwritten(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemd-run" {
			return "Unit nft-rollback.timer already exists.", errors.New("exit status 1")
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active\n", nil
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)

	_, err := plane.PrepareSafeApply(context.Background(), cp)
	if !errors.Is(err, ErrStaleTimer) {
		t.Fatalf("expected ErrStaleTimer, got %v", err)
	}
	if code := RefusalCode(err); code != CodeStaleTimer {
		t.Fatalf("refusal code = %q, want %q", code, CodeStaleTimer)
	}
	if !strings.Contains(err.Error(), "systemctl stop nft-rollback.timer") {
		t.Fatalf("the refusal must tell the operator what to run: %v", err)
	}
	if stepIndex(plane.Steps(), "nft --file") >= 0 {
		t.Fatalf("no ruleset may be loaded: %v", plane.Steps())
	}
}

// TestConfirmVerifiesDisarm is a G2 failure injection: `systemctl stop` exits 0
// but the timer is still active. Reporting "confirmed" here would leave the host
// on a timer the operator believes is gone, so the agent must refuse and keep
// the session armed.
func TestConfirmVerifiesDisarm(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "stop" {
			return "", nil // lies: the timer stays active
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active\n", nil
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	_, err := e.Apply(context.Background(), cp)
	if !errors.Is(err, platform.ErrConfirmFailed) {
		t.Fatalf("expected ErrConfirmFailed, got %v", err)
	}
	if !errors.Is(err, ErrDisarmUnverified) {
		t.Fatalf("expected the agent's ErrDisarmUnverified to survive wrapping, got %v", err)
	}
	if code := RefusalCode(err); code != CodeDisarmUnverified {
		t.Fatalf("refusal code = %q, want %q", code, CodeDisarmUnverified)
	}
	if sess, ok := plane.Session(); !ok || sess.State != StateProbed {
		t.Fatalf("a failed disarm must leave the session pre-confirm: %+v (ok=%t)", sess, ok)
	}
}

// TestLoadRefusedWhenTimerStoppedBetweenArmAndApply is a G2 failure injection for
// the window between step 3 and step 4 (an operator or a systemd restart stops
// the unit): the load must be refused rather than applied with no net.
func TestLoadRefusedWhenTimerStoppedBetweenArmAndApply(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	var mu sync.Mutex
	probes := 0
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			mu.Lock()
			probes++
			n := probes
			mu.Unlock()
			if n >= 2 {
				return "inactive\n", nil
			}
			return "active\n", nil
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	_, err := e.Apply(context.Background(), cp)
	if !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
	}
	if stepIndex(plane.Steps(), "nft --file") >= 0 {
		t.Fatalf("a single-file rules never loaded: the candidate must not be loaded without an armed timer: %v", plane.Steps())
	}
}

// TestPrepareCommandsAreBounded injects a hung nft: without a per-command
// timeout the agent would sit between "nothing changed" and "nothing armed"
// forever, holding the apply lock and the operator's attention.
func TestPrepareCommandsAreBounded(t *testing.T) {
	cp := compiledLinux(t)
	plane := newPlaneWith(t, hangingRunner{}, func(o *Options) { o.CommandTimeout = 25 * time.Millisecond })

	start := time.Now()
	_, err := plane.PrepareSafeApply(context.Background(), cp)
	if err == nil {
		t.Fatal("a hung command must not be reported as success")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the command timeout did not apply: %v", elapsed)
	}
	if _, ok := plane.Session(); ok {
		t.Fatal("a timed-out prepare must not leave a session behind")
	}
}

type hangingRunner struct{}

func (hangingRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

// TestSessionStateMachineRefusesIllegalEdges proves the ordering rules are
// properties of the state machine, not of the call sites: no edge from
// "candidate-checked" to "loaded", and none from "armed"/"loaded" to
// "confirmed".
func TestSessionStateMachineRefusesIllegalEdges(t *testing.T) {
	s := &session{state: StateCandidateChecked}
	if err := s.advance(StateLoaded); err == nil {
		t.Fatal("armed must be reached before loaded")
	}
	s.state = StateArmed
	if err := s.advance(StateConfirmed); err == nil {
		t.Fatal("confirm must be reached through probed")
	}
	s.state = StateLoaded
	if err := s.advance(StateConfirmed); err == nil {
		t.Fatal("confirm must be reached through probed")
	}
	if err := s.advance(StateProbed); err != nil {
		t.Fatalf("loaded -> probed must be legal: %v", err)
	}
	if err := s.advance(StateConfirmed); err != nil {
		t.Fatalf("probed -> confirmed must be legal: %v", err)
	}
	if !s.state.terminal() {
		t.Fatal("confirmed is terminal")
	}
}

// TestPrepareRefusesFailedRollbackCapture covers the difference between "table
// absent, first install" and "capture failed". Treating the second as absent
// would arm a restore point that cannot restore anything.
func TestPrepareRefusesFailedRollbackCapture(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "nft" && len(args) == 4 && args[0] == "list" && args[1] == "table" {
			return "Error: Operation not permitted", errors.New("exit status 1")
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)

	_, err := plane.PrepareSafeApply(context.Background(), cp)
	if !errors.Is(err, ErrRollbackUnloadable) {
		t.Fatalf("expected the capture failure to refuse the prepare, got %v", err)
	}
	if code := RefusalCode(err); code != CodeRollbackCapture {
		t.Fatalf("refusal code = %q, want %q", code, CodeRollbackCapture)
	}
	if countPrefix(plane.Steps(), "systemd-run") != 0 {
		t.Fatalf("nothing may be armed: %v", plane.Steps())
	}
}

// TestHealthCheckFlagsOrphanArmedTimer covers the crash case: systemd still has
// the timer, the agent has no session. Silence here would mean an unexplained
// ruleset swap five minutes later.
func TestHealthCheckFlagsOrphanArmedTimer(t *testing.T) {
	plane := newPlane(t, &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "active\n", nil
		}
		return "table inet cg\n", nil
	}})

	err := plane.HealthCheck(context.Background())
	if err == nil {
		t.Fatal("an orphan armed timer must be reported")
	}
	if !strings.Contains(err.Error(), "no session is tracked") {
		t.Fatalf("the error must explain the orphan timer: %v", err)
	}
}

// TestRefusalCodeFallback pins the mapping for callers that only have the
// platform sentinel in hand (the agent wraps them unchanged in several paths).
func TestRefusalCodeFallback(t *testing.T) {
	if got := RefusalCode(nil); got != "" {
		t.Fatalf("RefusalCode(nil) = %q", got)
	}
	if got := RefusalCode(platform.ErrRollbackNotArmed); got != CodeNotArmed {
		t.Fatalf("RefusalCode(ErrRollbackNotArmed) = %q, want %q", got, CodeNotArmed)
	}
	if got := RefusalCode(platform.ErrProbeFailed); got != CodeProbeOutOfOrder {
		t.Fatalf("RefusalCode(ErrProbeFailed) = %q, want %q", got, CodeProbeOutOfOrder)
	}
	if got := RefusalCode(errors.New("plain")); got != "" {
		t.Fatalf("RefusalCode(plain) = %q", got)
	}
}

// TestRenderCountsEveryRule pins the monitoring hook in the ruleset: a counter per
// rule is what lets "which rule matched" be answered from the kernel.
func TestRenderCountsEveryRule(t *testing.T) {
	cp := compiledLinux(t)
	script, err := Render(cp)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	// A rule with direction "both" is emitted into two chains, so the counter is
	// checked per emitted rule line rather than per compiled rule.
	emitted := 0
	for _, line := range strings.Split(script, "\n") {
		if !strings.Contains(line, "comment \"id=") {
			continue
		}
		emitted++
		if !strings.Contains(line, " counter ") {
			t.Fatalf("rule line has no counter: %q", line)
		}
	}
	if emitted < len(cp.Rules) {
		t.Fatalf("emitted %d rule lines, want at least %d", emitted, len(cp.Rules))
	}
}

// TestRollbackStripsCounterValues pins the restore-file contract: nft prints
// "counter packets N bytes M", which is only loadable by the version that printed
// it, so the restore keeps the bare statement.
func TestRollbackStripsCounterValues(t *testing.T) {
	captured := "table inet cg {\n\tchain input {\n\t\tmeta nfproto ipv4 tcp dport 22 counter packets 12 bytes 840 accept comment \"id=allow-ssh prio=1\"\n\t}\n}\n"
	script := buildRollbackScript(captured, time.Unix(0, 0))
	if strings.Contains(script, "counter packets") || strings.Contains(script, "bytes 840") {
		t.Fatalf("restore file kept the printed counter value:\n%s", script)
	}
	if !strings.Contains(script, "counter accept") {
		t.Fatalf("restore file lost the counter statement:\n%s", script)
	}
}

// TestStepsAreBounded pins that the command trace cannot grow without bound: the
// traffic monitor runs a command per sample, and an agent left up for days must not
// leak its own telemetry.
func TestStepsAreBounded(t *testing.T) {
	plane := newPlaneWith(t, &fakeRunner{}, nil)
	for i := 0; i < maxRecordedSteps+64; i++ {
		_, _ = plane.run(context.Background(), "nft", "list", "tables")
	}
	if got := len(plane.Steps()); got > maxRecordedSteps {
		t.Fatalf("command trace holds %d entries, want at most %d", got, maxRecordedSteps)
	}
}

// TestPrepareRendersTheHardeningProfileInForce closes the loop the console
// promises: the profile an operator edits is the profile the agent renders. The
// renderer used to be called with the default profile only, so every switch on
// /api/v1/hardening was audited but never enforced; this test fails if that
// wiring is removed again.
func TestPrepareRendersTheHardeningProfileInForce(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlaneWith(t, r, func(o *Options) {
		o.Hardening = func() Hardening {
			h := DefaultHardening()
			h.BruteForce.Enabled = false
			h.SynRate = 0
			return h
		}
	})
	if _, err := plane.PrepareSafeApply(context.Background(), cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(plane.dir, CandidateFile))
	if err != nil {
		t.Fatalf("read candidate: %v", err)
	}
	script := string(raw)
	if strings.Contains(script, "cg:bruteforce") || strings.Contains(script, "cg:syn-flood") {
		t.Fatalf("a disabled protection still reached the candidate:\n%s", script)
	}
	if !strings.Contains(script, "cg:src-flood") {
		t.Fatalf("an enabled protection vanished from the candidate:\n%s", script)
	}
}
