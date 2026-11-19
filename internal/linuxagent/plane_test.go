package linuxagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

type fakeRunner struct {
	mu  sync.Mutex
	run func(name string, args []string) (string, error)
	cmd []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.cmd = append(f.cmd, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	f.mu.Unlock()
	if f.run == nil {
		return "", nil
	}
	return f.run(name, args)
}

func (f *fakeRunner) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.cmd))
	copy(out, f.cmd)
	return out
}

// baseline answers like a healthy host: an armed timer that can actually be
// stopped, a non-empty ruleset carrying the marker, a CrossGuard table and a
// scoped table dump.
func baseline(fingerprint string) func(string, []string) (string, error) {
	var mu sync.Mutex
	armed := false
	return func(name string, args []string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case name == "systemd-run":
			armed = true
			return "", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "is-active":
			if armed {
				return "active\n", nil
			}
			return "inactive\n", nil
		case name == "systemctl" && len(args) == 2 && args[0] == "stop":
			armed = false
			return "", nil
		case name == "nft" && len(args) == 2 && args[0] == "list" && args[1] == "ruleset":
			// Realistic listing: nft keeps rule comments and drops file comments,
			// so the marker only appears in the quoted rule-comment form.
			return "table inet " + TableName + " {\n" +
				"\tchain " + MarkerChain + " {\n" +
				"\t\treturn comment \"" + FingerprintMarker + "=" + fingerprint + "\"\n" +
				"\t}\n}\n", nil
		case name == "nft" && len(args) == 2 && args[0] == "list" && args[1] == "tables":
			return "table inet cg\n", nil
		case name == "nft" && len(args) == 4 && args[0] == "list" && args[1] == "table":
			return "table inet cg {\n\tchain input {\n\t}\n}\n", nil
		default:
			return "", nil
		}
	}
}

func newPlane(t *testing.T, r Runner) *NftPlane {
	t.Helper()
	p, err := NewNftPlane(Options{
		Runner:         r,
		WorkDir:        t.TempDir(),
		NftPath:        "nft",
		SystemdRunPath: "systemd-run",
		SystemctlPath:  "systemctl",
		ArmDuration:    5 * time.Minute,
		Probe:          platform.ProbeFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("NewNftPlane: %v", err)
	}
	return p
}

func newEngine(t *testing.T, plane *NftPlane, probe platform.ProbeFunc) *platform.Engine {
	t.Helper()
	e, err := platform.NewEngine(plane, platform.Options{Probe: probe, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func stepIndex(steps []string, prefix string) int {
	for i, s := range steps {
		if strings.HasPrefix(s, prefix) {
			return i
		}
	}
	return -1
}

func anyStepContains(steps []string, sub string) bool {
	for _, s := range steps {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// TestSafeApplyCommandOrder pins the six-step protocol to an exact sequence.
func TestSafeApplyCommandOrder(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	res, err := e.Apply(context.Background(), cp)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Succeeded() {
		t.Fatalf("expected success, got %+v", res.Phases)
	}
	want := []string{"PrepareSafeApply", "ApplyPolicy", "Probe", "ConfirmApply"}
	if len(res.Phases) != len(want) {
		t.Fatalf("expected phases %v, got %+v", want, res.Phases)
	}
	for i, name := range want {
		if res.Phases[i].Name != name {
			t.Fatalf("phase %d is %q, want %q", i, res.Phases[i].Name, name)
		}
	}

	steps := plane.Steps()
	order := []struct {
		prefix string
		label  string
	}{
		{"nft --check --file", "syntax preflight"},
		{"nft list ruleset", "snapshot"},
		{"systemd-run --unit=nft-rollback", "arm"},
		{"systemctl is-active nft-rollback.timer", "verify arm"},
		{"nft --file", "load candidate"},
		{"systemctl stop nft-rollback.timer", "disarm"},
	}
	last := -1
	for _, o := range order {
		i := stepIndex(steps, o.prefix)
		if i < 0 {
			t.Fatalf("missing %s step %q in %v", o.label, o.prefix, steps)
		}
		if i <= last {
			t.Fatalf("%s ran out of order: %v", o.label, steps)
		}
		last = i
	}
	if stepIndex(steps, "systemd-run") > stepIndex(steps, "nft --file") {
		t.Fatalf("rollback armed after the load: %v", steps)
	}
}

func TestPrepareRefusesEmptyLiveRuleset(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "nft" && len(args) == 2 && args[0] == "list" && args[1] == "ruleset" {
			return "  \n", nil
		}
		return baseline(cp.SemanticFingerprint)(name, args)
	}}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	res, err := e.Apply(context.Background(), cp)
	if err == nil {
		t.Fatal("expected refusal to arm against an empty ruleset")
	}
	if !strings.Contains(err.Error(), "fail-open") {
		t.Fatalf("error must explain the fail-open risk: %v", err)
	}
	if res.Succeeded() {
		t.Fatal("a refused prepare must not be reported as success")
	}
	if anyStepContains(plane.Steps(), "systemd-run") {
		t.Fatalf("nothing may be armed after the empty-ruleset check failed: %v", plane.Steps())
	}
	if stepIndex(plane.Steps(), "nft --file") >= 0 {
		t.Fatalf("no ruleset may be loaded after a failed prepare: %v", plane.Steps())
	}
}

func TestProbeFailureAbortsAndKeepsRollbackArmed(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return errors.New("management unreachable") })

	res, err := e.Apply(context.Background(), cp)
	if err == nil {
		t.Fatal("expected probe failure")
	}
	if !errors.Is(err, platform.ErrProbeFailed) {
		t.Fatalf("expected ErrProbeFailed, got %v", err)
	}
	if res.Succeeded() {
		t.Fatal("a failed probe must not be reported as success")
	}
	if stepIndex(plane.Steps(), "nft --file") < 0 {
		t.Fatal("the candidate should already be live when the probe fails")
	}
	if anyStepContains(plane.Steps(), "systemctl stop") {
		t.Fatalf("abort must leave the rollback armed, steps: %v", plane.Steps())
	}
	names := make([]string, 0, len(res.Phases))
	for _, ph := range res.Phases {
		names = append(names, ph.Name)
	}
	if got := strings.Join(names, ","); got != "PrepareSafeApply,ApplyPolicy,Probe,AbortApply" {
		t.Fatalf("unexpected phase trail: %s", got)
	}
}

func TestApplyPolicyRefusesHandBuiltTicket(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	if _, err := plane.PrepareSafeApply(context.Background(), cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	before := len(plane.Steps())

	ticket := platform.SafetyTicket{
		ID: "forged", Fingerprint: cp.SemanticFingerprint, Version: cp.Version,
		Evidence: platform.ArmEvidence{Armed: true},
	}
	err := plane.ApplyPolicy(context.Background(), ticket, cp)
	if !errors.Is(err, platform.ErrApplyWithoutArm) {
		t.Fatalf("expected ErrApplyWithoutArm, got %v", err)
	}
	if after := plane.Steps(); len(after) != before {
		t.Fatalf("a rejected ticket must not touch the host: %v", after)
	}
}

func TestConfirmRejectsUnknownTicket(t *testing.T) {
	cp := compiledLinux(t)
	plane := newPlane(t, &fakeRunner{run: baseline(cp.SemanticFingerprint)})
	if err := plane.ConfirmApply(context.Background(), platform.SafetyTicket{ID: "nope"}); err == nil {
		t.Fatal("confirm must require a known ticket")
	}
	if err := plane.AbortApply(context.Background(), platform.SafetyTicket{ID: "nope"}, nil); err == nil {
		t.Fatal("abort must require a known session")
	}
}

func TestImmediateRestoreStartsRollbackService(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane, err := NewNftPlane(Options{
		Runner: r, WorkDir: t.TempDir(), NftPath: "nft", SystemdRunPath: "systemd-run",
		SystemctlPath: "systemctl", ImmediateRestore: true,
		Probe: platform.ProbeFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("NewNftPlane: %v", err)
	}
	e := newEngine(t, plane, func(context.Context) error { return errors.New("probe down") })
	if _, err := e.Apply(context.Background(), cp); err == nil {
		t.Fatal("expected apply failure")
	}
	if !anyStepContains(plane.Steps(), "systemctl start nft-rollback.service") {
		t.Fatalf("immediate restore not triggered: %v", plane.Steps())
	}
	if anyStepContains(plane.Steps(), "systemctl stop") {
		t.Fatalf("immediate restore must not disarm the timer: %v", plane.Steps())
	}
}

func TestDriftHealthStatsAndRollback(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)
	ctx := context.Background()

	if _, err := plane.PrepareSafeApply(ctx, cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := plane.ValidateRollbackArmability(ctx); err != nil {
		t.Fatalf("armability: %v", err)
	}
	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err != nil {
		t.Fatalf("drift: %v", err)
	}
	if err := plane.CheckDrift(ctx, "sha256:other"); err == nil {
		t.Fatal("drift against a different fingerprint must be reported")
	}
	if err := plane.HealthCheck(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
	if err := plane.Rollback(ctx, "2"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if !anyStepContains(plane.Steps(), "systemctl stop nft-rollback.timer") {
		t.Fatal("rollback must disarm the timer")
	}

	stats, err := plane.GetStats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.RulesLoaded != 0 {
		t.Fatalf("no load happened yet, stats=%+v", stats)
	}
}

// TestCheckDriftReadsTheKernelPersistedMarker is the host-realistic counterpart
// of TestDriftHealthStatsAndRollback: the live listing carries the marker only
// as a rule comment (no `#` line, which nft never prints), so this test fails if
// drift detection regresses to parsing file comments.
func TestCheckDriftReadsTheKernelPersistedMarker(t *testing.T) {
	cp := compiledLinux(t)
	listing := func(fp string) string {
		return "table inet " + TableName + " {\n" +
			"\tchain " + MarkerChain + " {\n" +
			"\t\treturn comment \"" + FingerprintMarker + "=" + fp + "\"\n" +
			"\t}\n}\n"
	}
	live := listing(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "nft" && len(args) == 2 && args[0] == "list" && args[1] == "ruleset" {
			return live, nil
		}
		return "", nil
	}}
	plane := newPlane(t, r)
	ctx := context.Background()

	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err != nil {
		t.Fatalf("no drift expected on a matching live ruleset: %v", err)
	}
	if err := plane.CheckDrift(ctx, "sha256:stale"); err == nil {
		t.Fatal("a live ruleset from another version must be reported as drift")
	}

	// A ruleset loaded from a hand-edited file (or replaced by the host's own
	// tooling) has no marker: it must be reported, never silently accepted.
	live = "table inet other { }\n"
	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err == nil {
		t.Fatal("an unmanaged ruleset must be reported as drift")
	}
}

func TestHealthCheckFailsWithoutTable(t *testing.T) {
	plane := newPlane(t, &fakeRunner{run: func(string, []string) (string, error) { return "table ip filter\n", nil }})
	if err := plane.HealthCheck(context.Background()); err == nil {
		t.Fatal("a host without the CrossGuard table must fail its health check")
	}
}

func TestValidateArmabilityWithoutSession(t *testing.T) {
	plane := newPlane(t, &fakeRunner{})
	if err := plane.ValidateRollbackArmability(context.Background()); !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
	}
}

func TestProbeRequiresConfiguration(t *testing.T) {
	p, err := NewNftPlane(Options{Runner: &fakeRunner{}, WorkDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewNftPlane: %v", err)
	}
	if err := p.ProbeManagementReachability(context.Background(), platform.SafetyTicket{}); err == nil {
		t.Fatal("an unconfigured probe must not report success")
	}
}

func TestLogStreamNeverBlocks(t *testing.T) {
	plane := newPlane(t, &fakeRunner{})
	ch, err := plane.StreamLogs(context.Background())
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if !plane.Emit(platform.LogEvent{RuleID: "r1"}) {
		t.Fatal("emit must succeed while the buffer has room")
	}
	select {
	case ev := <-ch:
		if ev.RuleID != "r1" {
			t.Fatalf("unexpected event %+v", ev)
		}
	default:
		t.Fatal("event was not delivered")
	}
}

func TestNewNftPlaneRequiresRunner(t *testing.T) {
	if _, err := NewNftPlane(Options{}); err == nil {
		t.Fatal("a plane without a runner must not be constructible")
	}
}

func TestPrepareRequiresVerifiedArm(t *testing.T) {
	cp := compiledLinux(t)
	base := baseline(cp.SemanticFingerprint)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			return "inactive\n", nil
		}
		return base(name, args)
	}}
	plane := newPlane(t, r)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	_, err := e.Apply(context.Background(), cp)
	if err == nil {
		t.Fatal("expected failure when the timer never became active")
	}
	if !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
	}
	if stepIndex(plane.Steps(), "nft --file") >= 0 {
		t.Fatalf("a policy must never be loaded with an unverified rollback: %v", plane.Steps())
	}
}
