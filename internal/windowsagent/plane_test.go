package windowsagent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// fakeDriver records every control-device call so the protocol order is
// observable, and returns configurable results/failures.
type fakeDriver struct {
	mu sync.Mutex

	calls []string

	status     DriverStatus
	statusErr  error
	snapshotID string
	snapshotN  int
	snapshotEr error
	watchdogID string
	watchdogEr error
	txID       string
	installErr error
	commitErr  error
	abortTxErr error
	restoreErr error
	disarmErr  error

	disarmed  []string
	restored  []string
	abortedTx []string
	installed int
}

func newFakeDriver() *fakeDriver {
	return &fakeDriver{
		status:     DriverReady,
		snapshotID: "snap-1",
		snapshotN:  3,
		watchdogID: "wd-1",
		txID:       "tx-1",
	}
}

func (f *fakeDriver) record(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
}

func (f *fakeDriver) trace() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeDriver) Status(context.Context) (DriverStatus, error) {
	f.record("Status")
	return f.status, f.statusErr
}

func (f *fakeDriver) SnapshotFilters(context.Context) (string, int, error) {
	f.record("SnapshotFilters")
	return f.snapshotID, f.snapshotN, f.snapshotEr
}

func (f *fakeDriver) ArmWatchdog(_ context.Context, snapshotID string, _ time.Duration) (string, error) {
	f.record("ArmWatchdog:" + snapshotID)
	return f.watchdogID, f.watchdogEr
}

func (f *fakeDriver) DisarmWatchdog(_ context.Context, watchdogID string) error {
	f.record("DisarmWatchdog:" + watchdogID)
	f.mu.Lock()
	f.disarmed = append(f.disarmed, watchdogID)
	f.mu.Unlock()
	return f.disarmErr
}

func (f *fakeDriver) BeginTransaction(context.Context) (string, error) {
	f.record("BeginTransaction")
	return f.txID, nil
}

func (f *fakeDriver) InstallFilters(_ context.Context, _ string, rules []platform.CompiledRule) error {
	f.record("InstallFilters")
	f.mu.Lock()
	f.installed = len(rules)
	f.mu.Unlock()
	return f.installErr
}

func (f *fakeDriver) CommitTransaction(context.Context, string) error {
	f.record("CommitTransaction")
	return f.commitErr
}

func (f *fakeDriver) AbortTransaction(_ context.Context, tx string) error {
	f.record("AbortTransaction")
	f.mu.Lock()
	f.abortedTx = append(f.abortedTx, tx)
	f.mu.Unlock()
	return f.abortTxErr
}

func (f *fakeDriver) RestoreSnapshot(_ context.Context, snapshotID string) error {
	f.record("RestoreSnapshot:" + snapshotID)
	f.mu.Lock()
	f.restored = append(f.restored, snapshotID)
	f.mu.Unlock()
	return f.restoreErr
}

func samplePolicy() policy.Policy {
	return policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "desk", Version: 7},
		Spec: policy.Spec{
			DefaultAction: policy.ActionDeny,
			Rules: []policy.Rule{
				{ID: "allow-rdp", Priority: 100, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "any", Destination: "any", Port: "3389"},
				{ID: "allow-dns", Priority: 200, Direction: policy.DirectionOutbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoUDP, Source: "any", Destination: "any", Port: "53"},
			},
		},
	}
}

func compiledWindows(t *testing.T) platform.CompiledPolicy {
	t.Helper()
	cp, err := compiler.Compile(platform.TargetWindows, samplePolicy())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cp
}

func newPlane(t *testing.T, d DriverClient) *WfpPlane {
	t.Helper()
	w, err := NewWfpPlane(Options{
		Driver:  d,
		AgentID: "agent-1",
		Probe:   platform.ProbeFunc(func(context.Context) error { return nil }),
		Clock:   func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewWfpPlane: %v", err)
	}
	return w
}

func newEngine(t *testing.T, plane *WfpPlane, probe platform.ProbeFunc) *platform.Engine {
	t.Helper()
	e, err := platform.NewEngine(plane, platform.Options{Probe: probe, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func indexOf(trace []string, sub string) int {
	for i, s := range trace {
		if strings.Contains(s, sub) {
			return i
		}
	}
	return -1
}

func phaseNames(res platform.ApplyResult) string {
	names := make([]string, 0, len(res.Phases))
	for _, p := range res.Phases {
		names = append(names, p.Name)
	}
	return strings.Join(names, ",")
}

// TestSafeApplyProtocolOrder pins the Windows sequence: the watchdog must be
// armed before any filter is installed, and only a successful probe may disarm
// it.
func TestSafeApplyProtocolOrder(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	res, err := e.Apply(context.Background(), cp)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Succeeded() {
		t.Fatalf("expected success, phases=%+v", res.Phases)
	}
	if got := phaseNames(res); got != "PrepareSafeApply,ApplyPolicy,Probe,ConfirmApply" {
		t.Fatalf("unexpected phases: %s", got)
	}

	trace := d.trace()
	want := []string{"Status", "SnapshotFilters", "ArmWatchdog:snap-1", "BeginTransaction", "InstallFilters", "CommitTransaction", "DisarmWatchdog:wd-1"}
	if strings.Join(trace, "|") != strings.Join(want, "|") {
		t.Fatalf("driver protocol mismatch:\n got %v\nwant %v", trace, want)
	}
	if d.installed != len(cp.Rules) {
		t.Fatalf("installed %d filters, want %d", d.installed, len(cp.Rules))
	}
	stats, err := plane.GetStats(context.Background())
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.RulesLoaded != len(cp.Rules) || stats.PolicyName != cp.PolicyName {
		t.Fatalf("stats not updated: %+v", stats)
	}
}

func TestPrepareRequiresReadyDriver(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	d.status = DriverDegraded
	plane := newPlane(t, d)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	if _, err := e.Apply(context.Background(), cp); !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
	}
	if trace := d.trace(); len(trace) != 1 || trace[0] != "Status" {
		t.Fatalf("nothing beyond a status probe may run: %v", trace)
	}
}

func TestPrepareRefusesEmptySnapshotOrWatchdog(t *testing.T) {
	cp := compiledWindows(t)

	t.Run("empty snapshot", func(t *testing.T) {
		d := newFakeDriver()
		d.snapshotID = ""
		plane := newPlane(t, d)
		e := newEngine(t, plane, func(context.Context) error { return nil })
		if _, err := e.Apply(context.Background(), cp); err == nil {
			t.Fatal("expected refusal without a restore point")
		}
		if indexOf(d.trace(), "ArmWatchdog") >= 0 {
			t.Fatal("a watchdog must not be armed without a snapshot")
		}
	})

	t.Run("empty watchdog", func(t *testing.T) {
		d := newFakeDriver()
		d.watchdogID = ""
		plane := newPlane(t, d)
		e := newEngine(t, plane, func(context.Context) error { return nil })
		_, err := e.Apply(context.Background(), cp)
		if !errors.Is(err, platform.ErrRollbackNotArmed) {
			t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
		}
		if indexOf(d.trace(), "BeginTransaction") >= 0 {
			t.Fatal("no filter may be installed with an unverified watchdog")
		}
	})
}

func TestProbeFailureKeepsWatchdogArmed(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	e := newEngine(t, plane, func(context.Context) error { return errors.New("mgmt down") })

	res, err := e.Apply(context.Background(), cp)
	if !errors.Is(err, platform.ErrProbeFailed) {
		t.Fatalf("expected ErrProbeFailed, got %v", err)
	}
	if res.Succeeded() {
		t.Fatal("failed probe must not look successful")
	}
	if got := phaseNames(res); got != "PrepareSafeApply,ApplyPolicy,Probe,AbortApply" {
		t.Fatalf("unexpected phases: %s", got)
	}
	if len(d.disarmed) != 0 {
		t.Fatalf("abort must not disarm the watchdog: %v", d.disarmed)
	}
	if indexOf(d.trace(), "DisarmWatchdog") >= 0 {
		t.Fatal("the watchdog must stay armed so the driver can restore the snapshot")
	}
}

func TestApplyPolicyRefusesHandBuiltTicket(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	if _, err := plane.PrepareSafeApply(context.Background(), cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	before := len(d.trace())

	ticket := platform.SafetyTicket{ID: "forged", Fingerprint: cp.SemanticFingerprint, Version: cp.Version,
		Evidence: platform.ArmEvidence{Armed: true}}
	if err := plane.ApplyPolicy(context.Background(), ticket, cp); !errors.Is(err, platform.ErrApplyWithoutArm) {
		t.Fatalf("expected ErrApplyWithoutArm, got %v", err)
	}
	if after := len(d.trace()); after != before {
		t.Fatalf("a rejected ticket must not touch the driver: %v", d.trace())
	}
}

func TestInstallFailureAbortsTransactionAndKeepsWatchdog(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	d.installErr = errors.New("filter rejected")
	plane := newPlane(t, d)
	e := newEngine(t, plane, func(context.Context) error { return nil })

	if _, err := e.Apply(context.Background(), cp); err == nil {
		t.Fatal("expected install failure")
	}
	if len(d.abortedTx) != 1 || d.abortedTx[0] != "tx-1" {
		t.Fatalf("transaction was not aborted: %v", d.abortedTx)
	}
	if len(d.disarmed) != 0 {
		t.Fatalf("watchdog must stay armed after a failed install: %v", d.disarmed)
	}
}

func TestImmediateRestoreOnAbort(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane, err := NewWfpPlane(Options{
		Driver: d, AgentID: "agent-1", ImmediateRestore: true,
		Probe: platform.ProbeFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("NewWfpPlane: %v", err)
	}
	e := newEngine(t, plane, func(context.Context) error { return errors.New("mgmt down") })
	if _, err := e.Apply(context.Background(), cp); err == nil {
		t.Fatal("expected apply failure")
	}
	if len(d.restored) != 1 || d.restored[0] != "snap-1" {
		t.Fatalf("snapshot not restored: %v", d.restored)
	}
	if len(d.disarmed) != 0 {
		t.Fatalf("watchdog must remain armed: %v", d.disarmed)
	}
}

func TestConfirmRejectsUnknownTicket(t *testing.T) {
	d := newFakeDriver()
	plane := newPlane(t, d)
	if err := plane.ConfirmApply(context.Background(), platform.SafetyTicket{ID: "nope"}); err == nil {
		t.Fatal("confirm must require a known ticket")
	}
	if err := plane.AbortApply(context.Background(), platform.SafetyTicket{ID: "nope"}, nil); err == nil {
		t.Fatal("abort must require a known session")
	}
}

func TestDriftRequiresConfirmedPolicy(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	ctx := context.Background()

	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err == nil {
		t.Fatal("drift cannot be evaluated without a confirmed policy")
	}
	e := newEngine(t, plane, func(context.Context) error { return nil })
	if _, err := e.Apply(ctx, cp); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err != nil {
		t.Fatalf("drift: %v", err)
	}
	if err := plane.CheckDrift(ctx, "sha256:other"); err == nil {
		t.Fatal("a diverging fingerprint must be reported")
	}
}

func TestRollbackRestoresAndDisarms(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	ctx := context.Background()

	if err := plane.Rollback(ctx, "1"); err == nil {
		t.Fatal("rollback without a snapshot must fail")
	}
	e := newEngine(t, plane, func(context.Context) error { return nil })
	if _, err := e.Apply(ctx, cp); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := plane.Rollback(ctx, "1"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if len(d.restored) != 1 || d.restored[0] != "snap-1" {
		t.Fatalf("snapshot not restored: %v", d.restored)
	}
	if len(d.disarmed) != 2 {
		t.Fatalf("rollback must disarm the watchdog (confirm + rollback), got %v", d.disarmed)
	}
}

func TestArmabilityAndHealth(t *testing.T) {
	cp := compiledWindows(t)
	d := newFakeDriver()
	plane := newPlane(t, d)
	ctx := context.Background()

	if err := plane.ValidateRollbackArmability(ctx); !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed before prepare, got %v", err)
	}
	if _, err := plane.PrepareSafeApply(ctx, cp); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := plane.ValidateRollbackArmability(ctx); err != nil {
		t.Fatalf("armability: %v", err)
	}
	if err := plane.HealthCheck(ctx); err != nil {
		t.Fatalf("health: %v", err)
	}
	d.status = DriverHalted
	if err := plane.HealthCheck(ctx); err == nil {
		t.Fatal("a halted driver must fail its health check")
	}
}

func TestProbeRequiresConfiguration(t *testing.T) {
	w, err := NewWfpPlane(Options{Driver: newFakeDriver()})
	if err != nil {
		t.Fatalf("NewWfpPlane: %v", err)
	}
	if err := w.ProbeManagementReachability(context.Background(), platform.SafetyTicket{}); err == nil {
		t.Fatal("an unconfigured probe must not report success")
	}
}

func TestLogStreamNeverBlocks(t *testing.T) {
	plane := newPlane(t, newFakeDriver())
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

func TestNewWfpPlaneRequiresDriver(t *testing.T) {
	if _, err := NewWfpPlane(Options{}); err == nil {
		t.Fatal("a plane without a driver client must not be constructible")
	}
}

func TestDefaultArmDurationMatchesLinux(t *testing.T) {
	w, err := NewWfpPlane(Options{Driver: newFakeDriver()})
	if err != nil {
		t.Fatalf("NewWfpPlane: %v", err)
	}
	if w.armDuration != DefaultArmDuration || DefaultArmDuration != 5*time.Minute {
		t.Fatalf("unexpected arm window %s", w.armDuration)
	}
	if w.now().IsZero() {
		t.Fatal("clock must be wired")
	}
}

// TestPrepareRefusesToStackWatchdogs pins the rule the Linux agent also had to
// learn: a second watchdog may not be armed over a live one. The first would be
// orphaned, and it would restore a stale snapshot minutes later while the API
// reports the newer policy as applied.
func TestPrepareRefusesToStackWatchdogs(t *testing.T) {
	cp := compiledWindows(t)
	w := newPlane(t, newFakeDriver())
	ctx := context.Background()

	if _, err := w.PrepareSafeApply(ctx, cp); err != nil {
		t.Fatalf("first prepare: %v", err)
	}
	if _, err := w.PrepareSafeApply(ctx, cp); !errors.Is(err, platform.ErrRollbackNotArmed) {
		t.Fatalf("a second prepare over a live watchdog must be refused, got %v", err)
	}
}

// TestAbortIsBoundToItsTicket pins that an abort carrying another apply's ticket
// cannot decide the fate of this session's watchdog.
func TestAbortIsBoundToItsTicket(t *testing.T) {
	cp := compiledWindows(t)
	w := newPlane(t, newFakeDriver())
	ctx := context.Background()
	e := newEngine(t, w, func(context.Context) error { return nil })

	if _, err := e.Apply(ctx, cp); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := w.AbortApply(ctx, platform.SafetyTicket{ID: "other"}, nil); err == nil {
		t.Fatal("abort for a foreign ticket must be refused when the session has its own")
	}
}
