package platform

import (
	"context"
	"errors"
	"path"
	"strings"
	"testing"
	"time"
)

// fakePlane records the exact safe-apply call sequence and can inject failures.
type fakePlane struct {
	calls []string

	armEvidence ArmEvidence
	armErr      error
	applyErr    error
	probeErr    error
	confirmErr  error
	abortErr    error
	rollbackErr error

	lastTicket     SafetyTicket
	abortCause     error
	aborted        bool
	rollbackTarget string
	stats          Stats
}

func (f *fakePlane) record(step string) { f.calls = append(f.calls, path.Base(step)) }

func (f *fakePlane) PrepareSafeApply(ctx Context, p CompiledPolicy) (ArmEvidence, error) {
	f.record("prepare")
	if f.armErr != nil {
		return ArmEvidence{}, f.armErr
	}
	ev := f.armEvidence
	if ev.Mechanism == "" {
		ev = ArmEvidence{Armed: true, Mechanism: "fake", FireAt: TimeStamp(time.Now().Add(time.Minute)), RollbackRef: "snapshot"}
	}
	return ev, nil
}

func (f *fakePlane) ApplyPolicy(ctx Context, t SafetyTicket, p CompiledPolicy) error {
	f.record("apply")
	f.lastTicket = t
	return f.applyErr
}

func (f *fakePlane) ProbeManagementReachability(ctx Context, t SafetyTicket) error {
	f.record("agent-probe")
	return f.probeErr
}

func (f *fakePlane) ConfirmApply(ctx Context, t SafetyTicket) error {
	f.record("confirm")
	return f.confirmErr
}

func (f *fakePlane) AbortApply(ctx Context, t SafetyTicket, cause error) error {
	f.record("abort")
	f.aborted = true
	f.abortCause = cause
	return f.abortErr
}

func (f *fakePlane) Rollback(ctx Context, version string) error {
	f.record("rollback")
	f.rollbackTarget = version
	return f.rollbackErr
}

func (f *fakePlane) GetStats(ctx Context) (Stats, error) { return f.stats, nil }

func (f *fakePlane) HealthCheck(ctx Context) error { return nil }

func (f *fakePlane) StreamLogs(ctx Context) (<-chan LogEvent, error) {
	ch := make(chan LogEvent)
	close(ch)
	return ch, nil
}

func okProbe(ctx context.Context) error { return nil }

func newTestEngine(t *testing.T, plane DataPlane, probe Probe) *Engine {
	t.Helper()
	if probe == nil {
		probe = ProbeFunc(okProbe)
	}
	e, err := NewEngine(plane, Options{Probe: probe, ProbeTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func TestNewEngineRequiresPlaneAndProbe(t *testing.T) {
	if _, err := NewEngine(nil, Options{Probe: ProbeFunc(okProbe)}); err == nil {
		t.Fatal("expected error for nil plane")
	}
	if _, err := NewEngine(&fakePlane{}, Options{}); !errors.Is(err, ErrNoProbe) {
		t.Fatalf("expected ErrNoProbe, got %v", err)
	}
}

func TestApplyHappyPathOrder(t *testing.T) {
	plane := &fakePlane{}
	e := newTestEngine(t, plane, nil)

	res, err := e.Apply(context.Background(), testPolicy("sha256:happy"))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Succeeded() {
		t.Fatalf("expected success, phases=%+v", res.Phases)
	}
	want := []string{"prepare", "apply", "agent-probe", "confirm"}
	if strings.Join(plane.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("call order %v, want %v", plane.calls, want)
	}
	if len(e.ActiveTickets()) != 0 {
		t.Fatal("ticket must be released after a completed apply")
	}
}

func TestApplyRefusesUnfingerprintedPolicy(t *testing.T) {
	plane := &fakePlane{}
	e := newTestEngine(t, plane, nil)

	_, err := e.Apply(context.Background(), testPolicy(""))
	if !errors.Is(err, ErrUnfingerprinted) {
		t.Fatalf("expected ErrUnfingerprinted, got %v", err)
	}
	if len(plane.calls) != 0 {
		t.Fatalf("plane must not be touched, calls=%v", plane.calls)
	}
}

func TestApplyStopsWhenArmingFails(t *testing.T) {
	plane := &fakePlane{armErr: errors.New("systemd-run not found")}
	e := newTestEngine(t, plane, nil)

	if _, err := e.Apply(context.Background(), testPolicy("sha256:armfail")); err == nil {
		t.Fatal("expected error")
	}
	if strings.Join(plane.calls, ",") != "prepare" {
		t.Fatalf("nothing may follow a failed arm, calls=%v", plane.calls)
	}
}

func TestApplyRefusesUnarmedEvidence(t *testing.T) {
	plane := &fakePlane{armEvidence: ArmEvidence{Armed: false, Mechanism: "nothing"}}
	e := newTestEngine(t, plane, nil)

	_, err := e.Apply(context.Background(), testPolicy("sha256:unarmed"))
	if !errors.Is(err, ErrRollbackNotArmed) {
		t.Fatalf("expected ErrRollbackNotArmed, got %v", err)
	}
	if strings.Join(plane.calls, ",") != "prepare" {
		t.Fatalf("unarmed evidence must stop before apply, calls=%v", plane.calls)
	}
}

func TestApplyAbortsWhenProbeFails(t *testing.T) {
	plane := &fakePlane{probeErr: errors.New("management host unreachable")}
	e := newTestEngine(t, plane, nil)

	res, err := e.Apply(context.Background(), testPolicy("sha256:probefail"))
	if !errors.Is(err, ErrProbeFailed) {
		t.Fatalf("expected ErrProbeFailed, got %v", err)
	}
	if StatusOf(err) != 423 {
		t.Fatalf("probe failure must map to 423, got %d", StatusOf(err))
	}
	if !plane.aborted {
		t.Fatal("AbortApply must run when the probe fails")
	}
	for _, c := range plane.calls {
		if c == "confirm" {
			t.Fatalf("ConfirmApply must not run after a failed probe, calls=%v", plane.calls)
		}
	}
	if res.Succeeded() {
		t.Fatal("result must not be reported as successful")
	}
}

func TestApplyAbortsWhenExternalProbeFails(t *testing.T) {
	plane := &fakePlane{}
	e := newTestEngine(t, plane, ProbeFunc(func(context.Context) error { return errors.New("icmp blocked") }))

	_, err := e.Apply(context.Background(), testPolicy("sha256:extprobe"))
	if !errors.Is(err, ErrProbeFailed) {
		t.Fatalf("expected ErrProbeFailed, got %v", err)
	}
	if !plane.aborted {
		t.Fatal("AbortApply must run when the external probe fails")
	}
}

func TestApplyAbortsWhenLoadFails(t *testing.T) {
	plane := &fakePlane{applyErr: errors.New("nft rejected ruleset")}
	e := newTestEngine(t, plane, nil)

	_, err := e.Apply(context.Background(), testPolicy("sha256:loadfail"))
	if err == nil || !strings.Contains(err.Error(), "apply policy") {
		t.Fatalf("expected apply-policy error, got %v", err)
	}
	if !plane.aborted {
		t.Fatal("a failed load must abort with the rollback still armed")
	}
	if plane.abortCause == nil {
		t.Fatal("abort must receive the underlying cause for the audit log")
	}
}

func TestApplyReportsConfirmFailure(t *testing.T) {
	plane := &fakePlane{confirmErr: errors.New("systemctl stop failed")}
	e := newTestEngine(t, plane, nil)

	_, err := e.Apply(context.Background(), testPolicy("sha256:confirmfail"))
	if !errors.Is(err, ErrConfirmFailed) {
		t.Fatalf("expected ErrConfirmFailed, got %v", err)
	}
	if plane.aborted {
		t.Fatal("a confirm failure must leave the armed rollback alone, not call AbortApply")
	}
}

func TestApplyTicketIsNotReplayable(t *testing.T) {
	plane := &fakePlane{}
	e := newTestEngine(t, plane, nil)
	p := testPolicy("sha256:replay")

	if _, err := e.Apply(context.Background(), p); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	captured := plane.lastTicket
	if captured.ID == "" {
		t.Fatal("plane never received a ticket")
	}
	if err := RequireArmedTicket(captured, p); !errors.Is(err, ErrApplyWithoutArm) {
		t.Fatalf("a released ticket must not authorise another apply, got %v", err)
	}
}

func TestRollbackRequiresVersion(t *testing.T) {
	plane := &fakePlane{}
	e := newTestEngine(t, plane, nil)

	if err := e.Rollback(context.Background(), "  "); err == nil {
		t.Fatal("expected error for empty version")
	}
	if err := e.Rollback(context.Background(), "2"); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if plane.rollbackTarget != "2" {
		t.Fatalf("rollback target %q, want 2", plane.rollbackTarget)
	}
}

func TestApplyEmitsAuditTrail(t *testing.T) {
	plane := &fakePlane{}
	var events []AuditEvent
	e, err := NewEngine(plane, Options{Probe: ProbeFunc(okProbe), Audit: func(ev AuditEvent) { events = append(events, ev) }})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if _, err := e.Apply(context.Background(), testPolicy("sha256:audit")); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var phases []string
	for _, ev := range events {
		phases = append(phases, ev.Phase)
	}
	joined := strings.Join(phases, ",")
	for _, want := range []string{"PrepareSafeApply", "Probe", "ConfirmApply"} {
		if !strings.Contains(joined, want) {
			t.Errorf("audit trail missing %s: %v", want, phases)
		}
	}
}
