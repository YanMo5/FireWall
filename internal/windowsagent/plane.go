// Package windowsagent implements the Windows data plane on top of the WFP
// callout driver's control device.
//
// The safety property differs from Linux: there is no `systemd-run` to arm.
// Instead the driver keeps a filter snapshot plus a watchdog transaction, and the
// agent keeps that watchdog armed until the management channel is proven
// reachable. AbortApply never disarms it.
//
// The kernel-side obligation (FwpsPendOperation0 / FwpsCompleteOperation0 must be
// synchronised with flowDeleteFn via Rundown Protection) is documented in
// docs/adr/0002-wfp-pend-operation-rundown.md and is not modelled here: it lives
// in the driver and is proven by Driver Verifier plus the injected flowDeleteFn
// race test.
package windowsagent

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// DriverStatus is the driver health as reported by its control device.
type DriverStatus string

// Driver states. Anything but Ready blocks a safe apply.
const (
	DriverReady    DriverStatus = "ready"
	DriverDegraded DriverStatus = "degraded"
	DriverHalted   DriverStatus = "halted"
)

// DriverClient is the user-mode view of the driver control device. It exists so
// the safe-apply protocol is unit-testable without a booted driver.
type DriverClient interface {
	Status(ctx context.Context) (DriverStatus, error)
	// SnapshotFilters captures the currently installed CrossGuard filters and
	// returns an opaque snapshot ID usable for restore.
	SnapshotFilters(ctx context.Context) (snapshotID string, filters int, err error)
	// ArmWatchdog asks the driver to restore snapshotID after d unless the
	// watchdog is disarmed first.
	ArmWatchdog(ctx context.Context, snapshotID string, d time.Duration) (watchdogID string, err error)
	// DisarmWatchdog cancels the pending restore.
	DisarmWatchdog(ctx context.Context, watchdogID string) error
	BeginTransaction(ctx context.Context) (transactionID string, err error)
	InstallFilters(ctx context.Context, transactionID string, rules []platform.CompiledRule) error
	CommitTransaction(ctx context.Context, transactionID string) error
	AbortTransaction(ctx context.Context, transactionID string) error
	RestoreSnapshot(ctx context.Context, snapshotID string) error
}

// DefaultArmDuration matches the Linux rollback window so operator expectations
// (and runbooks) are identical on both platforms.
const DefaultArmDuration = 5 * time.Minute

// Options configures a WfpPlane.
type Options struct {
	Driver           DriverClient
	AgentID          string
	ArmDuration      time.Duration
	Probe            platform.ProbeFunc
	ImmediateRestore bool
	Clock            func() time.Time
}

// WfpPlane is the Windows DataPlane implementation.
type WfpPlane struct {
	driver           DriverClient
	agentID          string
	armDuration      time.Duration
	probe            platform.ProbeFunc
	immediateRestore bool
	clock            func() time.Time

	mu      sync.Mutex
	steps   []string
	pending *session
	last    platform.Stats
	logs    chan platform.LogEvent
}

type session struct {
	snapshotID  string
	watchdogID  string
	fingerprint string
	version     int
	ticketID    string
	transaction string
	armed       bool
	confirmed   bool
}

// NewWfpPlane builds a plane.
func NewWfpPlane(opts Options) (*WfpPlane, error) {
	if opts.Driver == nil {
		return nil, errors.New("windowsagent: driver client is required")
	}
	w := &WfpPlane{
		driver:           opts.Driver,
		agentID:          opts.AgentID,
		armDuration:      opts.ArmDuration,
		probe:            opts.Probe,
		immediateRestore: opts.ImmediateRestore,
		clock:            opts.Clock,
		logs:             make(chan platform.LogEvent, 256),
	}
	if w.armDuration <= 0 {
		w.armDuration = DefaultArmDuration
	}
	if w.clock == nil {
		w.clock = time.Now
	}
	return w, nil
}

// Steps returns the recorded protocol trace.
func (w *WfpPlane) Steps() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.steps))
	copy(out, w.steps)
	return out
}

func (w *WfpPlane) step(s string) {
	w.mu.Lock()
	w.steps = append(w.steps, s)
	w.mu.Unlock()
}
