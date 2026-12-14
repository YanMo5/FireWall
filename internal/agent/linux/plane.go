package linux

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// Runner abstracts command execution so the six-step protocol is testable
// without root or a live systemd.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, err error)
}

// ExecRunner runs real commands (production wiring).
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w (output: %s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Options configures an NftPlane.
type Options struct {
	Runner         Runner
	WorkDir        string
	NftPath        string
	SystemdRunPath string
	SystemctlPath  string
	ArmDuration    time.Duration
	// CommandTimeout bounds every external command. A hung nft or systemctl must
	// not hold a half-prepared apply open indefinitely: the timeout turns it into
	// an error that leaves the runtime untouched (or the timer armed).
	CommandTimeout time.Duration
	// Probe checks management reachability from the agent's own namespace. The
	// authoritative check is the engine's external probe; this one catches the
	// common case early.
	Probe platform.ProbeFunc
	// ImmediateRestore loads rollback.nft immediately on abort instead of waiting
	// for the armed timer. The timer stays armed either way.
	ImmediateRestore bool
	Clock            func() time.Time
	// ProcNetDev is the per-interface counter file Traffic reads (default
	// /proc/net/dev). Tests point it at a fixture.
	ProcNetDev string
	// AllowLoopback/DockerForward are explicit host coexistence switches.
	// They are off by default; see RenderOptions.
	AllowLoopback bool
	DockerForward bool
	// AppliedPath is the boot-persistent copy of the confirmed ruleset.
	// Empty disables persistence (tests / management-only builds).
	AppliedPath string
	// Hardening supplies the host protection profile at render time. It is a
	// function rather than a value because the profile is operator state that
	// can change between applies, and every rendered candidate must reflect the
	// profile in force at that moment. nil means DefaultHardening().
	Hardening func() Hardening
}

// NftPlane is the Linux DataPlane implementation.
type NftPlane struct {
	runner           Runner
	dir              string
	nft              string
	systemdRun       string
	systemctl        string
	armDuration      time.Duration
	cmdTimeout       time.Duration
	probe            platform.ProbeFunc
	immediateRestore bool
	clock            func() time.Time

	// prepareMu serialises PrepareSafeApply (one in-flight apply per host).
	prepareMu sync.Mutex
	// runtimeMu serialises the operations that rewrite the live ruleset (the
	// candidate load, the operator rollback, the immediate restore). Prepare and
	// confirm are already single-flight through prepareMu and the state machine.
	runtimeMu sync.Mutex

	procNetDev    string
	hardening     func() Hardening
	allowLoopback bool
	dockerForward bool
	appliedPath   string

	mu      sync.Mutex
	steps   []string
	pending *session
	last    platform.Stats
	logs    chan platform.LogEvent

	// Last monitoring sample, kept only to derive rates on the next call.
	lastTraffic   platform.Traffic
	lastTrafficAt time.Time
}

// NewNftPlane builds a plane with production defaults.
func NewNftPlane(opts Options) (*NftPlane, error) {
	if opts.Runner == nil {
		return nil, errors.New("linuxagent: runner is required")
	}
	n := &NftPlane{
		runner:           opts.Runner,
		dir:              opts.WorkDir,
		nft:              opts.NftPath,
		systemdRun:       opts.SystemdRunPath,
		systemctl:        opts.SystemctlPath,
		armDuration:      opts.ArmDuration,
		cmdTimeout:       opts.CommandTimeout,
		probe:            opts.Probe,
		immediateRestore: opts.ImmediateRestore,
		clock:            opts.Clock,
		procNetDev:       opts.ProcNetDev,
		hardening:        opts.Hardening,
		allowLoopback:    opts.AllowLoopback,
		dockerForward:    opts.DockerForward,
		appliedPath:      opts.AppliedPath,
		logs:             make(chan platform.LogEvent, 256),
	}
	if n.dir == "" {
		n.dir = "/var/lib/crossguard"
	}
	if n.nft == "" {
		n.nft = "/usr/sbin/nft"
	}
	if n.systemdRun == "" {
		n.systemdRun = "/usr/bin/systemd-run"
	}
	if n.systemctl == "" {
		n.systemctl = "/usr/bin/systemctl"
	}
	if n.armDuration <= 0 {
		n.armDuration = DefaultArmDuration
	}
	if n.cmdTimeout <= 0 {
		n.cmdTimeout = DefaultCommandTimeout
	}
	if n.clock == nil {
		n.clock = time.Now
	}
	if n.procNetDev == "" {
		n.procNetDev = "/proc/net/dev"
	}
	return n, nil
}

// DefaultCommandTimeout bounds a single nft/systemctl invocation.
const DefaultCommandTimeout = 20 * time.Second

// profile returns the protection profile to render with. A missing provider is
// the default profile, never an empty one: "no profile configured" must not
// silently disable every protection the console shows as on.
func (n *NftPlane) renderOptions() RenderOptions {
	return RenderOptions{AllowLoopback: n.allowLoopback, DockerForward: n.dockerForward}
}

func (n *NftPlane) profile() Hardening {
	if n.hardening == nil {
		return DefaultHardening()
	}
	return n.hardening()
}

// Session returns the in-flight safe-apply session, if any. It is the
// agent-side view of the ticket: state, rollback path, timer unit and the
// candidate fingerprint.
func (n *NftPlane) Session() (SessionTicket, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pending == nil {
		return SessionTicket{}, false
	}
	return n.pending.ticket(n.clock()), true
}

// Steps returns the command trace recorded so far (test and audit aid).
func (n *NftPlane) Steps() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]string, len(n.steps))
	copy(out, n.steps)
	return out
}

// maxRecordedSteps bounds the command trace. The trace exists for tests and audit,
// but the plane also runs commands on every traffic sample, so an agent polled for
// days must not grow this slice without bound.
const maxRecordedSteps = 512

func (n *NftPlane) run(ctx context.Context, name string, args ...string) (string, error) {
	// A hung command must not leave the protocol suspended between "snapshot
	// captured" and "timer armed", where the host has no net at all.
	if _, ok := ctx.Deadline(); !ok && n.cmdTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, n.cmdTimeout)
		defer cancel()
	}
	n.mu.Lock()
	n.steps = append(n.steps, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	if len(n.steps) > maxRecordedSteps {
		n.steps = append(n.steps[:0], n.steps[len(n.steps)-maxRecordedSteps:]...)
	}
	n.mu.Unlock()
	return n.runner.Run(ctx, name, args...)
}
