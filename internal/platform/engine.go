package platform

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrConfirmFailed means the candidate ruleset is live and reachable, but the
// rollback could not be disarmed. The armed timer will restore the previous
// ruleset, which preserves connectivity at the cost of the policy change; the
// operator must be told, because the end state is not the requested one.
var ErrConfirmFailed = errors.New("confirm apply failed: rollback stays armed and will restore the previous ruleset")

// Probe is the external management-channel probe. It must run from outside the
// data path being modified (a different host or an out-of-band agent), which is
// why it is injected rather than implemented inside the agent.
type Probe interface {
	Probe(ctx context.Context) error
}

// ProbeFunc adapts a function to Probe (CLI wiring and tests).
type ProbeFunc func(ctx context.Context) error

// Probe runs the wrapped function.
func (f ProbeFunc) Probe(ctx context.Context) error { return f(ctx) }

// Phase records one step of the safe-apply state machine for audit purposes.
type Phase struct {
	Name     string    `json:"name"`
	Started  TimeStamp `json:"started"`
	Duration int64     `json:"durationMs"`
	Err      string    `json:"error,omitempty"`
}

// ApplyResult is returned by Engine.Apply and stored in the audit log.
type ApplyResult struct {
	TicketID    string  `json:"ticketId"`
	Fingerprint string  `json:"semanticFingerprint"`
	Phases      []Phase `json:"phases"`
}

// Succeeded reports whether every phase completed without error.
func (r ApplyResult) Succeeded() bool {
	if len(r.Phases) == 0 {
		return false
	}
	for _, p := range r.Phases {
		if p.Err != "" {
			return false
		}
	}
	return true
}

// AuditEvent is emitted for every phase transition.
type AuditEvent struct {
	Time     TimeStamp `json:"time"`
	TicketID string    `json:"ticketId,omitempty"`
	Phase    string    `json:"phase"`
	Policy   string    `json:"policy,omitempty"`
	Version  int       `json:"version,omitempty"`
	Detail   string    `json:"detail,omitempty"`
	Err      string    `json:"error,omitempty"`
}

// Options configures an Engine.
type Options struct {
	// Probe is mandatory: a safe apply without an independent reachability probe
	// is exactly the "operation discipline" this layer exists to replace.
	Probe Probe
	// ProbeTimeout bounds the management-channel probe (default 30s).
	ProbeTimeout time.Duration
	// TicketTTL bounds how long a notarised ticket may be used (default 2m).
	TicketTTL time.Duration
	// Clock is overridable for deterministic tests.
	Clock func() time.Time
	// Audit receives phase events; nil disables emission.
	Audit func(AuditEvent)
}

// Engine is the only sanctioned way to change a host's ruleset.
type Engine struct {
	plane        DataPlane
	probe        Probe
	probeTimeout time.Duration
	ticketTTL    time.Duration
	clock        func() time.Time
	audit        func(AuditEvent)

	mu     sync.Mutex
	active map[string]SafetyTicket
}

// NewEngine validates the plane/probe wiring. It refuses to build an engine
// that could apply without a probe.
func NewEngine(plane DataPlane, opts Options) (*Engine, error) {
	if plane == nil {
		return nil, errors.New("platform: data plane is required")
	}
	if opts.Probe == nil {
		return nil, ErrNoProbe
	}
	e := &Engine{
		plane:        plane,
		probe:        opts.Probe,
		probeTimeout: opts.ProbeTimeout,
		ticketTTL:    opts.TicketTTL,
		clock:        opts.Clock,
		audit:        opts.Audit,
		active:       make(map[string]SafetyTicket),
	}
	if e.probeTimeout <= 0 {
		e.probeTimeout = 30 * time.Second
	}
	if e.ticketTTL <= 0 {
		e.ticketTTL = 2 * time.Minute
	}
	if e.clock == nil {
		e.clock = time.Now
	}
	return e, nil
}
