package linux

import (
	"errors"
	"fmt"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// Artefact names. They are fixed on purpose:
//
//	/var/lib/crossguard/candidate.nft        what ApplyPolicy loads (step 4)
//	/var/lib/crossguard/rollback.nft         what the armed timer loads (step 3)
//	/var/lib/crossguard/snapshot.ruleset.nft audit copy of the pre-apply state
//
// A versioned file name would mean the runbook ("load rollback.nft", "stop
// nft-rollback.timer") stops matching reality exactly when a human is under
// pressure. Uniqueness is instead enforced by the single-flight guard in
// PrepareSafeApply: one host, one in-flight apply, one timer.
const (
	CandidateFile = "candidate.nft"
	RollbackFile  = "rollback.nft"
	SnapshotFile  = "snapshot.ruleset.nft"

	// RollbackTimer and RollbackService are the systemd resources of the
	// transient unit started in step 3.
	RollbackTimer   = RollbackUnit + ".timer"
	RollbackService = RollbackUnit + ".service"
)

// SessionState is the explicit state of one safe-apply attempt. Every
// transition goes through session.advance, so "disarm before probe" and
// "load before arm" are refused by the state machine rather than by review.
type SessionState string

// Safe-apply states, in protocol order.
const (
	// StateCandidateChecked: step 1 done (nft --check), runtime untouched.
	StateCandidateChecked SessionState = "candidate-checked"
	// StateSnapshotCaptured: step 2 done, restore file written and loadable.
	StateSnapshotCaptured SessionState = "snapshot-captured"
	// StateArmed: step 3 done, timer verified active, runtime still untouched.
	StateArmed SessionState = "armed"
	// StateLoaded: step 4 done, the candidate is live, the timer is armed.
	StateLoaded SessionState = "loaded"
	// StateProbed: step 5 succeeded, management is reachable again.
	StateProbed SessionState = "probed"
	// StateConfirmed: step 6 done, the timer is stopped and verified inactive.
	StateConfirmed SessionState = "confirmed"
	// StateAborted: the apply was abandoned; the timer is deliberately still
	// armed and is the only remaining way back.
	StateAborted SessionState = "aborted"
	// StateRolledBack: rollback.nft was loaded and the timer disarmed.
	StateRolledBack SessionState = "rolled-back"
)

// transitions is the complete legal edge set. Anything absent is refused, which
// is what makes the ordering constraints testable in both directions.
//
// The edges back to "armed" exist for one reason: a live session may extend its
// window (or adopt a new candidate) on the restore point it already captured.
// They never skip a safety step - "armed" is only reachable while a verified
// timer exists - and no edge leads to "loaded" or "confirmed" from below, so
// "confirm before probe" and "load before arm" stay impossible.
var transitions = map[SessionState][]SessionState{
	StateCandidateChecked: {StateSnapshotCaptured, StateAborted},
	StateSnapshotCaptured: {StateArmed, StateAborted},
	StateArmed:            {StateLoaded, StateAborted, StateRolledBack},
	StateLoaded:           {StateProbed, StateAborted, StateRolledBack, StateArmed},
	StateProbed:           {StateConfirmed, StateAborted, StateRolledBack, StateArmed},
	StateAborted:          {StateRolledBack, StateArmed},
	StateConfirmed:        {},
	StateRolledBack:       {},
}

// canGo reports whether next is a legal successor of s.
func (s SessionState) canGo(next SessionState) bool {
	for _, allowed := range transitions[s] {
		if allowed == next {
			return true
		}
	}
	return false
}

// terminal reports whether no further transition is possible.
func (s SessionState) terminal() bool { return len(transitions[s]) == 0 }

// Stable refusal codes. They are part of the management API contract: an
// operator dashboard must be able to tell "the timer never armed" apart from
// "the probe failed", because the first means nothing changed and the second
// means everything changed and will revert.
const (
	CodePendingSession     = "linuxagent.pending_session"
	CodeConfirmBeforeProbe = "linuxagent.confirm_before_probe"
	CodeProbeOutOfOrder    = "linuxagent.probe_out_of_order"
	CodeNoSession          = "linuxagent.no_session"
	CodeNotArmed           = "linuxagent.not_armed"
	CodeRollbackUnloadable = "linuxagent.rollback_unloadable"
	CodeStaleTimer         = "linuxagent.stale_timer"
	CodeDisarmFailed       = "linuxagent.disarm_failed"
	CodeDisarmUnverified   = "linuxagent.disarm_unverified"
	CodeLoadFailed         = "linuxagent.load_failed"
	// CodeCandidateMismatch: the artefact on disk is not what was checked.
	CodeCandidateMismatch = "linuxagent.candidate_mismatch"
	CodeRollbackCapture   = "linuxagent.rollback_capture_failed"
)

// Sentinel refusals, exported so callers can use errors.Is while the concrete
// error still carries a machine-readable code through RefusalCode.
var (
	// ErrPendingSession: another candidate owns the armed timer.
	ErrPendingSession = errors.New("refused: a different policy is already prepared with an armed rollback timer")
	// ErrConfirmBeforeProbe: step 6 attempted before step 5 succeeded.
	ErrConfirmBeforeProbe = errors.New("refused: ConfirmApply precedes a successful management probe; disarming now would delete the only automatic rollback")
	// ErrProbeOutOfOrder: the probe ran before the candidate was live.
	ErrProbeOutOfOrder = errors.New("refused: the management probe must run after the candidate ruleset is loaded")
	// ErrNoSession: no safe-apply session in flight.
	ErrNoSession = errors.New("refused: no safe-apply session in flight")
	// ErrNotArmed: the rollback timer is not verifiably armed.
	ErrNotArmed = errors.New("refused: the rollback path is not armed")
	// ErrRollbackUnloadable: the restore file would not load, so the timer could
	// not restore anything.
	ErrRollbackUnloadable = errors.New("refused: the rollback ruleset cannot be loaded by the kernel, so the armed timer would not restore anything")
	// ErrStaleTimer: a timer from an earlier attempt still owns the unit name.
	ErrStaleTimer = errors.New("refused: a rollback timer from an earlier attempt is still armed")
	// ErrDisarmUnverified: the stop request succeeded but the timer still runs.
	ErrDisarmUnverified = errors.New("refused: the rollback timer is still active after the stop request")
)

// refusal attaches a stable code to a sentinel without losing errors.Is.
type refusal struct {
	code string
	err  error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// Code returns the machine-readable refusal code.
func (r *refusal) Code() string { return r.code }

// refuse builds a coded refusal whose message ends with detail.
func refuse(code string, base error, format string, args ...any) error {
	if format == "" {
		return &refusal{code: code, err: base}
	}
	return &refusal{code: code, err: fmt.Errorf("%w: %s", base, fmt.Sprintf(format, args...))}
}

// RefusalCode returns the stable code for err, or "" when err carries none.
// It understands both this package's refusals and the platform sentinels the
// agent wraps unchanged.
func RefusalCode(err error) string {
	var r *refusal
	if errors.As(err, &r) {
		return r.code
	}
	switch {
	case errors.Is(err, platform.ErrRollbackNotArmed), errors.Is(err, ErrNotArmed):
		return CodeNotArmed
	case errors.Is(err, platform.ErrProbeFailed):
		return CodeProbeOutOfOrder
	}
	return ""
}

// session is one safe-apply attempt. It is created by PrepareSafeApply and
// published in NftPlane.pending, so the state is observable while the attempt
// is in progress, not only after it finished.
type session struct {
	state       SessionState
	policyName  string
	version     int
	fingerprint string
	ticketID    string

	candidate string
	rollback  string
	snapshot  string

	armedAt  time.Time
	fireAt   time.Time
	probedAt time.Time
	lastErr  string

	// Runtime bookkeeping the ticket does not need but the protocol does. These
	// describe what has actually happened to the host, which is why they are not
	// derived from the state name: a state can lag the runtime by one command.
	loaded           bool   // the candidate was loaded; it may be live now
	timerArmed       bool   // a timer was issued (whether or not it verified)
	rollbackCaptured bool   // rollback.nft is the frozen pre-session restore point
	candidateHash    string // digest of candidate.nft as written and checked
	// candidateScript is the exact text written and syntax-checked in step 1.
	// Step 4 compares the file against it instead of re-rendering: the hardening
	// profile can change between prepare and apply, and a re-render would then
	// refuse a candidate that is in fact the one the kernel accepted.
	candidateScript string
	snapshotFP      string    // fingerprint the restore point would bring back
	baselineAt      time.Time // when the restore point was captured
}

// advance moves the session to next, refusing illegal edges. Callers hold
// NftPlane.mu.
func (s *session) advance(next SessionState) error {
	if s.state == "" {
		s.state = next
		return nil
	}
	if s.state == next {
		return nil
	}
	if !s.state.canGo(next) {
		return refuse(codeForTransition(next), ErrNoSession,
			"illegal transition %q -> %q", s.state, next)
	}
	s.state = next
	return nil
}

// codeForTransition names the refusal for the edge the protocol forbids by
// name; anything else is a generic ordering refusal.
func codeForTransition(next SessionState) string {
	if next == StateConfirmed {
		return CodeConfirmBeforeProbe
	}
	return CodeNoSession
}

// evidence converts the session into the ticket payload. Callers hold the lock.
func (s *session) evidence() platform.ArmEvidence {
	ev := platform.ArmEvidence{
		Armed:        s.state == StateArmed || s.state == StateLoaded || s.state == StateProbed,
		RollbackRef:  s.rollback,
		TimerUnit:    RollbackTimer,
		CandidateRef: s.candidate,
		SnapshotRef:  s.snapshot,
	}
	if !s.fireAt.IsZero() {
		ev.FireAt = platform.TimeStamp(s.fireAt)
	}
	return ev
}

// sessionView is an immutable copy of the session fields read outside the lock,
// so the protocol code never races a concurrent Session()/health check.
type sessionView struct {
	state       SessionState
	fingerprint string
	ticketID    string
	candidate   string
	rollback    string
}

// view snapshots the current session under the lock.
func (n *NftPlane) view() (sessionView, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.pending
	if s == nil {
		return sessionView{}, false
	}
	return sessionView{
		state:       s.state,
		fingerprint: s.fingerprint,
		ticketID:    s.ticketID,
		candidate:   s.candidate,
		rollback:    s.rollback,
	}, true
}

// SessionTicket is the agent-side view of the in-flight apply. It exposes the
// same facts the platform.SafetyTicket carries (rollback path, timer unit,
// candidate fingerprint) plus the live state, which is what an operator needs
// during an incident.
//
// The agent does not mint platform.SafetyTicket values: notarisation lives in
// platform.Engine so that no data plane can authorise its own apply. The
// evidence returned by PrepareSafeApply becomes that ticket's payload.
type SessionTicket struct {
	State                 SessionState `json:"state"`
	PolicyName            string       `json:"policyName"`
	Version               int          `json:"version"`
	Fingerprint           string       `json:"semanticFingerprint"`
	CandidatePath         string       `json:"candidatePath,omitempty"`
	RollbackPath          string       `json:"rollbackPath,omitempty"`
	SnapshotPath          string       `json:"snapshotPath,omitempty"`
	TimerUnit             string       `json:"timerUnit"`
	ArmedAt               *time.Time   `json:"armedAt,omitempty"`
	FireAt                *time.Time   `json:"fireAt,omitempty"`
	ProbedAt              *time.Time   `json:"probedAt,omitempty"`
	LastError             string       `json:"lastError,omitempty"`
	RollbackChecked       bool         `json:"rollbackChecked"`
	ArmedSecondsRemaining int64        `json:"armedSecondsRemaining,omitempty"`
}

// ticket renders the session for humans and for the management API.
func (s *session) ticket(now time.Time) SessionTicket {
	t := SessionTicket{
		State:           s.state,
		PolicyName:      s.policyName,
		Version:         s.version,
		Fingerprint:     s.fingerprint,
		CandidatePath:   s.candidate,
		RollbackPath:    s.rollback,
		SnapshotPath:    s.snapshot,
		TimerUnit:       RollbackTimer,
		LastError:       s.lastErr,
		RollbackChecked: s.rollback != "",
	}
	if !s.armedAt.IsZero() {
		at := s.armedAt
		t.ArmedAt = &at
	}
	if !s.fireAt.IsZero() {
		at := s.fireAt
		t.FireAt = &at
		if d := at.Sub(now); d > 0 {
			t.ArmedSecondsRemaining = int64(d / time.Second)
		}
	}
	if !s.probedAt.IsZero() {
		at := s.probedAt
		t.ProbedAt = &at
	}
	return t
}
