package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Context is an alias so the interface reads like the project specification.
type Context = context.Context

// TimeStamp is an RFC3339 UTC timestamp in JSON, used for audit fields.
type TimeStamp time.Time

// MarshalJSON renders the timestamp as RFC3339 UTC.
func (t TimeStamp) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Time(t).UTC().Format(time.RFC3339) + `"`), nil
}

// UnmarshalJSON parses an RFC3339 timestamp.
func (t *TimeStamp) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	parsed, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return err
	}
	*t = TimeStamp(parsed)
	return nil
}

// Time returns the underlying time value.
func (t TimeStamp) Time() time.Time { return time.Time(t) }

// Sentinel refusals. They are deliberately specific so that the management API
// can map them to the documented status codes (423 for safety conditions).
var (
	// ErrApplyWithoutArm is returned when ApplyPolicy is reached without a
	// notarised ticket, i.e. the caller bypassed Engine.Apply.
	ErrApplyWithoutArm = errors.New("refused: ApplyPolicy requires a notarised SafetyTicket from platform.Engine.Apply (PrepareSafeApply -> Apply -> probe -> ConfirmApply)")

	// ErrRollbackNotArmed is returned when the agent could not prove a rollback
	// path is armed.
	ErrRollbackNotArmed = errors.New("refused: rollback path is not armed, apply aborted")

	// ErrProbeFailed is returned when the management-channel probe failed or
	// timed out after the candidate ruleset became live.
	ErrProbeFailed = errors.New("refused: management channel unreachable after apply; rollback left armed")

	// ErrUnfingerprinted is returned when a compiled policy carries no
	// semantic fingerprint.
	ErrUnfingerprinted = errors.New("refused: compiled policy has no semanticFingerprint")

	// ErrNoProbe is returned when an Engine is built without a management probe.
	ErrNoProbe = errors.New("refused: management probe is mandatory (no probe means no verifiable safe apply)")

	// ErrTicketAlreadyUsed guards against replaying one ticket for two applies.
	ErrTicketAlreadyUsed = errors.New("refused: SafetyTicket already consumed")

	// ErrTicketExpired guards against a stale ticket being used much later.
	ErrTicketExpired = errors.New("refused: SafetyTicket expired")
)

// StatusOf maps a refusal to the management API status code from
// AI_CONTEXT.md 8.3. Unknown errors map to 500.
//
// Agent refusals that carry a stable code (linuxagent.RefusalCode) are safety
// preconditions — a timer that never armed, a confirm before the probe, a stale
// session — so they map to 423 as well, even though this package cannot import
// the agent to name the sentinel.
func StatusOf(err error) int {
	switch {
	case err == nil:
		return 200
	case errors.Is(err, ErrRollbackNotArmed), errors.Is(err, ErrProbeFailed), errors.Is(err, ErrApplyWithoutArm):
		return 423
	case errors.Is(err, ErrUnfingerprinted):
		return 422
	}
	var coded interface{ Code() string }
	if errors.As(err, &coded) {
		return 423
	}
	return 500
}

// armedTicket is the notarised record of a prepared apply.
type armedTicket struct {
	fingerprint string
	policyName  string
	version     int
	platform    Target
	expires     time.Time
	used        bool
}

var armRegistry = struct {
	mu   sync.Mutex
	recs map[string]armedTicket
}{recs: make(map[string]armedTicket)}

// armClock is the clock used for ticket expiry. It is a variable so tests can
// advance time deterministically; production always uses time.Now.
var armClock = func() time.Time { return time.Now() }

// notarize registers a ticket. It is unexported on purpose: only Engine (this
// package) can create an armed state, so no other package can satisfy
// RequireArmedTicket on its own.
func notarize(t SafetyTicket, ttl time.Duration) {
	armRegistry.mu.Lock()
	defer armRegistry.mu.Unlock()
	armRegistry.recs[t.ID] = armedTicket{
		fingerprint: t.Fingerprint,
		policyName:  t.PolicyName,
		version:     t.Version,
		platform:    t.Platform,
		expires:     armClock().Add(ttl),
	}
}

// release forgets a ticket (called by the Engine on confirm/abort/failure).
func release(id string) {
	armRegistry.mu.Lock()
	defer armRegistry.mu.Unlock()
	delete(armRegistry.recs, id)
}

// RequireArmedTicket is the guard every DataPlane.ApplyPolicy must call first.
// It consumes the ticket: a given ticket authorises exactly one apply, so a
// replayed ticket cannot be used to load a second, unprobed ruleset.
func RequireArmedTicket(t SafetyTicket, p CompiledPolicy) error {
	if t.ID == "" {
		return ErrApplyWithoutArm
	}
	armRegistry.mu.Lock()
	defer armRegistry.mu.Unlock()

	rec, ok := armRegistry.recs[t.ID]
	if !ok {
		return ErrApplyWithoutArm
	}
	if rec.used {
		return fmt.Errorf("%w: %s", ErrTicketAlreadyUsed, t.ID)
	}
	if armClock().After(rec.expires) {
		return fmt.Errorf("%w: %s", ErrTicketExpired, t.ID)
	}
	if rec.fingerprint != p.SemanticFingerprint || t.Fingerprint != p.SemanticFingerprint {
		return fmt.Errorf("%w: ticket fingerprint %q does not match policy fingerprint %q",
			ErrApplyWithoutArm, rec.fingerprint, p.SemanticFingerprint)
	}
	rec.used = true
	armRegistry.recs[t.ID] = rec
	return nil
}

func newTicketID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A weak ID is still unique enough within a process; never fail closed
		// on entropy here because the ticket is worthless without notarisation.
		return fmt.Sprintf("t-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
