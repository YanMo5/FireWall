package platform

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// testPolicy builds a minimal, fingerprinted compiled policy.
func testPolicy(fp string) CompiledPolicy {
	return CompiledPolicy{
		PolicyName:          "web-tier",
		Version:             3,
		Platform:            TargetLinux,
		Default:             ActionDeny,
		Stateful:            true,
		SemanticFingerprint: fp,
	}
}

func TestRequireArmedTicketRejectsHandBuiltTicket(t *testing.T) {
	t.Cleanup(func() { release("handmade") })
	p := testPolicy("sha256:aaa")
	handMade := SafetyTicket{ID: "handmade", Fingerprint: p.SemanticFingerprint, Platform: TargetLinux}

	err := RequireArmedTicket(handMade, p)
	if !errors.Is(err, ErrApplyWithoutArm) {
		t.Fatalf("expected ErrApplyWithoutArm, got %v", err)
	}
	if StatusOf(err) != 423 {
		t.Fatalf("expected 423, got %d", StatusOf(err))
	}
}

func TestRequireArmedTicketEmptyIDIsRefused(t *testing.T) {
	if err := RequireArmedTicket(SafetyTicket{}, testPolicy("sha256:aaa")); !errors.Is(err, ErrApplyWithoutArm) {
		t.Fatalf("expected ErrApplyWithoutArm, got %v", err)
	}
}

func TestRequireArmedTicketIsSingleUse(t *testing.T) {
	p := testPolicy("sha256:bbb")
	tk := SafetyTicket{ID: "single-use", Fingerprint: p.SemanticFingerprint}
	notarize(tk, time.Minute)
	t.Cleanup(func() { release(tk.ID) })

	if err := RequireArmedTicket(tk, p); err != nil {
		t.Fatalf("first use should succeed: %v", err)
	}
	if err := RequireArmedTicket(tk, p); !errors.Is(err, ErrTicketAlreadyUsed) {
		t.Fatalf("second use must be refused with ErrTicketAlreadyUsed, got %v", err)
	}
}

func TestRequireArmedTicketRejectsFingerprintMismatch(t *testing.T) {
	tk := SafetyTicket{ID: "mismatch", Fingerprint: "sha256:other"}
	notarize(tk, time.Minute)
	t.Cleanup(func() { release(tk.ID) })

	if err := RequireArmedTicket(tk, testPolicy("sha256:expected")); !errors.Is(err, ErrApplyWithoutArm) {
		t.Fatalf("expected fingerprint mismatch refusal, got %v", err)
	}
}

func TestRequireArmedTicketExpires(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	orig := armClock
	armClock = func() time.Time { return base }
	t.Cleanup(func() { armClock = orig })

	p := testPolicy("sha256:ccc")
	tk := SafetyTicket{ID: "expiring", Fingerprint: p.SemanticFingerprint}
	notarize(tk, time.Minute)
	t.Cleanup(func() { release(tk.ID) })

	armClock = func() time.Time { return base.Add(2 * time.Minute) }
	err := RequireArmedTicket(tk, p)
	if !errors.Is(err, ErrTicketExpired) {
		t.Fatalf("expected ErrTicketExpired, got %v", err)
	}
	if !strings.Contains(err.Error(), "expiring") {
		t.Fatalf("expiry error should name the ticket, got %q", err.Error())
	}
}

// codedRefusal mirrors the shape linuxagent uses for its stable refusal codes
// (Code() string); platform must map it to 423 without importing the agent.
type codedRefusal struct{ code string }

func (c codedRefusal) Error() string { return "refused: " + c.code }
func (c codedRefusal) Code() string  { return c.code }

func TestStatusOfMapping(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{nil, 200},
		{ErrRollbackNotArmed, 423},
		{ErrProbeFailed, 423},
		{ErrApplyWithoutArm, 423},
		{ErrUnfingerprinted, 422},
		{codedRefusal{code: "linuxagent.pending_session"}, 423},
		{codedRefusal{code: "linuxagent.disarm_unverified"}, 423},
		{errors.New("boom"), 500},
	}
	for _, tc := range cases {
		if got := StatusOf(tc.err); got != tc.want {
			t.Errorf("StatusOf(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}

func TestTimeStampJSONRoundTrip(t *testing.T) {
	ts := TimeStamp(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	b, err := ts.MarshalJSON()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(b) != `"2026-03-04T05:06:07Z"` {
		t.Fatalf("unexpected encoding %s", b)
	}
	var back TimeStamp
	if err := back.UnmarshalJSON(b); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !back.Time().Equal(ts.Time()) {
		t.Fatalf("round trip mismatch: %v != %v", back.Time(), ts.Time())
	}
	if err := back.UnmarshalJSON([]byte(`"not-a-timestamp"`)); err == nil {
		t.Fatal("expected parse error for invalid timestamp")
	}
}
