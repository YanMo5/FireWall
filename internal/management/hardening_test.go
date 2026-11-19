package management

import "testing"

// TestHardeningDefaultsAreAllOn pins the safety default: a deployment that never
// touches the profile has every protection enabled.
func TestHardeningDefaultsAreAllOn(t *testing.T) {
	h := DefaultHardening()
	if err := h.Validate(); err != nil {
		t.Fatalf("defaults must be valid: %v", err)
	}
	if off := h.Disabled(); len(off) != 0 {
		t.Fatalf("defaults disable %v", off)
	}
}

// TestHardeningValidationRefusesMeaninglessValues pins that a profile which cannot
// be enforced is rejected rather than silently ignored.
func TestHardeningValidationRefusesMeaninglessValues(t *testing.T) {
	cases := []Hardening{
		{SynRate: 100, SynBurst: 0, SourceRate: 10, SourceBurst: 20, SourceMaxConns: 10},
		{SourceRate: 10, SourceBurst: 0},
		{SourceMaxConns: -1},
		{SynRate: 1 << 30},
	}
	for i, h := range cases {
		if err := h.Validate(); err == nil {
			t.Fatalf("case %d accepted an unenforceable profile: %+v", i, h)
		}
	}
}

// TestHardeningDisabledListsWhatWasTurnedOff pins the audit/console view: turning a
// protection off must be nameable, not implied.
func TestHardeningDisabledListsWhatWasTurnedOff(t *testing.T) {
	h := DefaultHardening()
	h.InvalidDrop = false
	h.SynRate = 0
	off := h.Disabled()
	if len(off) != 2 || off[0] != "invalid-drop" || off[1] != "syn-rate" {
		t.Fatalf("disabled = %v", off)
	}
}
