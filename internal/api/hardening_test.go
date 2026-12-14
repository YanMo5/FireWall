package api

import (
	"context"
	"encoding/json"
	"testing"
)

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

// TestHardeningBruteForceIsOnByDefault pins ADR-0006 S3's default: a server
// firewall watches its remote-admin port for credential guessing without anyone
// having to discover the switch first.
func TestHardeningBruteForceIsOnByDefault(t *testing.T) {
	h := DefaultHardening()
	if !h.BruteForce.Enabled || len(h.BruteForce.Ports) != 1 || h.BruteForce.Ports[0] != 22 {
		t.Fatalf("brute-force default = %+v", h.BruteForce)
	}
	if h.ProfileVersion != HardeningProfileVersion {
		t.Fatalf("profile version = %d, want %d", h.ProfileVersion, HardeningProfileVersion)
	}
	if h.IcmpRate == 0 || h.UDPRate == 0 || h.HTTPRate == 0 || !h.MalformedDrop {
		t.Fatalf("flood/malformed defaults are off: %+v", h)
	}
}

// TestHardeningBruteForceValidation refuses a ban that cannot be enforced safely:
// no targets, a zero timeout (a permanent ban set), or an unbounded set.
func TestHardeningBruteForceValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BruteForce)
	}{
		{"no-ports", func(b *BruteForce) { b.Ports = nil }},
		{"bad-port", func(b *BruteForce) { b.Ports = []int{70000} }},
		{"dup-port", func(b *BruteForce) { b.Ports = []int{22, 22} }},
		{"zero-attempts", func(b *BruteForce) { b.AttemptsPerMinute = 0 }},
		{"short-ban", func(b *BruteForce) { b.BanSeconds = 1 }},
		{"small-set", func(b *BruteForce) { b.MaxEntries = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := DefaultHardening()
			tc.mutate(&h.BruteForce)
			if err := h.Validate(); err == nil {
				t.Fatalf("accepted an unenforceable brute-force profile: %+v", h.BruteForce)
			}
		})
	}
}

// TestHardeningSnapshotMigration: a snapshot written before the brute-force
// protection existed must gain the new default instead of silently running with
// it disabled, while keeping the operator's explicit choices on the old fields.
func TestHardeningSnapshotMigration(t *testing.T) {
	old, merr := json.Marshal(map[string]any{"hardening": map[string]any{
		"invalidDrop": true, "synRatePerSecond": 0, "synBurst": 0,
		"sourceRatePerSecond": 50, "sourceBurst": 100, "sourceMaxConns": 200,
	}})
	if merr != nil {
		t.Fatalf("marshal old snapshot: %v", merr)
	}
	m, err := LoadSnapshot(old, nil)
	if err != nil {
		t.Fatalf("load old snapshot: %v", err)
	}
	h, err := m.Hardening(context.Background())
	if err != nil {
		t.Fatalf("hardening: %v", err)
	}
	if !h.BruteForce.Enabled || h.BruteForce.Ports[0] != 22 {
		t.Fatalf("old snapshot did not gain the brute-force default: %+v", h.BruteForce)
	}
	if h.SynRate != 0 {
		t.Fatalf("migration overwrote an explicit choice: synRate=%d", h.SynRate)
	}
	if h.IcmpRate == 0 || h.UDPRate == 0 || h.HTTPRate == 0 || !h.MalformedDrop {
		t.Fatalf("migration did not enable the protections added since the snapshot: %+v", h)
	}
	if h.ProfileVersion != HardeningProfileVersion {
		t.Fatalf("profile version = %d, want %d", h.ProfileVersion, HardeningProfileVersion)
	}
}

// TestHardeningBruteForceDisabledIsNamed keeps "off" visible on the console.
func TestHardeningBruteForceDisabledIsNamed(t *testing.T) {
	h := DefaultHardening()
	h.BruteForce.Enabled = false
	off := h.Disabled()
	if len(off) != 1 || off[0] != "bruteforce" {
		t.Fatalf("disabled = %v", off)
	}
}
