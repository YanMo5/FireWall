package api

import "fmt"

// Hardening is the host-level protection profile (ADR-0005, option A).
//
// The protections were unconditional renderer constants. They are now
// operator-controlled state, because "turn the SYN ceiling off while we run a load
// test" is a real need - but every change is audited and every disabled protection
// must show up on the console, so switching one off is a recorded decision rather
// than a silent weakening.
//
// The profile is host-wide: it belongs to the agent's compiled artefact, not to a
// policy document, so two policies applied to the same host cannot disagree about
// whether the host is allowed to flood.
type Hardening struct {
	// InvalidDrop drops packets that match no connection and no state.
	InvalidDrop bool `json:"invalidDrop"`
	// SynRate/SynBurst bound new-connection rate per host (0 disables).
	SynRate  int `json:"synRatePerSecond"`
	SynBurst int `json:"synBurst"`
	// SourceRate/SourceBurst bound new-connection rate per source address.
	SourceRate  int `json:"sourceRatePerSecond"`
	SourceBurst int `json:"sourceBurst"`
	// SourceMaxConns bounds concurrent connections per source address.
	SourceMaxConns int `json:"sourceMaxConns"`
	// IcmpRate/IcmpBurst bound inbound echo requests per second and burst
	// (ICMP flood). 0 disables.
	IcmpRate  int `json:"icmpRatePerSecond"`
	IcmpBurst int `json:"icmpBurst"`
	// UDPRate/UDPBurst bound new UDP "flows" per source (UDP/DNS flood).
	UDPRate  int `json:"udpRatePerSecond"`
	UDPBurst int `json:"udpBurst"`
	// HTTPRate/HTTPBurst bound new connections per source on the public HTTP(S)
	// ports. This is the server-side part of CC / connection-exhaustion defence;
	// a WAF rate rule is complementary, not a replacement.
	HTTPRate  int `json:"httpRatePerSecond"`
	HTTPBurst int `json:"httpBurst"`
	// MalformedDrop drops TCP flag combinations no legitimate stack sends (null
	// scan, FIN+SYN). The kernel still owns the rest of malformed-packet handling;
	// this is the part a filter can see.
	MalformedDrop bool `json:"malformedDrop"`
	// BruteForce is the timed ban applied to service ports under credential
	// guessing (ADR-0006 S3). It is part of the host profile, not the policy:
	// "this host watches ssh" is a property of the box, not of one document.
	BruteForce BruteForce `json:"bruteForce"`
	// ProfileVersion records the shape the profile was written in, so a snapshot
	// from before a field existed can be migrated instead of silently disabling
	// the new protection.
	ProfileVersion int `json:"profileVersion,omitempty"`
	// UpdatedBy/UpdatedAt record who last changed the profile.
	UpdatedBy string `json:"updatedBy,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// HardeningProfileVersion is the current profile schema. Version 2 added the
// brute-force ban; version 3 added the ICMP/UDP/HTTP flood ceilings and the
// malformed-flag drop.
const HardeningProfileVersion = 3

// BruteForce is the timed ban for credential-guessing traffic: a source that
// exceeds AttemptsPerMinute on one of Ports is added to the kernel's ban set for
// BanSeconds. MaxEntries bounds the set so an attacker cannot exhaust kernel
// memory with forged sources.
type BruteForce struct {
	Enabled           bool  `json:"enabled"`
	Ports             []int `json:"ports"`
	AttemptsPerMinute int   `json:"attemptsPerMinute"`
	BanSeconds        int   `json:"banSeconds"`
	MaxEntries        int   `json:"maxEntries"`
}

// DefaultHardening is what a host gets before anyone touches the profile: every
// protection on, at the budgets the renderer has always used.
func DefaultHardening() Hardening {
	return Hardening{
		InvalidDrop:    true,
		SynRate:        200,
		SynBurst:       400,
		SourceRate:     50,
		SourceBurst:    100,
		SourceMaxConns: 200,
		IcmpRate:       100,
		IcmpBurst:      200,
		UDPRate:        200,
		UDPBurst:       400,
		HTTPRate:       30,
		HTTPBurst:      60,
		MalformedDrop:  true,
		BruteForce: BruteForce{
			Enabled:           true,
			Ports:             []int{22},
			AttemptsPerMinute: 6,
			BanSeconds:        3600,
			MaxEntries:        65536,
		},
		ProfileVersion: HardeningProfileVersion,
	}
}

// Validate refuses values that would make a protection meaningless instead of
// merely weak: a zero burst with a non-zero rate, or a negative budget.
func (h Hardening) Validate() error {
	for _, r := range []struct {
		name        string
		rate, burst int
	}{
		{"synRatePerSecond", h.SynRate, h.SynBurst},
		{"sourceRatePerSecond", h.SourceRate, h.SourceBurst},
		{"icmpRatePerSecond", h.IcmpRate, h.IcmpBurst},
		{"udpRatePerSecond", h.UDPRate, h.UDPBurst},
		{"httpRatePerSecond", h.HTTPRate, h.HTTPBurst},
	} {
		if r.rate < 0 || r.burst < 0 {
			return fmt.Errorf("hardening: %s and its burst must not be negative", r.name)
		}
		if r.rate > 0 && r.burst <= 0 {
			return fmt.Errorf("hardening: burst must be > 0 when %s is set", r.name)
		}
		if r.rate > 100_000 {
			return fmt.Errorf("hardening: %s is outside the supported range", r.name)
		}
	}
	if h.SourceMaxConns < 0 || h.SourceMaxConns > 1_000_000 {
		return fmt.Errorf("hardening: sourceMaxConns is outside the supported range")
	}
	if err := h.BruteForce.Validate(); err != nil {
		return err
	}
	return nil
}

// omitted reports whether a PUT body left the sub-profile out entirely. A zero
// value is indistinguishable from "enabled=false, no ports, no budget", which is
// also invalid when enabled; the handler treats it as "keep the current
// profile", so a client that predates the field cannot silently switch the
// protection off.
func (b BruteForce) omitted() bool {
	return !b.Enabled && len(b.Ports) == 0 && b.AttemptsPerMinute == 0 && b.BanSeconds == 0 && b.MaxEntries == 0
}

// Validate refuses a brute-force budget that cannot be enforced safely: a ban
// with no ports watches nothing, a zero ban never expires, and an unbounded set
// is a memory-exhaustion vector rather than a protection.
func (b BruteForce) Validate() error {
	if !b.Enabled {
		return nil
	}
	if len(b.Ports) == 0 {
		return fmt.Errorf("hardening.bruteForce: at least one port is required when the ban is enabled")
	}
	seen := make(map[int]bool, len(b.Ports))
	for _, p := range b.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("hardening.bruteForce: port %d is outside 1..65535", p)
		}
		if seen[p] {
			return fmt.Errorf("hardening.bruteForce: port %d is listed twice", p)
		}
		seen[p] = true
	}
	if b.AttemptsPerMinute < 1 || b.AttemptsPerMinute > 1000 {
		return fmt.Errorf("hardening.bruteForce: attemptsPerMinute must be in 1..1000")
	}
	if b.BanSeconds < 60 || b.BanSeconds > 86400 {
		return fmt.Errorf("hardening.bruteForce: banSeconds must be in 60..86400")
	}
	if b.MaxEntries < 1024 || b.MaxEntries > 1_000_000 {
		return fmt.Errorf("hardening.bruteForce: maxEntries must be in 1024..1000000")
	}
	return nil
}

// Disabled reports which protections are off, for the audit trail and the console.
func (h Hardening) Disabled() []string {
	var off []string
	if !h.InvalidDrop {
		off = append(off, "invalid-drop")
	}
	if h.SynRate == 0 {
		off = append(off, "syn-rate")
	}
	if h.SourceRate == 0 {
		off = append(off, "source-rate")
	}
	if h.SourceMaxConns == 0 {
		off = append(off, "source-conns")
	}
	if h.IcmpRate == 0 {
		off = append(off, "icmp-rate")
	}
	if h.UDPRate == 0 {
		off = append(off, "udp-rate")
	}
	if h.HTTPRate == 0 {
		off = append(off, "http-rate")
	}
	if !h.MalformedDrop {
		off = append(off, "malformed-flags")
	}
	if !h.BruteForce.Enabled {
		off = append(off, "bruteforce")
	}
	return off
}
