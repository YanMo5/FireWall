package management

import "fmt"

// Hardening is the host-level protection profile (ADR-0005, option A).
//
// The four protections used to be unconditional renderer constants. They are now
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
	// UpdatedBy/UpdatedAt record who last changed the profile.
	UpdatedBy string `json:"updatedBy,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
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
	}
}

// Validate refuses values that would make a protection meaningless instead of
// merely weak: a zero burst with a non-zero rate, or a negative budget.
func (h Hardening) Validate() error {
	if h.SynRate < 0 || h.SourceRate < 0 || h.SourceMaxConns < 0 {
		return fmt.Errorf("hardening: rates and limits must not be negative")
	}
	if h.SynRate > 0 && h.SynBurst <= 0 {
		return fmt.Errorf("hardening: synBurst must be > 0 when synRatePerSecond is set")
	}
	if h.SourceRate > 0 && h.SourceBurst <= 0 {
		return fmt.Errorf("hardening: sourceBurst must be > 0 when sourceRatePerSecond is set")
	}
	if h.SynRate > 100_000 || h.SourceRate > 100_000 || h.SourceMaxConns > 1_000_000 {
		return fmt.Errorf("hardening: budget is outside the supported range")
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
	return off
}
