package semantic

import (
	"errors"
	"fmt"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// Compare runs the whole contract: it compiles every valid case for both
// targets, checks the fingerprints match, evaluates every packet with both
// models, and verifies the rejected cases are refused with the documented
// codes. It never returns an error for a semantic difference; differences are
// reported so the caller can present them (and so a test can fail with detail).
func (f Fixture) Compare(compile CompileFunc, evals ...Evaluator) (Report, error) {
	rep := Report{FingerprintsByCase: map[string]string{}}
	byName := map[string]Evaluator{}
	for _, e := range evals {
		if e == nil {
			return rep, errors.New("nil evaluator")
		}
		byName[e.Name()] = e
	}
	linux, okL := byName[string(platform.TargetLinux)]
	windows, okW := byName[string(platform.TargetWindows)]
	if !okL || !okW {
		return rep, fmt.Errorf("need both linux and windows evaluators, got %v", keys(byName))
	}

	for _, c := range f.Cases {
		rep.Cases++
		linuxCP, errL := compile(platform.TargetLinux, c.Policy)
		if errL != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("case %s: linux compile: %v", c.ID, errL))
			continue
		}
		winCP, errW := compile(platform.TargetWindows, c.Policy)
		if errW != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("case %s: windows compile: %v", c.ID, errW))
			continue
		}
		rep.FingerprintsByCase[c.ID] = linuxCP.SemanticFingerprint
		if linuxCP.SemanticFingerprint != winCP.SemanticFingerprint {
			rep.FingerprintMismatch = append(rep.FingerprintMismatch,
				fmt.Sprintf("case %s: linux %s != windows %s", c.ID, linuxCP.SemanticFingerprint, winCP.SemanticFingerprint))
		}

		for _, cp := range c.Packets {
			rep.Packets++
			lv := linux.Evaluate(linuxCP, cp.Packet)
			wv := windows.Evaluate(winCP, cp.Packet)
			if lv != wv {
				rep.Divergences = append(rep.Divergences, Divergence{CaseID: c.ID, PacketID: cp.ID, Linux: lv, Windows: wv})
			}
			if lv.Action != cp.Expect.Action || normalizeRule(lv.RuleID) != normalizeRule(cp.Expect.RuleID) {
				rep.ExpectationFailures = append(rep.ExpectationFailures,
					fmt.Sprintf("case %s packet %s: linux=%s/%s windows=%s/%s want=%s/%s",
						c.ID, cp.ID, lv.Action, lv.RuleID, wv.Action, wv.RuleID, cp.Expect.Action, cp.Expect.RuleID))
			}
		}
	}

	for _, rc := range f.RejectedCases {
		targets := []platform.Target{platform.TargetLinux, platform.TargetWindows}
		switch rc.Target {
		case string(platform.TargetLinux):
			targets = []platform.Target{platform.TargetLinux}
		case string(platform.TargetWindows):
			targets = []platform.Target{platform.TargetWindows}
		case "both":
		default:
			rep.Failures = append(rep.Failures, fmt.Sprintf("rejected case %s: unknown target %q", rc.ID, rc.Target))
			continue
		}
		for _, t := range targets {
			rep.RejectedChecked++
			if _, err := compile(t, rc.Policy); err == nil {
				rep.Failures = append(rep.Failures,
					fmt.Sprintf("rejected case %s: %s compilation unexpectedly succeeded", rc.ID, t))
			} else if missing := missingCodes(err, rc.ExpectCodes); len(missing) > 0 {
				rep.Failures = append(rep.Failures,
					fmt.Sprintf("rejected case %s (%s): missing codes %v in %v", rc.ID, t, missing, err))
			}
		}
	}

	rep.Unexplained = unexplained(rep.Divergences, f.KnownDivergences)
	return rep, nil
}

func missingCodes(err error, want []policy.Code) []policy.Code {
	var vs policy.Violations
	if !errors.As(err, &vs) {
		return want
	}
	var missing []policy.Code
	for _, c := range want {
		if !vs.Has(c) {
			missing = append(missing, c)
		}
	}
	return missing
}

// unexplained drops divergences that are declared, and only declared, in the
// fixture with a tracking reference.
func unexplained(divs []Divergence, known []KnownDivergence) []Divergence {
	var out []Divergence
	for _, d := range divs {
		if !declared(d, known) {
			out = append(out, d)
		}
	}
	return out
}

func declared(d Divergence, known []KnownDivergence) bool {
	for _, k := range known {
		if k.CaseID != d.CaseID || k.PacketID != d.PacketID {
			continue
		}
		if strings.TrimSpace(k.Tracking) == "" {
			return false
		}
		if k.Linux != d.Linux.Action || k.Windows != d.Windows.Action {
			return false
		}
		return true
	}
	return false
}

func normalizeRule(id string) string {
	if id == "default" {
		return ""
	}
	return id
}

func keys(m map[string]Evaluator) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
