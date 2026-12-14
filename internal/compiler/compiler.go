// Package compiler turns a validated unified policy into a platform artefact.
//
// Two guarantees are established here rather than in the agents:
//   - determinism: rule order is derived from (priority, declaration order) by
//     policy.SortedRules, so Linux and Windows cannot disagree on ordering;
//   - semantic equivalence: both targets attach the same SemanticFingerprint,
//     which is a digest of behaviour only (see internal/semantic).
package compiler

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

// weightBase is the starting WFP weight. Weights decrease with rule order so
// that "published order" and "evaluation order" agree on both platforms.
const weightBase = 1_000_000

// Compile is the single entry point used by the engine and by the semantic
// contract test.
func Compile(target platform.Target, p policy.Policy) (platform.CompiledPolicy, error) {
	switch target {
	case platform.TargetLinux:
		return Linux(p)
	case platform.TargetWindows:
		return WFP(p)
	default:
		return platform.CompiledPolicy{}, fmt.Errorf("compiler: unsupported target %q", target)
	}
}

// Linux compiles for nftables. The process dimension is rejected instead of
// silently dropped: dropping it would make the Linux host more permissive than
// the policy says, which is the exact failure L3 exists to prevent.
func Linux(p policy.Policy) (platform.CompiledPolicy, error) {
	if vs := p.Validate().Blocking(); len(vs) > 0 {
		return platform.CompiledPolicy{}, vs
	}
	if policy.HasProcessRules(p) {
		return platform.CompiledPolicy{}, policy.Violations{{
			Code:    policy.CodePlatformUnsupported,
			Layer:   "L3",
			Field:   "spec.rules[].process",
			Message: "the linux target (nftables) cannot match on process in this release; the policy was refused rather than applied with weaker semantics",
		}}
	}
	if policy.HasUserRules(p) {
		return platform.CompiledPolicy{}, policy.Violations{{
			Code:    policy.CodePlatformUnsupported,
			Layer:   "L3",
			Field:   "spec.rules[].user",
			Message: "the linux target has no user dimension (no meta skuid in this release); the policy was refused rather than applied with weaker semantics",
		}}
	}
	return build(platform.TargetLinux, p)
}

// WFP compiles for the Windows Filtering Platform.
//
// Two dimensions are modelled but not implemented on this target yet, and both
// are refused instead of silently broadened:
//
//   - user: there is no user SID condition in the WFP artefacts of this release;
//   - process: the driver's flow key carries no ALE_APP_ID (see
//     docs/wfp-driver.md section 10), so a process-scoped rule would be enforced
//     as if it matched every image. Accepting it here would make the Windows
//     ruleset more permissive than the policy says, which is precisely the
//     divergence L3 exists to prevent.
func WFP(p policy.Policy) (platform.CompiledPolicy, error) {
	if vs := p.Validate().Blocking(); len(vs) > 0 {
		return platform.CompiledPolicy{}, vs
	}
	if policy.HasProcessRules(p) {
		return platform.CompiledPolicy{}, policy.Violations{{
			Code:    policy.CodePlatformUnsupported,
			Layer:   "L3",
			Field:   "spec.rules[].process",
			Message: "the windows target cannot match on process until the driver carries an ALE_APP_ID condition; the policy was refused rather than applied with weaker semantics",
		}}
	}
	if policy.HasUserRules(p) {
		return platform.CompiledPolicy{}, policy.Violations{{
			Code:    policy.CodePlatformUnsupported,
			Layer:   "L3",
			Field:   "spec.rules[].user",
			Message: "the windows target does not carry a user SID condition yet; the policy was refused rather than applied with weaker semantics",
		}}
	}
	return build(platform.TargetWindows, p)
}

func build(target platform.Target, p policy.Policy) (platform.CompiledPolicy, error) {
	cp := platform.CompiledPolicy{
		PolicyName: p.Metadata.Name,
		Version:    p.Metadata.Version,
		Platform:   target,
		Default:    string(p.Spec.DefaultAction),
		// Connection tracking is part of the contract on both platforms: nftables
		// renders `ct state established,related accept`, WFP relies on its ALE
		// stateful layers. Modelling it explicitly keeps the fixture honest.
		Stateful: true,
	}

	// The catalog is expanded first: a service entry is an ordinary inbound
	// allow rule after this point, so it is ordered, weighted and fingerprinted
	// exactly like a hand-written rule.
	expanded := p.Expanded()
	order := policy.SortedRules(expanded)
	cp.Rules = make([]platform.CompiledRule, 0, len(order))
	for i, idx := range order {
		r := expanded.Spec.Rules[idx]
		m, err := r.Match()
		if err != nil {
			// Unreachable: Validate already normalised every rule.
			return platform.CompiledPolicy{}, policy.Violations{{
				Code: policy.CodeInvalidValue, Layer: "L1", RuleID: r.ID, Message: err.Error(),
			}}
		}
		cr := platform.CompiledRule{
			ID:          r.ID,
			Priority:    r.Priority,
			Direction:   string(r.Direction),
			Action:      string(r.Action),
			Protocol:    string(r.Protocol),
			Source:      m.Src.String(),
			Destination: m.Dst.String(),
			Process:     m.Process,
			Log:         r.Log,
			PortAny:     m.Port.Any,
		}
		if !m.Port.Any {
			cr.PortMin, cr.PortMax = int(m.Port.Min), int(m.Port.Max)
		}
		if target == platform.TargetWindows {
			cr.Weight = weightBase - uint64(i)
		}
		cp.Rules = append(cp.Rules, cr)
	}

	canonical, err := json.Marshal(p)
	if err != nil {
		return platform.CompiledPolicy{}, fmt.Errorf("compiler: canonicalise policy: %w", err)
	}
	cp.SourceChecksum = semantic.Checksum(canonical)
	cp.Services = compiledServices(p.Spec.Services)
	cp.SemanticFingerprint = semantic.Fingerprint(cp)
	return cp, nil
}

// compiledServices projects the catalog into the artefact. Invalid entries are
// skipped: Validate has already refused the document, so this never hides a
// problem, it only keeps the projector total.
func compiledServices(services []policy.Service) []platform.CompiledService {
	if len(services) == 0 {
		return nil
	}
	out := make([]platform.CompiledService, 0, len(services))
	for _, svc := range services {
		port, err := policy.ParsePort(svc.Port)
		if err != nil || port.Any {
			continue
		}
		sources := make([]string, 0, len(svc.AllowFrom))
		for _, raw := range svc.AllowFrom {
			src := strings.TrimSpace(raw)
			if src == "" {
				continue
			}
			sources = append(sources, src)
		}
		if len(sources) == 0 {
			continue
		}
		out = append(out, platform.CompiledService{
			Name:     svc.Name,
			Protocol: string(svc.Protocol),
			PortMin:  int(port.Min),
			PortMax:  int(port.Max),
			Sources:  sources,
			Log:      svc.Log,
		})
	}
	return out
}
