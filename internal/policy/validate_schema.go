package policy

import (
	"fmt"
	"strings"
)

// Validate runs the L1 (schema) and L2 (static semantics) layers. It never
// mutates the policy. An empty result means the policy is compilable.
//
// The server catalog is checked twice on purpose: once as written (so a bad
// entry names its own field) and once expanded into rules (so a catalog service
// participates in duplicate-id, conflict and reachability checks exactly like a
// hand-written rule). It is also where the declared management channels are
// proven reachable: a policy that would cut the channel used to fix it must be
// refused before a host is touched.
func (p Policy) Validate() Violations {
	vs := p.validateServices()
	vs = append(vs, p.validateManagement()...)
	expanded := p.Expanded()
	vs = append(vs, expanded.validateRules()...)
	vs = append(vs, p.checkManagement()...)
	return vs
}

// validateRules is the L1/L2 pass over one rule list. Callers pass the expanded
// policy so catalog-generated rules are validated like every other rule.
func (p Policy) validateRules() Violations {
	var vs Violations

	if p.APIVersion != APIVersionV1 {
		vs = append(vs, Violation{Code: CodeInvalidValue, Field: "apiVersion",
			Message: fmt.Sprintf("must be %q, got %q", APIVersionV1, p.APIVersion)})
	}
	if p.Kind != KindPolicy {
		vs = append(vs, Violation{Code: CodeInvalidValue, Field: "kind",
			Message: fmt.Sprintf("must be %q, got %q", KindPolicy, p.Kind)})
	}
	if !p.Metadata.ValidName() {
		vs = append(vs, Violation{Code: CodeMissingField, Field: "metadata.name",
			Message: "must match [a-z0-9][a-z0-9-]{0,62}"})
	}
	if p.Metadata.Version < 1 {
		vs = append(vs, Violation{Code: CodeInvalidValue, Field: "metadata.version",
			Message: "must be >= 1 (versions are monotonic and are the rollback target)"})
	}
	if !p.Spec.DefaultAction.Valid() {
		vs = append(vs, Violation{Code: CodeMissingField, Field: "spec.defaultAction",
			Message: "must be explicitly \"allow\" or \"deny\"; a silent default is not acceptable for a security device"})
	}
	if len(p.Spec.Rules) == 0 {
		vs = append(vs, Violation{Code: CodeMissingField, Field: "spec.rules",
			Message: "at least one rule is required; an empty rule list relies on the default action alone"})
	}

	seen := make(map[string]bool, len(p.Spec.Rules))
	matches := make([]Match, len(p.Spec.Rules))
	valid := make([]bool, len(p.Spec.Rules))

	for i, r := range p.Spec.Rules {
		field := fmt.Sprintf("spec.rules[%d]", i)

		switch {
		case strings.TrimSpace(r.ID) == "":
			vs = append(vs, Violation{Code: CodeMissingField, Field: field + ".id", Message: "rule id is required"})
		case !idRE.MatchString(r.ID):
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".id", RuleID: r.ID,
				Message: "must match [a-zA-Z0-9][a-zA-Z0-9_.:-]{0,63}"})
		case seen[r.ID]:
			vs = append(vs, Violation{Code: CodeDuplicateID, Field: field + ".id", RuleID: r.ID,
				Message: "duplicate rule id"})
		}
		seen[r.ID] = true

		if r.Priority < 1 || r.Priority > 65535 {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".priority", RuleID: r.ID,
				Message: "must be in 1..65535 (lower is evaluated first)"})
		}
		if !r.Direction.Valid() {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".direction", RuleID: r.ID,
				Message: fmt.Sprintf("must be inbound|outbound|both, got %q", r.Direction)})
		}
		if !r.Action.Valid() {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".action", RuleID: r.ID,
				Message: fmt.Sprintf("must be allow|deny, got %q", r.Action)})
		}
		if !r.Protocol.Valid() {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".protocol", RuleID: r.ID,
				Message: fmt.Sprintf("must be tcp|udp|icmp|any, got %q", r.Protocol)})
		}
		if u := strings.TrimSpace(r.User); u != "" && !userRE.MatchString(u) {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".user", RuleID: r.ID,
				Message: fmt.Sprintf("%q is not a user name or SID (expected [A-Za-z_][A-Za-z0-9_.-]{0,31} or S-1-…)", r.User)})
		}
		if p := strings.TrimSpace(r.Process); p != "" && len(p) > 260 {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".process", RuleID: r.ID,
				Message: "process selector must be at most 260 characters (Windows image path limit)"})
		}

		src, srcErr := ParseAddress(r.Source)
		if srcErr != nil {
			vs = append(vs, Violation{Code: addressCode(srcErr), Field: field + ".source", RuleID: r.ID, Message: srcErr.Error()})
		}
		dst, dstErr := ParseAddress(r.Destination)
		if dstErr != nil {
			vs = append(vs, Violation{Code: addressCode(dstErr), Field: field + ".destination", RuleID: r.ID, Message: dstErr.Error()})
		}
		port, portErr := ParsePort(r.Port)
		if portErr != nil {
			vs = append(vs, Violation{Code: CodeInvalidPort, Field: field + ".port", RuleID: r.ID, Message: portErr.Error()})
		} else if !port.Any && r.Protocol.Valid() && !r.Protocol.IsPortProtocol() {
			vs = append(vs, Violation{Code: CodeInvalidPort, Field: field + ".port", RuleID: r.ID,
				Message: fmt.Sprintf("port %q cannot be combined with protocol %q", r.Port, r.Protocol)})
		}

		if srcErr != nil || dstErr != nil || portErr != nil {
			continue
		}
		matches[i] = Match{
			Direction: r.Direction,
			Protocol:  r.Protocol,
			Src:       src,
			Dst:       dst,
			Port:      port,
			Process:   strings.TrimSpace(r.Process),
			User:      strings.TrimSpace(r.User),
		}
		valid[i] = true
	}

	vs = append(vs, l2Violations(p.Spec.Rules, matches, valid)...)
	return vs
}

func addressCode(err error) Code {
	if IsAddressFamilyError(err) {
		return CodeUnsupportedV6
	}
	return CodeInvalidCIDR
}
