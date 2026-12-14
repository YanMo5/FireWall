package policy

import (
	"fmt"
	"regexp"
	"strings"
)

// Service is one entry of the server service catalog (ADR-0006 S2).
//
// A server operator thinks in services ("ssh", "https"), not in five-tuples. A
// catalog entry is therefore the whole exposure statement: the protocol, the
// port, and the sources that may reach it. Compilation expands each allowFrom
// source into one inbound allow rule whose id is derived from the service name,
// so the catalog is not a second, parallel ruleset: it produces ordinary rules
// that L2 validates, L3 samples and both data planes enforce.
//
// The catalog exists so that "which services does this host expose, and to whom"
// is answerable from the document and from the compiled artefact, instead of
// requiring the reader to reverse-engineer a list of tuples.
type Service struct {
	// Name is the service identity shown on the console (lowercase, stable).
	Name string `json:"name"`
	// Priority orders the generated rules exactly like a rule's priority.
	Priority int `json:"priority"`
	// Protocol is tcp or udp; a service without a port protocol is not a
	// service, it is a broad allow and belongs in spec.rules.
	Protocol Protocol `json:"protocol"`
	// Port is the exposed port or range ("22", "8000-8100").
	Port string `json:"port"`
	// AllowFrom lists the source prefixes that may reach the service. It is
	// mandatory and must be explicit: "any" is a decision an operator writes
	// down, never a default the compiler assumes.
	AllowFrom []string `json:"allowFrom"`
	// Log records matching packets.
	Log bool `json:"log"`
}

// ServiceRuleIDPrefix marks every rule generated from the catalog. A rule with
// this prefix that the operator wrote by hand is a duplicate-id error, which is
// the honest outcome: the catalog owns that namespace.
const ServiceRuleIDPrefix = "svc-"

var serviceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// sources returns the allowFrom entries, defaulting to nothing. The default is
// deliberately empty: validation rejects a service without sources, and the
// expansion never invents "any".
func (s Service) sources() []string {
	out := make([]string, 0, len(s.AllowFrom))
	for _, src := range s.AllowFrom {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}
		out = append(out, src)
	}
	return out
}

// ruleID names the generated rule. A single source keeps the plain
// "svc-<name>" id; multiple sources get a 1-based suffix so every rule has a
// stable, distinct id that a log line can name.
func (s Service) ruleID(index, count int) string {
	if count <= 1 {
		return ServiceRuleIDPrefix + s.Name
	}
	return fmt.Sprintf("%s%s-%d", ServiceRuleIDPrefix, s.Name, index+1)
}

// expandable reports whether the service can be turned into rules at all.
// Expanded() drops what this rejects; Validate() has already reported the exact
// field, so expansion never has to invent a second error path.
func (s Service) expandable() bool {
	if !serviceNameRE.MatchString(s.Name) || s.Priority < 1 || s.Priority > 65535 {
		return false
	}
	if s.Protocol != ProtoTCP && s.Protocol != ProtoUDP {
		return false
	}
	port, err := ParsePort(s.Port)
	if err != nil || port.Any {
		return false
	}
	srcs := s.sources()
	if len(srcs) == 0 {
		return false
	}
	for _, src := range srcs {
		if _, err := ParseAddress(src); err != nil {
			return false
		}
	}
	return true
}

// Expanded returns a copy of p whose rules include one inbound allow rule per
// catalog entry and source. The catalog itself is consumed (Spec.Services is
// empty on the result), so Expanded is idempotent: calling it on its own output
// is a no-op.
//
// Every layer that reasons about rule semantics - validation, ordering,
// compilation, the L3 matrix - must work on the expanded form. That is what
// keeps the catalog from being "documentation that is not enforced".
func (p Policy) Expanded() Policy {
	if len(p.Spec.Services) == 0 {
		return p
	}
	out := p
	out.Spec.Rules = append([]Rule(nil), p.Spec.Rules...)
	out.Spec.Services = nil
	for _, svc := range p.Spec.Services {
		if !svc.expandable() {
			continue
		}
		srcs := svc.sources()
		for i, src := range srcs {
			out.Spec.Rules = append(out.Spec.Rules, Rule{
				ID:          svc.ruleID(i, len(srcs)),
				Priority:    svc.Priority,
				Direction:   DirectionInbound,
				Action:      ActionAllow,
				Protocol:    svc.Protocol,
				Source:      src,
				Destination: "any",
				Port:        svc.Port,
				Log:         svc.Log,
			})
		}
	}
	return out
}

// validateServices runs the L1 checks of the catalog. It is separate from the
// rule checks because it must run on the document as written, before expansion
// has a chance to hide a bad entry.
func (p Policy) validateServices() Violations {
	var vs Violations
	seen := make(map[string]bool, len(p.Spec.Services))
	for i, svc := range p.Spec.Services {
		field := fmt.Sprintf("spec.services[%d]", i)

		switch {
		case strings.TrimSpace(svc.Name) == "":
			vs = append(vs, Violation{Code: CodeMissingField, Field: field + ".name",
				Message: "service name is required; it is the identity an operator and the console use"})
		case !serviceNameRE.MatchString(svc.Name):
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".name",
				Message: "must match [a-z0-9][a-z0-9-]{0,31} (lowercase, because it becomes a rule id)"})
		case seen[svc.Name]:
			vs = append(vs, Violation{Code: CodeDuplicateService, Field: field + ".name",
				Message: fmt.Sprintf("duplicate service name %q: one name, one exposure statement", svc.Name)})
		}
		seen[svc.Name] = true

		if svc.Priority < 1 || svc.Priority > 65535 {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".priority",
				Message: "must be in 1..65535 (lower is evaluated first), exactly like a rule"})
		}
		if svc.Protocol != ProtoTCP && svc.Protocol != ProtoUDP {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".protocol",
				Message: fmt.Sprintf("must be tcp or udp, got %q (use spec.rules for protocol-any allows)", svc.Protocol)})
		}
		port, err := ParsePort(svc.Port)
		if err != nil {
			vs = append(vs, Violation{Code: CodeInvalidPort, Field: field + ".port", Message: err.Error()})
		} else if port.Any {
			vs = append(vs, Violation{Code: CodeInvalidPort, Field: field + ".port",
				Message: "a catalog service needs a concrete port or range; an all-port allow belongs in spec.rules"})
		}
		if len(svc.sources()) == 0 {
			vs = append(vs, Violation{Code: CodeMissingField, Field: field + ".allowFrom",
				Message: "allowFrom is required; write 'any' explicitly if the service is meant to be public"})
		}
		for j, src := range svc.AllowFrom {
			if _, err := ParseAddress(src); err != nil {
				vs = append(vs, Violation{Code: addressCode(err), Field: fmt.Sprintf("%s.allowFrom[%d]", field, j),
					Message: err.Error()})
			}
		}
	}
	return vs
}

// Services exposes the catalog of a policy (the document may be paginated from a
// stored copy). It exists so the management plane can render exposure without
// re-implementing the JSON shape.
func (p Policy) Services() []Service { return p.Spec.Services }
