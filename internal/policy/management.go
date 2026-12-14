package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// ManagementEndpoint declares one in-band channel through which this host is
// administered (SSH, the console listener, an agent control port).
//
// ADR-0006 S1 turns a rule of thumb into a compile-time gate: a policy that
// would cut the declared channel is refused before a host is touched. The
// runtime probe still exists and is still mandatory, but it can only discover
// the lockout *after* the candidate is live; this declaration lets the refusal
// happen while the host is still on the old ruleset.
type ManagementEndpoint struct {
	// Name is a label for logs and the console ("ssh", "console").
	Name string `json:"name,omitempty"`
	// Protocol is tcp or udp. A management channel without a port protocol is
	// not expressible and is rejected.
	Protocol Protocol `json:"protocol"`
	// Port is the single port the channel listens on.
	Port string `json:"port"`
	// Source is the administrator prefix that must remain able to connect.
	// Empty means the endpoint only has to be admitted from *some* source.
	Source string `json:"source,omitempty"`
	// Destination is the address the channel is bound to. Empty means any local
	// address.
	Destination string `json:"destination,omitempty"`
}

// EndpointCode is the stable violation code for a policy that would cut a
// channel it itself declared. It is L2 (static semantics), because it is proven
// from the document alone and needs no host.
const CodeManagementLockout Code = "semantics.management_lockout"

// source returns the parsed source prefix (0.0.0.0/0 when empty).
func (e ManagementEndpoint) source() (netip.Prefix, error) {
	if strings.TrimSpace(e.Source) == "" {
		return ParseAddress("any")
	}
	return ParseAddress(e.Source)
}

func (e ManagementEndpoint) destination() (netip.Prefix, error) {
	if strings.TrimSpace(e.Destination) == "" {
		return ParseAddress("any")
	}
	return ParseAddress(e.Destination)
}

// port returns the single port of the endpoint.
func (e ManagementEndpoint) port() (PortRange, error) {
	p, err := ParsePort(e.Port)
	if err != nil {
		return PortRange{}, err
	}
	if p.Any || p.Min != p.Max {
		return PortRange{}, fmt.Errorf("must be a single port, got %q", e.Port)
	}
	return p, nil
}

// flow turns the endpoint into the exact match a packet from the declared source
// would carry. ok is false when the endpoint is itself invalid; validation has
// already reported that, so the reachability check stays quiet instead of
// producing a second, misleading finding.
func (e ManagementEndpoint) flow() (Match, bool) {
	src, err := e.source()
	if err != nil {
		return Match{}, false
	}
	dst, err := e.destination()
	if err != nil {
		return Match{}, false
	}
	port, err := e.port()
	if err != nil {
		return Match{}, false
	}
	if e.Protocol != ProtoTCP && e.Protocol != ProtoUDP {
		return Match{}, false
	}
	return Match{
		Direction: DirectionInbound,
		Protocol:  e.Protocol,
		Src:       src,
		Dst:       dst,
		Port:      port,
	}, true
}

// validateManagement runs the L1 checks of the declared management channels.
func (p Policy) validateManagement() Violations {
	var vs Violations
	seen := make(map[string]bool, len(p.Spec.Management))
	for i, ep := range p.Spec.Management {
		field := fmt.Sprintf("spec.management[%d]", i)
		if name := strings.TrimSpace(ep.Name); name != "" {
			if !serviceNameRE.MatchString(name) {
				vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".name",
					Message: "must match [a-z0-9][a-z0-9-]{0,31}"})
			} else if seen[name] {
				vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".name",
					Message: fmt.Sprintf("duplicate management channel name %q", name)})
			}
			seen[name] = true
		}
		if ep.Protocol != ProtoTCP && ep.Protocol != ProtoUDP {
			vs = append(vs, Violation{Code: CodeInvalidValue, Field: field + ".protocol",
				Message: fmt.Sprintf("must be tcp or udp, got %q", ep.Protocol)})
		}
		if _, err := ep.port(); err != nil {
			vs = append(vs, Violation{Code: CodeInvalidPort, Field: field + ".port", Message: err.Error()})
		}
		if _, err := ep.source(); err != nil {
			vs = append(vs, Violation{Code: addressCode(err), Field: field + ".source", Message: err.Error()})
		}
		if _, err := ep.destination(); err != nil {
			vs = append(vs, Violation{Code: addressCode(err), Field: field + ".destination", Message: err.Error()})
		}
	}
	return vs
}

// checkManagement proves that every declared channel is still admitted by the
// expanded rules. With a declared source it simulates the exact flow (one packet
// from that source to the declared destination and port) through the first-match
// order both targets share, and refuses when the verdict is not "allow" -
// including the default action. Without a source it only requires that some
// inbound allow admits the port, because "the administrator may connect from
// somewhere" is not the same statement as "the port is open to 0.0.0.0/0".
func (p Policy) checkManagement() Violations {
	if len(p.Spec.Management) == 0 {
		return nil
	}
	expanded := p.Expanded()
	order := sortedIndices(expanded.Spec.Rules)
	var vs Violations
	for i, ep := range p.Spec.Management {
		flow, ok := ep.flow()
		if !ok {
			continue
		}
		// Without a declared source the endpoint only has to be admitted from
		// *some* source; that is an existence check, not a simulation of one
		// particular packet (which would demand an allow for 0.0.0.0/0).
		if strings.TrimSpace(ep.Source) == "" {
			if ok, _ := admitsAnySource(expanded.Spec.Rules, order, ep.Protocol, flow.Port, flow.Dst); ok {
				continue
			}
			vs = append(vs, Violation{
				Code: CodeManagementLockout, Layer: "L2", Field: fmt.Sprintf("spec.management[%d]", i),
				Message: fmt.Sprintf("declared management channel %s (%s/%s) is not admitted from any source; "+
					"applying this policy would cut the channel used to fix it",
					managementLabel(ep), ep.Protocol, ep.Port),
			})
			continue
		}
		verdict, ruleID := decideExact(expanded.Spec.Rules, order, flow)
		if verdict == "" {
			verdict = p.Spec.DefaultAction
		}
		if verdict == ActionAllow {
			continue
		}
		channel := managementLabel(ep)
		by := "the default action"
		if ruleID != "" {
			by = fmt.Sprintf("rule %q", ruleID)
		}
		vs = append(vs, Violation{
			Code: CodeManagementLockout, Layer: "L2", Field: fmt.Sprintf("spec.management[%d]", i),
			Message: fmt.Sprintf("declared management channel %s (%s/%s from %s) would be %s by %s; "+
				"applying this policy would cut the channel used to fix it",
				channel, ep.Protocol, ep.Port, sourceLabel(ep.Source), actionWord(verdict), by),
		})
	}
	return vs
}

func managementLabel(ep ManagementEndpoint) string {
	if name := strings.TrimSpace(ep.Name); name != "" {
		return name
	}
	return fmt.Sprintf("port %s/%s", ep.Port, ep.Protocol)
}

func sourceLabel(s string) string {
	if strings.TrimSpace(s) == "" {
		return "any source"
	}
	return s
}

func actionWord(a Action) string {
	if a == ActionAllow {
		return "allowed"
	}
	return "denied"
}

// decideExact returns the verdict the first matching rule gives the flow, or the
// default action when no rule matches. ruleID is "" for the default path.
//
// Matching uses covers(), not overlaps(): a rule only decides a specific flow
// when it is broad enough to contain it. A narrower rule that merely overlaps
// cannot deny the management source.
func decideExact(rules []Rule, order []int, flow Match) (Action, string) {
	for _, idx := range order {
		m, err := rules[idx].Match()
		if err != nil {
			continue
		}
		if !covers(m, flow) {
			continue
		}
		return rules[idx].Action, rules[idx].ID
	}
	return "", ""
}

// CheckListenerPorts is the runtime half of S1. It answers a narrower question
// than checkManagement: "does this policy admit anything at all inbound on the
// console port?".
//
// The console knows its own listener port but not which source the operator will
// connect from, so the check looks for an inbound allow covering the port and
// refuses when an unconditional deny (any source, any destination) would swallow
// every such allow. It deliberately does not require the allow to be open to
// every source: an SSH rule restricted to an admin prefix is the recommended
// shape, not a lockout.
func CheckListenerPorts(p Policy, ports []int) Violations {
	if len(ports) == 0 {
		return nil
	}
	expanded := p.Expanded()
	order := sortedIndices(expanded.Spec.Rules)
	var vs Violations
	for _, port := range ports {
		if port < 1 || port > 65535 {
			continue
		}
		anyDst, err := ParseAddress("any")
		if err != nil {
			return nil
		}
		found, deniedBy := admitsAnySource(expanded.Spec.Rules, order, ProtoTCP,
			PortRange{Min: uint16(port), Max: uint16(port)}, anyDst)
		if found && deniedBy == "" {
			continue
		}
		msg := fmt.Sprintf("the management listener on tcp/%d would not be reachable after this policy is applied: ", port)
		if deniedBy != "" {
			msg += fmt.Sprintf("rule %q denies every source on that port", deniedBy)
		} else {
			msg += "no inbound allow rule covers the port and the default action is deny"
		}
		vs = append(vs, Violation{
			Code: CodeManagementLockout, Layer: "L2", Field: "spec.rules",
			Message: msg + "; add an inbound allow for the console (and declare it in spec.management)",
		})
	}
	return vs
}

// admitsAnySource reports whether some inbound allow admits the port for at
// least one source, and which unconditional deny (if any) swallows the port
// first. It is the source-agnostic form used by the listener guard and by a
// management endpoint that did not declare a source.
func admitsAnySource(rules []Rule, order []int, proto Protocol, port PortRange, dst netip.Prefix) (bool, string) {
	for _, idx := range order {
		r := rules[idx]
		m, err := r.Match()
		if err != nil {
			continue
		}
		if !m.Direction.Covers(DirectionInbound) {
			continue
		}
		if m.Protocol != ProtoAny && m.Protocol != proto {
			continue
		}
		if !m.Port.Contains(port.Min) || !m.Port.Contains(port.Max) {
			continue
		}
		if !prefixCovers(m.Dst, dst) {
			continue
		}
		if r.Action == ActionDeny && m.Src.Bits() == 0 {
			return false, r.ID
		}
		if r.Action == ActionAllow {
			return true, ""
		}
	}
	return false, ""
}

// sortedIndices orders rule indices by (priority, declaration order). It is the
// single ordering definition shared by SortedRules, the lockout check and the
// compilers.
func sortedIndices(rules []Rule) []int {
	order := make([]int, len(rules))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool {
		return rules[order[x]].Priority < rules[order[y]].Priority
	})
	return order
}
