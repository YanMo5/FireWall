// Package nftables is a reference model of how the rendered nftables ruleset
// decides a packet: one base chain per direction, first match wins, then the
// chain policy (default action).
//
// It is deliberately independent from internal/backends/wfp. The two models are the
// two sides of the G3 contract; sharing matching code between them would hide
// exactly the divergences the contract is meant to find.
package nftables

import (
	"net/netip"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// EstablishedRuleID is the synthetic rule the renderer emits for connection
// tracking (`ct state established,related accept`). It is shared with the WFP
// model so the contract compares behaviour, not naming.
const EstablishedRuleID = semantic.EstablishedRuleID

// Evaluator implements semantic.Evaluator for the nftables target.
type Evaluator struct{}

// Name implements semantic.Evaluator.
func (Evaluator) Name() string { return string(platform.TargetLinux) }

// Evaluate implements semantic.Evaluator.
func (Evaluator) Evaluate(p platform.CompiledPolicy, pkt semantic.Packet) semantic.Verdict {
	if p.Stateful && pkt.State == "established" {
		return semantic.Verdict{Action: platform.ActionAllow, RuleID: EstablishedRuleID}
	}
	for _, r := range p.Rules {
		if !matches(r, pkt) {
			continue
		}
		return semantic.Verdict{Action: r.Action, RuleID: r.ID}
	}
	return semantic.Verdict{Action: p.Default, RuleID: "default"}
}

func matches(r platform.CompiledRule, pkt semantic.Packet) bool {
	// nftables cannot match a process in this release; such a rule would have
	// been refused by the Linux compiler, and the model refuses it too so the
	// contract can prove that.
	if r.Process != "" {
		return false
	}
	// A later fragment carries no L4 header, so `tcp dport` cannot match it.
	// Treating the port condition as unsatisfiable keeps a port-based allow from
	// accepting a fragment the kernel could not classify.
	if pkt.Fragment == semantic.FragmentSubsequent && !r.PortAny {
		return false
	}
	if r.Direction != "both" && r.Direction != pkt.Direction {
		return false
	}
	if r.Protocol != "any" && r.Protocol != pkt.Protocol {
		return false
	}
	if !prefixContains(r.Source, pkt.Src) || !prefixContains(r.Destination, pkt.Dst) {
		return false
	}
	if r.PortAny {
		return true
	}
	if r.Protocol != string(semantic.ProtoTCP) && r.Protocol != string(semantic.ProtoUDP) {
		return false
	}
	return pkt.Dport >= r.PortMin && pkt.Dport <= r.PortMax
}

func prefixContains(cidr, addr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	return p.Contains(a)
}
