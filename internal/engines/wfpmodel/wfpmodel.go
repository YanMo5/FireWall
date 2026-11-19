// Package wfpmodel is a reference model of how a WFP callout at
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 / ALE_AUTH_RECV_ACCEPT_V4 decides a packet:
// filters are evaluated highest weight first, and at equal weight a block wins
// over a permit.
//
// That last rule is the reason equal-priority conflicting rules are rejected at
// L2: nftables would apply whichever rule came first, WFP would apply the block.
package wfpmodel

import (
	"net/netip"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// EstablishedRuleID models the stateful ALE shortcut; it is shared with the
// nftables model so the contract compares behaviour, not naming.
const EstablishedRuleID = semantic.EstablishedRuleID

// Evaluator implements semantic.Evaluator for the WFP target.
type Evaluator struct{}

// Name implements semantic.Evaluator.
func (Evaluator) Name() string { return string(platform.TargetWindows) }

// Evaluate implements semantic.Evaluator.
func (Evaluator) Evaluate(p platform.CompiledPolicy, pkt semantic.Packet) semantic.Verdict {
	if p.Stateful && pkt.State == "established" {
		return semantic.Verdict{Action: semantic.Allow, RuleID: EstablishedRuleID}
	}
	order := semantic.SortedByWeight(p.Rules)
	for i := 0; i < len(order); {
		weight := p.Rules[order[i]].Weight
		var block, permit *platform.CompiledRule
		j := i
		for ; j < len(order) && p.Rules[order[j]].Weight == weight; j++ {
			r := p.Rules[order[j]]
			if !matches(r, pkt) {
				continue
			}
			switch r.Action {
			case semantic.Deny:
				if block == nil {
					block = &p.Rules[order[j]]
				}
			case semantic.Allow:
				if permit == nil {
					permit = &p.Rules[order[j]]
				}
			}
		}
		if block != nil {
			return semantic.Verdict{Action: semantic.Deny, RuleID: block.ID}
		}
		if permit != nil {
			return semantic.Verdict{Action: semantic.Allow, RuleID: permit.ID}
		}
		i = j
	}
	return semantic.Verdict{Action: p.Default, RuleID: "default"}
}

func matches(r platform.CompiledRule, pkt semantic.Packet) bool {
	if r.Direction != "both" && r.Direction != pkt.Direction {
		return false
	}
	if r.Protocol != semantic.ProtoAny && r.Protocol != pkt.Protocol {
		return false
	}
	if !prefixContains(r.Source, pkt.Src) || !prefixContains(r.Destination, pkt.Dst) {
		return false
	}
	if r.Process != "" && r.Process != pkt.Process {
		return false
	}
	// ALE is consulted for reassembled streams. A fragment that could not be
	// reassembled has no port to classify, so the port condition is treated as
	// unsatisfiable here too: the two models must agree, and the safe answer is
	// "not matched" (the default action decides).
	if pkt.Fragment == semantic.FragmentSubsequent && !r.PortAny {
		return false
	}
	if r.PortAny {
		return true
	}
	if r.Protocol != semantic.ProtoTCP && r.Protocol != semantic.ProtoUDP {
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
