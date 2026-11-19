package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// overlaps reports whether two match sets can select a common packet.
func overlaps(a, b Match) bool {
	if !(a.Direction == b.Direction || a.Direction == DirectionBoth || b.Direction == DirectionBoth) {
		return false
	}
	if !(a.Protocol == b.Protocol || a.Protocol == ProtoAny || b.Protocol == ProtoAny) {
		return false
	}
	if !prefixOverlaps(a.Src, b.Src) || !prefixOverlaps(a.Dst, b.Dst) {
		return false
	}
	if !a.Port.Overlaps(b.Port) {
		return false
	}
	if a.Process != "" && b.Process != "" && a.Process != b.Process {
		return false
	}
	if a.User != "" && b.User != "" && a.User != b.User {
		return false
	}
	return true
}

// covers reports whether every packet selected by b is also selected by a.
func covers(a, b Match) bool {
	if !a.Direction.Covers(b.Direction) {
		return false
	}
	if a.Protocol != ProtoAny && a.Protocol != b.Protocol {
		return false
	}
	if !prefixCovers(a.Src, b.Src) || !prefixCovers(a.Dst, b.Dst) {
		return false
	}
	if !a.Port.Any && (b.Port.Any || b.Port.Min < a.Port.Min || b.Port.Max > a.Port.Max) {
		return false
	}
	if a.Process != "" && a.Process != b.Process {
		return false
	}
	if a.User != "" && a.User != b.User {
		return false
	}
	return true
}

func prefixOverlaps(a, b netip.Prefix) bool {
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

func prefixCovers(a, b netip.Prefix) bool {
	return a.Bits() <= b.Bits() && a.Contains(b.Masked().Addr())
}

// l2Violations detects conflicts that nftables (first match in
// declaration/priority order) and WFP (highest weight first, block beating
// permit at equal weight) would resolve differently.
func l2Violations(rules []Rule, matches []Match, valid []bool) Violations {
	var vs Violations
	order := make([]int, 0, len(rules))
	for i := range rules {
		order = append(order, i)
	}
	sort.SliceStable(order, func(x, y int) bool {
		return rules[order[x]].Priority < rules[order[y]].Priority
	})

	for oi := 0; oi < len(order); oi++ {
		i := order[oi]
		if !valid[i] {
			continue
		}
		for oj := oi + 1; oj < len(order); oj++ {
			j := order[oj]
			if !valid[j] || !overlaps(matches[i], matches[j]) {
				continue
			}
			a, b := rules[i], rules[j]

			if a.Priority == b.Priority && a.Action != b.Action {
				// Equal weight with conflicting verdicts: WFP prefers block,
				// nftables prefers whichever came first. Reject at compile time
				// instead of letting the platforms diverge at runtime.
				vs = append(vs, Violation{Code: CodePriorityConflict, RuleID: b.ID,
					Message: fmt.Sprintf("rules %q and %q share priority %d, overlap, and disagree on action; the platforms would resolve this differently", a.ID, b.ID, a.Priority)})
				continue
			}
			if covers(matches[i], matches[j]) {
				code := CodeUnreachableRule
				if a.Action == b.Action {
					code = CodeRedundantRule
				}
				vs = append(vs, Violation{Code: code, RuleID: b.ID,
					Message: fmt.Sprintf("rule %q is fully covered by earlier rule %q (priority %d)", b.ID, a.ID, a.Priority)})
			}
		}
	}
	return vs
}

// ValidName reports whether the policy name is well formed.
func (m Metadata) ValidName() bool { return nameRE.MatchString(m.Name) }

// SortedRules returns rule indices ordered by (priority, declaration order).
// Both compilers must use it so that ordering semantics cannot drift.
func SortedRules(p Policy) []int {
	order := make([]int, len(p.Spec.Rules))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool {
		return p.Spec.Rules[order[x]].Priority < p.Spec.Rules[order[y]].Priority
	})
	return order
}

// HasProcessRules reports whether any rule selects on the process dimension.
func HasProcessRules(p Policy) bool {
	for _, r := range p.Spec.Rules {
		if strings.TrimSpace(r.Process) != "" {
			return true
		}
	}
	return false
}

// HasUserRules reports whether any rule selects on the user dimension. No data
// plane implements it yet, so both compilers refuse such a policy instead of
// compiling a rule that is broader than the author wrote.
func HasUserRules(p Policy) bool {
	for _, r := range p.Spec.Rules {
		if strings.TrimSpace(r.User) != "" {
			return true
		}
	}
	return false
}
