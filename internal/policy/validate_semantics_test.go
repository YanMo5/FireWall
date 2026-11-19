package policy

import (
	"strings"
	"testing"
)

func TestL2RejectsEqualPriorityConflict(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules = []Rule{
		{ID: "allow-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
			Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "22"},
		{ID: "deny-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionDeny,
			Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "22"},
	}
	vs := p.Validate()
	if !vs.Has(CodePriorityConflict) {
		t.Fatalf("expected CodePriorityConflict, got %v", vs)
	}
	if got := CodePriorityConflict.Status(); got != 409 {
		t.Fatalf("priority conflict must map to 409, got %d", got)
	}
	if CodePriorityConflict.Layer() != "L2" {
		t.Fatalf("priority conflict must be reported as L2, got %s", CodePriorityConflict.Layer())
	}
}

func TestL2AllowsEqualPriorityWithoutOverlap(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules = []Rule{
		{ID: "allow-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
			Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "22"},
		{ID: "deny-telnet", Priority: 100, Direction: DirectionInbound, Action: ActionDeny,
			Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "23"},
	}
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("disjoint port ranges cannot conflict, got %v", vs)
	}
}

func TestL2RejectsContractualDivergences(t *testing.T) {
	cases := []struct {
		name   string
		rules  []Rule
		want   Code
		ruleID string
	}{
		{
			name: "unreachable-deny-then-allow",
			rules: []Rule{
				{ID: "deny-all-in", Priority: 10, Direction: DirectionInbound, Action: ActionDeny,
					Protocol: ProtoAny, Source: "any", Destination: "any", Port: "any"},
				{ID: "allow-ssh", Priority: 20, Direction: DirectionInbound, Action: ActionAllow,
					Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22"},
			},
			want:   CodeUnreachableRule,
			ruleID: "allow-ssh",
		},
		{
			name: "redundant-duplicate-allow",
			rules: []Rule{
				{ID: "allow-https", Priority: 10, Direction: DirectionInbound, Action: ActionAllow,
					Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443"},
				{ID: "allow-https-again", Priority: 20, Direction: DirectionInbound, Action: ActionAllow,
					Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443"},
			},
			want:   CodeRedundantRule,
			ruleID: "allow-https-again",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPolicy()
			p.Spec.Rules = tc.rules
			vs := p.Validate()
			if !vs.Has(tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, vs)
			}
			found := false
			for _, v := range vs {
				if v.RuleID == tc.ruleID && v.Code == tc.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected %s on rule %q, got %v", tc.want, tc.ruleID, vs)
			}
		})
	}
}

func TestL2NarrowFirstBroadSecondIsFine(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules = []Rule{
		{ID: "allow-ssh", Priority: 10, Direction: DirectionInbound, Action: ActionAllow,
			Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22"},
		{ID: "deny-in", Priority: 20, Direction: DirectionInbound, Action: ActionDeny,
			Protocol: ProtoAny, Source: "any", Destination: "any", Port: "any"},
	}
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("a specific allow followed by a broader deny is the canonical shape, got %v", vs)
	}
}

// TestL2TreatsUserAsADimension proves the extension slot participates in the
// static semantics instead of being ignored: two equal-priority rules only
// conflict when they apply to the same user, and a rule with a user selector does
// not cover (redundancy) a rule for a different user.
func TestL2TreatsUserAsADimension(t *testing.T) {
	base := func() Policy {
		p := validPolicy()
		p.Spec.Rules = []Rule{
			{ID: "allow-svc", Priority: 100, Direction: DirectionOutbound, Action: ActionAllow,
				Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443", User: "svc_payments"},
			{ID: "deny-human", Priority: 100, Direction: DirectionOutbound, Action: ActionDeny,
				Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443", User: "alice"},
		}
		return p
	}

	if vs := base().Validate(); len(vs) != 0 {
		t.Fatalf("different users are disjoint, so no conflict is possible: %v", vs)
	}

	p := base()
	p.Spec.Rules[1].User = "svc_payments"
	if vs := p.Validate(); !vs.Has(CodePriorityConflict) {
		t.Fatalf("same user + same match + equal priority must conflict, got %v", vs)
	}

	// A broad rule (no user) does conflict with a user-scoped rule of equal
	// priority, because the broad rule applies to that user as well.
	q := base()
	q.Spec.Rules[1].User = ""
	if vs := q.Validate(); !vs.Has(CodePriorityConflict) {
		t.Fatalf("a user-less rule overlaps a user-scoped rule, got %v", vs)
	}

	// Redundancy: a lower-priority rule for a *different* user is not shadowed.
	r := base()
	r.Spec.Rules = append(r.Spec.Rules, Rule{
		ID: "deny-alice-later", Priority: 200, Direction: DirectionOutbound, Action: ActionAllow,
		Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443", User: "bob",
	})
	if vs := r.Validate(); len(vs) != 0 {
		t.Fatalf("a rule for bob is not shadowed by a rule for svc/alice: %v", vs)
	}

	// Redundancy: the same user, same match, lower priority is unreachable.
	s := base()
	s.Spec.Rules = append(s.Spec.Rules, Rule{
		ID: "allow-svc-dup", Priority: 200, Direction: DirectionOutbound, Action: ActionAllow,
		Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443", User: "svc_payments",
	})
	if vs := s.Validate(); !vs.Has(CodeRedundantRule) {
		t.Fatalf("an identical rule for the same user is unreachable, got %v", vs)
	}
}

func TestProcessRulesAreDetected(t *testing.T) {
	p := validPolicy()
	if HasProcessRules(p) {
		t.Fatal("no process rules expected")
	}
	p.Spec.Rules[0].Process = "  /usr/bin/sshd "
	if !HasProcessRules(p) {
		t.Fatal("process rule not detected")
	}
	// A process selector is valid at the model level; the linux target rejects
	// it during L3 preflight instead.
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("process is a valid model field, got %v", vs)
	}
}

func TestSortedRulesUsesPriorityThenDeclarationOrder(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules = []Rule{
		{ID: "c", Priority: 30}, {ID: "a", Priority: 10}, {ID: "b", Priority: 10},
	}
	order := SortedRules(p)
	if len(order) != 3 || order[0] != 1 || order[1] != 2 || order[2] != 0 {
		t.Fatalf("unexpected order %v", order)
	}
	// Determinism: repeated calls must agree.
	for i := 0; i < 5; i++ {
		again := SortedRules(p)
		for j := range again {
			if again[j] != order[j] {
				t.Fatalf("SortedRules is not deterministic: %v != %v", again, order)
			}
		}
	}
}

func TestViolationsHelpers(t *testing.T) {
	var vs Violations
	if vs.Error() != "no violations" {
		t.Fatalf("unexpected empty message %q", vs.Error())
	}
	vs = Violations{
		{Code: CodeInvalidValue, Layer: "L1", Field: "kind", Message: "wrong"},
		{Code: CodeInvalidValue, Layer: "L1", Field: "kind", Message: "still wrong"},
		{Code: CodePriorityConflict, Layer: "L2", RuleID: "r1", Message: "conflict"},
	}
	if got := len(vs.Codes()); got != 2 {
		t.Fatalf("Codes must deduplicate, got %v", vs.Codes())
	}
	if !vs.Has(CodePriorityConflict) {
		t.Fatal("Has must find a present code")
	}
	msg := vs.Error()
	if !strings.Contains(msg, "rule=r1") || !strings.Contains(msg, "field=kind") {
		t.Fatalf("error message lost detail: %s", msg)
	}
	if CodeUnsupportedV6.Layer() != "L1" {
		t.Fatal("schema codes belong to L1")
	}
}
