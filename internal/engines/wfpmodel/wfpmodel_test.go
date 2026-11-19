package wfpmodel

import (
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

func policyWith(defaultAction string, rules ...platform.CompiledRule) platform.CompiledPolicy {
	return platform.CompiledPolicy{PolicyName: "t", Version: 1, Default: defaultAction, Stateful: true, Rules: rules}
}

// rule builds a compiled rule; portMin==0 && portMax==0 means "port any".
func rule(id string, weight uint64, dir, action, proto string, portMin, portMax int) platform.CompiledRule {
	return platform.CompiledRule{ID: id, Direction: dir, Action: action, Protocol: proto, Weight: weight,
		Source: "0.0.0.0/0", Destination: "0.0.0.0/0", PortAny: portMin == 0 && portMax == 0, PortMin: portMin, PortMax: portMax}
}

// TestEqualWeightBlockWins is the behaviour that forces L2 to reject
// equal-priority conflicting rules.
func TestEqualWeightBlockWins(t *testing.T) {
	p := policyWith(semantic.Allow,
		rule("permit-ssh", 1000, "inbound", semantic.Allow, semantic.ProtoTCP, 22, 22),
		rule("block-ssh", 1000, "inbound", semantic.Deny, semantic.ProtoTCP, 22, 22),
	)
	got := (Evaluator{}).Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 22, State: "new"})
	if got.Action != semantic.Deny || got.RuleID != "block-ssh" {
		t.Fatalf("WFP must prefer the block at equal weight, got %+v", got)
	}
}

func TestHighestWeightWins(t *testing.T) {
	p := policyWith(semantic.Deny,
		rule("allow-ssh", 2000, "inbound", semantic.Allow, semantic.ProtoTCP, 22, 22),
		rule("deny-all", 1000, "inbound", semantic.Deny, semantic.ProtoAny, 0, 0),
	)
	got := (Evaluator{}).Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 22, State: "new"})
	if got.Action != semantic.Allow || got.RuleID != "allow-ssh" {
		t.Fatalf("the higher weight must win, got %+v", got)
	}
}

func TestDefaultAndStateful(t *testing.T) {
	p := policyWith(semantic.Deny, rule("allow-https", 1000, "inbound", semantic.Allow, semantic.ProtoTCP, 443, 443))
	e := Evaluator{}
	if got := e.Evaluate(p, semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "192.0.2.5", Dst: "198.51.100.1", Dport: 443, State: "new"}); got.Action != semantic.Deny {
		t.Fatalf("expected default deny, got %+v", got)
	}
	if got := e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 445, State: "established"}); got.Action != semantic.Allow || got.RuleID != EstablishedRuleID {
		t.Fatalf("established traffic must be permitted by the ALE shortcut, got %+v", got)
	}
}

func TestProcessMatching(t *testing.T) {
	r := rule("allow-curl", 1000, "outbound", semantic.Allow, semantic.ProtoTCP, 443, 443)
	r.Process = "curl.exe"
	p := policyWith(semantic.Deny, r)
	e := Evaluator{}
	if got := e.Evaluate(p, semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "192.0.2.5", Dst: "198.51.100.1", Dport: 443, State: "new", Process: "curl.exe"}); got.Action != semantic.Allow {
		t.Fatalf("the matching process must be allowed, got %+v", got)
	}
	if got := e.Evaluate(p, semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "192.0.2.5", Dst: "198.51.100.1", Dport: 443, State: "new", Process: "powershell.exe"}); got.Action != semantic.Deny {
		t.Fatalf("a different process must fall through to the default, got %+v", got)
	}
}

func TestPortAndCIDRConstraints(t *testing.T) {
	r := rule("allow-web", 1000, "both", semantic.Allow, semantic.ProtoTCP, 80, 90)
	r.Source = "203.0.113.0/24"
	p := policyWith(semantic.Deny, r)
	e := Evaluator{}
	cases := []struct {
		pkt  semantic.Packet
		want string
	}{
		{semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "203.0.113.5", Dst: "192.0.2.5", Dport: 85}, semantic.Allow},
		{semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "203.0.114.5", Dst: "192.0.2.5", Dport: 85}, semantic.Deny},
		{semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "203.0.113.5", Dst: "192.0.2.5", Dport: 79}, semantic.Deny},
		{semantic.Packet{Direction: "inbound", Protocol: "udp", Src: "203.0.113.5", Dst: "192.0.2.5", Dport: 85}, semantic.Deny},
	}
	for _, tc := range cases {
		if got := e.Evaluate(p, tc.pkt); got.Action != tc.want {
			t.Errorf("packet %+v: got %s want %s", tc.pkt, got.Action, tc.want)
		}
	}
}

func TestName(t *testing.T) {
	if (Evaluator{}).Name() != string(platform.TargetWindows) {
		t.Fatal("evaluator must identify as windows")
	}
}
