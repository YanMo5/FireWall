package nftables

import (
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

func policyWith(defaultAction string, rules ...platform.CompiledRule) platform.CompiledPolicy {
	return platform.CompiledPolicy{PolicyName: "t", Version: 1, Default: defaultAction, Stateful: true, Rules: rules}
}

// rule builds a compiled rule; portMin==0 && portMax==0 means "port any", which
// is how the compiler renders the wildcard port.
func rule(id string, prio int, dir, action, proto, src, dst string, portMin, portMax int) platform.CompiledRule {
	return platform.CompiledRule{ID: id, Priority: prio, Direction: dir, Action: action, Protocol: proto,
		Source: src, Destination: dst, PortAny: portMin == 0 && portMax == 0, PortMin: portMin, PortMax: portMax}
}

func TestFirstMatchWins(t *testing.T) {
	p := policyWith(semantic.Deny,
		rule("allow-ssh", 10, "inbound", semantic.Allow, semantic.ProtoTCP, "0.0.0.0/0", "0.0.0.0/0", 22, 22),
		rule("deny-all", 20, "inbound", semantic.Deny, semantic.ProtoAny, "0.0.0.0/0", "0.0.0.0/0", 0, 0),
	)
	e := Evaluator{}
	got := e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 22, State: "new"})
	if got.Action != semantic.Allow || got.RuleID != "allow-ssh" {
		t.Fatalf("expected allow/allow-ssh, got %+v", got)
	}
	got = e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 80, State: "new"})
	if got.Action != semantic.Deny || got.RuleID != "deny-all" {
		t.Fatalf("expected deny/deny-all, got %+v", got)
	}
}

func TestDefaultActionAppliesWhenNothingMatches(t *testing.T) {
	p := policyWith(semantic.Deny, rule("allow-https", 10, "inbound", semantic.Allow, semantic.ProtoTCP, "0.0.0.0/0", "0.0.0.0/0", 443, 443))
	got := (Evaluator{}).Evaluate(p, semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "192.0.2.5", Dst: "198.51.100.1", Dport: 443, State: "new"})
	if got.Action != semantic.Deny || got.RuleID != "default" {
		t.Fatalf("expected default deny, got %+v", got)
	}
}

func TestStatefulShortcutPrecedesRules(t *testing.T) {
	p := policyWith(semantic.Deny, rule("deny-in", 10, "inbound", semantic.Deny, semantic.ProtoAny, "0.0.0.0/0", "0.0.0.0/0", 0, 0))
	got := (Evaluator{}).Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "198.51.100.1", Dst: "192.0.2.5", Dport: 22, State: "established"})
	if got.Action != semantic.Allow || got.RuleID != EstablishedRuleID {
		t.Fatalf("established traffic must be accepted before the deny rule, got %+v", got)
	}
}

func TestProcessRulesNeverMatchOnNftables(t *testing.T) {
	r := rule("allow-curl", 10, "outbound", semantic.Allow, semantic.ProtoTCP, "0.0.0.0/0", "0.0.0.0/0", 443, 443)
	r.Process = "/usr/bin/curl"
	p := policyWith(semantic.Deny, r)
	got := (Evaluator{}).Evaluate(p, semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "192.0.2.5", Dst: "198.51.100.1", Dport: 443, State: "new", Process: "/usr/bin/curl"})
	if got.Action != semantic.Deny {
		t.Fatalf("nftables cannot match a process, the model must not pretend otherwise: %+v", got)
	}
}

func TestPortRangeAndProtocolConstraints(t *testing.T) {
	e := Evaluator{}
	p := policyWith(semantic.Deny,
		rule("allow-web", 10, "both", semantic.Allow, semantic.ProtoTCP, "0.0.0.0/0", "0.0.0.0/0", 80, 90),
		rule("allow-icmp", 20, "inbound", semantic.Allow, semantic.ProtoICMP, "0.0.0.0/0", "0.0.0.0/0", 0, 0),
	)
	cases := []struct {
		pkt  semantic.Packet
		want string
	}{
		{semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "1.1.1.1", Dst: "2.2.2.2", Dport: 85}, semantic.Allow},
		{semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "1.1.1.1", Dst: "2.2.2.2", Dport: 91}, semantic.Deny},
		{semantic.Packet{Direction: "outbound", Protocol: "tcp", Src: "1.1.1.1", Dst: "2.2.2.2", Dport: 80}, semantic.Allow},
		{semantic.Packet{Direction: "inbound", Protocol: "icmp", Src: "1.1.1.1", Dst: "2.2.2.2"}, semantic.Allow},
		{semantic.Packet{Direction: "inbound", Protocol: "udp", Src: "1.1.1.1", Dst: "2.2.2.2", Dport: 80}, semantic.Deny},
	}
	for _, tc := range cases {
		if got := e.Evaluate(p, tc.pkt); got.Action != tc.want {
			t.Errorf("packet %+v: got %s want %s", tc.pkt, got.Action, tc.want)
		}
	}
}

func TestCIDRContainment(t *testing.T) {
	p := policyWith(semantic.Deny, rule("allow-noc", 10, "inbound", semantic.Allow, semantic.ProtoAny, "203.0.113.0/24", "0.0.0.0/0", 0, 0))
	e := Evaluator{}
	if got := e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "203.0.113.77", Dst: "192.0.2.5", Dport: 1}); got.Action != semantic.Allow {
		t.Fatalf("source inside the CIDR must match, got %+v", got)
	}
	if got := e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "203.0.114.77", Dst: "192.0.2.5", Dport: 1}); got.Action != semantic.Deny {
		t.Fatalf("source outside the CIDR must not match, got %+v", got)
	}
	if got := e.Evaluate(p, semantic.Packet{Direction: "inbound", Protocol: "tcp", Src: "not-an-ip", Dst: "192.0.2.5"}); got.Action != semantic.Deny {
		t.Fatalf("malformed addresses must not match anything, got %+v", got)
	}
}

func TestName(t *testing.T) {
	if (Evaluator{}).Name() != string(platform.TargetLinux) {
		t.Fatal("evaluator must identify as linux")
	}
}
