package policy

import (
	"strings"
	"testing"
)

// validPolicy is the smallest policy that must pass every layer.
func validPolicy() Policy {
	return Policy{
		APIVersion: APIVersionV1,
		Kind:       KindPolicy,
		Metadata:   Metadata{Name: "web-tier", Version: 4},
		Spec: Spec{
			DefaultAction: ActionDeny,
			Rules: []Rule{
				{ID: "allow-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
					Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22"},
				{ID: "allow-https", Priority: 110, Direction: DirectionInbound, Action: ActionAllow,
					Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "443"},
			},
		},
	}
}

func codes(vs Violations) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs.Codes() {
		out = append(out, string(v))
	}
	return out
}

func TestValidPolicyHasNoViolations(t *testing.T) {
	if vs := validPolicy().Validate(); len(vs) != 0 {
		t.Fatalf("expected no violations, got %v", vs)
	}
}

func TestSchemaRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Policy)
		want   Code
	}{
		{"apiVersion", func(p *Policy) { p.APIVersion = "firewall/v2" }, CodeInvalidValue},
		{"kind", func(p *Policy) { p.Kind = "PolicyList" }, CodeInvalidValue},
		{"name", func(p *Policy) { p.Metadata.Name = "Web_Tier" }, CodeMissingField},
		{"version", func(p *Policy) { p.Metadata.Version = 0 }, CodeInvalidValue},
		{"defaultAction", func(p *Policy) { p.Spec.DefaultAction = "" }, CodeMissingField},
		{"no-rules", func(p *Policy) { p.Spec.Rules = nil }, CodeMissingField},
		{"empty-id", func(p *Policy) { p.Spec.Rules[0].ID = "" }, CodeMissingField},
		{"bad-id", func(p *Policy) { p.Spec.Rules[0].ID = "bad id" }, CodeInvalidValue},
		{"dup-id", func(p *Policy) { p.Spec.Rules[1].ID = p.Spec.Rules[0].ID }, CodeDuplicateID},
		{"priority-low", func(p *Policy) { p.Spec.Rules[0].Priority = 0 }, CodeInvalidValue},
		{"priority-high", func(p *Policy) { p.Spec.Rules[0].Priority = 65536 }, CodeInvalidValue},
		{"direction", func(p *Policy) { p.Spec.Rules[0].Direction = "sideways" }, CodeInvalidValue},
		{"action", func(p *Policy) { p.Spec.Rules[0].Action = "reject" }, CodeInvalidValue},
		{"protocol", func(p *Policy) { p.Spec.Rules[0].Protocol = "sctp" }, CodeInvalidValue},
		{"port-range-reversed", func(p *Policy) { p.Spec.Rules[0].Port = "90-80" }, CodeInvalidPort},
		{"port-on-icmp", func(p *Policy) {
			p.Spec.Rules[0].Protocol = ProtoICMP
		}, CodeInvalidPort},
		{"cidr", func(p *Policy) { p.Spec.Rules[0].Source = "10.0.0.0/33" }, CodeInvalidCIDR},
		{"ipv6-source", func(p *Policy) { p.Spec.Rules[0].Source = "2001:db8::/32" }, CodeUnsupportedV6},
		{"ipv6-destination", func(p *Policy) { p.Spec.Rules[0].Destination = "::1" }, CodeUnsupportedV6},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validPolicy()
			tc.mutate(&p)
			vs := p.Validate()
			if !vs.Has(tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, vs)
			}
			if !tc.want.Blocking() {
				t.Fatalf("%s must block compilation", tc.want)
			}
		})
	}
}

func TestMissingAddressIsRejected(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules[0].Source = ""
	vs := p.Validate()
	if !vs.Has(CodeInvalidCIDR) {
		t.Fatalf("expected CodeInvalidCIDR for a missing source, got %v", vs)
	}
	if !strings.Contains(vs.Error(), "spec.rules[0].source") {
		t.Fatalf("violation must point at the offending field: %s", vs.Error())
	}
}
