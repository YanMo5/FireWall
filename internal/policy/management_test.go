package policy

import (
	"strings"
	"testing"
)

func managementPolicy(rules []Rule) Policy {
	p := validPolicy()
	p.Spec.Rules = rules
	p.Spec.Management = []ManagementEndpoint{{
		Name: "ssh", Protocol: ProtoTCP, Port: "22", Source: "10.1.2.3",
	}}
	return p
}

func TestDeclaredManagementChannelMustStayReachable(t *testing.T) {
	p := managementPolicy(nil)
	vs := p.Validate()
	if !vs.Has(CodeManagementLockout) {
		t.Fatalf("a policy that cuts its own declared channel must be refused, got %v", vs)
	}
	if !strings.Contains(vs.Error(), "management channel ssh") {
		t.Fatalf("the finding must name the channel: %s", vs.Error())
	}
	if CodeManagementLockout.Layer() != "L2" || !CodeManagementLockout.Blocking() {
		t.Fatalf("management lockout must be blocking L2")
	}
}

func TestDeclaredManagementChannelCanBeAllowed(t *testing.T) {
	p := managementPolicy([]Rule{{
		ID: "allow-admin-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
		Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22", Log: true,
	}})
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("an allow covering the declared source must pass, got %v", vs)
	}
}

func TestDeclaredManagementChannelCanBeDeniedByRule(t *testing.T) {
	p := managementPolicy([]Rule{
		{ID: "deny-office", Priority: 100, Direction: DirectionInbound, Action: ActionDeny,
			Protocol: ProtoTCP, Source: "10.1.0.0/16", Destination: "any", Port: "22"},
		{ID: "allow-admin-ssh", Priority: 200, Direction: DirectionInbound, Action: ActionAllow,
			Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22"},
	})
	vs := p.Validate()
	var found bool
	for _, v := range vs {
		if v.Code == CodeManagementLockout {
			found = true
			if !strings.Contains(v.Message, "deny-office") {
				t.Fatalf("the finding must name the rule that cuts the channel: %s", v.Message)
			}
		}
	}
	if !found {
		t.Fatalf("a narrower deny in front of the allow cuts the channel, got %v", vs)
	}
}

func TestDefaultAllowPolicyAlwaysReachesManagement(t *testing.T) {
	p := managementPolicy([]Rule{{
		ID: "allow-dns", Priority: 100, Direction: DirectionOutbound, Action: ActionAllow,
		Protocol: ProtoUDP, Source: "any", Destination: "any", Port: "53",
	}})
	p.Spec.DefaultAction = ActionAllow
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("with a default allow the channel is reachable, got %v", vs)
	}
}

func TestManagementEndpointValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		ep   ManagementEndpoint
		want Code
	}{
		{"range-port", ManagementEndpoint{Protocol: ProtoTCP, Port: "22-23"}, CodeInvalidPort},
		{"no-port", ManagementEndpoint{Protocol: ProtoTCP}, CodeInvalidPort},
		{"protocol", ManagementEndpoint{Protocol: ProtoICMP, Port: "22"}, CodeInvalidValue},
		{"source", ManagementEndpoint{Protocol: ProtoTCP, Port: "22", Source: "10.0.0.0/33"}, CodeInvalidCIDR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := managementPolicy(nil)
			p.Spec.Management = []ManagementEndpoint{tc.ep}
			p.Spec.DefaultAction = ActionAllow
			if vs := p.Validate(); !vs.Has(tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, vs)
			}
		})
	}
}

// TestListenerPortGuard is the runtime half of S1: the console knows its own
// port, and a policy that admits nothing inbound there would cut it.
func TestListenerPortGuard(t *testing.T) {
	allow := managementPolicy([]Rule{{
		ID: "allow-admin-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
		Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22",
	}})
	if vs := CheckListenerPorts(allow, []int{22}); len(vs) != 0 {
		t.Fatalf("port 22 is admitted, got %v", vs)
	}
	if vs := CheckListenerPorts(allow, []int{8443}); !vs.Has(CodeManagementLockout) {
		t.Fatalf("port 8443 has no allow, expected a lockout finding, got %v", vs)
	}

	denied := managementPolicy([]Rule{
		{ID: "deny-console", Priority: 10, Direction: DirectionInbound, Action: ActionDeny,
			Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "8443"},
		{ID: "allow-console", Priority: 20, Direction: DirectionInbound, Action: ActionAllow,
			Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "8443"},
	})
	if vs := CheckListenerPorts(denied, []int{8443}); !vs.Has(CodeManagementLockout) {
		t.Fatalf("an unconditional deny in front of the allow must be reported, got %v", vs)
	}

	if vs := CheckListenerPorts(allow, nil); len(vs) != 0 {
		t.Fatalf("no ports to protect means no findings, got %v", vs)
	}
}

// TestManagementWithoutSourceNeedsOnlySomeAdmission: omitting source means "some
// source must be able to reach it", not "it must be open to the whole internet".
// The check is an existence test so an SSH rule restricted to an admin prefix is
// accepted, while a policy with no inbound allow at all is still a lockout.
func TestManagementWithoutSourceNeedsOnlySomeAdmission(t *testing.T) {
	p := managementPolicy([]Rule{{
		ID: "allow-admin-ssh", Priority: 100, Direction: DirectionInbound, Action: ActionAllow,
		Protocol: ProtoTCP, Source: "10.0.0.0/8", Destination: "any", Port: "22",
	}})
	p.Spec.Management[0].Source = ""
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("an allow from some source must satisfy a source-less channel, got %v", vs)
	}

	p.Spec.Rules = []Rule{{
		ID: "allow-dns", Priority: 100, Direction: DirectionOutbound, Action: ActionAllow,
		Protocol: ProtoUDP, Source: "any", Destination: "any", Port: "53",
	}}
	if vs := p.Validate(); !vs.Has(CodeManagementLockout) {
		t.Fatalf("no inbound allow means the channel is cut, got %v", vs)
	}
}
