package policy

import (
	"strings"
	"testing"
)

// catalogPolicy has no hand-written rules: everything it exposes must come from
// the service catalog.
func catalogPolicy() Policy {
	p := validPolicy()
	p.Spec.Rules = nil
	p.Spec.Services = []Service{{
		Name: "ssh", Priority: 100, Protocol: ProtoTCP, Port: "22",
		AllowFrom: []string{"10.0.0.0/8"}, Log: true,
	}}
	return p
}

func TestCatalogExpandsIntoInboundAllowRules(t *testing.T) {
	p := catalogPolicy()
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("a catalog-only policy must validate: %v", vs)
	}

	expanded := p.Expanded()
	if len(expanded.Spec.Rules) != 1 {
		t.Fatalf("expanded rules = %d, want 1: %v", len(expanded.Spec.Rules), expanded.Spec.Rules)
	}
	r := expanded.Spec.Rules[0]
	if r.ID != "svc-ssh" {
		t.Fatalf("generated rule id = %q, want svc-ssh", r.ID)
	}
	if r.Direction != DirectionInbound || r.Action != ActionAllow {
		t.Fatalf("catalog rules must be inbound allows, got %s/%s", r.Direction, r.Action)
	}
	if r.Source != "10.0.0.0/8" || r.Port != "22" || r.Protocol != ProtoTCP || !r.Log {
		t.Fatalf("generated rule lost a field: %+v", r)
	}
	if len(expanded.Spec.Services) != 0 {
		t.Fatal("Expanded must consume the catalog so it is idempotent")
	}
	if again := expanded.Expanded(); len(again.Spec.Rules) != 1 {
		t.Fatal("Expanded is not idempotent")
	}
}

func TestCatalogMultiSourceGetsDistinctIDs(t *testing.T) {
	p := validPolicy()
	p.Spec.Rules = nil
	p.Spec.Services = []Service{{
		Name: "https", Priority: 110, Protocol: ProtoTCP, Port: "443",
		AllowFrom: []string{"192.0.2.0/24", "198.51.100.0/24"},
	}}
	if vs := p.Validate(); len(vs) != 0 {
		t.Fatalf("disjoint sources must not conflict: %v", vs)
	}
	rules := p.Expanded().Spec.Rules
	if len(rules) != 2 {
		t.Fatalf("rules = %d, want one per source", len(rules))
	}
	if rules[0].ID != "svc-https-1" || rules[1].ID != "svc-https-2" {
		t.Fatalf("unexpected ids: %q, %q", rules[0].ID, rules[1].ID)
	}
}

func TestCatalogValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Service)
		want    Code
		message string
	}{
		{"missing-sources", func(s *Service) { s.AllowFrom = nil }, CodeMissingField, "allowFrom"},
		{"bad-source", func(s *Service) { s.AllowFrom = []string{"10.0.0.0/33"} }, CodeInvalidCIDR, "allowFrom"},
		{"any-port", func(s *Service) { s.Port = "any" }, CodeInvalidPort, "port"},
		{"bad-name", func(s *Service) { s.Name = "SSH:prod" }, CodeInvalidValue, "name"},
		{"protocol-any", func(s *Service) { s.Protocol = ProtoAny }, CodeInvalidValue, "protocol"},
		{"priority", func(s *Service) { s.Priority = 0 }, CodeInvalidValue, "priority"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := catalogPolicy()
			tc.mutate(&p.Spec.Services[0])
			vs := p.Validate()
			if !vs.Has(tc.want) {
				t.Fatalf("expected %s, got %v", tc.want, vs)
			}
			if !strings.Contains(vs.Error(), tc.message) {
				t.Fatalf("finding should name %q: %s", tc.message, vs.Error())
			}
		})
	}
}

func TestCatalogRejectsDuplicateNames(t *testing.T) {
	p := catalogPolicy()
	p.Spec.Services = append(p.Spec.Services, p.Spec.Services[0])
	if vs := p.Validate(); !vs.Has(CodeDuplicateService) {
		t.Fatalf("expected schema.duplicate_service, got %v", vs)
	}
	if CodeDuplicateService.Layer() != "L1" {
		t.Fatalf("duplicate service must be reported as L1, got %s", CodeDuplicateService.Layer())
	}
}

func TestCatalogCannotShadowAHandWrittenRuleID(t *testing.T) {
	p := catalogPolicy()
	p.Spec.Rules = []Rule{{
		ID: "svc-ssh", Priority: 200, Direction: DirectionInbound, Action: ActionDeny,
		Protocol: ProtoTCP, Source: "any", Destination: "any", Port: "22",
	}}
	if vs := p.Validate(); !vs.Has(CodeDuplicateID) {
		t.Fatalf("a rule claiming the generated id must be a duplicate, got %v", vs)
	}
}

// TestCatalogParticipatesInL2 proves the catalog is not documentation: a service
// that is shadowed by an earlier broad deny is reported like any dead rule.
func TestCatalogParticipatesInL2(t *testing.T) {
	p := catalogPolicy()
	p.Spec.Rules = []Rule{{
		ID: "deny-everything", Priority: 10, Direction: DirectionInbound, Action: ActionDeny,
		Protocol: ProtoAny, Source: "any", Destination: "any", Port: "any",
	}}
	vs := p.Validate()
	if !vs.Has(CodeUnreachableRule) {
		t.Fatalf("a service behind a broad deny is unreachable, got %v", vs)
	}
}
