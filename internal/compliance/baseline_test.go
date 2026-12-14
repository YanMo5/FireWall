package compliance

import (
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/policy"
)

func goodPolicy() policy.Policy {
	return policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "web-tier", Version: 1},
		Spec: policy.Spec{
			DefaultAction: policy.ActionDeny,
			Management: []policy.ManagementEndpoint{{
				Name: "ssh", Protocol: policy.ProtoTCP, Port: "22", Source: "10.0.0.0/8",
			}},
			Services: []policy.Service{{
				Name: "ssh", Priority: 100, Protocol: policy.ProtoTCP, Port: "22",
				AllowFrom: []string{"10.0.0.0/8"},
			}},
			Rules: []policy.Rule{{
				ID: "allow-dns", Priority: 200, Direction: policy.DirectionOutbound,
				Action: policy.ActionAllow, Protocol: policy.ProtoUDP,
				Source: "any", Destination: "any", Port: "53",
			}},
		},
	}
}

func goodFacts() Facts {
	return Facts{
		TLS: true, MTLS: true, AuditOK: true, AuditEntries: 42, Syslog: true,
		Policies: []policy.Policy{goodPolicy()},
		Protection: Protection{
			InvalidDrop: true, SynRate: 200, SourceRate: 50, SourceMaxConns: 200,
			IcmpRate: 100, UDPRate: 200, HTTPRate: 30, MalformedDrop: true, BruteForce: true,
		},
	}
}

func itemByID(t *testing.T, items []Item, id string) Item {
	t.Helper()
	for _, it := range items {
		if it.ID == id {
			return it
		}
	}
	t.Fatalf("no item %s", id)
	return Item{}
}

func TestEvaluateProducesAllTwentyThreeItems(t *testing.T) {
	items := Evaluate(goodFacts())
	if len(items) != 23 {
		t.Fatalf("items = %d, want 23", len(items))
	}
	seen := map[string]bool{}
	for i, it := range items {
		want := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"}[i]
		if it.ID != want {
			t.Fatalf("item %d id = %q, want %q", i, it.ID, want)
		}
		if seen[it.ID] {
			t.Fatalf("duplicate item %s", it.ID)
		}
		seen[it.ID] = true
		if it.Name == "" || it.Evidence == "" {
			t.Fatalf("item %s is missing its name/evidence: %+v", it.ID, it)
		}
		switch it.Status {
		case StatusEnforced, StatusPartial, StatusOff, StatusExternal, StatusUnknown:
		default:
			t.Fatalf("item %s has unknown status %q", it.ID, it.Status)
		}
	}

	// A good deployment: the host-level items that are fully implemented must be
	// enforced, and the L7/HA items must stay external rather than "enforced".
	for _, id := range []string{"1", "2", "3", "9", "16", "17", "19", "21"} {
		if got := itemByID(t, items, id).Status; got != StatusEnforced {
			t.Fatalf("item %s = %s, want enforced (%+v)", id, got, itemByID(t, items, id))
		}
	}
	for _, id := range []string{"11", "12", "13", "14", "22"} {
		if got := itemByID(t, items, id).Status; got != StatusExternal {
			t.Fatalf("item %s = %s, want external", id, got)
		}
	}
	// Process/user dimensions and monthly audit are real gaps, so partial.
	for _, id := range []string{"4", "5"} {
		if got := itemByID(t, items, id).Status; got != StatusPartial {
			t.Fatalf("item %s = %s, want partial", id, got)
		}
	}
}

func TestEvaluateReportsUnknownWithoutPolicies(t *testing.T) {
	items := Evaluate(Facts{TLS: true, AuditOK: true})
	for _, id := range []string{"1", "2", "3", "16"} {
		if got := itemByID(t, items, id).Status; got != StatusUnknown {
			t.Fatalf("item %s = %s, want unknown", id, got)
		}
	}
}

func TestEvaluateReflectsDisabledProtections(t *testing.T) {
	f := goodFacts()
	f.Protection = Protection{}
	f.TLS = false
	f.MTLS = false
	f.AuditOK = false
	f.Syslog = false
	items := Evaluate(f)
	for _, id := range []string{"7", "8", "9", "10", "19", "21"} {
		if got := itemByID(t, items, id).Status; got != StatusOff {
			t.Fatalf("item %s = %s, want off", id, got)
		}
	}
}

func TestEvaluateCountsRiskyExposure(t *testing.T) {
	p := goodPolicy()
	p.Spec.Services = append(p.Spec.Services, policy.Service{
		Name: "mysql", Priority: 110, Protocol: policy.ProtoTCP, Port: "3306",
		AllowFrom: []string{"any"},
	})
	f := goodFacts()
	f.Policies = []policy.Policy{p}
	items := Evaluate(f)
	if got := itemByID(t, items, "2").Status; got != StatusOff {
		t.Fatalf("public database must turn item 2 off, got %s", got)
	}
	if got := itemByID(t, items, "3").Status; got != StatusPartial {
		t.Fatalf("public database must make item 3 partial, got %s", got)
	}
}

func TestAuditPolicyFindsTheObviousMistakes(t *testing.T) {
	p := policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "bad", Version: 1},
		Spec: policy.Spec{
			DefaultAction: policy.ActionAllow,
			Management: []policy.ManagementEndpoint{{
				Protocol: policy.ProtoTCP, Port: "22",
			}},
			Rules: []policy.Rule{
				{ID: "public-ssh", Priority: 10, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "any", Destination: "any", Port: "22"},
				{ID: "public-mysql", Priority: 20, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "0.0.0.0/0", Destination: "any", Port: "3306"},
				{ID: "smtp-out", Priority: 30, Direction: policy.DirectionOutbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "any", Destination: "any", Port: "25"},
				{ID: "any-in", Priority: 40, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoAny, Source: "10.0.0.0/8", Destination: "any", Port: "any"},
			},
		},
	}
	// goodPolicy has no policy-level validation problem here; the lint is not
	// validation. Remove the conflicting rule that L2 would reject so this test
	// stays about the audit only.
	findings := AuditPolicy(p)
	codes := map[string]int{}
	for _, f := range findings {
		codes[f.Code]++
	}
	for _, want := range []string{"default-allow", "public-admin-port", "public-database-port", "high-risk-egress", "management-any-source", "any-port-allow"} {
		if codes[want] == 0 {
			t.Fatalf("missing finding %q in %+v", want, findings)
		}
	}
	if findings[0].Severity != "high" {
		t.Fatalf("high findings must sort first: %+v", findings)
	}
}

func TestAuditAcceptsTheShippedExample(t *testing.T) {
	// The example intentionally exposes HTTPS to any source; it must not be
	// flagged as a database/admin exposure.
	p := goodPolicy()
	findings := AuditPolicy(p)
	for _, f := range findings {
		if f.Code == "public-database-port" || f.Code == "management-any-source" {
			t.Fatalf("clean policy flagged: %+v", f)
		}
	}
	if len(findings) != 0 {
		t.Fatalf("clean policy produced findings: %+v", findings)
	}
	if !strings.Contains(itemByID(t, Evaluate(goodFacts()), "1").Evidence, "deny") {
		t.Fatal("item 1 evidence should name the default action")
	}
}
