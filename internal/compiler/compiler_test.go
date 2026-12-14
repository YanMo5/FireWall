package compiler

import (
	"errors"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func samplePolicy() policy.Policy {
	return policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "branch-office", Version: 5},
		Spec: policy.Spec{
			DefaultAction: policy.ActionDeny,
			Rules: []policy.Rule{
				{ID: "allow-https", Priority: 100, Direction: policy.DirectionInbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoTCP, Source: "any", Destination: "any", Port: "443"},
				{ID: "allow-dns", Priority: 200, Direction: policy.DirectionOutbound, Action: policy.ActionAllow,
					Protocol: policy.ProtoUDP, Source: "any", Destination: "any", Port: "53"},
			},
		},
	}
}

func TestCompileRejectsUnknownTarget(t *testing.T) {
	if _, err := Compile("freebsd", samplePolicy()); err == nil {
		t.Fatal("expected error for unknown target")
	}
}

func TestCompileIsDeterministic(t *testing.T) {
	first, err := Compile(platform.TargetWindows, samplePolicy())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	second, err := Compile(platform.TargetWindows, samplePolicy())
	if err != nil {
		t.Fatalf("compile again: %v", err)
	}
	if first.SemanticFingerprint != second.SemanticFingerprint || first.SourceChecksum != second.SourceChecksum {
		t.Fatal("compilation must be deterministic")
	}
	for i := range first.Rules {
		a, b := first.Rules[i], second.Rules[i]
		if a.ID != b.ID || a.Weight != b.Weight || a.Source != b.Source || a.Destination != b.Destination {
			t.Fatalf("rule %d differs between runs: %+v vs %+v", i, a, b)
		}
	}
}

func TestCompileOrdersRulesByPriority(t *testing.T) {
	p := samplePolicy()
	p.Spec.Rules[0].Priority = 500
	p.Spec.Rules[1].Priority = 100

	cp, err := Compile(platform.TargetWindows, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.Rules[0].ID != "allow-dns" {
		t.Fatalf("lowest priority must come first, got %s", cp.Rules[0].ID)
	}
	if cp.Rules[0].Weight <= cp.Rules[1].Weight {
		t.Fatal("weights must decrease with order so WFP evaluates the same sequence")
	}
}

func TestCompileNormalisesAddresses(t *testing.T) {
	p := samplePolicy()
	p.Spec.Rules[0].Source = "10.1.2.3/8"
	cp, err := Compile(platform.TargetLinux, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.Rules[0].Source != "10.0.0.0/8" {
		t.Fatalf("source not normalised: %s", cp.Rules[0].Source)
	}
	if cp.Rules[0].Destination != "0.0.0.0/0" {
		t.Fatalf("wildcard destination not normalised: %s", cp.Rules[0].Destination)
	}
}

func TestLinuxRejectsProcessRules(t *testing.T) {
	p := samplePolicy()
	p.Spec.Rules[0].Process = "/usr/bin/curl"

	_, err := Linux(p)
	if err == nil {
		t.Fatal("the linux target must not silently drop a process selector")
	}
	var vs policy.Violations
	if !errors.As(err, &vs) {
		t.Fatalf("expected policy.Violations, got %T", err)
	}
	if !vs.Has(policy.CodePlatformUnsupported) {
		t.Fatalf("expected semantics.platform_unsupported, got %v", vs)
	}
	for _, v := range vs {
		if v.Code == policy.CodePlatformUnsupported {
			if v.Layer != "L3" {
				t.Fatalf("expected layer L3, got %q", v.Layer)
			}
			if v.Code.Status() != 422 {
				t.Fatalf("platform rejection must map to 422, got %d", v.Code.Status())
			}
		}
	}
}

// TestUserRulesAreRefusedByBothTargets keeps the reserved identity dimension
// honest: it is modelled and validated, but no data plane implements it yet, so
// compiling it would produce a rule that applies to every user.
func TestUserRulesAreRefusedByBothTargets(t *testing.T) {
	for _, tc := range []struct {
		target platform.Target
		label  string
	}{
		{platform.TargetLinux, "linux"},
		{platform.TargetWindows, "windows"},
	} {
		p := samplePolicy()
		p.Spec.Rules[0].User = "svc_payments"
		_, err := Compile(tc.target, p)
		if err == nil {
			t.Fatalf("%s: a user selector must not be compiled away", tc.label)
		}
		var vs policy.Violations
		if !errors.As(err, &vs) {
			t.Fatalf("%s: expected policy.Violations, got %T", tc.label, err)
		}
		if !vs.Has(policy.CodePlatformUnsupported) {
			t.Fatalf("%s: expected semantics.platform_unsupported, got %v", tc.label, vs)
		}
	}
}

// TestWindowsRejectsProcessRules keeps the Windows target honest: the driver has
// no ALE_APP_ID condition, so a process-scoped rule would be enforced for every
// image. Refusing is the only option that does not widen the policy.
func TestWindowsRejectsProcessRules(t *testing.T) {
	p := samplePolicy()
	p.Spec.Rules[0].Process = "C:\\Program Files\\curl\\curl.exe"

	_, err := WFP(p)
	if err == nil {
		t.Fatal("the windows target must not accept a process selector it cannot enforce")
	}
	var vs policy.Violations
	if !errors.As(err, &vs) {
		t.Fatalf("expected policy.Violations, got %T", err)
	}
	if !vs.Has(policy.CodePlatformUnsupported) {
		t.Fatalf("expected semantics.platform_unsupported, got %v", vs)
	}
	for _, v := range vs {
		if v.Code == policy.CodePlatformUnsupported {
			if v.Layer != "L3" {
				t.Fatalf("expected layer L3, got %q", v.Layer)
			}
			if v.Code.Status() != 422 {
				t.Fatalf("platform rejection must map to 422, got %d", v.Code.Status())
			}
		}
	}
}

func TestCompileSurfacesValidationViolations(t *testing.T) {
	p := samplePolicy()
	p.Spec.DefaultAction = ""
	p.Metadata.Version = 0

	for _, target := range []platform.Target{platform.TargetLinux, platform.TargetWindows} {
		_, err := Compile(target, p)
		if err == nil {
			t.Fatalf("%s: expected validation error", target)
		}
		var vs policy.Violations
		if !errors.As(err, &vs) {
			t.Fatalf("%s: expected policy.Violations, got %T", target, err)
		}
		if !vs.Has(policy.CodeMissingField) {
			t.Fatalf("%s: expected schema.missing_field, got %v", target, vs)
		}
	}
}

func TestCompiledPolicyCarriesProvenance(t *testing.T) {
	cp, err := Compile(platform.TargetLinux, samplePolicy())
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cp.SemanticFingerprint == "" || cp.SourceChecksum == "" {
		t.Fatal("artefact must carry both fingerprints")
	}
	if cp.PolicyName != "branch-office" || cp.Version != 5 || cp.Platform != platform.TargetLinux {
		t.Fatalf("artefact metadata wrong: %+v", cp)
	}
	if !cp.Stateful {
		t.Fatal("connection tracking is part of the contract on both targets")
	}
}

// TestCompileExpandsAndCarriesTheServiceCatalog: the catalog is enforced by the
// generated rules, and the artefact also keeps a human-readable copy. Both must
// survive compilation because the console and the exposure API read the latter.
func TestCompileExpandsAndCarriesTheServiceCatalog(t *testing.T) {
	p := samplePolicy()
	p.Spec.Rules = nil
	p.Spec.Services = []policy.Service{
		{Name: "ssh", Priority: 100, Protocol: policy.ProtoTCP, Port: "22",
			AllowFrom: []string{"10.0.0.0/8", "192.0.2.0/24"}, Log: true},
		{Name: "https", Priority: 110, Protocol: policy.ProtoTCP, Port: "443-444",
			AllowFrom: []string{"any"}},
	}

	linux, err := Compile(platform.TargetLinux, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if len(linux.Rules) != 3 {
		t.Fatalf("rules = %d, want 2 sources + 1 https rule", len(linux.Rules))
	}
	if linux.Rules[0].ID != "svc-ssh-1" || linux.Rules[0].Source != "10.0.0.0/8" || !linux.Rules[0].Log {
		t.Fatalf("first expanded rule = %+v", linux.Rules[0])
	}
	if linux.Rules[1].ID != "svc-ssh-2" {
		t.Fatalf("second expanded rule = %+v", linux.Rules[1])
	}
	if len(linux.Services) != 2 {
		t.Fatalf("artefact services = %+v", linux.Services)
	}
	if linux.Services[1].PortMin != 443 || linux.Services[1].PortMax != 444 || linux.Services[1].Sources[0] != "any" {
		t.Fatalf("https artefact = %+v", linux.Services[1])
	}

	windows, err := Compile(platform.TargetWindows, p)
	if err != nil {
		t.Fatalf("windows compile: %v", err)
	}
	if linux.SemanticFingerprint != windows.SemanticFingerprint {
		t.Fatal("the catalog must not introduce a target-specific fingerprint")
	}
	if windows.Rules[0].Weight == 0 {
		t.Fatal("windows rules need weights")
	}
}
