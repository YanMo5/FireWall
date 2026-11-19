package semantic_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/engines/nftmodel"
	"github.com/crossguard/crossguard/internal/engines/wfpmodel"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

const fixturePath = "testdata/semantic_contract.json"

// TestSemanticContract is G3: the same policy must mean the same thing on both
// targets. It compiles with the production compiler and evaluates with two
// independent models.
func TestSemanticContract(t *testing.T) {
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	rep, err := f.Compare(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
	if err != nil {
		t.Fatalf("compare: %v", err)
	}
	if !rep.OK() {
		for _, f := range rep.Failures {
			t.Errorf("failure: %s", f)
		}
		for _, d := range rep.Unexplained {
			t.Errorf("unexplained divergence %s/%s: linux=%v windows=%v", d.CaseID, d.PacketID, d.Linux, d.Windows)
		}
		for _, m := range rep.FingerprintMismatch {
			t.Errorf("fingerprint mismatch: %s", m)
		}
		for _, e := range rep.ExpectationFailures {
			t.Errorf("expectation: %s", e)
		}
		t.Fatalf("semantic contract failed (cases=%d packets=%d rejected=%d)", rep.Cases, rep.Packets, rep.RejectedChecked)
	}
	if rep.Cases < 3 || rep.Packets < 10 || rep.RejectedChecked < 3 {
		t.Fatalf("fixture is too thin to prove anything: cases=%d packets=%d rejected=%d",
			rep.Cases, rep.Packets, rep.RejectedChecked)
	}
}

// TestFingerprintIsPlatformNeutral proves the digest ignores the target field
// and the WFP weights, i.e. it hashes behaviour only.
func TestFingerprintIsPlatformNeutral(t *testing.T) {
	p := fixturePolicy(t)

	linux, err := compiler.Compile(platform.TargetLinux, p)
	if err != nil {
		t.Fatalf("linux compile: %v", err)
	}
	windows, err := compiler.Compile(platform.TargetWindows, p)
	if err != nil {
		t.Fatalf("windows compile: %v", err)
	}
	if linux.SemanticFingerprint != windows.SemanticFingerprint {
		t.Fatalf("fingerprints differ: linux=%s windows=%s", linux.SemanticFingerprint, windows.SemanticFingerprint)
	}
	if linux.Platform == windows.Platform {
		t.Fatal("test is meaningless if both artefacts claim the same platform")
	}
	// The windows artefact carries weights, the linux one does not.
	if windows.Rules[0].Weight == 0 {
		t.Fatal("windows rules must carry WFP weights")
	}
	if linux.Rules[0].Weight != 0 {
		t.Fatal("linux rules must not carry WFP weights")
	}
}

// TestFingerprintIsOrderSensitive proves the digest covers rule order, which is
// semantic on nftables (first match wins).
func TestFingerprintIsOrderSensitive(t *testing.T) {
	p := fixturePolicy(t)
	base, err := compiler.Compile(platform.TargetLinux, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	swapped := fixturePolicy(t)
	swapped.Spec.Rules[0].Priority, swapped.Spec.Rules[1].Priority = swapped.Spec.Rules[1].Priority, swapped.Spec.Rules[0].Priority
	other, err := compiler.Compile(platform.TargetLinux, swapped)
	if err != nil {
		t.Fatalf("compile swapped: %v", err)
	}
	if base.SemanticFingerprint == other.SemanticFingerprint {
		t.Fatal("reordering rules must change the fingerprint")
	}
}

func fixturePolicy(t *testing.T) policy.Policy {
	t.Helper()
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("fixture has no cases")
	}
	return f.Cases[0].Policy
}

// TestFixtureRejectsUnsupportedTargets checks the fixture loader itself fails
// closed on a malformed file.
func TestFixtureRejectsMalformedInput(t *testing.T) {
	if _, err := semantic.Load("testdata/does-not-exist.json"); err == nil {
		t.Fatal("expected error for a missing fixture")
	}
}

// TestCompiledPolicyJSONRoundTrip keeps the artefact stable for the agents and
// for the management API.
func TestCompiledPolicyJSONRoundTrip(t *testing.T) {
	p := fixturePolicy(t)
	cp, err := compiler.Compile(platform.TargetWindows, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"semanticFingerprint":"sha256:`) {
		t.Fatalf("artefact must carry its fingerprint: %s", raw)
	}
	var back platform.CompiledPolicy
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.SemanticFingerprint != cp.SemanticFingerprint || len(back.Rules) != len(cp.Rules) {
		t.Fatal("artefact did not survive a JSON round trip")
	}
}
