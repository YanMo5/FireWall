package semantic

import (
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// fakeEvaluator lets the comparison machinery be tested without the platform
// models: the contract logic must be trustworthy on its own.
type fakeEvaluator struct {
	name    string
	verdict Verdict
}

func (f fakeEvaluator) Name() string { return f.name }

func (f fakeEvaluator) Evaluate(platform.CompiledPolicy, Packet) Verdict { return f.verdict }

// fakeCompile returns a fixed fingerprint, or an error, per target.
func fakeCompile(fps map[platform.Target]string, errs map[platform.Target]error) CompileFunc {
	return func(t platform.Target, _ policy.Policy) (platform.CompiledPolicy, error) {
		if err := errs[t]; err != nil {
			return platform.CompiledPolicy{}, err
		}
		return platform.CompiledPolicy{Platform: t, SemanticFingerprint: fps[t]}, nil
	}
}

// oneCase builds a minimal fixture with a single case and packet.
func oneCase(expect Expect) Fixture {
	return Fixture{
		FixtureVersion: "test",
		Cases: []Case{{
			ID:      "case-one",
			Policy:  policy.Policy{APIVersion: policy.APIVersionV1, Kind: policy.KindPolicy},
			Packets: []CasePacket{{Packet: Packet{ID: "pkt-one", Direction: "inbound", Protocol: "tcp", Src: "10.0.0.1", Dst: "10.0.0.2", Dport: 443}, Expect: expect}},
		}},
	}
}

func sameFingerprints() map[platform.Target]string {
	return map[platform.Target]string{
		platform.TargetLinux:   "sha256:same",
		platform.TargetWindows: "sha256:same",
	}
}

func TestCompareRequiresBothEvaluators(t *testing.T) {
	f := oneCase(Expect{Action: Allow})
	if _, err := f.Compare(fakeCompile(nil, nil), fakeEvaluator{name: "linux"}); err == nil ||
		!strings.Contains(err.Error(), "need both linux and windows") {
		t.Fatalf("err=%v, want a missing-evaluator error", err)
	}
	// The error must name what arrived, which is what keys() is for.
	if _, err := f.Compare(fakeCompile(nil, nil), fakeEvaluator{name: "linux"}, nil); err == nil ||
		!strings.Contains(err.Error(), "nil evaluator") {
		t.Fatalf("err=%v, want a nil-evaluator error", err)
	}
}

func TestComparePassesWhenModelsAgree(t *testing.T) {
	rep, err := oneCase(Expect{Action: Allow, RuleID: "r1"}).Compare(
		fakeCompile(sameFingerprints(), nil),
		fakeEvaluator{name: "linux", verdict: Verdict{Action: Allow, RuleID: "r1"}},
		fakeEvaluator{name: "windows", verdict: Verdict{Action: Allow, RuleID: "r1"}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("report should be ok: %+v", rep)
	}
	if rep.Cases != 1 || rep.Packets != 1 {
		t.Fatalf("counts = %d cases / %d packets", rep.Cases, rep.Packets)
	}
	if rep.FingerprintsByCase["case-one"] != "sha256:same" {
		t.Fatalf("fingerprints = %v", rep.FingerprintsByCase)
	}
}

func TestCompareReportsFingerprintMismatch(t *testing.T) {
	rep, err := oneCase(Expect{Action: Allow}).Compare(
		fakeCompile(map[platform.Target]string{
			platform.TargetLinux:   "sha256:linux",
			platform.TargetWindows: "sha256:windows",
		}, nil),
		fakeEvaluator{name: "linux", verdict: Verdict{Action: Allow}},
		fakeEvaluator{name: "windows", verdict: Verdict{Action: Allow}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.OK() {
		t.Fatal("divergent fingerprints must fail the contract")
	}
	if len(rep.FingerprintMismatch) != 1 ||
		!strings.Contains(rep.FingerprintMismatch[0], "linux sha256:linux != windows sha256:windows") {
		t.Fatalf("fingerprint mismatch = %v", rep.FingerprintMismatch)
	}
}

func TestCompareReportsUndeclaredDivergence(t *testing.T) {
	rep, err := oneCase(Expect{Action: Allow}).Compare(
		fakeCompile(sameFingerprints(), nil),
		fakeEvaluator{name: "linux", verdict: Verdict{Action: Allow, RuleID: "r1"}},
		fakeEvaluator{name: "windows", verdict: Verdict{Action: Deny}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rep.Divergences) != 1 || len(rep.Unexplained) != 1 {
		t.Fatalf("divergences=%v unexplained=%v", rep.Divergences, rep.Unexplained)
	}
	if rep.OK() {
		t.Fatal("an unexplained divergence must fail the contract")
	}
}

func TestCompareReportsExpectationFailures(t *testing.T) {
	rep, err := oneCase(Expect{Action: Deny, RuleID: "r9"}).Compare(
		fakeCompile(sameFingerprints(), nil),
		fakeEvaluator{name: "linux", verdict: Verdict{Action: Allow, RuleID: "r1"}},
		fakeEvaluator{name: "windows", verdict: Verdict{Action: Allow, RuleID: "r1"}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rep.ExpectationFailures) != 1 {
		t.Fatalf("expectation failures = %v", rep.ExpectationFailures)
	}
	if !strings.Contains(rep.ExpectationFailures[0], "want=deny/r9") {
		t.Fatalf("failure must state the expectation: %s", rep.ExpectationFailures[0])
	}
	if rep.OK() {
		t.Fatal("a violated expectation must fail the contract")
	}
}

// "default" is the synthetic default-action verdict; it must compare equal to an
// empty rule ID so a fixture can write `"ruleId": ""` for default verdicts.
func TestCompareNormalizesDefaultRuleID(t *testing.T) {
	rep, err := oneCase(Expect{Action: Deny, RuleID: ""}).Compare(
		fakeCompile(sameFingerprints(), nil),
		fakeEvaluator{name: "linux", verdict: Verdict{Action: Deny, RuleID: "default"}},
		fakeEvaluator{name: "windows", verdict: Verdict{Action: Deny, RuleID: "default"}},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.OK() {
		t.Fatalf(`"default" must normalise to "": %+v`, rep.ExpectationFailures)
	}
}
