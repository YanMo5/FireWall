package semantic

import (
	"errors"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func TestCompareAcceptsOnlyDeclaredDivergences(t *testing.T) {
	f := oneCase(Expect{Action: Allow})
	f.KnownDivergences = []KnownDivergence{{
		CaseID: "case-one", PacketID: "pkt-one",
		Linux: Allow, Windows: Deny, Tracking: "CG-42", Reason: "documented WFP behaviour",
	}}
	compile := fakeCompile(sameFingerprints(), nil)
	linux := fakeEvaluator{name: "linux", verdict: Verdict{Action: Allow, RuleID: "r1"}}
	windows := fakeEvaluator{name: "windows", verdict: Verdict{Action: Deny}}

	rep, err := f.Compare(compile, linux, windows)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rep.Divergences) != 1 || len(rep.Unexplained) != 0 {
		t.Fatalf("divergences=%v unexplained=%v", rep.Divergences, rep.Unexplained)
	}

	// A declaration without a tracking reference excuses nothing.
	f.KnownDivergences[0].Tracking = "  "
	if rep, _ = f.Compare(compile, linux, windows); len(rep.Unexplained) != 1 {
		t.Fatalf("an untracked declaration must not excuse a divergence: %v", rep.Unexplained)
	}

	// Nor does a declaration whose verdicts do not describe the divergence.
	f.KnownDivergences[0].Tracking = "CG-42"
	f.KnownDivergences[0].Windows = Allow
	if rep, _ = f.Compare(compile, linux, windows); len(rep.Unexplained) != 1 {
		t.Fatalf("a declaration must describe the divergence it excuses: %v", rep.Unexplained)
	}
}

func TestCompareRejectedCases(t *testing.T) {
	conflict := policy.Violations{{Code: policy.CodePriorityConflict, Layer: "L2", Message: "conflict"}}
	f := Fixture{RejectedCases: []RejectedCase{
		{ID: "both-refused", Target: "both", ExpectCodes: []policy.Code{policy.CodePriorityConflict}},
		{ID: "windows-accepts", Target: "windows", ExpectCodes: []policy.Code{policy.CodePriorityConflict}},
		{ID: "missing-code", Target: "linux", ExpectCodes: []policy.Code{policy.CodeUnsupportedV6}},
		{ID: "plain-error", Target: "linux"},
		{ID: "bad-target", Target: "solaris", ExpectCodes: []policy.Code{policy.CodePriorityConflict}},
	}}
	// "plain-error" must be reported as a missing code, because a non-Violations
	// error cannot prove which code fired.
	plain := func(t platform.Target, _ policy.Policy) (platform.CompiledPolicy, error) {
		if t == platform.TargetWindows {
			return platform.CompiledPolicy{}, nil
		}
		if t == platform.TargetLinux {
			return platform.CompiledPolicy{}, errors.New("boom")
		}
		return platform.CompiledPolicy{}, conflict
	}
	f.RejectedCases[3].ExpectCodes = []policy.Code{policy.CodeUnsupportedV6}

	rep, err := f.Compare(plain,
		fakeEvaluator{name: "linux"}, fakeEvaluator{name: "windows"})
	if err != nil {
		t.Fatalf("Compare must not fail on rejected cases: %v", err)
	}
	if rep.RejectedChecked != 5 {
		t.Fatalf("RejectedChecked=%d, want 5 (2 for both + 3 single-target)", rep.RejectedChecked)
	}
	joined := strings.Join(rep.Failures, "\n")
	for _, want := range []string{
		"windows-accepts",
		"compilation unexpectedly succeeded",
		"missing-code",
		"missing codes [schema.unsupported_address_family] in boom",
		"plain-error",
		"unknown target \"solaris\"",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("failures are missing %q:\n%s", want, joined)
		}
	}
	if rep.OK() {
		t.Fatal("rejected-case failures must fail the contract")
	}
}
