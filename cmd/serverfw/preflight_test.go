package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

func decodePreflight(t *testing.T, out string) preflightReport {
	t.Helper()
	var r preflightReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("stdout is not a preflight report: %v\n%s", err, out)
	}
	return r
}

// TestPreflightProvesLayersOneToThree is the happy path: the shipped example
// passes L1/L2 and the L3 differential sampling, and the report names every
// layer that actually ran.
func TestPreflightProvesLayersOneToThree(t *testing.T) {
	code, stdout, stderr := invoke(t, "preflight", "-f", examplePath(t))
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodePreflight(t, stdout)
	if !r.OK {
		t.Fatalf("report should be ok: %+v", r)
	}
	if r.Command != "preflight" {
		t.Fatalf("command=%q", r.Command)
	}
	if got := strings.Join(r.Layers, ","); got != "L1,L2,L3" {
		t.Fatalf("layers=%q, want L1,L2,L3 (L4 must not be claimed without running nft)", got)
	}
	if r.Matrix == nil {
		t.Fatal("L3 report missing: sampling must be part of the gate")
	}
	if r.Matrix.Cases != 1 || r.Matrix.Points < 30 {
		t.Fatalf("matrix did not sample the policy: %+v", r.Matrix)
	}
	if !r.Matrix.OK() {
		t.Fatalf("matrix reported a drift for a valid example: %+v", r.Matrix)
	}
	if r.L4 != nil {
		t.Fatal("L4 must stay unreported unless -l4 actually ran nft --check")
	}
	if r.SemanticFingerprint == "" || r.Rules == 0 {
		t.Fatalf("report must carry the artefact identity: %+v", r)
	}
}

// TestPreflightRefusesAtL1BeforeSampling proves the layering: a malformed
// document is refused as L1/L2 and never reaches the cross-target stage.
func TestPreflightRefusesAtL1BeforeSampling(t *testing.T) {
	code, stdout, stderr := invoke(t, "preflight", "-f", writePolicy(t, withFirstRulePort(t, exampleBody(t), "8080-8000")))
	if code != exitRejected {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodePreflight(t, stdout)
	if r.OK {
		t.Fatal("a refused document must not be reported ok")
	}
	if r.Matrix != nil || r.L4 != nil {
		t.Fatalf("L3/L4 must not run after an L1/L2 refusal: %+v", r)
	}
	if len(r.Layers) != 0 {
		t.Fatalf("no layer was proven, got %v", r.Layers)
	}
	if len(r.Violations) == 0 || r.Violations[0].Layer != "L1" {
		t.Fatalf("expected an L1 violation, got %+v", r.Violations)
	}
}

// TestPreflightRefusesPolicyTheTargetCannotExpress covers the per-target gate:
// the document is well formed, but nftables cannot select on the process image,
// so publish is refused instead of silently dropping the selector.
func TestPreflightRefusesPolicyTheTargetCannotExpress(t *testing.T) {
	code, stdout, stderr := invoke(t, "preflight", "-f", writePolicy(t, processPolicy))
	if code != exitRejected {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodePreflight(t, stdout)
	if r.OK || r.Matrix != nil {
		t.Fatalf("refused policy must stop before sampling: %+v", r)
	}
	if len(r.Violations) == 0 || r.Violations[0].Code != policy.CodePlatformUnsupported {
		t.Fatalf("expected %s, got %+v", policy.CodePlatformUnsupported, r.Violations)
	}
	if !strings.Contains(r.Note, "refused for target linux") {
		t.Fatalf("note must name the refusing target: %q", r.Note)
	}
}

// TestPreflightRefusesAtL3WhenTheMatrixDrifts is the anti-regression test for the
// gate itself: when the two models disagree the report fails and names a diff.
func TestPreflightRefusesAtL3WhenTheMatrixDrifts(t *testing.T) {
	p := loadExamplePolicy(t)
	mrep := semantic.MatrixReport{
		Cases: 1, Points: 2,
		Diffs: []semantic.MatrixDiff{{
			CaseID: p.Metadata.Name, PointID: "x", Why: "synthetic",
			Linux:   semantic.Verdict{Action: semantic.Deny, RuleID: "default"},
			Windows: semantic.Verdict{Action: semantic.Allow, RuleID: "allow-https"},
		}},
	}
	if mrep.OK() {
		t.Fatal("a report with diffs must never be OK")
	}
	// The CLI maps that report to a refusal; verify the mapping directly so the
	// test does not depend on a real platform bug being present.
	if note := l3RefusalNote(mrep); !strings.Contains(note, "L3") || !strings.Contains(note, "1 sampled") {
		t.Fatalf("unexpected L3 refusal note: %q", note)
	}
}

func exampleBody(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(examplePath(t))
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	return string(raw)
}

// withFirstRulePort rewrites the first rule's port in a decoded copy of the
// example, so the L1 test does not depend on the file's exact formatting.
func withFirstRulePort(t *testing.T, body, port string) string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("decode example: %v", err)
	}
	spec, ok := doc["spec"].(map[string]any)
	if !ok {
		t.Fatal("example has no spec object")
	}
	rules, ok := spec["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatal("example has no rules")
	}
	first, ok := rules[0].(map[string]any)
	if !ok {
		t.Fatal("example rule is not an object")
	}
	first["port"] = port
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encode mutant: %v", err)
	}
	return string(raw)
}

func loadExamplePolicy(t *testing.T) policy.Policy {
	t.Helper()
	p, err := loadPolicy(examplePath(t))
	if err != nil {
		t.Fatalf("load example: %v", err)
	}
	return p
}
