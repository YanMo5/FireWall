package semantic_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/engines/nftmodel"
	"github.com/crossguard/crossguard/internal/engines/wfpmodel"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// TestMatrixHasNoUnexplainedDiff is the L3 gate at fixture level: every valid
// case is sampled along its own decision boundaries and both models must agree
// on every sampled packet.
func TestMatrixHasNoUnexplainedDiff(t *testing.T) {
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	rep, err := f.Matrix(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	if !rep.OK() {
		body, _ := json.MarshalIndent(rep, "", "  ")
		t.Fatalf("L3 sampling found a semantic drift; it is never waived:\n%s", body)
	}
	// A gate that samples nothing would pass vacuously.
	if rep.Cases < 4 || rep.Points < 200 {
		t.Fatalf("sampling set is too small to be meaningful: %d cases, %d points", rep.Cases, rep.Points)
	}
}

// TestMatrixCoversTheMandatedCategories proves the generator really exercises
// the four fixture categories L3 is specified for. Without this, a generator
// regression (e.g. no CIDR edges) would silently weaken the gate.
func TestMatrixCoversTheMandatedCategories(t *testing.T) {
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	want := map[string]string{
		"cidr-boundary-overlap":             "source CIDR edge",
		"port-range-endpoints":              "port/protocol/direction/state grid",
		"fragmented-subsequent-fail-closed": "fragmentation fail-closed",
		"state-timing-reconnect":            "port/protocol/direction/state grid",
	}
	for _, c := range f.Cases {
		why, ok := want[c.ID]
		if !ok {
			continue
		}
		points := semantic.GenerateMatrix(c.Policy)
		found := false
		for _, p := range points {
			if p.Why == why {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("case %s: no sampled point of kind %q", c.ID, why)
		}
		delete(want, c.ID)
	}
	if len(want) != 0 {
		t.Fatalf("fixture lost mandated cases: %v", want)
	}
}

// TestMatrixIsDeterministic keeps the gate reproducible: a diff must be
// explainable by the models, not by the order in which points were generated.
func TestMatrixIsDeterministic(t *testing.T) {
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	first, err := f.Matrix(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	second, err := f.Matrix(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	if first.Points != second.Points || len(first.Diffs) != len(second.Diffs) {
		t.Fatalf("matrix is not deterministic: %d/%d points", first.Points, second.Points)
	}
	ptsA, _ := json.Marshal(semantic.GenerateMatrix(f.Cases[0].Policy))
	ptsB, _ := json.Marshal(semantic.GenerateMatrix(f.Cases[0].Policy))
	if string(ptsA) != string(ptsB) {
		t.Fatal("GenerateMatrix must produce identical output for identical input")
	}
}

// driftingEvaluator simulates a platform model that drifted: it answers allow
// for one port that no rule allows. The matrix must catch it, and it must not be
// possible to waive the finding through the fixture's known-divergence list.
type driftingEvaluator struct {
	base semantic.Evaluator
}

func (d driftingEvaluator) Name() string { return "windows" }

func (d driftingEvaluator) Evaluate(p platform.CompiledPolicy, pkt semantic.Packet) semantic.Verdict {
	if pkt.Dport == 8081 {
		return semantic.Verdict{Action: semantic.Allow, RuleID: "drifted"}
	}
	return d.base.Evaluate(p, pkt)
}

func TestMatrixCatchesAPlatformDrift(t *testing.T) {
	f, err := semantic.Load(fixturePath)
	if err != nil {
		t.Fatalf("load fixture: %v", err)
	}
	rep, err := f.Matrix(compiler.Compile, nftmodel.Evaluator{}, driftingEvaluator{base: wfpmodel.Evaluator{}})
	if err != nil {
		t.Fatalf("matrix: %v", err)
	}
	if rep.OK() {
		t.Fatal("matrix passed although one model drifted; the L3 gate is not effective")
	}
	var hit, denied bool
	for _, d := range rep.Diffs {
		if d.CaseID != "port-range-endpoints" || !strings.Contains(d.PointID, "dp=8081") {
			continue
		}
		hit = true
		if d.Windows.RuleID != "drifted" {
			t.Fatalf("unexpected windows verdict on the drifted point: %v", d.Windows)
		}
		if d.Linux.Action == semantic.Deny && d.Linux.RuleID == "default" {
			denied = true
		}
	}
	if !hit {
		t.Fatalf("drift on port 8081 was not reported: %+v", rep.Diffs)
	}
	if !denied {
		t.Fatalf("the matrix never exercised the default-deny side of the off-by-one: %+v", rep.Diffs)
	}
}
