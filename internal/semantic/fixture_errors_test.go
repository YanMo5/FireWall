package semantic

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

// errCompile stands in for a compiler that rejects the policy.
var errCompile = errors.New("boom")

func TestCompareReportsCompileFailures(t *testing.T) {
	rep, err := oneCase(Expect{Action: Allow}).Compare(
		fakeCompile(nil, map[platform.Target]error{platform.TargetLinux: errCompile}),
		fakeEvaluator{name: "linux"}, fakeEvaluator{name: "windows"})
	if err != nil {
		t.Fatalf("Compare must report, not fail: %v", err)
	}
	if len(rep.Failures) != 1 || !strings.Contains(rep.Failures[0], "case case-one: linux compile: boom") {
		t.Fatalf("failures = %v", rep.Failures)
	}
	if rep.Packets != 0 {
		t.Fatalf("a case that failed to compile must not be evaluated: packets=%d", rep.Packets)
	}
}

func TestLoadRejectsMalformedFixtures(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return path
	}

	if _, err := Load(filepath.Join(dir, "absent.json")); err == nil ||
		!strings.Contains(err.Error(), "read fixture") {
		t.Fatalf("missing file: err=%v", err)
	}
	if _, err := Load(write("broken.json", `{"cases":`)); err == nil ||
		!strings.Contains(err.Error(), "parse fixture") {
		t.Fatalf("broken JSON: err=%v", err)
	}
	if _, err := Load(write("empty.json", `{"fixtureVersion":"1"}`)); err == nil ||
		!strings.Contains(err.Error(), errEmptyFixture.Error()) {
		t.Fatalf("empty fixture: err=%v", err)
	}
	if _, err := Load(write("noid.json", `{"cases":[{"rationale":"x"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "case without id") {
		t.Fatalf("case without id: err=%v", err)
	}
	if _, err := Load(write("blankid.json", `{"cases":[{"id":"   "}]}`)); err == nil ||
		!strings.Contains(err.Error(), "case without id") {
		t.Fatalf("whitespace-only id: err=%v", err)
	}
	if _, err := Load(write("dupe.json", `{"cases":[{"id":"a"},{"id":"a"}]}`)); err == nil ||
		!strings.Contains(err.Error(), `duplicate case id "a"`) {
		t.Fatalf("duplicate id: err=%v", err)
	}
	// An accepted divergence without a tracking reference is a fixture bug.
	if _, err := Load(write("untracked.json",
		`{"cases":[{"id":"a"}],"knownDivergences":[{"caseId":"a","packetId":"p"}]}`)); err == nil ||
		!strings.Contains(err.Error(), "no tracking reference") {
		t.Fatalf("untracked divergence: err=%v", err)
	}
	// A rejected-only fixture is legal.
	if _, err := Load(write("rejected.json",
		`{"rejectedCases":[{"id":"r","target":"both","expectCodes":["schema.invalid_cidr"]}]}`)); err != nil {
		t.Fatalf("rejected-only fixture must load: %v", err)
	}
}
