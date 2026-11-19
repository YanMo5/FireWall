package archtest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// testPlanPath is the plan this test keeps honest.
const testPlanPath = "docs/test-plan.md"

var (
	planRowRE     = regexp.MustCompile(`^\|\s*(TC-[A-Z]+-\d+)\s*\|`)
	planTestRE    = regexp.MustCompile(`func ((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]*)\(`)
	planRefRE     = regexp.MustCompile("`((?:Test|Fuzz|Benchmark)[A-Za-z0-9_]+)`")
	planFIRE      = regexp.MustCompile(`^### (FI-\d)\b`)
	planGateRE    = regexp.MustCompile(`G[1-4]`)
	planFields    = []string{"注入手段", "观测指标", "通过判据", "失败回退"}
	planMinRows   = 30
	planColumns   = 7
	planOpenPhase = "未闭环"
)

// TestTestPlanIsEvidenceBacked enforces the rule the plan states about itself:
// no test case without a real, named test or an explicit "未闭环" marker, and
// no failure-injection section without all four evidence fields. Without this,
// the plan could drift into a wish list while the numbers in CI look green.
func TestTestPlanIsEvidenceBacked(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, testPlanPath))
	if err != nil {
		t.Fatalf("read %s: %v", testPlanPath, err)
	}
	lines := strings.Split(string(raw), "\n")
	defined := definedTestNames(t)

	// 1. Every TC row: 7 columns, a G1-G4 mapping, and evidence that exists.
	type row struct {
		id     string
		line   int
		gate   string
		proof  string
		fields []string
	}
	var rows []row
	for i, line := range lines {
		m := planRowRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) != planColumns+2 {
			t.Errorf("%s (line %d): has %d cells, want %d", m[1], i+1, len(cells)-2, planColumns)
			continue
		}
		rows = append(rows, row{id: m[1], line: i + 1, gate: cells[7], proof: cells[6], fields: cells})
	}
	if len(rows) < planMinRows {
		t.Fatalf("plan declares %d TC rows, want at least %d: a thinner plan cannot cover the gates", len(rows), planMinRows)
	}

	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.id] {
			t.Errorf("duplicate case id %s", r.id)
		}
		seen[r.id] = true
		if !planGateRE.MatchString(r.gate) {
			t.Errorf("%s (line %d): gate column %q must name at least one of G1-G4", r.id, r.line, strings.TrimSpace(r.gate))
		}
		refs := planRefRE.FindAllStringSubmatch(r.proof, -1)
		if len(refs) == 0 && !strings.Contains(r.proof, planOpenPhase) {
			t.Errorf("%s (line %d): evidence column must name a Test/Fuzz/Benchmark or say %q, got %q",
				r.id, r.line, planOpenPhase, strings.TrimSpace(r.proof))
		}
		for _, ref := range refs {
			if !defined[ref[1]] {
				t.Errorf("%s (line %d) cites %s, which no _test.go file defines", r.id, r.line, ref[1])
			}
		}
	}

	// 2. Every failure-injection section carries the four mandated fields.
	blocks := map[string]string{}
	current := ""
	var b strings.Builder
	for _, line := range lines {
		if m := planFIRE.FindStringSubmatch(line); m != nil {
			if current != "" {
				blocks[current] = b.String()
			}
			current = m[1]
			b.Reset()
			continue
		}
		if strings.HasPrefix(line, "## ") {
			if current != "" {
				blocks[current] = b.String()
			}
			current = ""
			continue
		}
		if current != "" {
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
	if current != "" {
		blocks[current] = b.String()
	}
	for i := 1; i <= 6; i++ {
		id := "FI-" + string(rune('0'+i))
		body, ok := blocks[id]
		if !ok {
			t.Errorf("missing failure-injection section %s (AI_CONTEXT.md acceptance list 1-6)", id)
			continue
		}
		for _, field := range planFields {
			if !strings.Contains(body, field) {
				t.Errorf("%s: missing %q", id, field)
			}
		}
		for _, ref := range planRefRE.FindAllStringSubmatch(body, -1) {
			if !defined[ref[1]] {
				t.Errorf("%s cites %s, which no _test.go file defines", id, ref[1])
			}
		}
	}
}

// definedTestNames collects every Test/Fuzz/Benchmark function declared in the
// module's _test.go files.
func definedTestNames(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := filepath.WalkDir(moduleRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == moduleRoot {
				return nil
			}
			if name := d.Name(); name == ".git" || name == "testdata" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range planTestRE.FindAllStringSubmatch(string(raw), -1) {
			out[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan tests: %v", err)
	}
	if len(out) == 0 {
		t.Fatalf("no test functions found under %s: the scanner is broken, so every citation would be reported missing", moduleRoot)
	}
	return out
}
