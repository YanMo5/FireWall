package archtest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// releaseGatesPath is the supply-chain gate plan this test keeps honest.
const releaseGatesPath = "docs/release-gates.md"

var (
	releaseRowRE = regexp.MustCompile(`^\|\s*(RG-\d+)\s*\|`)
	// releaseG4Items is the six-item G4 baseline, spelled exactly as
	// docs/test-plan.md section 7 spells it. A gate table that silently drops one
	// of them is not a supply-chain gate, it is a wish list.
	releaseG4Items = []string{"SBOM", "cosign", "provenance", "安装包/驱动签名", "依赖锁定", "漏洞扫描"}
	// releaseForbidden words may never appear in a gate row: signing, the SBOM and
	// the provenance are release requirements, not bonuses (task constraint).
	releaseForbidden = []string{"可选", "加分", "optional", "best effort", "nice to have"}
	releaseStatuses  = map[string]bool{"未闭环": true, "已闭环": true}
	releaseMinRows   = 14
	releaseColumns   = 7
	releaseSections  = []string{
		"## 3. CI/CD 阶段",
		"## 4. 失败处置流程",
		"## 5. 回滚包与升级/回滚验证",
		"## 6. 与 G4 的映射",
		"## 7. 证据归档与留存",
	}
)

// TestReleaseGatesAreBlocking enforces the two rules the supply-chain plan states
// about itself: every gate row names a G4 sub-item, a concrete evidence location
// and an honest status, and no row can downgrade signing / SBOM / provenance to
// an optional extra. Without this, the plan could describe a release process
// nobody executes while the CI numbers still look green.
func TestReleaseGatesAreBlocking(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, releaseGatesPath))
	if err != nil {
		t.Fatalf("read %s: %v", releaseGatesPath, err)
	}
	lines := strings.Split(string(raw), "\n")

	type row struct {
		id, gate, evidence, status string
		line                       int
	}
	var rows []row
	for i, line := range lines {
		m := releaseRowRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) != releaseColumns+2 {
			t.Errorf("%s (line %d): has %d cells, want %d (a bare '|' inside a cell breaks the table)", m[1], i+1, len(cells)-2, releaseColumns)
			continue
		}
		rows = append(rows, row{
			id:       m[1],
			line:     i + 1,
			gate:     strings.TrimSpace(cells[6]),
			evidence: strings.TrimSpace(cells[5]),
			status:   strings.TrimSpace(cells[7]),
		})
	}
	if len(rows) < releaseMinRows {
		t.Fatalf("plan declares %d gate rows, want at least %d: a shorter table cannot cover the G4 baseline", len(rows), releaseMinRows)
	}

	seen := map[string]bool{}
	covered := map[string]bool{}
	for _, r := range rows {
		if seen[r.id] {
			t.Errorf("duplicate gate id %s", r.id)
		}
		seen[r.id] = true

		if !releaseStatuses[r.status] {
			t.Errorf("%s: status must be 未闭环 or 已闭环, got %q (a gate is never 'partially' passed)", r.id, r.status)
		}
		if !releaseKnownGate(r.gate) {
			t.Errorf("%s: G4 column %q must name one of %v", r.id, r.gate, releaseG4Items)
		}
		for _, item := range releaseG4Items {
			if strings.Contains(r.gate, item) {
				covered[item] = true
			}
		}
		if !strings.Contains(r.evidence, "evidence/") {
			t.Errorf("%s: evidence column %q must name a path under evidence/", r.id, r.evidence)
		}
		for _, word := range releaseForbidden {
			if strings.Contains(strings.ToLower(r.gate+r.evidence+r.status), word) {
				t.Errorf("%s: gate rows may not use %q: signing, the SBOM and the provenance are release blockers", r.id, word)
			}
		}
	}
	for _, item := range releaseG4Items {
		if !covered[item] {
			t.Errorf("no gate row covers G4 sub-item %q", item)
		}
	}

	// The plan is only executable if the failure path, the rollback package and the
	// evidence layout are written down, and if it says out loud that an
	// unprovenanced release is forbidden.
	for _, section := range releaseSections {
		if !strings.Contains(string(raw), section) {
			t.Errorf("missing section %q", section)
		}
	}
	for _, needle := range []string{"resubmit", "禁止发布", "不成立"} {
		if !strings.Contains(string(raw), needle) {
			t.Errorf("%s must state %q: a gate report that never says 'release blocked' cannot block anything", releaseGatesPath, needle)
		}
	}
}

// TestNoSuppressedCIGates keeps the workflows from quietly softening a gate.
// A signed-artifact pipeline whose signing step is allowed to fail is worse than
// no pipeline: it produces evidence that looks like proof.
func TestNoSuppressedCIGates(t *testing.T) {
	dir := filepath.Join(moduleRoot, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	var patterns = []struct {
		re  *regexp.Regexp
		why string
	}{
		{regexp.MustCompile(`continue-on-error\s*:\s*true`), "continue-on-error: true turns a failing gate into a green one"},
		{regexp.MustCompile(`\|\|\s*true\b`), "`|| true` swallows the exit code of the command it is appended to"},
		{regexp.MustCompile(`set\s+\+e\b`), "`set +e` disables fail-fast in a multi-command step"},
	}

	scanned := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if ext := filepath.Ext(e.Name()); ext != ".yml" && ext != ".yaml" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		scanned++
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, p := range patterns {
				if p.re.MatchString(line) {
					t.Errorf("%s:%d: %s", e.Name(), i+1, p.why)
				}
			}
		}
	}
	if scanned == 0 {
		t.Fatalf("no workflow files found under %s: the scanner is broken, so every gate would look clean", dir)
	}
}

func releaseKnownGate(gate string) bool {
	for _, item := range releaseG4Items {
		if strings.Contains(gate, item) {
			return true
		}
	}
	return false
}
