package archtest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// failureCardsPath is the failure-injection card set this test keeps honest.
const failureCardsPath = "docs/failure-injection.md"

var (
	failureCardRE = regexp.MustCompile(`^\|\s*(FI-\d\d)\s*\|`)
	// failureForbidden are the phrases the task bans: a card whose acceptance
	// criterion is "should be fine" proves nothing and cannot be audited.
	failureForbidden = []string{"预期正常", "看起来正常", "应该没问题", "大概正常"}
	// failureFaultKinds are the six fault classes the experiment set must cover,
	// and the AI_CONTEXT 13.3 items the set must map back to.
	failureFaultKinds = []string{"崩溃", "僵死", "管理面", "蓝屏", "flowDelete", "漂移"}
	failureMinCards   = 6
	failureColumns    = 7
	failureSections   = []string{
		"## 1. 预设行为",
		"## 2. 实验卡",
		"## 3. 与 AI_CONTEXT 13.3",
		"## 4. 与 G2 的逐项对应",
		"## 5. 失败回退",
		"## 6. 证据留存",
		"## 7. 执行环境与纪律",
	}
)

// TestFailureInjectionCardsAreComplete enforces the three rules the card set
// states about itself: seven public fields per card, an evidence directory for
// every card, and no "expected to be fine" verdicts. It also proves the set still
// covers all six AI_CONTEXT 13.3 scenarios and that every card is listed in both
// the 13.3 coverage table and the G2 mapping table -- a card that exists but is
// never mapped is a card nobody will run.
func TestFailureInjectionCardsAreComplete(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, failureCardsPath))
	if err != nil {
		t.Fatalf("read %s: %v", failureCardsPath, err)
	}
	doc := string(raw)
	cardSection := sectionBetween(t, doc, "## 2. 实验卡", "## 3. ")
	lines := strings.Split(cardSection, "\n")

	var ids []string
	for i, line := range lines {
		m := failureCardRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) != failureColumns+2 {
			t.Errorf("%s (card table line %d): has %d cells, want %d (a bare '|' inside a cell breaks the card table)", m[1], i+1, len(cells)-2, failureColumns)
			continue
		}
		for col := 1; col <= failureColumns; col++ {
			if strings.TrimSpace(cells[col]) == "" {
				t.Errorf("%s (card table line %d): column %d is empty; a card without all seven fields cannot be executed", m[1], i+1, col)
			}
		}
		if !strings.Contains(cells[6], "evidence/") {
			t.Errorf("%s (card table line %d): evidence cell %q must point at evidence/", m[1], i+1, strings.TrimSpace(cells[6]))
		}
		for _, word := range failureForbidden {
			if strings.Contains(line, word) {
				t.Errorf("%s (card table line %d): cards may not be accepted on %q -- every criterion needs a measurement", m[1], i+1, word)
			}
		}
		ids = append(ids, m[1])
	}
	if len(ids) < failureMinCards {
		t.Fatalf("card set has %d cards, want at least %d: the six 13.3 scenarios plus the additions must all be present", len(ids), failureMinCards)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Errorf("duplicate card id %s", id)
		}
		seen[id] = true
	}

	// The six required fault classes must each have a card of their own; prose
	// elsewhere in the document does not count, or a deleted card would still pass.
	for _, kind := range failureFaultKinds {
		if !strings.Contains(cardSection, kind) {
			t.Errorf("no card in the card table covers the required fault class %q", kind)
		}
	}

	// Every card must name the gate it blocks.
	for i, line := range lines {
		if m := failureCardRE.FindStringSubmatch(line); m != nil {
			cells := strings.Split(line, "|")
			if len(cells) == failureColumns+2 && !planGateRE.MatchString(cells[7]) {
				t.Errorf("%s (card table line %d): gate column %q must name at least one of G1-G4", m[1], i+1, strings.TrimSpace(cells[7]))
			}
		}
	}

	for _, section := range failureSections {
		if !strings.Contains(doc, section) {
			t.Errorf("missing section %q", section)
		}
	}

	// Every card must be mapped in the 13.3 coverage table and in the G2 table,
	// and neither table may reference a card that does not exist.
	cardRefRE := regexp.MustCompile(`FI-\d\d`)
	for _, part := range []struct{ name, from, to string }{
		{"13.3 coverage", "## 3. 与 AI_CONTEXT 13.3", "## 4. "},
		{"G2 mapping", "## 4. 与 G2 的逐项对应", "## 5. "},
	} {
		body := sectionBetween(t, doc, part.from, part.to)
		for _, id := range ids {
			if !strings.Contains(body, id) {
				t.Errorf("%s table does not mention card %s", part.name, id)
			}
		}
		for _, ref := range cardRefRE.FindAllString(body, -1) {
			if !seen[ref] {
				t.Errorf("%s table references %s, which has no card in the card table", part.name, ref)
			}
		}
	}

	// The set must stay honest about what is proven: it carries the 13.3 mapping
	// and the explicit "G2 不成立" verdict, so it cannot drift into a claim.
	for _, needle := range []string{"未闭环", "13.3", "G2", "G2 总结论：不成立"} {
		if !strings.Contains(doc, needle) {
			t.Errorf("%s must reference %q", failureCardsPath, needle)
		}
	}

	// Every test the cards cite as existing evidence must really exist; a card that
	// points at a renamed test would silently degrade to "trust me".
	defined := definedTestNames(t)
	for _, ref := range planRefRE.FindAllStringSubmatch(doc, -1) {
		if !defined[ref[1]] {
			t.Errorf("%s cites %s, which no _test.go file defines", failureCardsPath, ref[1])
		}
	}
}

// sectionBetween returns the text between two headings, failing the test when the
// headings are missing or out of order.
func sectionBetween(t *testing.T, doc, from, to string) string {
	t.Helper()
	i := strings.Index(doc, from)
	if i < 0 {
		t.Fatalf("missing heading %q", from)
	}
	rest := doc[i+len(from):]
	j := strings.Index(rest, to)
	if j < 0 {
		t.Fatalf("missing heading %q after %q", to, from)
	}
	return rest[:j]
}
