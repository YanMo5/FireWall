package archtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFingerprintDoesNotClaimPlatformBaselines guards ADR-0005: the shared
// semantic fingerprint describes policy behaviour only. A platform-only baseline
// in the fingerprint would make every policy differ between targets and break L3.
func TestFingerprintDoesNotClaimPlatformBaselines(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, "internal", "semantic", "semantic.go"))
	if err != nil {
		t.Fatalf("read semantic.go: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "func Fingerprint(")
	if start < 0 {
		t.Fatal("Fingerprint not found")
	}
	end := strings.Index(src[start:], "\n}\n")
	if end < 0 {
		t.Fatal("Fingerprint body not terminated")
	}
	body := src[start : start+end]
	for _, forbidden := range []string{"Baseline", "baseline", "AntiAbuse", "antiAbuse", "cg_src", "cg_conn"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("Fingerprint references %q; platform baselines belong in the artefact (ADR-0005)", forbidden)
		}
	}
}
