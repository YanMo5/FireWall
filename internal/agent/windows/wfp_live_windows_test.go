//go:build windows

package windows

import (
	"os"
	"testing"
)

// TestOpenUserlandWFPRefusesWithoutPrivilege is an opt-in smoke test: it opens
// the real WFP engine and asserts the failure is clean when the process is not
// elevated. Set CROSSGUARD_WFP_LIVE=1 to run it. It never installs a filter.
func TestOpenUserlandWFPRefusesWithoutPrivilege(t *testing.T) {
	if os.Getenv("CROSSGUARD_WFP_LIVE") != "1" {
		t.Skip("set CROSSGUARD_WFP_LIVE=1 to exercise the real WFP engine")
	}
	e, err := OpenUserlandWFP(t.TempDir())
	if err == nil {
		_ = e.Close()
		t.Skip("running elevated: provider/sublayer creation succeeded; no filter was installed")
	}
	t.Logf("WFP engine refused cleanly: %v", err)
}
