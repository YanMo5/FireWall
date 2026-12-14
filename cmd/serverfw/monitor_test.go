package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMonitorPrintsTrafficSamples pins the operator-facing view: one sample from a
// counter fixture, and the documented table shape.
func TestMonitorPrintsTrafficSamples(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "dev")
	fixture := "h1\nh2\n  eth0: 5000000 4000 0 0 0 0 0 0 2000000 1500 0 0 0 0 0 0\n"
	if err := os.WriteFile(proc, []byte(fixture), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	code, stdout, stderr := invoke(t, "monitor", "-proc", proc, "-count", "1", "-interval", "10ms")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	for _, want := range []string{"INTERFACE", "eth0", "TOTAL", "RX/s"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("monitor output is missing %q:\n%s", want, stdout)
		}
	}
}

// TestMonitorRejectsABadInterval pins flag validation.
func TestMonitorRejectsABadInterval(t *testing.T) {
	if code, _, _ := invoke(t, "monitor", "-interval", "0s"); code != exitUsage {
		t.Fatalf("exit=%d, want %d", code, exitUsage)
	}
}
