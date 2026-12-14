package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/policy"
)

func TestApplyRefusesToTouchTheHost(t *testing.T) {
	code, stdout, stderr := invoke(t, "apply", "-f", examplePath(t), "-target", "linux")
	if code != exitUsage {
		t.Fatalf("exit=%d, want %d", code, exitUsage)
	}
	if stdout != "" {
		t.Fatalf("a refusal must not emit a report, got %q", stdout)
	}
	if !strings.Contains(stderr, "refusing to change a host from the CLI") {
		t.Fatalf("stderr=%q", stderr)
	}
	if !strings.Contains(stderr, "platform.Engine.Apply") {
		t.Fatalf("stderr must point at the only sanctioned path, got %q", stderr)
	}
}

func TestApplyDryRunLinuxRendersTheSameScriptTheAgentLoads(t *testing.T) {
	code, stdout, stderr := invoke(t, "apply", "-f", examplePath(t), "-target", "linux", "--dry-run")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	r := decodeReport(t, stdout)
	if !r.OK {
		t.Fatalf("dry-run report must be ok: %+v", r)
	}
	if !strings.Contains(r.Plan, "table inet cg") {
		t.Fatalf("plan is not an nftables script:\n%s", r.Plan)
	}
	if strings.Contains(r.Plan, "flush ruleset") {
		t.Fatal("the plan must never flush the whole ruleset")
	}
	if !strings.Contains(r.Plan, "cg:fingerprint=") {
		t.Fatalf("plan lacks the drift-detection marker:\n%s", r.Plan)
	}
	if !strings.Contains(r.Plan, "ct state established,related accept") {
		t.Fatalf("plan lacks the stateful rule:\n%s", r.Plan)
	}
	if !strings.Contains(r.Note, "no host was changed") {
		t.Fatalf("note=%q", r.Note)
	}
	if r.Target != "linux" || r.Rules != 2 {
		t.Fatalf("report = %+v", r)
	}
}

func TestApplyDryRunWindowsPinsTheDriverProtocol(t *testing.T) {
	code, stdout, stderr := invoke(t, "apply", "-f", examplePath(t), "-target", "windows", "--dry-run")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	r := decodeReport(t, stdout)
	if !r.OK {
		t.Fatalf("dry-run report must be ok: %+v", r)
	}
	plan := r.Plan
	if plan == "" {
		t.Fatal("windows dry run must produce a plan")
	}
	order := []string{"driver.Status", "SnapshotFilters", "ArmWatchdog", "BeginTransaction",
		"InstallFilters", "CommitTransaction", "DisarmWatchdog"}
	last := -1
	for _, want := range order {
		i := strings.Index(plan, want)
		if i < 0 {
			t.Fatalf("plan is missing %s:\n%s", want, plan)
		}
		if i < last {
			t.Fatalf("%s appears out of order in:\n%s", want, plan)
		}
		last = i
	}
	if !strings.Contains(plan, "weight") {
		t.Fatalf("windows plan must show weights:\n%s", plan)
	}
}

func TestApplyDryRunRejectedPolicy(t *testing.T) {
	code, stdout, stderr := invoke(t, "apply", "-f", writePolicy(t, processPolicy), "-target", "linux", "--dry-run")
	if code != exitRejected {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodeReport(t, stdout)
	if r.OK || len(r.Violations) != 1 || r.Violations[0].Code != policy.CodePlatformUnsupported {
		t.Fatalf("report = %+v", r)
	}
	if r.Plan != "" {
		t.Fatal("a refused policy must not produce a plan")
	}
}

func TestApplyDryRunInfersTheLocalTarget(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skipf("no local target on %s", runtime.GOOS)
	}
	code, stdout, stderr := invoke(t, "apply", "-f", examplePath(t), "--dry-run")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	if r := decodeReport(t, stdout); r.Target != runtime.GOOS {
		t.Fatalf("target=%q, want %q", r.Target, runtime.GOOS)
	}
}
