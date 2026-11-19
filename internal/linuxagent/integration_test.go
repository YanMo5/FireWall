//go:build integration

package linuxagent

// This file is the real-host half of the protocol: it is excluded from the
// default build by the "integration" tag and only runs where a kernel, nft and
// systemd actually exist. Everything else in this package injects a Runner; this
// test does not, which is the point.
//
//	crossguard integration runbook:
//	  go test -c -tags integration -o /tmp/cg.test ./internal/linuxagent
//	  /tmp/cg.test -test.v -test.run TestRealKernelSafeApply

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// TestRealKernelSafeApply drives prepare -> apply -> confirm -> drift -> rollback
// against the host it runs on.
func TestRealKernelSafeApply(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: nft and systemd-run require it")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Skip("needs systemd as PID 1")
	}
	if _, err := exec.LookPath("/usr/sbin/nft"); err != nil {
		t.Skip("needs /usr/sbin/nft")
	}

	p := policy.Policy{
		APIVersion: policy.APIVersionV1,
		Kind:       policy.KindPolicy,
		Metadata:   policy.Metadata{Name: "integration-live", Version: 1},
		Spec: policy.Spec{
			DefaultAction: policy.ActionDeny,
			Rules: []policy.Rule{{
				ID: "allow-tcp-22", Priority: 100, Direction: policy.DirectionInbound,
				Action: policy.ActionAllow, Protocol: policy.ProtoTCP,
				Source: "any", Destination: "any", Port: "22",
			}},
		},
	}
	cp, err := compiler.Compile(platform.TargetLinux, p)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// The agent-side probe is mandatory: without it ProbeManagementReachability
	// refuses, which is the behaviour the previous run of this test demonstrated
	// (apply refused, rollback left armed).
	plane, err := NewNftPlane(Options{
		Runner: ExecRunner{},
		Probe:  platform.ProbeFunc(func(context.Context) error { return nil }),
	})
	if err != nil {
		t.Fatalf("plane: %v", err)
	}
	ctx := context.Background()

	ev, err := plane.PrepareSafeApply(ctx, cp)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if !ev.Armed || ev.TimerUnit != RollbackTimer || ev.RollbackRef == "" {
		t.Fatalf("prepare evidence = %+v", ev)
	}
	if !ev.FireAt.Time().After(time.Now()) {
		t.Fatalf("the armed deadline is in the past: %s", ev.FireAt.Time())
	}
	out, err := exec.Command("systemctl", "is-active", RollbackTimer).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "active" {
		t.Fatalf("the timer is not actually armed: %q %v", out, err)
	}

	engine, err := platform.NewEngine(plane, platform.Options{
		Probe:        platform.ProbeFunc(func(context.Context) error { return nil }),
		ProbeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	res, err := engine.Apply(ctx, cp)
	if err != nil {
		t.Fatalf("apply: %v (phases %+v)", err, res.Phases)
	}
	if !res.Succeeded() {
		t.Fatalf("apply reported success with failing phases: %+v", res.Phases)
	}

	if err := plane.CheckDrift(ctx, cp.SemanticFingerprint); err != nil {
		t.Fatalf("the live ruleset does not carry the compiled fingerprint: %v", err)
	}
	rules, err := exec.Command("/usr/sbin/nft", "list", "table", "inet", TableName).CombinedOutput()
	if err != nil {
		t.Fatalf("list table: %v", err)
	}
	for _, want := range []string{"dport 22", "counter", "meta nfproto ipv4", "cg:ipv6-unmodelled"} {
		if !strings.Contains(string(rules), want) {
			t.Fatalf("the live ruleset is missing %q:\n%s", want, rules)
		}
	}

	if err := plane.Rollback(ctx, "0"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if out, err := exec.Command("/usr/sbin/nft", "list", "table", "inet", TableName).CombinedOutput(); err == nil {
		t.Fatalf("the table survived the scoped rollback:\n%s", out)
	}
}
