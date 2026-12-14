package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/agent/windows"
	"github.com/crossguard/crossguard/internal/api"
	"github.com/crossguard/crossguard/internal/platform"
)

// TestListenerPorts pins the derivation of the self-lockout guard's input: only
// a real numeric port turns the guard on, and an unparseable address turns it
// off instead of guessing.
func TestListenerPorts(t *testing.T) {
	cases := []struct {
		addr string
		want []int
	}{
		{"127.0.0.1:8443", []int{8443}},
		{"0.0.0.0:443", []int{443}},
		{"[::1]:9443", []int{9443}},
		{":8080", []int{8080}},
		{"8443", nil},
		{"127.0.0.1", nil},
		{"127.0.0.1:0", nil},
		{"127.0.0.1:notaport", nil},
	}
	for _, tc := range cases {
		got := listenerPorts(tc.addr)
		if len(got) != len(tc.want) {
			t.Fatalf("listenerPorts(%q) = %v, want %v", tc.addr, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("listenerPorts(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		}
	}
}

// TestPlaneHardeningMapsTheWholeProfile: the console and the renderer have
// separate types on purpose, so a new field must be copied here or it silently
// stops reaching the host.
func TestPlaneHardeningMapsTheWholeProfile(t *testing.T) {
	in := api.DefaultHardening()
	in.InvalidDrop = false
	in.SynRate = 11
	in.SynBurst = 22
	in.SourceRate = 33
	in.SourceBurst = 44
	in.SourceMaxConns = 55
	in.IcmpRate, in.IcmpBurst = 66, 77
	in.UDPRate, in.UDPBurst = 88, 99
	in.HTTPRate, in.HTTPBurst = 111, 222
	in.MalformedDrop = false
	in.BruteForce = api.BruteForce{
		Enabled: true, Ports: []int{22, 3389}, AttemptsPerMinute: 7, BanSeconds: 120, MaxEntries: 2048,
	}
	out := planeHardening(in)
	if out.InvalidDrop != false || out.SynRate != 11 || out.SynBurst != 22 ||
		out.SourceRate != 33 || out.SourceBurst != 44 || out.SourceMaxConns != 55 {
		t.Fatalf("baseline protections not mapped: %+v", out)
	}
	if out.IcmpRate != 66 || out.IcmpBurst != 77 || out.UDPRate != 88 || out.UDPBurst != 99 ||
		out.HTTPRate != 111 || out.HTTPBurst != 222 || out.MalformedDrop != false {
		t.Fatalf("flood/malformed protections not mapped: %+v", out)
	}
	if !out.BruteForce.Enabled || out.BruteForce.Ports[1] != 3389 ||
		out.BruteForce.AttemptsPerMinute != 7 || out.BruteForce.BanSeconds != 120 || out.BruteForce.MaxEntries != 2048 {
		t.Fatalf("brute-force profile not mapped: %+v", out.BruteForce)
	}
	if &out.BruteForce.Ports[0] == &in.BruteForce.Ports[0] {
		t.Fatal("the mapping must copy the port slice, not alias the console's profile")
	}
}

// TestLocalDryRunnerValidatesTheWFPPlan covers the Windows L4 substitute: the
// filter plan must be encodable before apply, and a rule without a weight is
// refused instead of being installed with an invented order.
func TestLocalDryRunnerValidatesTheWFPPlan(t *testing.T) {
	runner := localDryRunner{wfp: &windows.WfpPlane{}}
	p := platform.CompiledPolicy{
		PolicyName: "server-web", Version: 1, Platform: platform.TargetWindows, Default: platform.ActionDeny,
		Rules: []platform.CompiledRule{{
			ID: "allow-https", Direction: "inbound", Action: "allow", Protocol: "tcp",
			Source: "0.0.0.0/0", Destination: "0.0.0.0/0", PortMin: 443, PortMax: 443, Weight: 1000,
		}},
	}
	rep, err := runner.DryRun(context.Background(), api.Agent{ID: "agt_local", OS: platform.TargetWindows}, p)
	if err != nil || !rep.OK || !strings.Contains(rep.Output, "filters") {
		t.Fatalf("dry-run = %+v, %v", rep, err)
	}

	p.Rules[0].Weight = 0
	if _, err := runner.DryRun(context.Background(), api.Agent{ID: "agt_local", OS: platform.TargetWindows}, p); err == nil {
		t.Fatal("an unweighted rule must be refused")
	}

	if _, err := (localDryRunner{}).DryRun(context.Background(), api.Agent{}, p); err == nil {
		t.Fatal("a runner with no plane must fail")
	}
}

// TestLocalListenerProbe covers the agent-side half of the management probe:
// a live listener succeeds, a closed port fails, and an unparseable address is
// an error rather than a silent pass.
func TestLocalListenerProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	if err := localListenerProbe(ln.Addr().String())(context.Background()); err != nil {
		t.Fatalf("probe of a live listener: %v", err)
	}

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := closed.Addr().String()
	_ = closed.Close()
	if err := localListenerProbe(addr)(context.Background()); err == nil {
		t.Fatal("probe of a closed port must fail")
	}
	if err := localListenerProbe("not-an-address")(context.Background()); err == nil {
		t.Fatal("unparseable address must be an error")
	}
	if err := localListenerProbe("0.0.0.0:1")(context.Background()); err == nil {
		// Port 1 on loopback is not served by this test; the wildcard mapping to
		// 127.0.0.1 must at least produce a dial failure, not a nil error.
		t.Fatal("wildcard probe of an unused port must fail")
	}
}

// TestValidateReportsTheServiceCatalog runs the shipped server example through
// the CLI and checks the report exposes the catalog count instead of pretending
// the policy is only its hand-written rules.
func TestValidateReportsTheServiceCatalog(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", "-f", "../../examples/server-web.json"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("validate exit = %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
	}
	var rep report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("report is not JSON: %v (%s)", err, stdout.String())
	}
	if !rep.OK || rep.Services != 4 {
		t.Fatalf("report = %+v, want ok with 4 services", rep)
	}
	if rep.Rules != 5 {
		t.Fatalf("rules = %d, want 4 expanded services + 1 explicit rule", rep.Rules)
	}
}

// TestPreflightRefusesADeclaredLockout is the negative demo of S1: removing the
// console service leaves a declared management channel that the rules no longer
// admit, and the publish gate must refuse it.
func TestPreflightRefusesADeclaredLockout(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"preflight", "-f", "testdata/lockout-policy.json"}, &stdout, &stderr)
	if code != exitRejected {
		t.Fatalf("preflight exit = %d, want %d\nstdout=%s\nstderr=%s", code, exitRejected, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "semantics.management_lockout") {
		t.Fatalf("refusal must name the lockout code: %s", stdout.String())
	}
}
