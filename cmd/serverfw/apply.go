package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"

	"github.com/crossguard/crossguard/internal/agent/linux"
	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func runApply(args []string, stdout, stderr io.Writer) int {
	fs, file, target := commonFlags("apply", stderr)
	dryRun := fs.Bool("dry-run", false, "print the safe-apply plan without changing the host")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if !*dryRun {
		// Fail closed and loudly: there is exactly one apply path, and it is
		// platform.Engine.Apply with a notarised ticket and an external probe.
		fmt.Fprint(stderr, "serverfw apply: refusing to change a host from the CLI.\n"+
			"  The only sanctioned path is platform.Engine.Apply (arm -> load -> probe -> confirm).\n"+
			"  Use the management API, or re-run with --dry-run to inspect the plan.\n")
		return exitUsage
	}
	p, err := loadPolicy(*file)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw apply: %v\n", err)
		return exitUsage
	}

	value := *target
	if strings.TrimSpace(value) == "" {
		switch runtime.GOOS {
		case string(platform.TargetLinux), string(platform.TargetWindows):
			value = runtime.GOOS
		default:
			fmt.Fprintf(stderr, "serverfw apply: cannot infer a target on %s; pass -target\n", runtime.GOOS)
			return exitUsage
		}
	}
	targets, err := selectTargets(value, false)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw apply: %v\n", err)
		return exitUsage
	}
	t := targets[0]

	cp, err := compiler.Compile(t, p)
	if err != nil {
		var vs policy.Violations
		if errors.As(err, &vs) {
			writeReport(stdout, report{
				Command: "apply", Policy: p.Metadata.Name, Version: p.Metadata.Version,
				Target: string(t), Violations: codesOf(vs), Note: "dry run: nothing was applied",
			})
			return exitRejected
		}
		fmt.Fprintf(stderr, "serverfw apply: %v\n", err)
		return exitUsage
	}

	plan, err := dryRunPlan(cp)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw apply: %v\n", err)
		return exitRejected
	}
	writeReport(stdout, report{
		OK: true, Command: "apply", Policy: cp.PolicyName, Version: cp.Version, Target: string(t),
		Rules: len(cp.Rules), Services: len(cp.Services), SemanticFingerprint: cp.SemanticFingerprint,
		SourceChecksum: cp.SourceChecksum, Plan: plan,
		Note: "dry run: no host was changed",
	})
	return exitOK
}

// dryRunPlan renders what the agent would do. For linux it is the real nftables
// script the agent would load, produced by the same renderer; for windows it is
// the driver protocol, which cannot be rendered into a script.
func dryRunPlan(cp platform.CompiledPolicy) (string, error) {
	switch cp.Platform {
	case platform.TargetLinux:
		return linux.Render(cp)
	case platform.TargetWindows:
		var b strings.Builder
		b.WriteString("windows safe-apply plan (driver protocol)\n")
		for i, step := range []string{
			"driver.Status == ready",
			"driver.SnapshotFilters -> snapshotID",
			"driver.ArmWatchdog(snapshotID, timeout)",
			"driver.BeginTransaction -> transactionID",
			"driver.InstallFilters(transactionID, rules)",
			"driver.CommitTransaction(transactionID)",
			"external management probe",
			"driver.DisarmWatchdog(watchdogID)",
		} {
			b.WriteString(strconv.Itoa(i+1) + ". " + step + "\n")
		}
		fmt.Fprintf(&b, "rules=%d fingerprint=%s\n", len(cp.Rules), cp.SemanticFingerprint)
		for _, r := range cp.Rules {
			port := "any"
			if !r.PortAny {
				port = strconv.Itoa(r.PortMin)
				if r.PortMax != r.PortMin {
					port = strconv.Itoa(r.PortMin) + "-" + strconv.Itoa(r.PortMax)
				}
			}
			fmt.Fprintf(&b, "  %s %s %s %s -> %s %s port %s weight %d\n",
				r.ID, r.Direction, r.Protocol, r.Source, r.Destination, r.Action, port, r.Weight)
		}
		return b.String(), nil
	default:
		return "", fmt.Errorf("no plan renderer for target %q", cp.Platform)
	}
}

func targetLabel(targets []platform.Target) string {
	if len(targets) == 1 {
		return string(targets[0])
	}
	return "all"
}
