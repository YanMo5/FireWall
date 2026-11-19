// Command crossguard is the operator-facing CLI for the offline half of the
// product — validating a policy, compiling it for a target, inspecting what a safe
// apply would do — and hosts the management-plane API via `serve`.
//
// None of the offline subcommands can change a host. Red line #1 (AI_CONTEXT.md 7)
// makes ApplyPolicy reachable only through platform.Engine.Apply, which needs a
// notarised ticket and an independent management probe; the CLI therefore stops at
// --dry-run and prints the exact plan, and `crossguard apply` without --dry-run
// exits with a usage error instead of pretending to be a second apply path.
//
// `crossguard serve` is the one command that binds a socket, and it only exposes
// the package that owns the apply orchestration (internal/management); it still
// cannot reach ApplyPolicy itself.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

// Exit codes; the management API mirrors them (see AI_CONTEXT.md 8.3).
const (
	exitOK       = 0
	exitRejected = 1
	exitUsage    = 2
	// exitFailure is a runtime failure of a long-running command (`serve`): the
	// process could not do its job, which is neither a usage mistake nor a
	// policy rejection.
	exitFailure = 3
)

const usage = `crossguard - CrossGuard firewall policy tool

usage:
  crossguard validate  -f policy.json [-target linux|windows|all]
  crossguard preflight -f policy.json [-sample=false] [-l4]
  crossguard compile   -f policy.json -target linux|windows [-o artefact.json]
  crossguard apply     -f policy.json [-target linux|windows] --dry-run
  crossguard serve     [-addr 127.0.0.1:8443] [-tls-cert cert.pem -tls-key key.pem]
                       -admin-user admin [-probe-url https://agent:9443/healthz]
  crossguard monitor   [-interval 2s] [-count N] [-json] [-proc /proc/net/dev]

flags:
  -f        policy document (JSON, apiVersion firewall/v1)
  -target   compilation target (default: all for validate, required for compile)
  -o        write the compiled artefact to this file instead of stdout
  -sample   preflight: run the L3 differential sampling matrix (default true)
  -l4       preflight: run the agent's nft --check dry-run (linux; needs nft)
  -dry-run  required for apply; prints the plan without changing the host

monitor flags:
  -interval  sampling interval (default 2s)
  -count     number of samples to print (0 = until interrupted)
  -json      emit one JSON object per sample
  -proc      per-interface counter source (default /proc/net/dev)

serve flags:
  -addr           listen address (default 127.0.0.1:8443)
  -tls-cert/-key  TLS certificate and key; TLS 1.3 is the floor
  -insecure-http  plaintext HTTP, loopback addresses only (development)
  -admin-user     administrator created at first start
  -admin-password bootstrap password, or set CROSSGUARD_ADMIN_PASSWORD
  -probe-url      out-of-band management URL probed after each apply
  -probe-timeout  per-apply probe timeout (default 10s)
  -session-ttl    absolute session lifetime (default 8h)
`

// report is the machine-readable output of every subcommand.
type report struct {
	OK                  bool               `json:"ok"`
	Command             string             `json:"command"`
	Policy              string             `json:"policy,omitempty"`
	Version             int                `json:"version,omitempty"`
	Target              string             `json:"target,omitempty"`
	Rules               int                `json:"rules,omitempty"`
	Violations          []policy.Violation `json:"violations,omitempty"`
	Warnings            []policy.Violation `json:"warnings,omitempty"`
	SemanticFingerprint string             `json:"semanticFingerprint,omitempty"`
	SourceChecksum      string             `json:"sourceChecksum,omitempty"`
	Plan                string             `json:"plan,omitempty"`
	Note                string             `json:"note,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable entry point. The offline subcommands never touch the
// network, the driver, or the host's firewall; `serve` is the one command that
// binds a socket, and it only serves the management API.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "preflight":
		return runPreflight(args[1:], stdout, stderr)
	case "compile":
		return runCompile(args[1:], stdout, stderr)
	case "apply":
		return runApply(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "monitor":
		return runMonitor(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "crossguard: unknown command %q\n\n%s", args[0], usage)
		return exitUsage
	}
}

// commonFlags adds the flags every subcommand shares.
func commonFlags(name string, stderr io.Writer) (*flag.FlagSet, *string, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "policy document (JSON)")
	target := fs.String("target", "", "compilation target: linux|windows|all")
	return fs, file, target
}

// loadPolicy parses a policy document strictly: an unknown field is a typo, and
// a typo in a security document must be an error rather than a silently ignored
// selector.
func loadPolicy(path string) (policy.Policy, error) {
	var p policy.Policy
	if strings.TrimSpace(path) == "" {
		return p, errors.New("-f is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return p, fmt.Errorf("read policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return policy.Policy{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if dec.More() {
		return policy.Policy{}, fmt.Errorf("parse %s: trailing data after the policy document", path)
	}
	return p, nil
}

func writeReport(w io.Writer, r report) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}

// codesOf flattens violations to their stable codes, deduplicated in order.
// The layer is filled in when the producing layer left it blank so that every
// line of CLI output can be traced to L1/L2/L3.
func codesOf(vs policy.Violations) []policy.Violation {
	out := make([]policy.Violation, 0, len(vs))
	seen := map[policy.Code]bool{}
	for _, v := range vs {
		if seen[v.Code] {
			continue
		}
		seen[v.Code] = true
		if v.Layer == "" {
			v.Layer = v.Code.Layer()
		}
		out = append(out, v)
	}
	return out
}

// selectTargets expands the -target flag.
func selectTargets(value string, allowAll bool) ([]platform.Target, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		if allowAll {
			return []platform.Target{platform.TargetLinux, platform.TargetWindows}, nil
		}
		return nil, errors.New("-target is required")
	case "all":
		if !allowAll {
			return nil, errors.New("-target must be linux or windows for this command")
		}
		return []platform.Target{platform.TargetLinux, platform.TargetWindows}, nil
	case string(platform.TargetLinux):
		return []platform.Target{platform.TargetLinux}, nil
	case string(platform.TargetWindows):
		return []platform.Target{platform.TargetWindows}, nil
	default:
		return nil, fmt.Errorf("unsupported target %q", value)
	}
}
