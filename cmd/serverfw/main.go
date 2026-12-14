// Command serverfw is the operator-facing CLI for the offline half of the
// product — validating a policy, compiling it for a target, inspecting what a safe
// apply would do — and hosts the management-plane API via `serve`.
//
// None of the offline subcommands can change a host. Red line #1 (AI_CONTEXT.md 7)
// makes ApplyPolicy reachable only through platform.Engine.Apply, which needs a
// notarised ticket and an independent management probe; the CLI therefore stops at
// --dry-run and prints the exact plan, and `serverfw apply` without --dry-run
// exits with a usage error instead of pretending to be a second apply path.
//
// `serverfw serve` is the one command that binds a socket, and it only exposes
// the package that owns the apply orchestration (internal/api); it still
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

// Build metadata. The release pipeline injects these with -ldflags -X; the
// defaults make a local build honest ("dev", "unknown") instead of pretending to
// be a tag. RG-01 requires --version to print tag+commit and go version -m to
// carry vcs.revision for a release build.
var (
	version   = "dev"
	commit    = "unknown"
	buildDate = "unknown"
)

const usage = `serverfw - CrossGuard server firewall policy tool

usage:
  serverfw version
  serverfw validate  -f policy.json [-target linux|windows|all]
  serverfw preflight -f policy.json [-sample=false] [-l4]
  serverfw compile   -f policy.json -target linux|windows [-o artefact.json]
  serverfw apply     -f policy.json [-target linux|windows] --dry-run
  serverfw serve     [-addr 127.0.0.1:8443] [-tls-cert cert.pem -tls-key key.pem]
                       -admin-user admin [-probe-url https://agent:9443/healthz]
                       [-local-agent] [-client-ca ca.pem] [-data-dir /var/lib/crossguard]
                       [-syslog udp://siem:514|tcp://siem:601|tls://siem:6514]
                       [-syslog-format rfc5424|cef] [-syslog-ca ca.pem]
                       [-syslog-cert cert.pem -syslog-key key.pem]
  serverfw monitor   [-interval 2s] [-count N] [-json] [-proc /proc/net/dev]
  serverfw backup    -data-dir /var/lib/crossguard [-o backup.json]
  serverfw audit-seal -data-dir /var/lib/crossguard
  serverfw release-check -dir evidence/release/v<ver>/<ts> [-json]

flags:
  -f        policy document (JSON, apiVersion firewall/v1)
  -target   compilation target (default: all for validate, required for compile)
  -o        write the compiled artefact to this file instead of stdout
  -sample   preflight: run the L3 differential sampling matrix (default true)
  -l4       preflight: run the agent's nft --check dry-run (linux; needs nft)
  -dry-run  required for apply; prints the plan without changing the host

backup flags:
  -data-dir  durable state directory containing store.json (required)
  -o         backup file to write (default serverfw-backup-<utc>.json)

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
  -local-agent    enroll this host as the filtered agent and turn on the
                  management-port self-lockout guard (single-node deployment;
                  Windows uses the userland WFP backend and needs Administrator)
  -client-ca      require a client certificate signed by this CA (mTLS)
  -data-dir       durable state directory (empty keeps the in-memory store)
  -docker-forward accept docker0/br-* IPv4 forwarding (Docker published ports)
  -allow-loopback accept loopback traffic in both directions
  -agent-rpc-loopback route local-agent DataPlane calls through mTLS gRPC (HTTP/2)
  -applied-ruleset boot-persistent confirmed ruleset (default <data-dir>/applied.nft)
  -syslog         ship audit rows to a SIEM (udp://, tcp://, tls://; TLS 1.3)
  -syslog-format  rfc5424 (default) or cef
`

// report is the machine-readable output of every subcommand.
type report struct {
	OK                  bool               `json:"ok"`
	Command             string             `json:"command"`
	Policy              string             `json:"policy,omitempty"`
	Version             int                `json:"version,omitempty"`
	Target              string             `json:"target,omitempty"`
	Rules               int                `json:"rules,omitempty"`
	Services            int                `json:"services,omitempty"` // catalog entries; also counted in Rules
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
	case "backup":
		return runBackup(args[1:], stdout, stderr)
	case "audit-seal":
		return runAuditSeal(args[1:], stdout, stderr)
	case "release-check":
		return runReleaseCheck(args[1:], stdout, stderr)
	case "version", "--version", "-version":
		fmt.Fprintln(stdout, versionLine())
		return exitOK
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "serverfw: unknown command %q\n\n%s", args[0], usage)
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

// versionLine is the single machine-readable-ish version string. It is stable
// enough for an operator and for `serverfw --version` scripts; release builds
// always append the commit so a binary cannot claim a tag it was not built from.
func versionLine() string {
	tag := version
	if !strings.HasPrefix(tag, "v") && tag != "dev" {
		tag = "v" + tag
	}
	if commit == "" || commit == "unknown" {
		return fmt.Sprintf("serverfw %s (built %s)", tag, buildDate)
	}
	return fmt.Sprintf("serverfw %s+%s (built %s)", tag, commit, buildDate)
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
