package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// examplePath is the policy shipped with the repository; the CLI smoke tests
// exercise the exact document an operator would start from.
func examplePath(t *testing.T) string {
	t.Helper()
	path := filepath.Join("..", "..", "examples", "linux-baseline.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("example policy missing: %v", err)
	}
	return path
}

// writePolicy writes a policy document into the test's temp dir.
func writePolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	return path
}

// processPolicy is valid on Windows and must be refused on Linux: nftables
// cannot select on the process image.
const processPolicy = `{
  "apiVersion": "firewall/v1",
  "kind": "Policy",
  "metadata": {"name": "browser-egress", "version": 3},
  "spec": {
    "defaultAction": "deny",
    "rules": [
      {
        "id": "allow-browser-https",
        "priority": 10,
        "direction": "outbound",
        "action": "allow",
        "protocol": "tcp",
        "source": "0.0.0.0/0",
        "destination": "0.0.0.0/0",
        "port": "443",
        "log": true,
        "process": "msedge.exe"
      }
    ]
  }
}`

// invoke runs the CLI and returns exit code plus captured streams.
func invoke(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func decodeReport(t *testing.T, out string) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, out)
	}
	return r
}

func TestNoArgsPrintsUsage(t *testing.T) {
	code, stdout, stderr := invoke(t)
	if code != exitUsage {
		t.Fatalf("exit=%d, want %d", code, exitUsage)
	}
	if stdout != "" {
		t.Fatalf("usage errors must not write to stdout, got %q", stdout)
	}
	if !strings.Contains(stderr, "crossguard validate") {
		t.Fatalf("stderr should explain the commands, got %q", stderr)
	}
}

func TestUnknownCommandIsUsageError(t *testing.T) {
	code, _, stderr := invoke(t, "install")
	if code != exitUsage || !strings.Contains(stderr, `unknown command "install"`) {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
}

func TestHelpIsNotAnError(t *testing.T) {
	code, stdout, _ := invoke(t, "help")
	if code != exitOK || !strings.Contains(stdout, "usage:") {
		t.Fatalf("exit=%d stdout=%q", code, stdout)
	}
}
