package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/policy"
)

func TestValidateExamplePolicyPassesForBothTargets(t *testing.T) {
	code, stdout, stderr := invoke(t, "validate", "-f", examplePath(t))
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodeReport(t, stdout)
	if !r.OK {
		t.Fatalf("report should be ok: %+v", r)
	}
	if r.Target != "all" {
		t.Fatalf("validate defaults to both targets, got %q", r.Target)
	}
	if r.Policy != "baseline-host" || r.Version != 1 {
		t.Fatalf("policy identity not reported: %+v", r)
	}
	if r.Rules != 2 {
		t.Fatalf("rules=%d, want 2", r.Rules)
	}
	if !strings.HasPrefix(r.SemanticFingerprint, "sha256:") {
		t.Fatalf("fingerprint=%q, want sha256:<hex>", r.SemanticFingerprint)
	}
	if !strings.HasPrefix(r.SourceChecksum, "sha256:") {
		t.Fatalf("checksum=%q, want sha256:<hex>", r.SourceChecksum)
	}
}

func TestValidateRefusesProcessRuleOnLinuxOnly(t *testing.T) {
	path := writePolicy(t, processPolicy)

	code, stdout, stderr := invoke(t, "validate", "-f", path, "-target", "linux")
	if code != exitRejected {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodeReport(t, stdout)
	if r.OK {
		t.Fatal("a refused policy must never be reported ok")
	}
	if len(r.Violations) == 0 || r.Violations[0].Code != policy.CodePlatformUnsupported {
		t.Fatalf("expected %s, got %+v", policy.CodePlatformUnsupported, r.Violations)
	}

	// The same document is expressible on Windows, so it must pass there.
	code, stdout, stderr = invoke(t, "validate", "-f", path, "-target", "windows")
	if code != exitOK {
		t.Fatalf("windows exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	if r := decodeReport(t, stdout); !r.OK || r.Rules != 1 {
		t.Fatalf("windows report = %+v", r)
	}

	// Validating for both targets must report the linux rejection, not hide it.
	code, stdout, _ = invoke(t, "validate", "-f", path)
	if code != exitRejected {
		t.Fatalf("all-targets exit=%d", code)
	}
	if r := decodeReport(t, stdout); r.Target != "all" || r.OK {
		t.Fatalf("all-targets report = %+v", r)
	}
}

func TestValidateRejectsSchemaProblems(t *testing.T) {
	cases := []struct {
		name string
		body string
		code policy.Code
	}{
		{
			name: "ipv6",
			body: `{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"v6","version":1},
				"spec":{"defaultAction":"deny","rules":[{"id":"r1","priority":10,"direction":"inbound","action":"allow",
				"protocol":"tcp","source":"2001:db8::/32","destination":"0.0.0.0/0","port":"443"}]}}`,
			code: policy.CodeUnsupportedV6,
		},
		{
			name: "equal priority conflict",
			body: `{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"conflict","version":1},
				"spec":{"defaultAction":"deny","rules":[
				{"id":"allow","priority":10,"direction":"inbound","action":"allow","protocol":"tcp","source":"0.0.0.0/0","destination":"0.0.0.0/0","port":"443"},
				{"id":"deny","priority":10,"direction":"inbound","action":"deny","protocol":"tcp","source":"0.0.0.0/0","destination":"0.0.0.0/0","port":"443"}]}}`,
			code: policy.CodePriorityConflict,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := invoke(t, "validate", "-f", writePolicy(t, tc.body))
			if code != exitRejected {
				t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
			}
			r := decodeReport(t, stdout)
			found := false
			for _, v := range r.Violations {
				if v.Code == tc.code {
					found = true
					if v.Layer == "" || v.Message == "" {
						t.Fatalf("violation must be actionable: %+v", v)
					}
				}
			}
			if !found {
				t.Fatalf("missing %s in %+v", tc.code, r.Violations)
			}
			if r.OK {
				t.Fatal("refused policy reported ok")
			}
		})
	}
}

func TestValidateUsageAndParseErrors(t *testing.T) {
	code, _, stderr := invoke(t, "validate")
	if code != exitUsage || !strings.Contains(stderr, "-f is required") {
		t.Fatalf("missing -f: exit=%d stderr=%q", code, stderr)
	}

	code, _, stderr = invoke(t, "validate", "-f", filepath.Join(t.TempDir(), "nope.json"))
	if code != exitUsage || !strings.Contains(stderr, "read policy") {
		t.Fatalf("missing file: exit=%d stderr=%q", code, stderr)
	}

	// A typo in a selector must be an error: silently ignoring it would apply a
	// broader rule than the author wrote.
	path := writePolicy(t, `{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"typo","version":1},
		"spec":{"defaultAction":"deny","rules":[{"id":"r1","priority":10,"direction":"inbound","action":"allow",
		"protocol":"tcp","source":"0.0.0.0/0","destination":"0.0.0.0/0","port":"22","directionn":"inbound"}]}}`)
	code, _, stderr = invoke(t, "validate", "-f", path)
	if code != exitUsage || !strings.Contains(stderr, "unknown field") {
		t.Fatalf("unknown field: exit=%d stderr=%q", code, stderr)
	}

	path = writePolicy(t, `{"apiVersion":"firewall/v1"} {"apiVersion":"firewall/v1"}`)
	code, _, stderr = invoke(t, "validate", "-f", path)
	if code != exitUsage || !strings.Contains(stderr, "trailing data") {
		t.Fatalf("trailing data: exit=%d stderr=%q", code, stderr)
	}

	code, _, stderr = invoke(t, "validate", "-f", examplePath(t), "-target", "solaris")
	if code != exitUsage || !strings.Contains(stderr, `unsupported target "solaris"`) {
		t.Fatalf("bad target: exit=%d stderr=%q", code, stderr)
	}
}
