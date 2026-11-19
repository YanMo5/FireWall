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

// TestValidateRefusesProcessRuleOnEveryTarget pins the fail-closed rule for the
// process dimension: neither data plane can enforce it yet (the Linux renderer has
// no process match, the WFP driver has no ALE_APP_ID), so a policy using it is
// refused for every target instead of being silently widened to the five-tuple.
func TestValidateRefusesProcessRuleOnEveryTarget(t *testing.T) {
	path := writePolicy(t, processPolicy)

	for _, target := range []string{"linux", "windows", "all"} {
		code, stdout, stderr := invoke(t, "validate", "-f", path, "-target", target)
		if code != exitRejected {
			t.Fatalf("%s: exit=%d stderr=%s stdout=%s", target, code, stderr, stdout)
		}
		r := decodeReport(t, stdout)
		if r.OK {
			t.Fatalf("%s: a refused policy must never be reported ok", target)
		}
		found := false
		for _, v := range r.Violations {
			if v.Code == policy.CodePlatformUnsupported {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected %s, got %+v", target, policy.CodePlatformUnsupported, r.Violations)
		}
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
