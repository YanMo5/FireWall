package semantic_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/linuxagent"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

// FuzzFixtureLoad fuzzes the shared contract file parser. The fixture is the
// input of G3, so a panic or a half-accepted document there would take the
// cross-platform gate down with it. The real fixture is part of the seed
// corpus, which means every `go test ./internal/semantic/` replays it through
// this path as well.
func FuzzFixtureLoad(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`null`,
		`{"cases":[]}`,
		`{"cases":[{"id":"c"}]}`,
		`{"cases":[{"id":"c"},{"id":"c"}]}`,
		`{"rejectedCases":[{"id":"r","target":"both"}]}`,
		`{"cases":[{"id":"c","packets":[{"id":"p","dport":-1}]}]}`,
		`{"knownDivergences":[{"caseId":"c","packetId":"p"}]}`,
	} {
		f.Add(seed)
	}
	if raw, err := os.ReadFile(fixturePath); err == nil {
		f.Add(string(raw))
	}

	path := filepath.Join(f.TempDir(), "fixture.json")
	f.Fuzz(func(t *testing.T, raw string) {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Skipf("cannot stage fixture: %v", err)
		}
		fx, err := semantic.Load(path)
		if err != nil {
			return
		}
		// Anything the loader accepts must be usable by Compare/Matrix without
		// a second validation pass: cases are identified and unique.
		seen := make(map[string]bool, len(fx.Cases))
		for _, c := range fx.Cases {
			if strings.TrimSpace(c.ID) == "" {
				t.Fatal("accepted a fixture with a case that has no id")
			}
			if seen[c.ID] {
				t.Fatalf("accepted duplicate case id %q", c.ID)
			}
			seen[c.ID] = true
		}
	})
}

// FuzzCompilePolicy fuzzes the path every operator policy takes: JSON document
// -> L1/L2 -> both platform compilers -> Linux renderer. The invariants are the
// ones the whole safety argument rests on:
//
//  1. L1/L2 never panic and never silently pass a document that the compilers
//     then reject with an untyped error (a refusal must stay a policy.Violations
//     so the API can map it to 4xx instead of 500);
//  2. a policy that compiles for both targets produces identical semantic
//     fingerprints, i.e. no input can make the two targets diverge;
//  3. a compiled policy always renders, and the rendered script never contains
//     `flush ruleset` and always carries the drift marker.
func FuzzCompilePolicy(f *testing.F) {
	for _, seed := range []string{
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"fuzz","version":1},"spec":{"defaultAction":"deny","rules":[{"id":"allow-https","priority":100,"direction":"inbound","action":"allow","protocol":"tcp","source":"any","destination":"any","port":"443","log":false}]}}`,
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"fuzz","version":1},"spec":{"defaultAction":"allow","rules":[{"id":"deny-all","priority":1,"direction":"both","action":"deny","protocol":"any","source":"any","destination":"any","port":"any","log":true}]}}`,
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"fuzz","version":1},"spec":{"defaultAction":"deny","rules":[{"id":"r","priority":1,"direction":"inbound","action":"allow","protocol":"tcp","source":"10.0.0.0/8","destination":"192.0.2.0/24","port":"8000-8080","log":false}]}}`,
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"fuzz","version":1},"spec":{"defaultAction":"deny","rules":[{"id":"r","priority":1,"direction":"inbound","action":"allow","protocol":"tcp","source":"any","destination":"any","port":"22","process":"/usr/bin/ssh"}]}}`,
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"fuzz","version":1},"spec":{"defaultAction":"deny","rules":[{"id":"r","priority":1,"direction":"inbound","action":"allow","protocol":"tcp","source":"any","destination":"any","port":"22","user":"svc_payments"}]}}`,
		`{"apiVersion":"firewall/v1","kind":"Policy","metadata":{"name":"UPPER_CASE","version":0},"spec":{}}`,
		`{"spec":{"rules":[{"port":"65536"},{"port":"8080-8000"},{"source":"2001:db8::/32"}]}}`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 64<<10 {
			t.Skip("oversized document")
		}
		var p policy.Policy
		if err := json.Unmarshal([]byte(raw), &p); err != nil {
			return
		}
		if vs := p.Validate(); len(vs) > 0 {
			return
		}
		linuxCP, errL := compiler.Compile(platform.TargetLinux, p)
		winCP, errW := compiler.Compile(platform.TargetWindows, p)
		if errL != nil || errW != nil {
			for _, err := range []error{errL, errW} {
				if err == nil {
					continue
				}
				var vs policy.Violations
				if !errors.As(err, &vs) {
					t.Fatalf("a validated policy was refused with an untyped error: %v", err)
				}
			}
			return
		}
		if linuxCP.SemanticFingerprint == "" {
			t.Fatal("compiled policy carries no semantic fingerprint")
		}
		if linuxCP.SemanticFingerprint != winCP.SemanticFingerprint {
			t.Fatalf("targets diverged: linux=%s windows=%s", linuxCP.SemanticFingerprint, winCP.SemanticFingerprint)
		}
		script, err := linuxagent.Render(linuxCP)
		if err != nil {
			t.Fatalf("compiled policy cannot be rendered: %v", err)
		}
		if strings.Contains(script, "flush ruleset") {
			t.Fatal("rendered script may never flush the whole ruleset")
		}
		if !strings.Contains(script, linuxagent.FingerprintMarker+"="+linuxCP.SemanticFingerprint) {
			t.Fatal("rendered script lost the drift marker")
		}
	})
}
