package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func TestCompileLinuxEmitsFingerprintedArtefact(t *testing.T) {
	code, stdout, stderr := invoke(t, "compile", "-f", examplePath(t), "-target", "linux")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	var cp platform.CompiledPolicy
	if err := json.Unmarshal([]byte(stdout), &cp); err != nil {
		t.Fatalf("stdout is not a compiled artefact: %v\n%s", err, stdout)
	}
	if cp.Platform != platform.TargetLinux || len(cp.Rules) != 2 {
		t.Fatalf("artefact = %+v", cp)
	}
	if !strings.HasPrefix(cp.SemanticFingerprint, "sha256:") || !strings.HasPrefix(cp.SourceChecksum, "sha256:") {
		t.Fatalf("artefact lacks digests: %+v", cp)
	}
	if !cp.Stateful {
		t.Fatal("connection tracking must be part of the contract on both platforms")
	}
	// Weights are a WFP concept; carrying them on linux would be noise.
	for _, r := range cp.Rules {
		if r.Weight != 0 {
			t.Fatalf("linux rule %s must not carry a WFP weight", r.ID)
		}
	}
	// Ordering must come from priority, not declaration order.
	if cp.Rules[0].ID != "allow-admin-ssh" {
		t.Fatalf("rule order = %v", []string{cp.Rules[0].ID, cp.Rules[1].ID})
	}
}

func TestCompileWindowsCarriesWeights(t *testing.T) {
	code, stdout, stderr := invoke(t, "compile", "-f", examplePath(t), "-target", "windows")
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	var cp platform.CompiledPolicy
	if err := json.Unmarshal([]byte(stdout), &cp); err != nil {
		t.Fatalf("parse artefact: %v", err)
	}
	if cp.Platform != platform.TargetWindows {
		t.Fatalf("platform=%s", cp.Platform)
	}
	if cp.Rules[0].Weight <= cp.Rules[1].Weight {
		t.Fatalf("weights must decrease with evaluation order: %d then %d",
			cp.Rules[0].Weight, cp.Rules[1].Weight)
	}
}

func TestCompileFingerprintIsPlatformNeutral(t *testing.T) {
	_, linuxOut, _ := invoke(t, "compile", "-f", examplePath(t), "-target", "linux")
	_, windowsOut, _ := invoke(t, "compile", "-f", examplePath(t), "-target", "windows")
	var l, w platform.CompiledPolicy
	if err := json.Unmarshal([]byte(linuxOut), &l); err != nil {
		t.Fatalf("parse linux artefact: %v", err)
	}
	if err := json.Unmarshal([]byte(windowsOut), &w); err != nil {
		t.Fatalf("parse windows artefact: %v", err)
	}
	if l.SemanticFingerprint != w.SemanticFingerprint {
		t.Fatalf("fingerprint diverged: linux=%s windows=%s", l.SemanticFingerprint, w.SemanticFingerprint)
	}
	if l.SourceChecksum != w.SourceChecksum {
		t.Fatalf("source checksum diverged: linux=%s windows=%s", l.SourceChecksum, w.SourceChecksum)
	}
}

func TestCompileToFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "artefact.json")
	code, stdout, stderr := invoke(t, "compile", "-f", examplePath(t), "-target", "linux", "-o", out)
	if code != exitOK {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "wrote "+out) {
		t.Fatalf("stdout=%q", stdout)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("artefact not written: %v", err)
	}
	var cp platform.CompiledPolicy
	if err := json.Unmarshal(raw, &cp); err != nil {
		t.Fatalf("written artefact is not JSON: %v", err)
	}
	if cp.Platform != platform.TargetLinux {
		t.Fatalf("platform=%s", cp.Platform)
	}
}

func TestCompileRefusals(t *testing.T) {
	// -target is mandatory for compile: guessing would be a silent semantic choice.
	code, _, stderr := invoke(t, "compile", "-f", examplePath(t))
	if code != exitUsage || !strings.Contains(stderr, "-target is required") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}

	code, _, stderr = invoke(t, "compile", "-f", examplePath(t), "-target", "all")
	if code != exitUsage || !strings.Contains(stderr, "must be linux or windows") {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}

	code, stdout, stderr := invoke(t, "compile", "-f", writePolicy(t, processPolicy), "-target", "linux")
	if code != exitRejected {
		t.Fatalf("exit=%d stderr=%s stdout=%s", code, stderr, stdout)
	}
	r := decodeReport(t, stdout)
	if len(r.Violations) != 1 || r.Violations[0].Code != policy.CodePlatformUnsupported {
		t.Fatalf("violations = %+v", r.Violations)
	}
}
