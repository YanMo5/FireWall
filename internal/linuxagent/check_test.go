package linuxagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDryRunIsCheckOnly pins layer 4 to the kernel parser and nothing else: no
// timer is armed, the live ruleset is not even read, and no ruleset is loaded.
func TestDryRunIsCheckOnly(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: baseline(cp.SemanticFingerprint)}
	plane := newPlane(t, r)

	rep, err := plane.DryRun(context.Background(), cp)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}

	steps := r.commands()
	if len(steps) != 1 {
		t.Fatalf("L4 must run exactly one command, got %v", steps)
	}
	if !strings.HasPrefix(steps[0], "nft --check --file ") {
		t.Fatalf("L4 must use nft --check, got %q", steps[0])
	}
	for _, forbidden := range []string{"list ruleset", "systemd-run", "systemctl", "flush"} {
		if anyStepContains(steps, forbidden) {
			t.Fatalf("L4 touched the runtime (%q present in %v)", forbidden, steps)
		}
	}

	if !rep.RuntimeUnchanged {
		t.Fatal("DryRun must report RuntimeUnchanged")
	}
	if rep.Mechanism != L4DryRunMechanism {
		t.Fatalf("mechanism=%q, want %q", rep.Mechanism, L4DryRunMechanism)
	}
	if rep.Fingerprint != cp.SemanticFingerprint || rep.Version != cp.Version {
		t.Fatalf("report must identify the exact artefact: %+v", rep)
	}
	if !strings.HasPrefix(rep.ScriptChecksum, "sha256:") {
		t.Fatalf("script checksum missing: %q", rep.ScriptChecksum)
	}

	// Nothing is armed, so a later ApplyPolicy cannot find a session.
	if plane.pending != nil {
		t.Fatal("DryRun must not arm a session")
	}

	// The candidate file is deleted, so a stray apply cannot load a dry-run file.
	candidate := filepath.Join(plane.dir, "candidate.nft")
	if _, err := os.Stat(candidate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry-run candidate must not survive in the work dir: %v", err)
	}
}

// TestDryRunRefusesWhenNftRejects shows the failure mode: an error from the
// kernel parser is a refusal, not a warning.
func TestDryRunRefusesWhenNftRejects(t *testing.T) {
	cp := compiledLinux(t)
	r := &fakeRunner{run: func(name string, args []string) (string, error) {
		if strings.HasPrefix(strings.TrimSpace(name+" "+strings.Join(args, " ")), "nft --check") {
			return "Error: syntax error, unexpected newline", errors.New("exit status 1")
		}
		return "", nil
	}}
	plane := newPlane(t, r)

	if _, err := plane.DryRun(context.Background(), cp); err == nil {
		t.Fatal("a rejected candidate must not be reported as a successful dry-run")
	}
	if plane.pending != nil {
		t.Fatal("a failed dry-run must not arm anything")
	}
}
