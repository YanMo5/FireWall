package linux

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// L4DryRunMechanism names the command L4 runs, so the evidence is auditable.
const L4DryRunMechanism = "nft --check --file <temp candidate>"

// DryRunReport is the evidence that layer 4 actually ran. It records what was
// checked (the script checksum and the policy fingerprint), not merely that
// something was attempted.
type DryRunReport struct {
	Mechanism      string   `json:"mechanism"`
	PolicyName     string   `json:"policyName"`
	Version        int      `json:"version"`
	Fingerprint    string   `json:"semanticFingerprint"`
	ScriptChecksum string   `json:"scriptChecksum"`
	Steps          []string `json:"steps"`
	// RuntimeUnchanged is always true: L4 by construction never loads a ruleset
	// and never arms a rollback, so it cannot widen or narrow the host.
	RuntimeUnchanged bool `json:"runtimeUnchanged"`
}

// DryRun is layer 4: it renders the candidate ruleset and asks the kernel's own
// parser (`nft --check`) whether it would accept it, in a throwaway directory.
//
// It deliberately differs from PrepareSafeApply:
//   - no systemd-run, no timer, no session, no pending state (nothing is armed);
//   - no `nft list ruleset` (the live state is not even read);
//   - the candidate file is deleted before returning, so a later apply cannot
//     accidentally load a dry-run artefact.
//
// The only side effect is a temporary file, which is why this is safe to run on
// every publish attempt.
func (n *NftPlane) DryRun(ctx context.Context, p platform.CompiledPolicy) (DryRunReport, error) {
	script, err := RenderWithOptions(p, n.profile(), n.renderOptions())
	if err != nil {
		return DryRunReport{}, err
	}

	dir, err := os.MkdirTemp("", "crossguard-l4-")
	if err != nil {
		return DryRunReport{}, fmt.Errorf("linuxagent: create dry-run dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	candidate := filepath.Join(dir, "candidate.nft")
	if err := writeFileAtomic(candidate, []byte(script)); err != nil {
		return DryRunReport{}, fmt.Errorf("linuxagent: write dry-run candidate: %w", err)
	}
	if _, err := n.run(ctx, n.nft, "--check", "--file", candidate); err != nil {
		return DryRunReport{}, fmt.Errorf("linuxagent: nft --check rejected the candidate: %w", err)
	}
	// Remove it now rather than at function exit so the report is only returned
	// once the artefact is gone.
	if err := os.Remove(candidate); err != nil {
		return DryRunReport{}, fmt.Errorf("linuxagent: remove dry-run candidate: %w", err)
	}

	return DryRunReport{
		Mechanism:        L4DryRunMechanism,
		PolicyName:       p.PolicyName,
		Version:          p.Version,
		Fingerprint:      p.SemanticFingerprint,
		ScriptChecksum:   semantic.Checksum([]byte(script)),
		Steps:            n.Steps(),
		RuntimeUnchanged: true,
	}, nil
}
