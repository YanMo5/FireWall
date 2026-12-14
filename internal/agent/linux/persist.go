package linux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AppliedPath is the boot-persistent copy of the last confirmed candidate. The
// restore unit loads only when the sidecar checksum matches, so a torn write or
// a partially promoted pair is refused instead of loading half a firewall.
func (n *NftPlane) stageApplied(sess *session) error {
	if n.appliedPath == "" {
		return nil
	}
	script := []byte(sess.candidateScript)
	if len(script) == 0 {
		raw, err := os.ReadFile(sess.candidate)
		if err != nil {
			return fmt.Errorf("linuxagent: read candidate for persistence: %w", err)
		}
		script = raw
	}
	sum := sha256.Sum256(script)
	sidecar := hex.EncodeToString(sum[:]) + "  " + filepath.Base(n.appliedPath) + "\n"
	// A new candidate invalidates any previous promote intent.
	_ = os.Remove(n.appliedPath + ".confirmed")
	if err := writeFileAtomic(n.appliedPath+".next", script); err != nil {
		return fmt.Errorf("linuxagent: stage applied ruleset: %w", err)
	}
	if err := writeFileAtomic(n.appliedPath+".sha256.next", []byte(sidecar)); err != nil {
		_ = os.Remove(n.appliedPath + ".next")
		return fmt.Errorf("linuxagent: stage applied checksum: %w", err)
	}
	return nil
}

// markAppliedConfirmed records the narrow interval between a verified disarm and
// the promote. The boot restore only trusts a staged .next when this marker exists,
// so a timer that rolls an unconfirmed apply back can never be overridden later.
func (n *NftPlane) markAppliedConfirmed() error {
	if n.appliedPath == "" {
		return nil
	}
	return writeFileAtomic(n.appliedPath+".confirmed", []byte("confirmed\n"))
}

func (n *NftPlane) promoteApplied() error {
	if n.appliedPath == "" {
		return nil
	}
	if err := os.Rename(n.appliedPath+".next", n.appliedPath); err != nil {
		return fmt.Errorf("linuxagent: promote applied ruleset: %w", err)
	}
	if err := os.Rename(n.appliedPath+".sha256.next", n.appliedPath+".sha256"); err != nil {
		return fmt.Errorf("linuxagent: promote applied checksum: %w", err)
	}
	_ = os.Remove(n.appliedPath + ".confirmed")
	return nil
}

// RecoverStagedApplied is the service-restart counterpart to the boot helper.
// A confirmed marker with no active timer means ConfirmApply got through disarm
// and may have crashed before promote; completing the promote keeps the running
// and boot rulesets aligned. An active timer owns the rollback, so the pending
// pair is discarded instead of being promoted later.
func (n *NftPlane) RecoverStagedApplied(ctx context.Context) error {
	if n.appliedPath == "" {
		return nil
	}
	if _, err := os.Stat(n.appliedPath + ".confirmed"); err != nil {
		return nil
	}
	if _, err := os.Stat(n.appliedPath + ".next"); err != nil {
		return nil
	}
	active, err := n.timerActive(ctx)
	if err != nil {
		return fmt.Errorf("linuxagent: recover staged applied ruleset: %w", err)
	}
	if active {
		n.discardPendingApplied()
		return nil
	}
	return n.promoteApplied()
}

func (n *NftPlane) discardPendingApplied() {
	if n.appliedPath == "" {
		return
	}
	_ = os.Remove(n.appliedPath + ".next")
	_ = os.Remove(n.appliedPath + ".sha256.next")
	_ = os.Remove(n.appliedPath + ".confirmed")
}

func (n *NftPlane) discardApplied() {
	n.discardPendingApplied()
	if n.appliedPath == "" {
		return
	}
	_ = os.Remove(n.appliedPath)
	_ = os.Remove(n.appliedPath + ".sha256")
}

func (n *NftPlane) appliedPathFiles() (string, string) {
	if n.appliedPath == "" {
		return "", ""
	}
	return n.appliedPath, n.appliedPath + ".sha256"
}

// appliedSidecarIsSane is used by tests and health checks: the sidecar must name
// the same basename and carry a 64-hex digest.
func appliedSidecarIsSane(path, sidecar string) bool {
	raw, err := os.ReadFile(sidecar)
	if err != nil {
		return false
	}
	line := strings.TrimSpace(string(raw))
	parts := strings.Fields(line)
	return len(parts) == 2 && len(parts[0]) == 64 && parts[1] == filepath.Base(path)
}
