package linux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppliedRulesetStagePromoteAndChecksum(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "applied.nft")
	n := &NftPlane{appliedPath: path}
	s := &session{candidateScript: "table inet cg {\n}\n"}
	if err := n.stageApplied(s); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if _, err := os.Stat(path + ".next"); err != nil {
		t.Fatalf("staged ruleset missing: %v", err)
	}
	if err := n.markAppliedConfirmed(); err != nil {
		t.Fatalf("mark confirmed: %v", err)
	}
	if _, err := os.Stat(path + ".confirmed"); err != nil {
		t.Fatalf("confirmed marker missing: %v", err)
	}
	if err := n.promoteApplied(); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if _, err := os.Stat(path + ".confirmed"); !os.IsNotExist(err) {
		t.Fatalf("confirmed marker survived promote: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("applied ruleset missing: %v", err)
	}
	if !appliedSidecarIsSane(path, path+".sha256") {
		t.Fatal("sidecar does not match the applied ruleset basename")
	}
	n.discardApplied()
	for _, p := range []string{path, path + ".sha256"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s was not removed: %v", p, err)
		}
	}
}

func TestAppliedRulesetStageWithoutPathIsNoop(t *testing.T) {
	n := &NftPlane{}
	if err := n.stageApplied(&session{candidateScript: "x"}); err != nil {
		t.Fatalf("stage without path: %v", err)
	}
	if err := n.promoteApplied(); err != nil {
		t.Fatalf("promote without path: %v", err)
	}
}
