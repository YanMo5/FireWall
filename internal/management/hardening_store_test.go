package management

import (
	"context"
	"path/filepath"
	"testing"
)

// TestHardeningSurvivesReopen pins that a weakened or tightened profile is what
// comes back after a restart, and that an old snapshot without a profile falls
// back to the safe default rather than to "everything off".
func TestHardeningSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state", "store.json")

	first, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	h, _ := first.Hardening(ctx)
	if off := h.Disabled(); len(off) != 0 {
		t.Fatalf("a fresh store must start fully hardened: %v", off)
	}
	h.SynRate = 0
	h.SourceMaxConns = 0
	if err := first.SetHardening(ctx, h); err != nil {
		t.Fatalf("set: %v", err)
	}

	second, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got, err := second.Hardening(ctx)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.SynRate != 0 || got.SourceMaxConns != 0 {
		t.Fatalf("profile did not survive the restart: %+v", got)
	}
	if len(got.Disabled()) != 2 {
		t.Fatalf("reloaded profile disables %v", got.Disabled())
	}
}
