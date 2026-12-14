package api

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

func TestFileStoreCoalescesLogSnapshots(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.json")
	st, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := st.AppendLogs(ctx, []LogEntry{{LogEvent: platform.LogEvent{Timestamp: "x", AgentID: "agt_local", RuleID: "r"}}}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	// A log row must not make the existing snapshot unloadable before the
	// delayed write runs.
	if _, err := OpenFileStore(path, nil); err != nil {
		t.Fatalf("reopen before flush: %v", err)
	}
	time.Sleep(logSnapshotDelay + 300*time.Millisecond)
	reloaded, err := OpenFileStore(path, nil)
	if err != nil {
		t.Fatalf("reopen after flush: %v", err)
	}
	rows, _, err := reloaded.ListLogs(ctx, LogFilter{})
	if err != nil || len(rows) != 3 {
		t.Fatalf("logs after flush = %d, %v; want 3", len(rows), err)
	}
}
