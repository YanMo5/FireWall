package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/api"
	"github.com/crossguard/crossguard/internal/platform"
)

type reconnectSource struct {
	mu    sync.Mutex
	calls int
}

func (s *reconnectSource) Stream(ctx context.Context) (<-chan platform.LogEvent, error) {
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	ch := make(chan platform.LogEvent, 1)
	ch <- platform.LogEvent{AgentID: "agt_local", Policy: "p", Version: n, RuleID: fmt.Sprintf("r%d", n), Action: "accept"}
	close(ch)
	return ch, nil
}

func TestKernelLogIngestReconnectsAfterStreamEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := api.NewMemoryStore(nil)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	source := &reconnectSource{}
	startKernelLogIngest(ctx, log, store, source, "agt_local", nil)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, _, err := store.ListLogs(ctx, api.LogFilter{})
		if err == nil && len(rows) >= 2 {
			source.mu.Lock()
			calls := source.calls
			source.mu.Unlock()
			if calls < 2 {
				t.Fatalf("logs arrived without a reconnect: calls=%d", calls)
			}
			if rows[0].AgentID != "agt_local" || rows[0].Action != "accept" {
				t.Fatalf("row fields = %+v", rows[0])
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("log consumer did not reconnect and ingest a second stream")
}
