package main

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/crossguard/crossguard/internal/agent/linux"
	"github.com/crossguard/crossguard/internal/api"
)

// startKernelLogIngest follows nft's kernel log lines from journald and writes
// them to the management store in bounded batches. The batch is deliberate: a
// FileStore append rewrites the snapshot, so one row per packet log would turn a
// rule-hit flood into a write amplification attack.
func startKernelLogIngest(ctx context.Context, log *slog.Logger, store api.Store, source linux.LogSource, agentID string, dropped *atomic.Uint64) {
	if source == nil {
		return
	}
	go func() {
		batch := make([]api.LogEntry, 0, 256)
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		flush := func() {
			if len(batch) == 0 {
				return
			}
			out := append([]api.LogEntry(nil), batch...)
			batch = batch[:0]
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := store.AppendLogs(flushCtx, out)
			cancel()
			if err != nil {
				if dropped != nil {
					dropped.Add(uint64(len(out)))
				}
				log.Warn("nft log batch dropped", "rows", len(out), "error", err)
			}
		}
		backoff := time.Second
		for ctx.Err() == nil {
			stream, err := source.Stream(ctx)
			if err != nil {
				log.Warn("nft log consumer not started", "error", err, "retry_in", backoff)
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					flush()
					return
				}
				if backoff < 30*time.Second {
					backoff *= 2
				}
				continue
			}
			backoff = time.Second
			log.Info("nft log consumer connected", "source", "journald", "agent", agentID)
		consume:
			for {
				select {
				case ev, ok := <-stream:
					if !ok {
						flush()
						log.Warn("nft log stream ended; reconnecting", "agent", agentID)
						break consume
					}
					batch = append(batch, api.LogEntry{LogEvent: ev})
					if len(batch) >= 256 {
						flush()
					}
				case <-ticker.C:
					flush()
				case <-ctx.Done():
					flush()
					return
				}
			}
		}
		flush()
	}()
}
