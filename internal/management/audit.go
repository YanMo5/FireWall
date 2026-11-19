package management

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AuditExporter ships audit rows to an external SIEM. Delivery is best-effort and
// happens after the local append: the local hash-chained row is the system of
// record, the SIEM copy is the operational one. A failed export is logged and
// counted, never allowed to fail the request that produced the row.
type AuditExporter interface {
	Export(ctx context.Context, e AuditEntry) error
}

// mustJSON marshals v for an audit detail column. It never fails the caller: an
// audit row with a null detail is still a row, and dropping the row because a
// detail value was unencodable would be worse.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"detail_encoding_error":true}`)
	}
	return b
}

// auditDigest computes the chain hash for one row.
//
// The encoding is length-prefixed rather than delimiter-joined so that no value can
// shift a boundary: "a|b" and "a" + "|b" must not hash the same. time is normalised
// to UTC RFC3339Nano so a row verified on a replica with a different zone hashes
// identically.
func auditDigest(e AuditEntry) string {
	parts := []string{
		e.PrevHash,
		strconv.FormatInt(e.Seq, 10),
		e.ID,
		e.Time.UTC().Format(time.RFC3339Nano),
		e.ActorID,
		e.ActorName,
		string(e.ActorRole),
		e.Action,
		e.ResourceType,
		e.ResourceID,
		e.Outcome,
		e.Method,
		e.Path,
		strconv.Itoa(e.StatusCode),
		e.SourceIP,
		e.UserAgent,
		e.RequestID,
		e.Detail,
	}
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s", len(p), p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// VerifyChain walks rows in seq order and reports the first inconsistency.
//
// Detecting tampering is the whole point of the chain, so the check covers both
// links (prev_hash must equal the previous row's hash) and content (the row's hash
// must equal the recomputation). A deleted row breaks the link; an edited row breaks
// the content hash. Neither is repairable without also rewriting every later row,
// which is what the periodic anchor publication is for.
func VerifyChain(entries []AuditEntry) AuditVerify {
	prev := ""
	var prevSeq int64
	for i, e := range entries {
		if i > 0 {
			if e.PrevHash != prev {
				return AuditVerify{OK: false, Entries: int64(len(entries)), FirstBrokenSeq: e.Seq,
					Detail: "prev_hash does not match the previous row: a row was deleted, reordered or rewritten"}
			}
			// A gap in seq means a row was removed without leaving a hash
			// mismatch (the classic "delete a middle row and relink" attempt).
			// Rows without a sequence number (hand-built fixtures) are exempt.
			if prevSeq > 0 && e.Seq > 0 && e.Seq != prevSeq+1 {
				return AuditVerify{OK: false, Entries: int64(len(entries)), FirstBrokenSeq: e.Seq,
					Detail: "sequence number jumps: a row was removed from the trail"}
			}
		}
		if got := auditDigest(e); got != e.Hash {
			return AuditVerify{OK: false, Entries: int64(len(entries)), FirstBrokenSeq: e.Seq,
				Detail: "row content does not match its hash: the row was edited after the fact"}
		}
		prev = e.Hash
		prevSeq = e.Seq
	}
	return AuditVerify{OK: true, Entries: int64(len(entries))}
}

// sealAudit assigns Seq, ID, Time, PrevHash and Hash to a row about to be appended.
// Both stores call it while holding their append lock, so sequence numbers are
// gapless and the chain has exactly one writer.
func sealAudit(e AuditEntry, prev AuditEntry, seq int64, now time.Time, id string) AuditEntry {
	if e.Time.IsZero() {
		e.Time = now
	}
	e.Seq = seq
	if e.ID == "" {
		e.ID = id
	}
	e.PrevHash = prev.Hash
	e.Hash = auditDigest(e)
	return e
}

// exportAudit hands a freshly chained row to the SIEM exporter, if one is wired.
func (s *Server) exportAudit(ctx context.Context, e AuditEntry) {
	if s.cfg.AuditExporter == nil {
		return
	}
	if err := s.cfg.AuditExporter.Export(ctx, e); err != nil {
		s.log.Warn("audit export failed", "seq", e.Seq, "action", e.Action, "error", err)
	}
}
