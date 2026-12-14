package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuditHeadKeyEnv is the HMAC key for the audit head witness. Keeping the key
// outside the data directory (KMS-injected env, systemd credential, etc.) makes a
// rewritten store.json + rewritten head detectable: the attacker cannot forge the
// MAC without the key.
const AuditHeadKeyEnv = "CROSSGUARD_AUDIT_KEY"

// AuditHeadSuffix is the sidecar file that witnesses the last chain row. It is
// deliberately separate from store.json so replacing only the store cannot hide a
// rollback.
const AuditHeadSuffix = ".audit-head"

type auditHead struct {
	Seq       int64     `json:"seq"`
	Hash      string    `json:"hash"`
	Entries   int64     `json:"entries"`
	UpdatedAt time.Time `json:"updatedAt"`
	MAC       string    `json:"mac,omitempty"`
}

func auditHeadPath(storePath string) string { return storePath + AuditHeadSuffix }

func auditHeadPendingPath(storePath string) string { return auditHeadPath(storePath) + ".next" }

// auditHeadMAC binds the sequence, head hash, row count and timestamp. Fields are
// separated by NUL, which cannot appear in the hash/seq/time encodings.
func auditHeadMAC(h auditHead) string {
	key := os.Getenv(AuditHeadKeyEnv)
	if key == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(key))
	fmt.Fprintf(mac, "%d\x00%s\x00%d\x00%s", h.Seq, h.Hash, h.Entries, h.UpdatedAt.UTC().Format(time.RFC3339Nano))
	return hex.EncodeToString(mac.Sum(nil))
}

func currentAuditHead(m *MemoryStore) auditHead {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h := auditHead{Seq: m.seq, Entries: int64(len(m.audit))}
	if len(m.audit) > 0 {
		h.Hash = m.audit[len(m.audit)-1].Hash
	}
	h.UpdatedAt = time.Now().UTC()
	h.MAC = auditHeadMAC(h)
	return h
}

// WriteAuditHead publishes the witness for the current in-memory chain. It is
// atomic (temp + rename) and 0600. Callers must publish it only after the store
// snapshot itself has been published; a head ahead of the store is refused on load.
func WriteAuditHead(storePath string, m *MemoryStore) error {
	return writeAuditHeadValue(storePath, currentAuditHead(m))
}

// writeAuditHeadValue publishes a head captured under the same lock as its
// snapshot. Callers that write a snapshot must use this, not currentAuditHead.
func writeAuditHeadValue(storePath string, head auditHead) error {
	return writeAuditHeadFile(auditHeadPath(storePath), head)
}

func writeAuditHeadPending(storePath string, head auditHead) error {
	return writeAuditHeadFile(auditHeadPendingPath(storePath), head)
}

func promoteAuditHead(storePath string) error {
	if err := os.Rename(auditHeadPendingPath(storePath), auditHeadPath(storePath)); err != nil {
		return fmt.Errorf("management: promote audit head: %w", err)
	}
	return nil
}

func writeAuditHeadFile(path string, head auditHead) error {
	raw, err := json.MarshalIndent(head, "", "  ")
	if err != nil {
		return fmt.Errorf("management: encode audit head: %w", err)
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("management: create audit head dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("management: create audit head: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = tmp.Close(); _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("management: chmod audit head: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		cleanup()
		return fmt.Errorf("management: write audit head: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("management: fsync audit head: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("management: close audit head: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("management: publish audit head: %w", err)
	}
	return nil
}

var errAuditHeadMissing = errors.New("management: audit head is missing")

// verifyAuditHeadFile checks one witness file against the loaded chain and
// returns the decoded head even when it does not match, so the caller can compare
// a pending witness with the current one.
func verifyAuditHeadFile(path string, m *MemoryStore) (auditHead, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return auditHead{}, fmt.Errorf("%w: %s", errAuditHeadMissing, path)
		}
		return auditHead{}, fmt.Errorf("management: read audit head: %w", err)
	}
	var head auditHead
	if err := json.Unmarshal(raw, &head); err != nil {
		return auditHead{}, fmt.Errorf("management: decode audit head: %w", err)
	}
	h := currentAuditHead(m)
	if head.Seq != h.Seq || head.Hash != h.Hash || head.Entries != h.Entries {
		return head, fmt.Errorf("management: audit head mismatch: store seq=%d entries=%d head seq=%d entries=%d (store rollback or truncation)",
			h.Seq, h.Entries, head.Seq, head.Entries)
	}
	key := os.Getenv(AuditHeadKeyEnv)
	if head.MAC != "" && key == "" {
		return head, fmt.Errorf("management: audit head is MAC-protected but %s is not set", AuditHeadKeyEnv)
	}
	if key != "" {
		if head.MAC == "" || !hmac.Equal([]byte(head.MAC), []byte(auditHeadMAC(head))) {
			return head, fmt.Errorf("management: audit head MAC verification failed")
		}
	}
	return head, nil
}

// VerifyAuditHead checks that the sidecar witness matches the loaded chain. It
// fails closed when the head is missing: a store without a witness cannot prove it
// was not rolled back. A crash can leave store.json newer than its witness but a
// matching .audit-head.next; that pending witness is promoted only when it matches
// the store and is strictly newer than the current witness.
func VerifyAuditHead(storePath string, m *MemoryStore) error {
	mainPath := auditHeadPath(storePath)
	head, err := verifyAuditHeadFile(mainPath, m)
	if err == nil {
		_ = os.Remove(auditHeadPendingPath(storePath))
		return nil
	}
	pending, pendingErr := verifyAuditHeadFile(auditHeadPendingPath(storePath), m)
	if pendingErr == nil && (errors.Is(err, errAuditHeadMissing) || pending.Seq > head.Seq) {
		if rerr := promoteAuditHead(storePath); rerr != nil {
			return rerr
		}
		return nil
	}
	if errors.Is(err, errAuditHeadMissing) {
		return fmt.Errorf("%w; run serverfw audit-seal -data-dir <dir> to migrate an older store", err)
	}
	return err
}

// ResealAuditHead rewrites the witness with the current key after an intentional
// key rotation. It still requires seq/hash/entries to match the store; it never
// lowers or invents a head. Use it only for key activation/rotation, not to hide a
// mismatch.
func ResealAuditHead(storePath string, m *MemoryStore) error {
	path := auditHeadPath(storePath)
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return WriteAuditHead(storePath, m)
		}
		return fmt.Errorf("management: read audit head: %w", err)
	}
	var old auditHead
	if err := json.Unmarshal(raw, &old); err != nil {
		return fmt.Errorf("management: decode audit head: %w", err)
	}
	if old.MAC != "" && os.Getenv(AuditHeadKeyEnv) == "" {
		return fmt.Errorf("management: cannot reseal a MAC-protected head without %s", AuditHeadKeyEnv)
	}
	h := currentAuditHead(m)
	if old.Seq != h.Seq || old.Hash != h.Hash || old.Entries != h.Entries {
		return fmt.Errorf("management: cannot reseal a mismatching head: store seq=%d entries=%d head seq=%d entries=%d",
			h.Seq, h.Entries, old.Seq, old.Entries)
	}
	return writeAuditHeadValue(storePath, h)
}

// AuditHeadFingerprint is a redacted representation for logs: the first 16 hex
// characters of the head hash plus the sequence. It never includes the MAC.
func AuditHeadFingerprint(m *MemoryStore) string {
	h := currentAuditHead(m)
	hash := strings.TrimSpace(h.Hash)
	if len(hash) > 16 {
		hash = hash[:16] + "…"
	}
	return fmt.Sprintf("seq=%d hash=%s", h.Seq, hash)
}
