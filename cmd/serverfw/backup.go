package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/crossguard/crossguard/internal/api"
)

// backupReport is the machine-readable output of `serverfw backup`.
type backupReport struct {
	OK           bool   `json:"ok"`
	Command      string `json:"command"`
	Source       string `json:"source"`
	Path         string `json:"path"`
	AuditEntries int64  `json:"auditEntries"`
	AuditOK      bool   `json:"auditOk"`
	Checksum     string `json:"sha256"`
	Note         string `json:"note,omitempty"`
}

// runBackup copies the durable store to a verified backup file.
//
// A backup that is not proven to load is not a backup: the snapshot is parsed and
// its audit chain verified before the copy is written, and the copy is written
// with 0600 (it carries password hashes). Restore is deliberately a file swap
// while the service is stopped: an online restore endpoint would be a second
// write path to the audit chain, which this build does not have.
func runBackup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("data-dir", "", "durable state directory containing store.json")
	out := fs.String("o", "", "backup file to write (default: serverfw-backup-<utc>.json)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *dir == "" {
		fmt.Fprint(stderr, "serverfw backup: -data-dir is required\n")
		return exitUsage
	}
	source := filepath.Join(*dir, "store.json")
	raw, err := os.ReadFile(source)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw backup: read %s: %v\n", source, err)
		return exitFailure
	}
	store, err := api.LoadSnapshot(raw, time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw backup: refusing to back up an invalid snapshot: %v\n", err)
		return exitFailure
	}
	if err := api.VerifyAuditHead(source, store); err != nil {
		fmt.Fprintf(stderr, "serverfw backup: refusing to back up an unanchored snapshot: %v\n", err)
		return exitFailure
	}
	verify, err := store.VerifyAudit(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "serverfw backup: verify audit chain: %v\n", err)
		return exitFailure
	}
	// A copy is only a backup if it is proven complete. Writing first and
	// reporting auditOk=false afterwards lets a script that checks only the exit
	// code archive a truncated trail, which is exactly the failure mode this
	// command exists to prevent.
	if !verify.OK {
		fmt.Fprintf(stderr, "serverfw backup: refusing to back up a snapshot whose audit chain does not verify: %s\n", verify.Detail)
		return exitFailure
	}

	dest := *out
	if dest == "" {
		dest = fmt.Sprintf("serverfw-backup-%s.json", time.Now().UTC().Format("20060102-150405"))
	}
	if err := writeBackup(dest, raw); err != nil {
		fmt.Fprintf(stderr, "serverfw backup: %v\n", err)
		return exitFailure
	}
	if err := api.WriteAuditHead(dest, store); err != nil {
		fmt.Fprintf(stderr, "serverfw backup: write audit head: %v\n", err)
		return exitFailure
	}
	sum := sha256.Sum256(raw)
	rep := backupReport{
		OK: true, Command: "backup", Source: source, Path: dest,
		AuditEntries: verify.Entries, AuditOK: verify.OK,
		Checksum: hex.EncodeToString(sum[:]),
		Note:     "restore by stopping the service, replacing store.json, copying its .audit-head sidecar, and starting it again",
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		fmt.Fprintf(stderr, "serverfw backup: write report: %v\n", err)
		return exitFailure
	}
	return exitOK
}

// writeBackup writes via a temp file plus rename so a crash cannot leave a
// truncated backup that looks complete. 0600: the snapshot contains password
// hashes and the whole audit trail.
func writeBackup(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create backup dir: %w", err)
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod backup: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write backup: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("fsync backup: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close backup: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("publish backup: %w", err)
	}
	return nil
}
