package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/crossguard/crossguard/internal/api"
)

// runAuditSeal migrates an older store by creating the audit-head witness. It
// refuses to overwrite an existing head: overwriting a mismatching witness would
// be exactly the rollback the witness exists to detect.
func runAuditSeal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-seal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("data-dir", "", "durable state directory containing store.json")
	rekey := fs.Bool("rekey", false, "rewrite an existing, structurally matching head with the current CROSSGUARD_AUDIT_KEY")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *dir == "" {
		fmt.Fprint(stderr, "serverfw audit-seal: -data-dir is required\n")
		return exitUsage
	}
	source := filepath.Join(*dir, "store.json")
	raw, err := os.ReadFile(source)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw audit-seal: read %s: %v\n", source, err)
		return exitFailure
	}
	store, err := api.LoadSnapshot(raw, time.Now)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw audit-seal: invalid snapshot: %v\n", err)
		return exitFailure
	}
	if v, err := store.VerifyAudit(context.Background()); err != nil || !v.OK {
		if err != nil {
			fmt.Fprintf(stderr, "serverfw audit-seal: verify audit: %v\n", err)
		} else {
			fmt.Fprintf(stderr, "serverfw audit-seal: chain is broken: %s\n", v.Detail)
		}
		return exitFailure
	}
	headPath := source + api.AuditHeadSuffix
	if _, err := os.Stat(headPath); err == nil {
		if *rekey {
			if err := api.ResealAuditHead(source, store); err != nil {
				fmt.Fprintf(stderr, "serverfw audit-seal: refusing to reseal: %v\n", err)
				return exitFailure
			}
			fmt.Fprintf(stdout, "resealed audit head: %s (%s)\n", headPath, api.AuditHeadFingerprint(store))
			return exitOK
		}
		if err := api.VerifyAuditHead(source, store); err != nil {
			fmt.Fprintf(stderr, "serverfw audit-seal: refusing to overwrite the existing witness: %v\n", err)
			return exitFailure
		}
		fmt.Fprintf(stdout, "audit head already sealed: %s\n", headPath)
		return exitOK
	} else if !os.IsNotExist(err) {
		fmt.Fprintf(stderr, "serverfw audit-seal: stat %s: %v\n", headPath, err)
		return exitFailure
	}
	if err := api.WriteAuditHead(source, store); err != nil {
		fmt.Fprintf(stderr, "serverfw audit-seal: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(stdout, "sealed audit head: %s (%s)\n", headPath, api.AuditHeadFingerprint(store))
	return exitOK
}
