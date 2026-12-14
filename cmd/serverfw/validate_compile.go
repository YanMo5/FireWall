package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
)

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs, file, target := commonFlags("validate", stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	p, err := loadPolicy(*file)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw validate: %v\n", err)
		return exitUsage
	}
	targets, err := selectTargets(*target, true)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw validate: %v\n", err)
		return exitUsage
	}

	rep := report{Command: "validate", Policy: p.Metadata.Name, Version: p.Metadata.Version, Target: targetLabel(targets)}
	if w := p.Validate().Warnings(); len(w) > 0 {
		rep.Warnings = codesOf(w)
	}
	var found policy.Violations
	fingerprints := map[string]string{}
	for _, t := range targets {
		cp, err := compiler.Compile(t, p)
		if err != nil {
			var vs policy.Violations
			if errors.As(err, &vs) {
				found = append(found, vs...)
				continue
			}
			fmt.Fprintf(stderr, "serverfw validate: %v\n", err)
			return exitUsage
		}
		fingerprints[string(t)] = cp.SemanticFingerprint
		if rep.SemanticFingerprint == "" {
			rep.SemanticFingerprint = cp.SemanticFingerprint
			rep.SourceChecksum = cp.SourceChecksum
			rep.Rules = len(cp.Rules)
			rep.Services = len(cp.Services)
		}
	}

	if len(found) > 0 {
		rep.Violations = codesOf(found)
		writeReport(stdout, rep)
		return exitRejected
	}
	rep.OK = true
	if len(fingerprints) == 2 && fingerprints[string(platform.TargetLinux)] != fingerprints[string(platform.TargetWindows)] {
		// Cannot happen with the shared fingerprint, but a divergence would mean
		// the two targets no longer implement the same contract.
		rep.OK = false
		rep.Note = "semantic fingerprint differs between targets: linux=" +
			fingerprints[string(platform.TargetLinux)] + " windows=" + fingerprints[string(platform.TargetWindows)]
		writeReport(stdout, rep)
		return exitRejected
	}
	writeReport(stdout, rep)
	return exitOK
}

func runCompile(args []string, stdout, stderr io.Writer) int {
	fs, file, target := commonFlags("compile", stderr)
	out := fs.String("o", "", "write the compiled artefact to this file")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	p, err := loadPolicy(*file)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
		return exitUsage
	}
	targets, err := selectTargets(*target, false)
	if err != nil {
		fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
		return exitUsage
	}
	cp, err := compiler.Compile(targets[0], p)
	if err != nil {
		var vs policy.Violations
		if errors.As(err, &vs) {
			writeReport(stdout, report{
				Command: "compile", Policy: p.Metadata.Name, Version: p.Metadata.Version,
				Target: string(targets[0]), Violations: codesOf(vs),
			})
			return exitRejected
		}
		fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
		return exitUsage
	}

	raw, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
		return exitUsage
	}
	raw = append(raw, '\n')
	if *out == "" {
		if _, err := stdout.Write(raw); err != nil {
			fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
			return exitUsage
		}
		return exitOK
	}
	// 0644: the artefact is public data, but it must stay readable to the agent
	// after privilege separation.
	if err := os.WriteFile(*out, raw, 0o644); err != nil {
		fmt.Fprintf(stderr, "serverfw compile: %v\n", err)
		return exitUsage
	}
	fmt.Fprintf(stdout, "wrote %s (target=%s rules=%d services=%d fingerprint=%s)\n",
		*out, cp.Platform, len(cp.Rules), len(cp.Services), cp.SemanticFingerprint)
	return exitOK
}
