package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/engines/nftmodel"
	"github.com/crossguard/crossguard/internal/engines/wfpmodel"
	"github.com/crossguard/crossguard/internal/linuxagent"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/policy"
	"github.com/crossguard/crossguard/internal/semantic"
)

// preflightReport is the machine-readable output of `crossguard preflight`.
// It embeds report so the shared envelope (ok/command/violations) stays stable.
type preflightReport struct {
	report
	// Layers lists the layers that actually ran, in order. A gate that did not
	// run must never appear here: the operator is told what was proven.
	Layers []string                 `json:"layers"`
	Matrix *semantic.MatrixReport   `json:"matrix,omitempty"`
	L4     *linuxagent.DryRunReport `json:"l4,omitempty"`
}

// runPreflight is the publish gate: L1/L2 (schema + static semantics), L3
// (cross-target differential sampling) and optionally L4 (the target agent's
// nft --check dry-run). Nothing is applied; a failure is reported as a refusal
// with the layer that produced it.
func runPreflight(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("f", "", "policy document (JSON)")
	sample := fs.Bool("sample", true, "run the L3 differential sampling matrix")
	l4 := fs.Bool("l4", false, "also run the agent's nft --check dry-run (linux; needs nft)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	p, err := loadPolicy(*file)
	if err != nil {
		fmt.Fprintf(stderr, "crossguard preflight: %v\n", err)
		return exitUsage
	}

	rep := preflightReport{report: report{Command: "preflight", Policy: p.Metadata.Name, Version: p.Metadata.Version, Target: "all"}}

	// L1 + L2. Reported separately from L3 so the operator knows whether the
	// document is malformed, contradictory, or merely not portable.
	if vs := p.Validate(); len(vs.Blocking()) > 0 {
		rep.Violations = codesOf(vs.Blocking())
		rep.Note = "refused at L1/L2: the document is malformed or contradictory and was never sent to a target"
		writePreflight(stdout, rep)
		return exitRejected
	} else if w := vs.Warnings(); len(w) > 0 {
		// Dead rules are reported, never blocking: they cannot change a verdict.
		rep.Warnings = codesOf(w)
	}
	rep.Layers = append(rep.Layers, "L1", "L2")

	compiled := map[platform.Target]platform.CompiledPolicy{}
	for _, t := range []platform.Target{platform.TargetLinux, platform.TargetWindows} {
		cp, cerr := compiler.Compile(t, p)
		if cerr != nil {
			var vs policy.Violations
			if errors.As(cerr, &vs) {
				// A per-target refusal is L3 by construction: the document is
				// valid, this target cannot express it.
				rep.Violations = codesOf(vs)
				rep.Note = fmt.Sprintf("refused for target %s: the target cannot express a selector this policy uses", t)
				writePreflight(stdout, rep)
				return exitRejected
			}
			fmt.Fprintf(stderr, "crossguard preflight: %v\n", cerr)
			return exitUsage
		}
		compiled[t] = cp
	}
	if rep.SemanticFingerprint == "" {
		cp := compiled[platform.TargetLinux]
		rep.SemanticFingerprint = cp.SemanticFingerprint
		rep.SourceChecksum = cp.SourceChecksum
		rep.Rules = len(cp.Rules)
	}
	rep.Layers = append(rep.Layers, "L3")

	if *sample {
		f := semantic.Fixture{
			FixtureVersion: "preflight/1",
			Description:    "generated from a single policy for the publish gate",
			Cases:          []semantic.Case{{ID: p.Metadata.Name, Rationale: "publish gate", Policy: p}},
		}
		mrep, merr := f.Matrix(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
		if merr != nil {
			fmt.Fprintf(stderr, "crossguard preflight: %v\n", merr)
			return exitUsage
		}
		rep.Matrix = &mrep
		if !mrep.OK() {
			rep.Note = l3RefusalNote(mrep)
			writePreflight(stdout, rep)
			return exitRejected
		}
	}

	if *l4 {
		plane, perr := linuxagent.NewNftPlane(linuxagent.Options{Runner: linuxagent.ExecRunner{}})
		if perr != nil {
			fmt.Fprintf(stderr, "crossguard preflight: %v\n", perr)
			return exitUsage
		}
		drep, derr := plane.DryRun(context.Background(), compiled[platform.TargetLinux])
		if derr != nil {
			rep.Note = "refused at L4: " + derr.Error()
			writePreflight(stdout, rep)
			return exitRejected
		}
		rep.L4 = &drep
		rep.Layers = append(rep.Layers, "L4")
	}

	rep.OK = true
	writePreflight(stdout, rep)
	return exitOK
}

func writePreflight(w io.Writer, r preflightReport) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}

// l3RefusalNote renders why the matrix refused the policy. It is separate from
// the gate so the wording is asserted by tests instead of produced inline.
func l3RefusalNote(m semantic.MatrixReport) string {
	if len(m.Failures) > 0 {
		return "refused at L3: " + m.Failures[0]
	}
	return fmt.Sprintf("refused at L3: %d sampled packet(s) decide differently on linux and windows", len(m.Diffs))
}
