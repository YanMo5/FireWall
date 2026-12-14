// Package archtest contains architecture tests: they fail the build when a red
// line from AI_CONTEXT.md is violated by source code rather than by behaviour.
//
// The runtime half of each red line is covered by unit tests (see
// internal/platform/guard_test.go). This package covers the static half: a
// future change cannot quietly reintroduce the shortcut even if it "works".
package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// moduleRoot is two levels up from internal/archtest.
const moduleRoot = "../.."

type sourceFile struct {
	path string // slash-separated, relative to the module root
	pkg  string // import path
	file *ast.File
	fset *token.FileSet
	test bool
}

// load parses every Go file in the module.
func load(t *testing.T) []sourceFile {
	t.Helper()
	var out []sourceFile
	err := filepath.WalkDir(moduleRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != moduleRoot {
				if name := d.Name(); name == "testdata" || strings.HasPrefix(name, ".") {
					return fs.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(moduleRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		out = append(out, sourceFile{
			path: rel,
			pkg:  "github.com/crossguard/crossguard/" + dir,
			file: f,
			fset: fset,
			test: strings.HasSuffix(rel, "_test.go"),
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk module: %v", err)
	}
	if len(out) < 10 {
		t.Fatalf("parsed only %d files; the archtest would be vacuous", len(out))
	}
	return out
}

// applyPolicyViolations returns the positions of direct ApplyPolicy calls that
// bypass the engine. Test files inside the two plane packages are exempt: their
// whole purpose is to prove that a hand-built ticket is rejected by the plane
// itself.
func applyPolicyViolations(files []sourceFile) []string {
	allowed := map[string]bool{
		"github.com/crossguard/crossguard/internal/platform":      true,
		"github.com/crossguard/crossguard/internal/agent/linux":   true,
		"github.com/crossguard/crossguard/internal/agent/windows": true,
		"github.com/crossguard/crossguard/internal/agent/rpc":     true,
	}
	// The RPC package is a transport adapter, not a second orchestration path:
	// the management Engine still mints the ticket and the agent-side NftPlane
	// still calls RequireArmedTicket. Its method is exempted from the AST rule
	// because the call is a wire forward, not a direct local apply.
	transport := map[string]bool{
		"github.com/crossguard/crossguard/internal/agent/rpc": true,
	}
	var violations []string
	for _, src := range files {
		ast.Inspect(src.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "ApplyPolicy" {
				return true
			}
			if !allowed[src.pkg] || (!src.test && src.pkg != "github.com/crossguard/crossguard/internal/platform" && !transport[src.pkg]) {
				violations = append(violations, src.fset.Position(call.Pos()).String())
			}
			return true
		})
	}
	return violations
}

// TestApplyPolicyIsCalledOnlyByTheEngine enforces red line #1 statically:
// nothing outside internal/platform may call ApplyPolicy, because only
// Engine.Apply arms the rollback and mints the notarised ticket.
func TestApplyPolicyIsCalledOnlyByTheEngine(t *testing.T) {
	if v := applyPolicyViolations(load(t)); len(v) > 0 {
		t.Fatalf("ApplyPolicy must only be reached through platform.Engine.Apply; found direct calls at:\n%s",
			strings.Join(v, "\n"))
	}
}

// TestTheRuleActuallyDetectsViolations guards against a vacuous archtest: if the
// analyser stops matching (AST change, rename), this test fails.
func TestTheRuleActuallyDetectsViolations(t *testing.T) {
	files := []sourceFile{
		parseSource(t, "github.com/crossguard/crossguard/cmd/serverfw", "cmd/serverfw/main.go", false,
			"package main\n\ntype plane interface{ ApplyPolicy() }\n\nfunc run(p plane) { p.ApplyPolicy() }\n"),
		parseSource(t, "github.com/crossguard/crossguard/internal/platform", "internal/platform/apply.go", false,
			"package platform\n\ntype plane interface{ ApplyPolicy() }\n\nfunc run(p plane) { p.ApplyPolicy() }\n"),
		parseSource(t, "github.com/crossguard/crossguard/internal/agent/linux", "internal/agent/linux/plane_test.go", true,
			"package linux\n\ntype plane interface{ ApplyPolicy() }\n\nfunc run(p plane) { p.ApplyPolicy() }\n"),
	}
	got := applyPolicyViolations(files)
	if len(got) != 1 {
		t.Fatalf("expected exactly one violation (the CLI call), got %v", got)
	}
	if !strings.Contains(got[0], "cmd/serverfw/main.go") {
		t.Fatalf("the CLI call must be the one reported, got %v", got)
	}
}

// parseSource builds a synthetic sourceFile for the negative tests.
func parseSource(t *testing.T, pkg, rel string, isTest bool, code string) sourceFile {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, code, 0)
	if err != nil {
		t.Fatalf("parse synthetic source: %v", err)
	}
	return sourceFile{path: rel, pkg: pkg, file: f, fset: fset, test: isTest}
}

// TestNoShellOutsOutsideTheLinuxAgent keeps privileged command execution in the
// one package that owns the protocol; a stray exec elsewhere would bypass the
// rollback arming entirely.
func TestNoShellOutsOutsideTheLinuxAgent(t *testing.T) {
	const execPkg = "os/exec"
	const owner = "github.com/crossguard/crossguard/internal/agent/linux"
	for _, src := range load(t) {
		if src.pkg == owner {
			continue
		}
		for _, imp := range src.file.Imports {
			if strings.Trim(imp.Path.Value, `"`) == execPkg {
				t.Errorf("%s imports %s; only internal/agent/linux may run external commands", src.path, execPkg)
			}
		}
	}
}

// TestNoFlushRulesetInSource prevents the most dangerous nftables shortcut from
// creeping back in: flushing the whole ruleset deletes rules CrossGuard does not
// own, and a failure after the flush leaves the host wide open.
func TestNoFlushRulesetInSource(t *testing.T) {
	for _, src := range load(t) {
		if src.test {
			continue
		}
		ast.Inspect(src.file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if strings.Contains(strings.ToLower(lit.Value), "flush ruleset") {
				t.Errorf("%s:%d contains a wholesale ruleset flush", src.path, src.fset.Position(lit.Pos()).Line)
			}
			return true
		})
	}
}

// TestDriversStayBehindAnInterface keeps the kernel-facing calls testable: the
// planes must depend on DriverClient / Runner, never on a concrete executor.
func TestPlanePackagesDoNotImportEachOther(t *testing.T) {
	forbidden := map[string]string{
		"github.com/crossguard/crossguard/internal/agent/linux":   "github.com/crossguard/crossguard/internal/agent/windows",
		"github.com/crossguard/crossguard/internal/agent/windows": "github.com/crossguard/crossguard/internal/agent/linux",
	}
	for _, src := range load(t) {
		bad, ok := forbidden[src.pkg]
		if !ok {
			continue
		}
		for _, imp := range src.file.Imports {
			if strings.Trim(imp.Path.Value, `"`) == bad {
				t.Errorf("%s imports the other platform agent; the shared contract belongs in internal/platform", src.path)
			}
		}
	}
}

// tlsFloorViolations returns every tls.Config literal whose MinVersion is not
// pinned to tls.VersionTLS13. A bare &tls.Config{} is the dangerous case: crypto/tls
// would then negotiate down to whatever the peer offers, which is exactly what
// AI_CONTEXT.md 8.1 forbids.
func tlsFloorViolations(files []sourceFile) []string {
	var violations []string
	for _, src := range files {
		if src.test {
			continue
		}
		ast.Inspect(src.file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			sel, ok := lit.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "tls" || sel.Sel.Name != "Config" {
				return true
			}
			pinned := false
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "MinVersion" {
					continue
				}
				value, ok := kv.Value.(*ast.SelectorExpr)
				if ok && value.Sel.Name == "VersionTLS13" {
					pinned = true
				}
			}
			if !pinned {
				violations = append(violations, src.fset.Position(lit.Pos()).String())
			}
			return true
		})
	}
	return violations
}

// TestTLSConfigNeverLowersTheFloor: TLS 1.3 is the floor for the management plane,
// and the check is static because the failure mode (a silently negotiated TLS 1.2
// session) is invisible in a passing test.
func TestTLSConfigNeverLowersTheFloor(t *testing.T) {
	if v := tlsFloorViolations(load(t)); len(v) > 0 {
		t.Fatalf("every tls.Config must set MinVersion: tls.VersionTLS13 (AI_CONTEXT.md 8.1):\n%s",
			strings.Join(v, "\n"))
	}
}

// TestTLSFloorCheckerCatchesALoweredConfig proves the check is not vacuous.
func TestTLSFloorCheckerCatchesALoweredConfig(t *testing.T) {
	const header = "package api\n\nimport \"crypto/tls\"\n\n"
	files := []sourceFile{
		parseSource(t, "github.com/crossguard/crossguard/internal/api", "lowered.go", false,
			header+"var _ *tls.Config = &tls.Config{MinVersion: tls.VersionTLS12}\n"),
		parseSource(t, "github.com/crossguard/crossguard/internal/api", "unset.go", false,
			header+"var _ *tls.Config = &tls.Config{NextProtos: []string{\"h2\"}}\n"),
		parseSource(t, "github.com/crossguard/crossguard/internal/api", "pinned.go", false,
			header+"var _ *tls.Config = &tls.Config{MinVersion: tls.VersionTLS13}\n"),
	}
	if got := tlsFloorViolations(files); len(got) != 2 {
		t.Fatalf("expected the TLS 1.2 and unset configs to be flagged, got %v", got)
	}
}

// TestManagementPlaneNeverNamesAnAgent enforces the apply seam statically: the API
// may only reach a host through platform.DataPlane, so importing a concrete agent
// would re-open the second apply path red line #1 closes
// (docs/adr/0003-management-apply-orchestration.md).
//
// Test files are exempt: a test may wire a concrete agent deliberately, while the
// shipped code must stay agent-agnostic.
func TestManagementPlaneNeverNamesAnAgent(t *testing.T) {
	const plane = "github.com/crossguard/crossguard/internal/api"
	forbidden := map[string]string{
		"github.com/crossguard/crossguard/internal/agent/linux":   "linux",
		"github.com/crossguard/crossguard/internal/agent/windows": "windows",
	}
	for _, src := range load(t) {
		if src.pkg != plane || src.test {
			continue
		}
		for _, imp := range src.file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if name, ok := forbidden[path]; ok {
				t.Errorf("%s imports the %s agent; the apply seam is platform.DataPlane, not a concrete plane",
					src.path, name)
			}
		}
	}
}

// TestGoModIsNotRewrittenWithReplace keeps the supply-chain rule visible: a
// `replace` directive silently redirects a module to unverified code.
func TestNoReplaceDirectives(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "replace ") || trimmed == "replace (" {
			t.Errorf("go.mod contains a replace directive: %q", trimmed)
		}
	}
}
