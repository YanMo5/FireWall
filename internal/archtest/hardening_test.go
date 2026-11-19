package archtest

import (
	"go/ast"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryDataPlaneChecksTheTicketFirst is the compile-time half of red line #1.
//
// The runtime half (guard_test.go) proves that a hand-built ticket is rejected.
// This test proves the shape: every implementation of ApplyPolicy must begin with
// platform.RequireArmedTicket, so a new data plane cannot "forget" the gate and
// still look correct in review.
func TestEveryDataPlaneChecksTheTicketFirst(t *testing.T) {
	checked := 0
	for _, src := range load(t) {
		if !strings.HasSuffix(src.path, ".go") || src.test {
			continue
		}
		for _, decl := range src.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "ApplyPolicy" || fn.Recv == nil || fn.Body == nil {
				continue
			}
			if len(fn.Body.List) == 0 {
				t.Errorf("%s: ApplyPolicy has an empty body", src.path)
				continue
			}
			checked++
			first, ok := fn.Body.List[0].(*ast.IfStmt)
			if !ok {
				t.Errorf("%s:%d: ApplyPolicy must start with 'if err := platform.RequireArmedTicket(...)'",
					src.path, src.fset.Position(fn.Pos()).Line)
				continue
			}
			// The gate is an init statement: if err := platform.RequireArmedTicket(...); err != nil {
			assign, ok := first.Init.(*ast.AssignStmt)
			if !ok || len(assign.Rhs) == 0 {
				t.Errorf("%s: ApplyPolicy must call platform.RequireArmedTicket in its first statement", src.path)
				continue
			}
			call, ok := assign.Rhs[0].(*ast.CallExpr)
			if !ok {
				t.Errorf("%s: the first statement does not call the ticket gate", src.path)
				continue
			}
			name := ""
			if s, ok := call.Fun.(*ast.SelectorExpr); ok {
				name = s.Sel.Name
			}
			if name != "RequireArmedTicket" {
				t.Errorf("%s: ApplyPolicy starts with %q, want RequireArmedTicket", src.path, name)
			}
		}
	}
	if checked < 2 {
		t.Fatalf("found %d ApplyPolicy implementations; the rule would be vacuous", checked)
	}
}

// TestSystemdUnitIsLockedDown keeps the delivery-time hardening from rotting. The
// unit is the difference between "runs as root with full capabilities" and a
// service that can only touch nftables.
func TestSystemdUnitIsLockedDown(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot, "packaging", "crossguard.service"))
	if err != nil {
		t.Fatalf("read unit: %v", err)
	}
	unit := string(raw)
	required := []string{
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ProtectHome=yes",
		"PrivateTmp=yes",
		"MemoryDenyWriteExecute=yes",
		"RestrictAddressFamilies=",
		"SystemCallFilter=@system-service",
		"CapabilityBoundingSet=CAP_NET_ADMIN",
		"User=crossguard",
		"StateDirectory=crossguard",
	}
	for _, want := range required {
		if !strings.Contains(unit, want) {
			t.Errorf("unit is missing %q", want)
		}
	}
	for _, forbidden := range []string{"CapabilityBoundingSet=CAP_SYS_ADMIN", "User=root", "ProtectSystem=no"} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("unit carries a privilege escalation: %q", forbidden)
		}
	}
}
