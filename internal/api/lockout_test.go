package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/crossguard/crossguard/internal/platform"
)

// TestApplyRefusesListenerLockout is the console-side half of ADR-0006 S1: when
// this process is also the filtered host, a policy that admits nothing on the
// listener port is refused before the ruleset is touched. The same policy is
// accepted once its catalog covers the port.
func TestApplyRefusesListenerLockout(t *testing.T) {
	env := newTestEnv(t, nil)
	pol := seedValidatedPolicy(t, env.store, "web-tier", "agt_1")
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")

	// The document allows 22 and 443; the console listens on 8443.
	env.srv.cfg.ManagementPorts = []int{8443}
	ap := &fakeApplier{res: appliedOK("t-lockout")}
	env.srv.appliers = fakeFactory{byAgent: map[string]*fakeApplier{"agt_1": ap}}

	status, body := env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusLocked || codeOf(t, body) != RefusalLockoutRisk {
		t.Fatalf("apply = %d %v; want 423 %s", status, body, RefusalLockoutRisk)
	}
	if msg := messageOf(t, body); !strings.Contains(msg, "8443") {
		t.Fatalf("refusal must name the port: %q", msg)
	}
	head, err := env.store.PolicyByID(context.Background(), pol.ID)
	if err != nil {
		t.Fatalf("policy by id: %v", err)
	}
	if head.Status != PolicyDryRunOK {
		t.Fatalf("status after a lockout refusal = %s, want dry_run_ok (nothing applied)", head.Status)
	}
	if _, err := env.store.AgentPolicy(context.Background(), "agt_1", pol.ID); err == nil {
		t.Fatal("a lockout refusal must not record an assignment")
	}

	// 443 is admitted by the document, so the guard must not block it.
	env.srv.cfg.ManagementPorts = []int{443}
	status, body = env.call(http.MethodPost, "/api/v1/policies/"+pol.ID+"/apply",
		map[string]any{"agentIds": []string{"agt_1"}}, admin)
	if status != http.StatusOK {
		t.Fatalf("apply on an admitted port = %d %v; want 200", status, body)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
