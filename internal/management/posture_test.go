package management

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// fakePlane implements platform.DataPlane plus the two optional probes the posture
// board looks for.
type fakePlane struct {
	healthErr error
	armErr    error
	stats     platform.Stats
}

func (f *fakePlane) PrepareSafeApply(context.Context, platform.CompiledPolicy) (platform.ArmEvidence, error) {
	return platform.ArmEvidence{}, nil
}
func (f *fakePlane) ApplyPolicy(context.Context, platform.SafetyTicket, platform.CompiledPolicy) error {
	return nil
}
func (f *fakePlane) ProbeManagementReachability(context.Context, platform.SafetyTicket) error {
	return nil
}
func (f *fakePlane) ConfirmApply(context.Context, platform.SafetyTicket) error { return nil }
func (f *fakePlane) AbortApply(context.Context, platform.SafetyTicket, error) error {
	return nil
}
func (f *fakePlane) Rollback(context.Context, string) error           { return nil }
func (f *fakePlane) GetStats(context.Context) (platform.Stats, error) { return f.stats, nil }
func (f *fakePlane) HealthCheck(context.Context) error                { return f.healthErr }
func (f *fakePlane) StreamLogs(context.Context) (<-chan platform.LogEvent, error) {
	ch := make(chan platform.LogEvent)
	close(ch)
	return ch, nil
}
func (f *fakePlane) ValidateRollbackArmability(context.Context) error { return f.armErr }

func postureEnv(t *testing.T, plane *fakePlane) *testEnv {
	t.Helper()
	return newTestEnv(t, func(c *Config) {
		c.Planes = DataPlaneProviderFunc(func(Agent) (platform.DataPlane, error) { return plane, nil })
	})
}

func controlByID(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	items, _ := body["controls"].([]any)
	for _, it := range items {
		c, _ := it.(map[string]any)
		if c["id"] == id {
			return c
		}
	}
	t.Fatalf("no control %q in %v", id, body["controls"])
	return nil
}

// TestPostureReportsEveryMeasure pins the board: the deployment's measures and
// detections are all present, and a healthy idle host reads "idle", not "warn".
func TestPostureReportsEveryMeasure(t *testing.T) {
	env := postureEnv(t, &fakePlane{armErr: platform.ErrRollbackNotArmed, stats: platform.Stats{PolicyName: "web", Version: 3, RulesLoaded: 4}})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	viewer := env.token("viewer")

	status, body := env.call(http.MethodGet, "/api/v1/posture", nil, viewer)
	if status != http.StatusOK {
		t.Fatalf("posture = %d %v", status, body)
	}
	for _, id := range []string{"tls", "rbac", "rate-limit", "login-lockout", "audit-chain", "deny-audit", "gates", "rollback", "drift"} {
		if c := controlByID(t, body, id); c["state"] == "" {
			t.Fatalf("control %q has no state", id)
		}
	}
	if got := controlByID(t, body, "tls")["state"]; got != StateWarn {
		t.Fatalf("plaintext deployment must warn, got %v", got)
	}
	if got := controlByID(t, body, "rollback")["state"]; got != StateIdle {
		t.Fatalf("an idle rollback must read idle, got %v", got)
	}
	if got := controlByID(t, body, "audit-chain")["state"]; got != StateOK {
		t.Fatalf("a fresh audit chain must be ok, got %v", got)
	}

	agents, _ := body["agents"].([]any)
	if len(agents) != 1 {
		t.Fatalf("agents = %v", body["agents"])
	}
	a, _ := agents[0].(map[string]any)
	health, _ := a["health"].(map[string]any)
	if health["state"] != StateOK {
		t.Fatalf("health = %v", health)
	}
	policy, _ := a["policy"].(map[string]any)
	if !strings.Contains(policy["detail"].(string), "web") {
		t.Fatalf("policy probe = %v", policy)
	}
}

// TestPostureFlagsBrokenChecks pins that every failing check becomes a visible
// warn, including a tampered audit chain.
func TestPostureFlagsBrokenChecks(t *testing.T) {
	env := postureEnv(t, &fakePlane{
		healthErr: errors.New("table inet cg is absent"),
		armErr:    errors.New("timer is not active"),
	})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)

	// Break the chain the way an operator would: drop the last row.
	for i := 0; i < 3; i++ {
		if _, err := env.store.AppendAudit(context.Background(), AuditEntry{Action: "test.action", Outcome: OutcomeSucceeded}); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	env.store.mu.Lock()
	env.store.audit = env.store.audit[:len(env.store.audit)-1]
	env.store.mu.Unlock()

	admin := env.token("admin")
	status, body := env.call(http.MethodGet, "/api/v1/posture", nil, admin)
	if status != http.StatusOK {
		t.Fatalf("posture = %d %v", status, body)
	}
	if got := controlByID(t, body, "audit-chain")["state"]; got != StateWarn {
		t.Fatalf("a truncated chain must warn, got %v", got)
	}
	if got := controlByID(t, body, "rollback")["state"]; got != StateWarn {
		t.Fatalf("a broken arm probe must warn, got %v", got)
	}
	agents, _ := body["agents"].([]any)
	a, _ := agents[0].(map[string]any)
	health, _ := a["health"].(map[string]any)
	if health["state"] != StateWarn {
		t.Fatalf("health = %v", health)
	}
}

// TestPostureOfflineAgentIsExplicit pins that an offline host is reported, not
// silently dropped from the board.
func TestPostureOfflineAgentIsExplicit(t *testing.T) {
	env := postureEnv(t, &fakePlane{})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOffline, 0)
	admin := env.token("admin")
	_, body := env.call(http.MethodGet, "/api/v1/posture", nil, admin)
	agents, _ := body["agents"].([]any)
	a, _ := agents[0].(map[string]any)
	health, _ := a["health"].(map[string]any)
	if health["state"] != StateUnknown || health["detail"] != "agent is offline" {
		t.Fatalf("offline agent = %v", health)
	}
	_ = time.Now
}

// TestPostureShowsPlatformBaselines pins that the protections which are not policy
// knobs still appear on the board: an operator must be able to see that anti-abuse
// and delivery hardening exist, and whether any host is enforcing them.
func TestPostureShowsPlatformBaselines(t *testing.T) {
	env := postureEnv(t, &fakePlane{armErr: platform.ErrRollbackNotArmed, stats: platform.Stats{PolicyName: "web", Version: 1, RulesLoaded: 1}})
	seedAgent(t, env, "agt_1", platform.TargetLinux, AgentOnline, 0)
	admin := env.token("admin")
	_, body := env.call(http.MethodGet, "/api/v1/posture", nil, admin)

	if c := controlByID(t, body, "dataplane-abuse"); c["state"] != StateOK {
		t.Fatalf("anti-abuse should be ok while a host reports: %v", c)
	}
	if c := controlByID(t, body, "delivery-hardening"); c["state"] == "" {
		t.Fatalf("delivery hardening is missing: %v", c)
	}

	// With no reporting host the baseline is idle, not green: nothing is enforcing
	// it yet.
	empty := postureEnv(t, &fakePlane{})
	admin2 := empty.token("admin")
	_, body2 := empty.call(http.MethodGet, "/api/v1/posture", nil, admin2)
	if c := controlByID(t, body2, "dataplane-abuse"); c["state"] != StateIdle {
		t.Fatalf("anti-abuse without hosts should be idle: %v", c)
	}
}
