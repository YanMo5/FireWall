package management

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
)

// driftReport is GET /agents/{id}/drift: what the control plane expects versus what
// the agent reports it is actually running.
type driftReport struct {
	AgentID string `json:"agentId"`
	// PolicyID and ExpectedVersion come from the assignment row.
	PolicyID            string `json:"policyId,omitempty"`
	ExpectedVersion     int    `json:"expectedVersion"`
	ExpectedFingerprint string `json:"expectedFingerprint"`
	// Reported values come from the agent's last heartbeat.
	AppliedVersion     int    `json:"appliedVersion"`
	RulesetFingerprint string `json:"rulesetFingerprint"`
	AssignmentStatus   string `json:"assignmentStatus,omitempty"`
	InSync             bool   `json:"inSync"`
	// Details explains every reason the pair is out of sync, so the UI does not
	// have to re-derive the rules from the numbers.
	Details []string `json:"details,omitempty"`
}

// handleListAgents implements GET /agents.
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.store.ListAgents(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	status := AgentStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	target := platform.Target(strings.TrimSpace(r.URL.Query().Get("os")))
	out := make([]Agent, 0, len(agents))
	for _, a := range agents {
		if status != "" && a.Status != status {
			continue
		}
		if target != "" && a.OS != target {
			continue
		}
		out = append(out, a)
	}
	writeJSON(w, http.StatusOK, listResponse{Items: out})
}

// handleAgentStats implements GET /agents/{id}/stats.
func (s *Server) handleAgentStats(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.AgentByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	if s.cfg.Stats == nil {
		writeError(w, unavailable(CodeNotConfigured,
			"agent counters are not configured in this deployment"))
		return
	}
	stats, err := s.cfg.Stats.Stats(r.Context(), a)
	if err != nil {
		// A 423 from the plane means "management channel unreachable", which is the
		// same class of answer as an unavailable agent, not a server bug.
		if platform.StatusOf(err) == http.StatusLocked {
			writeError(w, newError(http.StatusLocked, CodeSafetyPrecondition,
				"agent %s cannot report counters: %v", a.ID, err))
			return
		}
		writeError(w, unavailable(CodeAgentUnreachable, "agent %s did not answer: %v", a.ID, err))
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

// handleAgentTraffic implements GET /agents/{id}/traffic.
//
// The sample is read on demand rather than cached in the control plane: a cached
// graph is exactly how an operator ends up looking at a host that stopped
// reporting an hour ago and calling it idle.
func (s *Server) handleAgentTraffic(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.AgentByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	if s.cfg.Traffic == nil {
		writeError(w, unavailable(CodeNotConfigured,
			"traffic monitoring is not configured in this deployment"))
		return
	}
	sample, err := s.cfg.Traffic.Traffic(r.Context(), a)
	if err != nil {
		if platform.StatusOf(err) == http.StatusLocked {
			writeError(w, newError(http.StatusLocked, CodeSafetyPrecondition,
				"agent %s cannot report traffic: %v", a.ID, err))
			return
		}
		writeError(w, unavailable(CodeAgentUnreachable, "agent %s did not answer: %v", a.ID, err))
		return
	}
	writeJSON(w, http.StatusOK, sample)
}

// handleAgentDrift implements GET /agents/{id}/drift.
//
// The comparison is between two recorded facts (the assignment row and the agent's
// own heartbeat), never between a fresh compile and the agent: a recompile would
// hide the very drift this endpoint exists to report.
func (s *Server) handleAgentDrift(w http.ResponseWriter, r *http.Request) {
	a, err := s.store.AgentByID(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	rep := driftReport{
		AgentID:            a.ID,
		AppliedVersion:     a.AppliedVersion,
		RulesetFingerprint: a.RulesetFingerprint,
	}
	ap, ok, err := s.assignmentFor(r.Context(), a)
	if err != nil {
		writeError(w, err)
		return
	}
	if !ok {
		rep.Details = append(rep.Details, "no policy is assigned to this agent")
		writeJSON(w, http.StatusOK, rep)
		return
	}
	rep.PolicyID = ap.PolicyID
	rep.ExpectedVersion = ap.Version
	rep.ExpectedFingerprint = ap.SemanticFingerprint
	rep.AssignmentStatus = string(ap.Status)
	if ap.Version != a.AppliedVersion {
		rep.Details = append(rep.Details, "the agent runs version "+
			strconv.Itoa(a.AppliedVersion)+" but version "+strconv.Itoa(ap.Version)+" is expected")
	}
	if a.RulesetFingerprint == "" {
		rep.Details = append(rep.Details, "the agent has not reported a ruleset fingerprint")
	} else if ap.SemanticFingerprint != "" && ap.SemanticFingerprint != a.RulesetFingerprint {
		rep.Details = append(rep.Details,
			"the live ruleset semantically differs from the version the API recorded")
	}
	switch ap.Status {
	case AssignmentAborted, AssignmentRolledBack, AssignmentPending:
		rep.Details = append(rep.Details, "assignment is "+string(ap.Status))
	}
	rep.InSync = len(rep.Details) == 0
	writeJSON(w, http.StatusOK, rep)
}

// assignmentFor returns the assignment that governs an agent: the one named by the
// agent row, else the most recently updated one.
func (s *Server) assignmentFor(ctx context.Context, a Agent) (AgentPolicy, bool, error) {
	if a.PolicyID != "" {
		ap, err := s.store.AgentPolicy(ctx, a.ID, a.PolicyID)
		if err == nil {
			return ap, true, nil
		}
	}
	list, err := s.store.ListAgentPolicies(ctx, a.ID)
	if err != nil {
		return AgentPolicy{}, false, err
	}
	var best AgentPolicy
	found := false
	for _, ap := range list {
		if !found || ap.UpdatedAt.After(best.UpdatedAt) {
			best, found = ap, true
		}
	}
	return best, found, nil
}
