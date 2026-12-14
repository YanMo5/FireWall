package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/platform"
)

// validateResponse is the POST /policies/{id}/validate body.
type validateResponse struct {
	Policy     Policy       `json:"policy"`
	Status     PolicyStatus `json:"status"`
	Validation Validation   `json:"validation"`
	Report     GateReport   `json:"report"`
}

// dryRunRequest selects the agents used for L4. Omitting agentIds dry-runs every
// online agent the policy targets, which is what an operator usually means.
type dryRunRequest struct {
	AgentIDs []string `json:"agentIds,omitempty"`
}

// dryRunResponse is the POST /policies/{id}/dry-run body.
type dryRunResponse struct {
	Policy     Policy         `json:"policy"`
	Status     PolicyStatus   `json:"status"`
	Validation Validation     `json:"validation"`
	Report     GateReport     `json:"report"`
	DryRuns    []DryRunReport `json:"dryRuns"`
}

// applyRequest is the POST /policies/{id}/apply body.
type applyRequest struct {
	AgentIDs []string `json:"agentIds"`
	// ExpectedVersion refuses to apply a version the caller did not see.
	ExpectedVersion int    `json:"version,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// targetAgents resolves the agents a request acts on.
//
// explicit selects between "the caller named them" and "every online agent the
// policy targets". Apply always requires explicit ids: a fleet-wide change must be
// a deliberate list, not a query result.
func (s *Server) targetAgents(ctx context.Context, p Policy, ids []string, explicit bool) ([]Agent, *Error) {
	targets := p.Targets
	if len(targets) == 0 {
		// Rows written before targets existed target both platforms; reading them
		// as "targets nothing" would silently make them unappliable.
		targets = defaultTargets()
	}
	out := make([]Agent, 0, len(ids))
	if explicit {
		if len(ids) == 0 {
			return nil, invalidArg("agentIds is required")
		}
		seen := map[string]bool{}
		var offline []string
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			a, err := s.store.AgentByID(ctx, id)
			if err != nil {
				return nil, httpError(err)
			}
			if a.Status == AgentOffline {
				offline = append(offline, a.ID)
				continue
			}
			out = append(out, a)
		}
		if len(offline) > 0 {
			// Refusing beats half-applying: an agent that cannot be reached now
			// will also be unreachable if the rollback timer has to fire.
			return nil, applyRefusal(CodeSafetyPrecondition,
				"agent(s) %s are offline; nothing was applied", strings.Join(offline, ", "))
		}
	} else {
		all, err := s.store.ListAgents(ctx)
		if err != nil {
			return nil, httpError(err)
		}
		for _, a := range all {
			if a.Status == AgentOffline || !hasTarget(targets, a.OS) {
				continue
			}
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, unavailable(CodeAgentUnreachable, "no online agent matches policy %s targets %v", p.Name, targets)
	}
	if len(out) > s.maxAgents {
		return nil, invalidArg("%d agents selected, at most %d are allowed per request", len(out), s.maxAgents)
	}
	for _, a := range out {
		if !hasTarget(targets, a.OS) {
			return nil, invalidArg("agent %s runs %s but policy %s targets %v",
				a.ID, a.OS, p.Name, targets)
		}
	}
	return out, nil
}

// hasTarget reports whether targets contains t.
func hasTarget(targets []platform.Target, t platform.Target) bool {
	for _, want := range targets {
		if want == t {
			return true
		}
	}
	return false
}

// handleDryRun implements POST /policies/{id}/dry-run: L1-L3 plus L4 on real agents.
//
// L4 is never simulated. Only the target kernel can say whether it accepts the
// ruleset, so a deployment without a DryRun runner gets a 503 rather than a green
// check that proves nothing.
func (s *Server) handleDryRun(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	var req dryRunRequest
	// Chunked bodies report ContentLength -1. Skipping them would silently drop a
	// caller's agentIds and turn a targeted dry-run into a fleet-wide one, which is
	// exactly the evidence the apply gate then trusts.
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, err)
			return
		}
	}
	if apiErr := s.verifyIntegrity(r.Context(), p); apiErr != nil {
		writeError(w, apiErr)
		return
	}
	res, apiErr := runGates([]byte(p.Document))
	if apiErr != nil {
		val := Validation{
			Layers: res.Layers, OK: false, Checksum: res.Checksum, Fingerprint: res.Fingerprint,
			Report: string(mustJSON(res.Report())), RunAt: s.now(),
		}
		_ = s.store.RecordValidation(r.Context(), p.ID, p.Version, val)
		s.recordGateRun(r.Context(), r, p, ActionPolicyDryRun, OutcomeFailed,
			map[string]any{"checksum": res.Checksum, "layers": res.Layers, "stage": "L1-L3"})
		apiErr.Details = res.Report()
		apiErr.Message = "policy must pass L1-L3 before a dry-run: " + apiErr.Message
		writeError(w, apiErr)
		return
	}
	if s.cfg.DryRun == nil {
		writeError(w, unavailable(CodeNotConfigured,
			"no dry-run runner is configured; L4 cannot be simulated and will not be skipped"))
		return
	}
	agents, apiErr := s.targetAgents(r.Context(), p, req.AgentIDs, len(req.AgentIDs) > 0)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}

	reports := make([]DryRunReport, 0, len(agents))
	allOK := true
	for _, a := range agents {
		cp, err := compiler.Compile(a.OS, res.Policy)
		if err != nil {
			allOK = false
			reports = append(reports, DryRunReport{
				AgentID: a.ID, Target: a.OS, OK: false,
				Output: fmt.Sprintf("compile: %v", err), CheckedAt: s.now(),
			})
			continue
		}
		rep, err := s.cfg.DryRun.DryRun(r.Context(), a, cp)
		if err != nil {
			allOK = false
			rep = DryRunReport{
				AgentID: a.ID, Target: a.OS, OK: false,
				Output: err.Error(), CheckedAt: s.now(),
			}
		}
		if rep.CheckedAt.IsZero() {
			rep.CheckedAt = s.now()
		}
		reports = append(reports, rep)
	}

	layers := append(append([]string{}, res.Layers...), LayerL4)
	val := Validation{
		Layers: layers, OK: allOK, Checksum: res.Checksum, Fingerprint: res.Fingerprint,
		Report: string(mustJSON(map[string]any{"gates": res.Report(), "dryRuns": reports})),
		RunAt:  s.now(),
	}
	if err := s.store.RecordValidation(r.Context(), p.ID, p.Version, val); err != nil {
		writeError(w, err)
		return
	}
	if !allOK {
		s.recordGateRun(r.Context(), r, p, ActionPolicyDryRun, OutcomeFailed,
			map[string]any{"checksum": res.Checksum, "layers": layers, "dryRuns": reports})
		writeError(w, newError(http.StatusUnprocessableEntity, CodeValidationFailed,
			"L4 dry-run failed on at least one agent; nothing was applied").WithDetails(reports))
		return
	}
	if p.Status != PolicyDryRunOK && p.Status != PolicyApplied {
		if err := s.store.SetPolicyStatus(r.Context(), p.ID, p.Status, PolicyDryRunOK); err != nil {
			writeError(w, httpError(err))
			return
		}
		p.Status = PolicyDryRunOK
	}
	s.recordGateRun(r.Context(), r, p, ActionPolicyDryRun, OutcomeSucceeded,
		map[string]any{"checksum": res.Checksum, "layers": layers, "agents": len(reports)})
	writeJSON(w, http.StatusOK, dryRunResponse{
		Policy: p, Status: p.Status, Validation: val, Report: res.Report(), DryRuns: reports,
	})
}

// recordedDryRun returns the stored L4 validation of the policy's current version,
// if it exists and still describes the stored document, together with the set of
// agents whose kernel actually accepted the candidate.
//
// Two facts are required, not one: the checksum pins the document, and the agent
// set pins the hosts. Handing one host's "nft --check passed" to the rest of the
// fleet would turn a single kernel probe into fleet-wide evidence.
func (s *Server) recordedDryRun(ctx context.Context, p Policy) (Validation, map[string]bool, bool) {
	v, err := s.store.PolicyVersion(ctx, p.ID, p.Version)
	if err != nil || v.Validation == "" {
		return Validation{}, nil, false
	}
	var val Validation
	if err := json.Unmarshal([]byte(v.Validation), &val); err != nil {
		return Validation{}, nil, false
	}
	hasL4 := false
	for _, l := range val.Layers {
		if l == LayerL4 {
			hasL4 = true
			break
		}
	}
	if !hasL4 || !val.OK || val.Checksum != p.Checksum {
		return val, nil, false
	}
	// The report is the gate payload written by handleDryRun; only the agents it
	// names (and that passed) may be targets of the apply.
	var stored struct {
		DryRuns []DryRunReport `json:"dryRuns"`
	}
	if err := json.Unmarshal([]byte(val.Report), &stored); err != nil {
		return val, nil, false
	}
	covered := make(map[string]bool, len(stored.DryRuns))
	for _, rep := range stored.DryRuns {
		if rep.OK {
			covered[rep.AgentID] = true
		}
	}
	if len(covered) == 0 {
		return val, nil, false
	}
	return val, covered, true
}

// applyRefusal builds the 423 that every "we did not touch your hosts" path returns.
func applyRefusal(code, format string, args ...any) *Error {
	return newError(http.StatusLocked, code, format, args...)
}

// abortMessage summarises a refused apply in one sentence.
func abortMessage(rep ApplyReport) string {
	if len(rep.RollbackArmed) > 0 {
		return "apply refused by at least one agent; rollback is armed on " +
			strings.Join(rep.RollbackArmed, ", ")
	}
	for _, a := range rep.Agents {
		if a.State == AgentStateAborted {
			return "apply refused; " + a.Error
		}
	}
	return "apply refused; no agent confirmed the new ruleset"
}

// handleApply implements POST /policies/{id}/apply.
//
// Order of the guards matters, because each one is a cheaper way to avoid a partial
// apply than the next: version, L4 for this exact checksum, single writer per
// policy, then the per-agent staleness check inside applyToAgents. Every refusal
// before the first Applier.Apply leaves the fleet untouched, which is why they all
// answer 423/409 rather than starting and hoping.
func (s *Server) handleApply(w http.ResponseWriter, r *http.Request) {
	var req applyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	p, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := r.Context()
	if req.ExpectedVersion != 0 && req.ExpectedVersion != p.Version {
		writeError(w, applyRefusal(RefusalStaleVersion,
			"policy %s is at version %d, request expected %d; re-read before applying",
			p.ID, p.Version, req.ExpectedVersion).WithDetails(map[string]int{"storedVersion": p.Version}))
		return
	}
	if apiErr := s.verifyIntegrity(ctx, p); apiErr != nil {
		writeError(w, apiErr)
		return
	}
	switch p.Status {
	case PolicyApplying:
		writeError(w, newError(http.StatusConflict, RefusalApplyInFlight,
			"policy %s already has an apply in flight", p.ID))
		return
	case PolicyApplied:
		writeError(w, conflict("policy %s v%d is already applied; create a new version to change it",
			p.ID, p.Version))
		return
	case PolicyDraft, PolicyValidated:
		writeError(w, applyRefusal(RefusalDryRunRequired,
			"policy %s v%d has not passed an L4 dry-run; run dry-run first", p.ID, p.Version))
		return
	}
	_, dryRunCovered, ok := s.recordedDryRun(ctx, p)
	if !ok {
		writeError(w, applyRefusal(RefusalDryRunRequired,
			"no successful L4 dry-run is recorded for policy %s v%d (checksum %s); run dry-run first",
			p.ID, p.Version, p.Checksum))
		return
	}
	if !s.applyMu.tryLock(p.ID) {
		writeError(w, newError(http.StatusConflict, RefusalApplyInFlight,
			"another apply for policy %s is running; wait for it to finish", p.ID))
		return
	}
	defer s.applyMu.unlock(p.ID)

	agents, apiErr := s.targetAgents(ctx, p, req.AgentIDs, true)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	var notDryRun []string
	for _, a := range agents {
		if !dryRunCovered[a.ID] {
			notDryRun = append(notDryRun, a.ID)
		}
	}
	if len(notDryRun) > 0 {
		writeError(w, applyRefusal(RefusalDryRunRequired,
			"agent(s) %s did not take part in the L4 dry-run for checksum %s; dry-run on every target agent first",
			strings.Join(notDryRun, ", "), p.Checksum))
		return
	}
	// Last refusal before anything changes: the console must not submit a policy
	// that would cut the listener it is being operated through.
	if apiErr := s.checkListenerLockout(p); apiErr != nil {
		writeError(w, apiErr)
		return
	}
	previous := p.Status
	if err := s.store.SetPolicyStatus(ctx, p.ID, previous, PolicyApplying); err != nil {
		writeError(w, httpError(err))
		return
	}
	agentIDs := make([]string, 0, len(agents))
	for _, a := range agents {
		agentIDs = append(agentIDs, a.ID)
	}
	detail := map[string]any{"version": p.Version, "agents": agentIDs, "reason": req.Reason}
	if err := s.record(ctx, AuditEntry{
		Action: ActionPolicyApply, ResourceType: "policy", ResourceID: p.ID,
		Outcome: OutcomeStarted, Method: r.Method, Path: r.URL.Path,
		Detail: string(mustJSON(detail)),
	}); err != nil {
		// The trail lost its head, so the change must not happen: restore the
		// status the policy had and refuse.
		_ = s.store.SetPolicyStatus(ctx, p.ID, PolicyApplying, previous)
		writeError(w, errAuditUnavailable)
		return
	}
	s.runApply(ctx, w, r, p, agents, detail)
}

// runApply performs the apply, records the outcome and renders the response. It is
// split from handleApply only so the guard logic above stays readable: every line
// here runs after the policy is marked "applying".
func (s *Server) runApply(ctx context.Context, w http.ResponseWriter, r *http.Request, p Policy,
	agents []Agent, detail map[string]any) {
	actx, cancel := context.WithTimeout(ctx, s.applyTimeout)
	defer cancel()
	rep, applyErr := s.applyToAgents(actx, p, agents, requestIDFrom(ctx))

	final := PolicyApplied
	if applyErr != nil || rep.State != ApplyStateApplied {
		final = PolicyAborted
	}
	if err := s.store.SetPolicyStatus(ctx, p.ID, PolicyApplying, final); err != nil {
		// The hosts are already in their final state; the row is not. Log it with
		// the state that was reached so an operator can repair the row by hand.
		s.log.ErrorContext(ctx, "management: final policy status not recorded",
			"policy", p.ID, "status", final, "state", rep.State, "error", err)
	}

	outcome := OutcomeSucceeded
	if final != PolicyApplied {
		outcome = OutcomeAborted
	}
	detail["version"] = p.Version
	detail["agents"] = rep.Agents
	detail["state"] = rep.State
	if len(rep.RollbackArmed) > 0 {
		detail["rollbackArmed"] = rep.RollbackArmed
	}
	if len(rep.AutoRolledBack) > 0 {
		detail["autoRolledBack"] = rep.AutoRolledBack
	}
	if err := s.record(ctx, AuditEntry{
		Action: ActionPolicyApply, ResourceType: "policy", ResourceID: p.ID,
		Outcome: outcome, Method: r.Method, Path: r.URL.Path,
		Detail: string(mustJSON(detail)),
	}); err != nil {
		s.log.ErrorContext(ctx, "management: apply completion audit row missing",
			"policy", p.ID, "outcome", outcome, "error", err)
	}

	if applyErr != nil {
		writeError(w, applyErr)
		return
	}
	switch rep.State {
	case ApplyStateApplied:
		writeJSON(w, http.StatusOK, rep)
	case ApplyStateAborted:
		writeError(w, applyRefusal(CodeSafetyPrecondition, "%s", abortMessage(rep)).WithDetails(rep))
	case ApplyStatePartial:
		// Some agents changed and the fleet no longer agrees. That is a genuine
		// safety failure, not a server error: the operator needs the report, and
		// automatic rollback was disabled or could not restore every agent.
		writeError(w, applyRefusal(CodeSafetyPrecondition,
			"apply partially succeeded (%d of %d agents confirmed); the fleet disagrees and needs attention: %s",
			appliedCount(rep), len(rep.Agents), abortMessage(rep)).WithDetails(rep))
	default:
		// Nothing was applied and nothing refused, so the failure happened before
		// the first host changed (compilation or plane resolution). That is an
		// internal inconsistency: the gates already accepted this document.
		s.log.ErrorContext(ctx, "management: apply failed before any host changed",
			"policy", p.ID, "version", p.Version, "state", rep.State)
		writeError(w, internalErr(fmt.Errorf("apply of %s v%d failed before any host changed", p.ID, p.Version)))
	}
}

// appliedCount counts the agents that confirmed the new ruleset.
func appliedCount(rep ApplyReport) int {
	n := 0
	for _, a := range rep.Agents {
		if a.State == AgentStateApplied {
			n++
		}
	}
	return n
}

// rollbackRequest is the POST /policies/{id}/rollback body.
type rollbackRequest struct {
	// Version is the policy version to restore on the named agents.
	Version  int      `json:"version"`
	AgentIDs []string `json:"agentIds"`
	Reason   string   `json:"reason,omitempty"`
}

// RollbackResult is one agent's rollback outcome.
type RollbackResult struct {
	AgentID  string          `json:"agentId"`
	Platform platform.Target `json:"platform"`
	OK       bool            `json:"ok"`
	Error    string          `json:"error,omitempty"`
}

// rollbackResponse is the 200 body of a rollback.
type rollbackResponse struct {
	Policy  Policy           `json:"policy"`
	Version int              `json:"version"`
	Results []RollbackResult `json:"results"`
}

// handleRollback implements POST /policies/{id}/rollback.
//
// This is the operator-initiated version of the automatic path: it restores a named
// version through Applier.Rollback, which is the only non-apply write the API has.
// The version must exist in the policy history so a typo cannot ask an agent to
// "roll back to 0" and have it disarm whatever is armed.
func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	var req rollbackRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.Version <= 0 {
		writeError(w, invalidArg("version is required and must be positive"))
		return
	}
	p, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := r.Context()
	if p.Status != PolicyApplied && p.Status != PolicyAborted {
		writeError(w, conflict("policy %s is %s; only an applied or aborted policy can be rolled back",
			p.ID, p.Status))
		return
	}
	if _, err := s.store.PolicyVersion(ctx, p.ID, req.Version); err != nil {
		writeError(w, httpError(err))
		return
	}
	if !s.applyMu.tryLock(p.ID) {
		writeError(w, newError(http.StatusConflict, RefusalApplyInFlight,
			"an apply or rollback for policy %s is running; wait for it to finish", p.ID))
		return
	}
	defer s.applyMu.unlock(p.ID)

	agents, apiErr := s.targetAgents(ctx, p, req.AgentIDs, true)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	agentIDs := make([]string, 0, len(agents))
	for _, a := range agents {
		agentIDs = append(agentIDs, a.ID)
	}
	detail := map[string]any{"version": req.Version, "agents": agentIDs, "reason": req.Reason}
	if err := s.record(ctx, AuditEntry{
		Action: ActionPolicyRollback, ResourceType: "policy", ResourceID: p.ID,
		Outcome: OutcomeStarted, Method: r.Method, Path: r.URL.Path,
		Detail: string(mustJSON(detail)),
	}); err != nil {
		writeError(w, errAuditUnavailable)
		return
	}
	s.rollbackAgents(ctx, w, r, p, agents, req, detail)
}

// rollbackAgents runs the per-agent restores and reports the aggregate.
func (s *Server) rollbackAgents(ctx context.Context, w http.ResponseWriter, r *http.Request,
	p Policy, agents []Agent, req rollbackRequest, detail map[string]any) {
	actx, cancel := context.WithTimeout(ctx, s.applyTimeout)
	defer cancel()
	results := make([]RollbackResult, 0, len(agents))
	succeeded := 0
	var firstErr error
	for _, a := range agents {
		res := RollbackResult{AgentID: a.ID, Platform: a.OS}
		applier, err := s.appliers.ApplierFor(actx, a)
		if err != nil {
			res.Error = err.Error()
		} else if err := applier.Rollback(actx, strconv.Itoa(req.Version)); err != nil {
			// A refusal here means the agent could not restore the version; the
			// error keeps its 423 classification because it is still a safety
			// precondition, not a server fault.
			res.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
		} else {
			res.OK = true
			succeeded++
			s.recordAssignment(ctx, a, p, AgentApplyOutcome{
				AgentID: a.ID, Platform: a.OS, State: AgentStateRolledBack,
			})
		}
		results = append(results, res)
	}

	outcome := OutcomeSucceeded
	if succeeded == 0 {
		outcome = OutcomeAborted
	}
	detail["results"] = results
	if err := s.record(ctx, AuditEntry{
		Action: ActionPolicyRollback, ResourceType: "policy", ResourceID: p.ID,
		Outcome: outcome, Method: r.Method, Path: r.URL.Path,
		Detail: string(mustJSON(detail)),
	}); err != nil {
		s.log.ErrorContext(ctx, "management: rollback completion audit row missing",
			"policy", p.ID, "outcome", outcome, "error", err)
	}

	if succeeded == 0 && firstErr != nil {
		writeError(w, httpError(firstErr))
		return
	}
	if succeeded == 0 {
		writeError(w, newError(http.StatusInternalServerError, CodeInternal,
			"rollback did not succeed on any agent").WithDetails(results))
		return
	}
	if succeeded < len(results) {
		// A fleet where only some hosts were restored no longer agrees with
		// itself. Reporting 200 and marking the policy rolled back would repeat
		// exactly the lie the apply path refuses to tell (423, partially applied).
		writeError(w, applyRefusal(CodeSafetyPrecondition,
			"rollback restored %d of %d agents; the fleet disagrees and needs attention",
			succeeded, len(results)).WithDetails(results))
		return
	}
	next := p
	next.Status = PolicyRolledBack
	if err := s.store.SetPolicyStatus(ctx, p.ID, p.Status, PolicyRolledBack); err != nil {
		s.log.ErrorContext(ctx, "management: policy status not marked rolled_back",
			"policy", p.ID, "error", err)
	}
	writeJSON(w, http.StatusOK, rollbackResponse{Policy: next, Version: req.Version, Results: results})
}

// verifyIntegrity re-reads the stored document and checks it still hashes to the
// recorded value. A mismatch means the database was edited outside this API; the
// policy is then not trustworthy enough to validate, dry-run or apply.
func (s *Server) verifyIntegrity(ctx context.Context, p Policy) *Error {
	res, apiErr := runGates([]byte(p.Document))
	if apiErr != nil && res.Checksum == "" {
		return internalErr(fmt.Errorf("stored document of %s v%d is unreadable", p.ID, p.Version))
	}
	if res.Checksum != p.Checksum {
		s.log.ErrorContext(ctx, "management: policy checksum mismatch",
			"policy", p.ID, "version", p.Version, "stored", p.Checksum, "computed", res.Checksum)
		return conflict("policy %s v%d does not match its recorded checksum; "+
			"the stored document was modified outside the API", p.ID, p.Version)
	}
	return nil
}

// recordGateRun writes the audit row for a validate or dry-run operation.
//
// These routes are selfAudited (routes.go) because the generic row cannot say
// *which* checksum was gated. A failure to append is logged rather than returned:
// nothing was mutated, and the gate result is still in the response.
func (s *Server) recordGateRun(ctx context.Context, r *http.Request, p Policy,
	action, outcome string, detail map[string]any) {
	detail["version"] = p.Version
	if err := s.record(ctx, AuditEntry{
		Action: action, ResourceType: "policy", ResourceID: p.ID,
		Outcome: outcome, Method: r.Method, Path: r.URL.Path,
		Detail: string(mustJSON(detail)),
	}); err != nil {
		s.log.ErrorContext(ctx, "management: gate run audit row missing",
			"policy", p.ID, "action", action, "outcome", outcome, "error", err)
	}
}

// handleValidate implements POST /policies/{id}/validate: L1-L3.
func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if apiErr := s.verifyIntegrity(r.Context(), p); apiErr != nil {
		writeError(w, apiErr)
		return
	}
	res, apiErr := runGates([]byte(p.Document))
	now := s.now()
	val := Validation{
		Layers: res.Layers, OK: res.OK(), Checksum: res.Checksum,
		Fingerprint: res.Fingerprint, Report: string(mustJSON(res.Report())), RunAt: now,
	}
	if apiErr != nil {
		// Record the failed run as well: "who tried to publish what, and why it
		// was refused" is exactly what an auditor asks after an incident.
		val.OK = false
		_ = s.store.RecordValidation(r.Context(), p.ID, p.Version, val)
		s.recordGateRun(r.Context(), r, p, ActionPolicyValidate, OutcomeFailed,
			map[string]any{"checksum": res.Checksum, "layers": res.Layers, "ok": false})
		apiErr.Details = res.Report()
		writeError(w, apiErr)
		return
	}
	if err := s.store.RecordValidation(r.Context(), p.ID, p.Version, val); err != nil {
		writeError(w, err)
		return
	}
	s.recordGateRun(r.Context(), r, p, ActionPolicyValidate, OutcomeSucceeded,
		map[string]any{"checksum": res.Checksum, "layers": res.Layers, "ok": true})
	if p.Status == PolicyDraft {
		if err := s.store.SetPolicyStatus(r.Context(), p.ID, PolicyDraft, PolicyValidated); err != nil {
			writeError(w, httpError(err))
			return
		}
		p.Status = PolicyValidated
	}
	writeJSON(w, http.StatusOK, validateResponse{
		Policy: p, Status: p.Status, Validation: val, Report: res.Report(),
	})
}
