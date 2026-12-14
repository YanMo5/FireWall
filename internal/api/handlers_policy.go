package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/crossguard/crossguard/internal/platform"
)

// newResourceID builds an opaque identifier. IDs are not derived from names: a
// policy may be renamed in the UI without rewriting audit history.
func newResourceID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// A predictable ID is not a security failure here (IDs are not secrets),
		// but it would break create under a broken entropy source, so fail loudly.
		panic("management: cannot generate a resource id: " + err.Error())
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// NewID builds an opaque identifier with the given prefix. It exists for
// deployment bootstrap code (cmd/serverfw serve creating the first
// administrator) so that IDs keep the same shape and entropy as the ones the API
// mints itself.
func NewID(prefix string) string { return newResourceID(prefix) }

// policyRequest is the body of POST /policies and PUT /policies/{id}.
//
// Document is the firewall/v1 object itself (not a string): the API stores exactly
// what the gates validated, so a checksum can never describe a document other than
// the one on disk.
type policyRequest struct {
	Document json.RawMessage `json:"document"`
	// Targets limits which agent platforms the policy may be applied to. Omitted
	// means both, which is the honest default for a cross-platform compiler.
	Targets []platform.Target `json:"targets,omitempty"`
	// ExpectedVersion turns PUT into an optimistic-concurrency update. A stale
	// value is a 409 instead of an overwrite.
	ExpectedVersion int `json:"expectedVersion,omitempty"`
}

// listResponse is the shape every collection endpoint returns.
type listResponse struct {
	Items      any    `json:"items"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// policyDetail is GET /policies/{id}: the head row, its document and the version
// history (which is what an auditor asks for after an incident).
type policyDetail struct {
	Policy   Policy          `json:"policy"`
	Document json.RawMessage `json:"document"`
	Versions []versionView   `json:"versions"`
}

// versionView is one entry of the version history.
type versionView struct {
	Version             int         `json:"version"`
	Checksum            string      `json:"checksum"`
	SemanticFingerprint string      `json:"semanticFingerprint"`
	CreatedBy           string      `json:"createdBy"`
	CreatedAt           time.Time   `json:"createdAt"`
	Validation          *Validation `json:"validation,omitempty"`
}

// defaultTargets is used when a request omits targets.
func defaultTargets() []platform.Target {
	return []platform.Target{platform.TargetLinux, platform.TargetWindows}
}

// normaliseTargets validates a caller-supplied target list.
func normaliseTargets(in []platform.Target) ([]platform.Target, error) {
	if len(in) == 0 {
		return defaultTargets(), nil
	}
	seen := map[platform.Target]bool{}
	out := make([]platform.Target, 0, len(in))
	for _, t := range in {
		switch t {
		case platform.TargetLinux, platform.TargetWindows:
		default:
			return nil, fmt.Errorf("unknown target %q (want linux or windows)", t)
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out, nil
}

// newPolicyRow derives the head row from a gated document.
func newPolicyRow(res GateResult, targets []platform.Target, actor string, now time.Time) Policy {
	doc := res.Policy
	return Policy{
		ID:                  newResourceID("pol"),
		Name:                doc.Metadata.Name,
		Version:             1,
		Status:              PolicyDraft,
		Document:            string(mustJSON(doc)),
		Checksum:            res.Checksum,
		SemanticFingerprint: res.Fingerprint,
		Targets:             targets,
		DefaultAction:       string(doc.Spec.DefaultAction),
		RuleCount:           len(doc.Spec.Rules),
		CreatedBy:           actor,
		CreatedAt:           now,
		UpdatedAt:           now,
	}
}

// newVersionRow snapshots a gated document.
func newVersionRow(p Policy, res GateResult, actor string, now time.Time) PolicyVersion {
	return PolicyVersion{
		ID:                  newResourceID("ver"),
		PolicyID:            p.ID,
		Version:             p.Version,
		Document:            p.Document,
		Checksum:            p.Checksum,
		SemanticFingerprint: p.SemanticFingerprint,
		CreatedBy:           actor,
		CreatedAt:           now,
	}
}

// actorName returns the authenticated username, or "anonymous".
func actorName(ctx context.Context) string {
	if p, ok := principalFrom(ctx); ok {
		return p.Username
	}
	return "anonymous"
}

// pageLimit parses the limit query parameter.
func pageLimit(r *http.Request, def, max int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// handleListPolicies implements GET /policies.
func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := PolicyFilter{
		Name:   strings.TrimSpace(q.Get("name")),
		Status: PolicyStatus(strings.TrimSpace(q.Get("status"))),
		Limit:  pageLimit(r, 50, 200),
		Cursor: q.Get("cursor"),
	}
	if f.Status != "" {
		switch f.Status {
		case PolicyDraft, PolicyValidated, PolicyDryRunOK, PolicyApplying,
			PolicyApplied, PolicyAborted, PolicyRolledBack:
		default:
			writeError(w, invalidArg("unknown status %q", f.Status))
			return
		}
	}
	items, next, err := s.store.ListPolicies(r.Context(), f)
	if err != nil {
		writeError(w, err)
		return
	}
	if items == nil {
		items = []Policy{}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

// handleCreatePolicy implements POST /policies.
//
// The document is gated before it is stored. A management plane that accepts a
// policy it already knows how to reject is just a text editor with extra steps.
func (s *Server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if len(req.Document) == 0 {
		writeError(w, invalidArg("document is required"))
		return
	}
	targets, err := normaliseTargets(req.Targets)
	if err != nil {
		writeError(w, invalidArg("%v", err))
		return
	}
	res, apiErr := runGates(req.Document)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	actor := actorName(r.Context())
	now := s.now()
	p := newPolicyRow(res, targets, actor, now)
	v := newVersionRow(p, res, actor, now)
	if err := s.store.CreatePolicy(r.Context(), p, v); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, policyDetail{Policy: p, Document: json.RawMessage(p.Document)})
}

// handleGetPolicy implements GET /policies/{id}.
func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	versions, err := s.store.ListPolicyVersions(r.Context(), p.ID)
	if err != nil {
		writeError(w, err)
		return
	}
	views := make([]versionView, 0, len(versions))
	for _, v := range versions {
		view := versionView{
			Version: v.Version, Checksum: v.Checksum,
			SemanticFingerprint: v.SemanticFingerprint,
			CreatedBy:           v.CreatedBy, CreatedAt: v.CreatedAt,
		}
		if v.Validation != "" {
			var val Validation
			if json.Unmarshal([]byte(v.Validation), &val) == nil {
				view.Validation = &val
			}
		}
		views = append(views, view)
	}
	writeJSON(w, http.StatusOK, policyDetail{
		Policy: p, Document: json.RawMessage(p.Document), Versions: views,
	})
}

// handleUpdatePolicy implements PUT /policies/{id}.
//
// An update always creates a new version and demotes the policy to draft: the new
// document has not passed any gate yet, and pretending otherwise is how an
// unvalidated ruleset reaches a host.
func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var req policyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if len(req.Document) == 0 {
		writeError(w, invalidArg("document is required"))
		return
	}
	cur, err := s.loadPolicy(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if cur.Status == PolicyApplying {
		writeError(w, conflict("policy %s has an apply in flight; wait for it to finish", cur.ID))
		return
	}
	if req.ExpectedVersion != 0 && req.ExpectedVersion != cur.Version {
		writeError(w, conflict("policy %s is at version %d, request expected %d",
			cur.ID, cur.Version, req.ExpectedVersion))
		return
	}
	targets := cur.Targets
	if len(req.Targets) > 0 {
		targets, err = normaliseTargets(req.Targets)
		if err != nil {
			writeError(w, invalidArg("%v", err))
			return
		}
	}
	res, apiErr := runGates(req.Document)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	if res.Policy.Metadata.Name != cur.Name {
		// Renaming through an update would fork the audit trail and the agent
		// assignments; a rename is its own operation, not a version bump.
		writeError(w, invalidArg("metadata.name is %q but this policy is %q; names are immutable",
			res.Policy.Metadata.Name, cur.Name))
		return
	}
	// The document metadata version is part of the compiled ruleset: the log
	// prefix and the policy row otherwise disagree after every update. Normalise
	// it to the version being created and re-run the gates so the stored checksum
	// describes the normalised document.
	res.Policy.Metadata.Version = cur.Version + 1
	normalized := mustJSON(res.Policy)
	res, apiErr = runGates(normalized)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	actor := actorName(r.Context())
	now := s.now()
	next := cur
	next.Version = cur.Version + 1
	next.Status = PolicyDraft
	next.Document = string(normalized)
	next.Checksum = res.Checksum
	next.SemanticFingerprint = res.Fingerprint
	next.Targets = targets
	next.DefaultAction = string(res.Policy.Spec.DefaultAction)
	next.RuleCount = len(res.Policy.Spec.Rules)
	next.UpdatedAt = now
	v := newVersionRow(next, res, actor, now)
	// One atomic write carries both the new version and the demotion to draft.
	// Demoting afterwards (the previous shape) made the CAS fail because the row
	// was already draft, so the caller got a 500 while the version had been
	// committed - the head claimed a document it no longer described.
	if err := s.store.UpdatePolicy(r.Context(), next, v); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, policyDetail{
		Policy: next, Document: json.RawMessage(next.Document),
	})
}

// loadPolicy is the shared lookup that turns a store error into the right status.
func (s *Server) loadPolicy(r *http.Request) (Policy, error) {
	return s.store.PolicyByID(r.Context(), r.PathValue("id"))
}
