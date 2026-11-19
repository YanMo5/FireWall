package management

import (
	"net/http"
	"time"
)

// hardeningView is what the console edits: the profile plus the derived list of
// protections that are currently off, so the UI never has to recompute it.
type hardeningView struct {
	Hardening
	DisabledCount int      `json:"disabledCount"`
	Disabled      []string `json:"disabled"`
}

func viewOfHardening(h Hardening) hardeningView {
	off := h.Disabled()
	if off == nil {
		off = []string{}
	}
	return hardeningView{Hardening: h, Disabled: off, DisabledCount: len(off)}
}

// handleGetHardening implements GET /api/v1/hardening.
func (s *Server) handleGetHardening(w http.ResponseWriter, r *http.Request) {
	h, err := s.store.Hardening(r.Context())
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, viewOfHardening(h))
}

// handlePutHardening implements PUT /api/v1/hardening.
//
// Disabling a protection is a security decision, so it is audited with the actor,
// the previous value and the names of what was switched off. The write is refused
// (422) when the profile cannot be enforced.
func (s *Server) handlePutHardening(w http.ResponseWriter, r *http.Request) {
	var req Hardening
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, newError(http.StatusUnprocessableEntity, CodeValidationFailed, "%v", err))
		return
	}
	prev, err := s.store.Hardening(r.Context())
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	req.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	if p, ok := principalFrom(r.Context()); ok {
		req.UpdatedBy = p.Username
	}
	if err := s.store.SetHardening(r.Context(), req); err != nil {
		writeError(w, newError(http.StatusUnprocessableEntity, CodeValidationFailed, "%v", err))
		return
	}
	_ = s.record(r.Context(), AuditEntry{
		Action: "hardening.update", ResourceType: "hardening", ResourceID: "profile",
		Outcome: OutcomeSucceeded,
		Detail: string(mustJSON(map[string]any{
			"disabled":    req.Disabled(),
			"wasDisabled": prev.Disabled(),
			"synRate":     req.SynRate,
			"sourceRate":  req.SourceRate,
			"maxConns":    req.SourceMaxConns,
			"invalidDrop": req.InvalidDrop,
		})),
	})
	writeJSON(w, http.StatusOK, viewOfHardening(req))
}
