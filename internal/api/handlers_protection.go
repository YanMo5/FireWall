package api

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	verificationNoteMin      = 12
	verificationConfirmedTTL = 90 * 24 * time.Hour
	verificationRejectedTTL  = 30 * 24 * time.Hour
)

// handleProtectionModules implements GET /api/v1/protection/modules.
func (s *Server) handleProtectionModules(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildProtectionReport(r.Context())
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleProtectionManual implements GET /api/v1/protection/manual: the queue of
// modules that still need a human decision.
func (s *Server) handleProtectionManual(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildProtectionReport(r.Context())
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"at":      rep.At,
		"modules": manualQueue(rep.Modules),
		"summary": rep.Summary,
	})
}

// handleProtectionModule implements GET /api/v1/protection/modules/{id}.
func (s *Server) handleProtectionModule(w http.ResponseWriter, r *http.Request) {
	detail, err := s.buildProtectionDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, newError(http.StatusNotFound, CodeNotFound, "%v", err))
			return
		}
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

type verificationRequest struct {
	Decision VerificationDecision `json:"decision"`
	Note     string               `json:"note"`
}

// handleProtectionVerify implements POST /api/v1/protection/modules/{id}/verify.
//
// The automated status is never changed by this endpoint. It records a
// second-line human judgement that is tied to the current evidence hash; if the
// evidence later changes, the judgement is shown as stale and the module returns
// to the queue.
func (s *Server) handleProtectionVerify(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	detail, err := s.buildProtectionDetail(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, newError(http.StatusNotFound, CodeNotFound, "%v", err))
			return
		}
		writeError(w, internalErr(err))
		return
	}
	var req verificationRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Note = strings.TrimSpace(req.Note)
	if req.Decision != VerificationConfirmed && req.Decision != VerificationRejected {
		writeError(w, invalidArg("decision must be confirmed or rejected"))
		return
	}
	if utf8.RuneCountInString(req.Note) < verificationNoteMin {
		writeError(w, newError(http.StatusUnprocessableEntity, CodeValidationFailed,
			"复核说明至少 %d 个字符：必须写清证据、测试方法和结论", verificationNoteMin))
		return
	}
	if req.Decision == VerificationConfirmed && detail.Status == "off" {
		writeError(w, newError(http.StatusUnprocessableEntity, CodeValidationFailed,
			"该项防护当前为 off，不能确认已生效；请先开启并重新渲染策略"))
		return
	}
	now := s.now().UTC()
	ttl := verificationConfirmedTTL
	if req.Decision == VerificationRejected {
		ttl = verificationRejectedTTL
	}
	v := Verification{
		ID: NewID("ver"), ModuleID: id, Decision: req.Decision, Note: req.Note,
		EvidenceHash: detail.EvidenceHash, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	if p, ok := principalFrom(r.Context()); ok {
		v.ActorID, v.ActorName = p.UserID, p.Username
	}
	auditDetail := string(mustJSON(map[string]any{
		"decision": req.Decision, "note": req.Note,
		"evidenceHash": detail.EvidenceHash, "expiresAt": v.ExpiresAt,
		"status": detail.Status,
	}))
	if err := s.record(r.Context(), AuditEntry{
		Action: "protection.verify", ResourceType: "protection", ResourceID: id,
		Outcome: OutcomeStarted, Detail: auditDetail,
	}); err != nil {
		writeError(w, errAuditUnavailable)
		return
	}
	if err := s.store.PutVerification(r.Context(), v); err != nil {
		_ = s.record(r.Context(), AuditEntry{
			Action: "protection.verify", ResourceType: "protection", ResourceID: id,
			Outcome: OutcomeFailed, Detail: string(mustJSON(map[string]string{"error": err.Error()})),
		})
		writeError(w, internalErr(err))
		return
	}
	if err := s.record(r.Context(), AuditEntry{
		Action: "protection.verify", ResourceType: "protection", ResourceID: id,
		Outcome: OutcomeSucceeded, Detail: auditDetail,
	}); err != nil {
		s.log.ErrorContext(r.Context(), "management: protection verification audit row missing", "error", err)
	}
	updated, err := s.buildProtectionDetail(r.Context(), id)
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
