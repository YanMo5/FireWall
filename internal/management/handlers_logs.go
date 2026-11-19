package management

import (
	"net/http"
	"strings"
	"time"
)

// timeParam parses an optional RFC3339 query parameter.
func timeParam(r *http.Request, name string) (time.Time, *Error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, invalidArg("%s must be an RFC3339 timestamp, got %q", name, raw)
	}
	return t, nil
}

// handleListLogs implements GET /logs.
//
// The endpoint is read-only and paginated: a data-plane log can be millions of rows
// per day, so an unpaginated read is a denial of service an operator triggers by
// accident.
func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, apiErr := timeParam(r, "from")
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	to, apiErr := timeParam(r, "to")
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		writeError(w, invalidArg("to must not be earlier than from"))
		return
	}
	f := LogFilter{
		AgentID: strings.TrimSpace(q.Get("agentId")),
		Policy:  strings.TrimSpace(q.Get("policy")),
		Action:  strings.ToLower(strings.TrimSpace(q.Get("action"))),
		RuleID:  strings.TrimSpace(q.Get("ruleId")),
		From:    from,
		To:      to,
		Limit:   pageLimit(r, 100, 1000),
		Cursor:  q.Get("cursor"),
	}
	items, next, err := s.store.ListLogs(r.Context(), f)
	if err != nil {
		writeError(w, err)
		return
	}
	if items == nil {
		items = []LogEntry{}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

// handleListAudit implements GET /audit.
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, apiErr := timeParam(r, "from")
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	to, apiErr := timeParam(r, "to")
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		writeError(w, invalidArg("to must not be earlier than from"))
		return
	}
	f := AuditFilter{
		Actor:    strings.TrimSpace(q.Get("actor")),
		Action:   strings.TrimSpace(q.Get("action")),
		Outcome:  strings.TrimSpace(q.Get("outcome")),
		Resource: strings.TrimSpace(q.Get("resource")),
		From:     from,
		To:       to,
		Limit:    pageLimit(r, 100, 1000),
		Cursor:   q.Get("cursor"),
	}
	items, next, err := s.store.ListAudit(r.Context(), f)
	if err != nil {
		writeError(w, err)
		return
	}
	if items == nil {
		items = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

// handleVerifyAudit implements GET /audit/verify.
//
// The answer is 200 even when the chain is broken: "the verification ran and found
// a break at seq N" is a successful verification, not a failed request. The body
// carries ok=false so a dashboard can alert on it without parsing error text.
func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.store.VerifyAudit(r.Context())
	if err != nil {
		writeError(w, err)
		return
	}
	if !res.OK {
		// A broken chain is a security event: make it visible in the log with the
		// first offending sequence number.
		s.log.ErrorContext(r.Context(), "management: audit chain verification failed",
			"first_broken_seq", res.FirstBrokenSeq, "entries", res.Entries, "detail", res.Detail)
	}
	writeJSON(w, http.StatusOK, res)
}
