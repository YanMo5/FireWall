package api

import (
	"encoding/json"
	"net/http"
	"strconv"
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

// auditFilterFromRequest parses the read-only query language shared by the page
// and the export endpoint. Keeping it in one place prevents them from drifting.
func auditFilterFromRequest(r *http.Request) (AuditFilter, *Error) {
	q := r.URL.Query()
	from, apiErr := timeParam(r, "from")
	if apiErr != nil {
		return AuditFilter{}, apiErr
	}
	to, apiErr := timeParam(r, "to")
	if apiErr != nil {
		return AuditFilter{}, apiErr
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		return AuditFilter{}, invalidArg("to must not be earlier than from")
	}
	role := Role(strings.ToLower(strings.TrimSpace(q.Get("role"))))
	if role != "" && role != roleNone && !role.Valid() {
		return AuditFilter{}, invalidArg("role must be admin, auditor, viewer or none")
	}
	status := 0
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 100 || n > 599 {
			return AuditFilter{}, invalidArg("status must be an HTTP status code (100..599)")
		}
		status = n
	}
	descending := false
	switch strings.ToLower(strings.TrimSpace(q.Get("order"))) {
	case "", "asc":
	case "desc":
		descending = true
	default:
		return AuditFilter{}, invalidArg("order must be asc or desc")
	}
	return AuditFilter{
		Actor:      strings.TrimSpace(q.Get("actor")),
		ActorRole:  role,
		Action:     strings.TrimSpace(q.Get("action")),
		Outcome:    strings.TrimSpace(q.Get("outcome")),
		Resource:   strings.TrimSpace(q.Get("resource")),
		Method:     strings.ToUpper(strings.TrimSpace(q.Get("method"))),
		Path:       strings.TrimSpace(q.Get("path")),
		RequestID:  strings.TrimSpace(q.Get("requestId")),
		SourceIP:   strings.TrimSpace(q.Get("sourceIp")),
		StatusCode: status,
		From:       from,
		To:         to,
		Descending: descending,
		Limit:      pageLimit(r, 100, 1000),
		Cursor:     q.Get("cursor"),
	}, nil
}

// handleListAudit implements GET /audit.
func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	f, apiErr := auditFilterFromRequest(r)
	if apiErr != nil {
		writeError(w, apiErr)
		return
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

// handleExportAudit implements GET /audit/export as newline-delimited JSON. The
// page endpoint is limited to 1000 rows; export is capped at 10000 so one call
// cannot become an unbounded memory read.
func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	f, apiErr := auditFilterFromRequest(r)
	if apiErr != nil {
		writeError(w, apiErr)
		return
	}
	f.Limit = 10000
	items, _, err := s.store.ListAudit(r.Context(), f)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", "attachment; filename=audit-"+time.Now().UTC().Format("20060102-150405")+".ndjson")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	for _, row := range items {
		if err := enc.Encode(row); err != nil {
			s.log.ErrorContext(r.Context(), "management: audit export write failed", "error", err)
			return
		}
	}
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
