package management

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
)

// Error codes returned in the JSON envelope. They are stable strings; the UI and
// SIEM rules key on them, so they are never renamed and never derived from
// internal error text.
const (
	CodeInvalidArgument    = "invalid_argument"          // 400
	CodeUnauthenticated    = "unauthenticated"           // 401
	CodeCSRF               = "csrf_failed"               // 403
	CodeForbidden          = "forbidden"                 // 403
	CodeNotFound           = "not_found"                 // 404
	CodeConflict           = "policy_conflict"           // 409
	CodeValidationFailed   = "validation_failed"         // 422
	CodeSafetyPrecondition = "safety_precondition_unmet" // 423
	CodeRateLimited        = "rate_limited"              // 429
	CodeInternal           = "internal"                  // 500
	CodeAuditUnavailable   = "audit_unavailable"         // 500
	CodeAgentUnreachable   = "agent_unreachable"         // 503
	// CodeNotConfigured means the deployment did not wire a capability (agent
	// counters, the L4 runner). Distinct from agent_unreachable so an operator
	// does not dispatch anyone to a host that is perfectly healthy.
	CodeNotConfigured = "not_configured" // 503
)

// Error is the single error type the API renders. Errors that reach a handler
// must be converted into one of these (via the helpers below or httpError), so
// that no internal detail leaks into a response body by accident.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// Error implements error.
func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// WithDetails returns a copy carrying structured details (violations, phases...).
func (e *Error) WithDetails(d any) *Error {
	cp := *e
	cp.Details = d
	return &cp
}

func newError(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func invalidArg(format string, args ...any) *Error {
	return newError(http.StatusBadRequest, CodeInvalidArgument, format, args...)
}

func unauthenticated(format string, args ...any) *Error {
	return newError(http.StatusUnauthorized, CodeUnauthenticated, format, args...)
}

func forbidden(format string, args ...any) *Error {
	return newError(http.StatusForbidden, CodeForbidden, format, args...)
}

func notFound(format string, args ...any) *Error {
	return newError(http.StatusNotFound, CodeNotFound, format, args...)
}

func conflict(format string, args ...any) *Error {
	return newError(http.StatusConflict, CodeConflict, format, args...)
}

func rateLimited(format string, args ...any) *Error {
	return newError(http.StatusTooManyRequests, CodeRateLimited, format, args...)
}

func unavailable(code, format string, args ...any) *Error {
	return newError(http.StatusServiceUnavailable, code, format, args...)
}

func internalErr(err error) *Error {
	// The wrapped text goes to the log, not to the client: a stack trace or a DSN
	// in an HTTP body is an information leak.
	return &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: "internal error"}
}

// errAuditUnavailable is the refusal used when the audit trail cannot be written.
//
// A mutation whose attempt cannot be recorded must not reach a host: an unauditable
// change is exactly what the audit trail exists to prevent. Handlers that have
// already advanced a status revert it before returning this.
var errAuditUnavailable = &Error{
	Status:  http.StatusInternalServerError,
	Code:    CodeAuditUnavailable,
	Message: "audit trail is unavailable; the request was refused and no host was changed",
}

// coder is implemented by agent refusals (linuxagent.refusal, platform sentinels
// wrapped by agents). Reading it structurally keeps this package free of any
// dependency on a concrete agent.
type coder interface{ Code() string }

// httpError maps any error produced by the store, the engine or an agent onto the
// documented status codes (AI_CONTEXT.md 8.3).
//
// The 423 branch is the reason this function exists: a rollback that is not armed,
// or a management channel that went unreachable after the candidate ruleset became
// live, is neither a client mistake nor a server bug. platform.StatusOf already
// owns that classification for engine errors; this function only adds the
// machine-readable code an operator can grep for.
func httpError(err error) *Error {
	if err == nil {
		return nil
	}
	var apiErr *Error
	if errors.As(err, &apiErr) {
		return apiErr
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return notFound("%s", strings.TrimPrefix(err.Error(), ErrNotFound.Error()+": "))
	case errors.Is(err, ErrConflict):
		return conflict("%s", strings.TrimPrefix(err.Error(), ErrConflict.Error()+": "))
	case errors.Is(err, ErrUnauthenticated):
		return unauthenticated("invalid credentials")
	}

	switch status := platform.StatusOf(err); status {
	case http.StatusUnprocessableEntity:
		return newError(status, CodeValidationFailed, "%s", err.Error())
	case http.StatusConflict:
		return newError(status, CodeConflict, "%s", err.Error())
	case http.StatusLocked:
		out := newError(status, CodeSafetyPrecondition, "%s", safetyMessage(err))
		var coded coder
		if errors.As(err, &coded) {
			// "linuxagent.not_armed" is more useful than the generic code, and it
			// is stable, so it replaces the generic one.
			out.Code = coded.Code()
		}
		return out
	default:
		return internalErr(err)
	}
}

// safetyMessage states what the operator must do, without pretending the host
// changed when it did not.
func safetyMessage(err error) string {
	switch {
	case errors.Is(err, platform.ErrRollbackNotArmed):
		return "rollback path is not armed; the apply was refused and the host is unchanged"
	case errors.Is(err, platform.ErrProbeFailed):
		return "management channel unreachable after apply; rollback left armed and will restore the previous ruleset"
	case errors.Is(err, platform.ErrApplyWithoutArm):
		return "apply refused: the agent was not prepared through the safe-apply sequence; host unchanged"
	case errors.Is(err, platform.ErrConfirmFailed):
		return "rollback could not be disarmed; the armed timer will restore the previous ruleset"
	default:
		return err.Error() + " (the host is unchanged or was restored by the armed rollback)"
	}
}

// errorEnvelope is the only error shape the API emits.
type errorEnvelope struct {
	Error *Error `json:"error"`
}

// writeJSON writes v as JSON with no-store caching: authenticated responses must
// never land in a shared cache.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

// writeError renders err as the documented envelope.
func writeError(w http.ResponseWriter, err error) {
	apiErr := httpError(err)
	if apiErr == nil {
		return
	}
	writeJSON(w, apiErr.Status, errorEnvelope{Error: apiErr})
}
