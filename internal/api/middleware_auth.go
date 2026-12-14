package api

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/crossguard/crossguard/internal/platform"
)

// ActionAuthDenied is written when a request arrives without a valid credential or
// with one that lacks the required permission. It is separate from auth.login so a
// SIEM rule can alert on credential-free probing without alerting on typos.
const ActionAuthDenied = "auth.denied"

// roleNone is recorded for a caller that has no role (anonymous or unrecognised).
const roleNone Role = "none"

// sessionToken extracts the credential: a bearer token for machine clients, or the
// session cookie for the UI. viaCookie decides whether CSRF applies.
func sessionToken(r *http.Request) (token string, viaCookie bool) {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:]), false
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return "", false
	}
	return c.Value, true
}

// authenticate resolves the credential into a principal. Failures are audited with
// the anonymous actor: an authentication failure is a security event.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, viaCookie := sessionToken(r)
		if token == "" {
			s.recordDenied(r, "no credential presented")
			writeError(w, unauthenticated("authentication required"))
			return
		}
		sess, err := s.sessions.Get(r.Context(), token)
		if err != nil {
			s.recordDenied(r, "invalid or expired session")
			writeError(w, unauthenticated("invalid or expired session"))
			return
		}
		// Re-read the account on every request: a demoted or deleted operator must
		// lose access now, not when the session happens to expire. The session
		// carries identity; the store carries authority.
		user, err := s.store.UserByUsername(r.Context(), sess.Username)
		if err != nil {
			s.recordDenied(r, "session belongs to an account that no longer exists")
			_ = s.sessions.Delete(r.Context(), token)
			writeError(w, unauthenticated("invalid or expired session"))
			return
		}
		if user.Disabled {
			s.recordDenied(r, "session belongs to a disabled account")
			_ = s.sessions.Delete(r.Context(), token)
			writeError(w, unauthenticated("invalid or expired session"))
			return
		}
		p := principal{UserID: user.ID, Username: user.Username, Role: user.Role}
		ctx := context.WithValue(r.Context(), ctxKeyPrincipal, p)
		ctx = context.WithValue(ctx, ctxKeySession, sess)
		ctx = context.WithValue(ctx, ctxKeyViaCookie, viaCookie)
		if id, ok := identityFrom(ctx); ok {
			id.set(p)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireCSRF enforces the double-submit token for cookie-authenticated unsafe
// methods. Bearer-token clients are exempt because they are not ambient credentials:
// a browser cannot attach them cross-site without CORS permission.
func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSafeMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}
		viaCookie, _ := r.Context().Value(ctxKeyViaCookie).(bool)
		if !viaCookie {
			next.ServeHTTP(w, r)
			return
		}
		sess, ok := r.Context().Value(ctxKeySession).(Session)
		if !ok {
			writeError(w, unauthenticated("authentication required"))
			return
		}
		got := strings.TrimSpace(r.Header.Get(CSRFHeader))
		if !constantTimeEqual(got, sess.CSRF) {
			s.recordDenied(r, "csrf token missing or wrong")
			writeError(w, &Error{Status: http.StatusForbidden, Code: CodeCSRF, Message: "csrf token missing or invalid"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func constantTimeEqual(a, b string) bool {
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// rateLimit applies one token bucket keyed by keyFn.
func (s *Server) rateLimit(l *limiter, keyFn func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := keyFn(r)
		ok, wait := l.allow(key)
		if !ok {
			secs := int(math.Ceil(wait.Seconds()))
			if secs < 1 {
				secs = 1
			}
			// Rate-limit refusals are security events too. The denial budget
			// keeps a flood from becoming an audit-store flood.
			s.auditDenial(r.Context(), "ratelimit:"+key, AuditEntry{
				Action: ActionAuthDenied, ResourceType: "route", ResourceID: r.URL.Path,
				Outcome: OutcomeDenied, Method: r.Method, Path: r.URL.Path,
				StatusCode: http.StatusTooManyRequests,
				Detail:     string(mustJSON(map[string]string{"reason": "rate limited"})),
			})
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeError(w, rateLimited("rate limit exceeded; retry in %ds", secs))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authorize enforces the RBAC matrix. Unknown roles and unknown permissions are
// denied: the matrix is consulted, never inferred from the route.
func (s *Server) authorize(perm Permission, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFrom(r.Context())
		if !ok {
			writeError(w, unauthenticated("authentication required"))
			return
		}
		if !Can(p.Role, perm) {
			s.auditDenial(r.Context(), "deny:user:"+p.UserID, AuditEntry{
				ActorID: p.UserID, ActorName: p.Username, ActorRole: p.Role,
				Action: ActionAuthDenied, ResourceType: "route", ResourceID: r.URL.Path,
				Outcome: OutcomeDenied, StatusCode: http.StatusForbidden,
				Detail: string(mustJSON(map[string]string{"requiredPermission": string(perm)})),
			})
			writeError(w, forbidden("role %q lacks permission %q", p.Role, perm))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// recordDenied writes an audit row for a request that never became a principal.
func (s *Server) recordDenied(r *http.Request, detail string) {
	s.auditDenial(r.Context(), "deny:ip:"+clientIP(r), AuditEntry{
		ActorID: "anonymous", ActorName: "anonymous", ActorRole: roleNone,
		Action: ActionAuthDenied, ResourceType: "session", ResourceID: r.URL.Path,
		Outcome: OutcomeDenied, StatusCode: http.StatusUnauthorized,
		Detail: string(mustJSON(map[string]string{"reason": detail})),
	})
}

// auditDenial appends a denial row subject to a per-key budget.
//
// Every rejected credential used to append a row unconditionally, which made the
// audit trail the cheapest memory-exhaustion vector the API had: no credential was
// needed, only requests. Past the budget the event is logged (with the request id)
// and counted by the rate limiter, so a stuffing run still shows up without being
// able to grow the store without bound.
func (s *Server) auditDenial(ctx context.Context, key string, e AuditEntry) {
	if ok, _ := s.denyLimit.allow(key); !ok {
		s.log.Warn("audit denial suppressed by budget",
			"request_id", requestIDFrom(ctx), "action", e.Action,
			"source_ip", sourceIPFrom(ctx), "path", e.Path)
		return
	}
	_ = s.record(ctx, e)
}

// record fills the denormalised request fields and appends the row. Every write in
// this package ends in this one store method, so the hash chain cannot be bypassed
// by a handler that "just" logs something.
func (s *Server) record(ctx context.Context, e AuditEntry) error {
	if e.Time.IsZero() {
		e.Time = s.now()
	}
	if e.ActorID == "" {
		if p, ok := principalFrom(ctx); ok {
			e.ActorID, e.ActorName, e.ActorRole = p.UserID, p.Username, p.Role
		} else {
			e.ActorID, e.ActorName, e.ActorRole = "anonymous", "anonymous", roleNone
		}
	}
	if e.SourceIP == "" {
		e.SourceIP = sourceIPFrom(ctx)
	}
	if e.UserAgent == "" {
		e.UserAgent = userAgentFrom(ctx)
	}
	if e.RequestID == "" {
		e.RequestID = requestIDFrom(ctx)
	}
	sealed, err := s.store.AppendAudit(ctx, e)
	if err != nil {
		// Mutations write their attempt row before running, so reaching here means
		// the side effect happened and the trail lost its tail: a loud operational
		// error, never a silent one.
		s.log.Error("audit append failed",
			"request_id", e.RequestID, "action", e.Action, "outcome", e.Outcome, "error", err)
		return err
	}
	s.exportAudit(ctx, sealed)
	return nil
}

// emitEngineAudit mirrors platform.Engine phase events into audit_logs, so the
// apply state machine is reconstructable from the tamper-evident trail alone. The
// engine calls it synchronously inside Engine.Apply; the actor and request id come
// from the request context captured by the engine factory.
func (s *Server) emitEngineAudit(ctx context.Context, a Agent, ev platform.AuditEvent) {
	detail := map[string]any{
		"agentId": a.ID,
		"phase":   ev.Phase,
		"policy":  ev.Policy,
		"version": ev.Version,
	}
	if ev.Detail != "" {
		detail["detail"] = ev.Detail
	}
	if ev.TicketID != "" {
		detail["ticketId"] = ev.TicketID
	}
	if ev.Err != "" {
		detail["error"] = ev.Err
	}
	outcome := OutcomeSucceeded
	if ev.Err != "" {
		outcome = OutcomeFailed
	}
	_ = s.record(ctx, AuditEntry{
		Action: ActionPolicyApplyPhase, ResourceType: "agent", ResourceID: a.ID,
		Outcome: outcome, Detail: string(mustJSON(detail)),
	})
}

func isSafeMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}
