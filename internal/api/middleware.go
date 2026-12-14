package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
)

// Cookie, header and context names shared by the middleware chain.
const (
	// SessionCookie is HttpOnly + Secure + SameSite=Strict: the UI never reads it,
	// so an XSS bug cannot exfiltrate the session.
	SessionCookie = "cg_session"
	// CSRFHeader carries the double-submit token bound to the session.
	CSRFHeader = "X-CSRF-Token"
	// RequestIDHeader is echoed and stored in every audit row.
	RequestIDHeader = "X-Request-Id"
)

type ctxKey int

const (
	ctxKeyPrincipal ctxKey = iota
	ctxKeyRequestID
	ctxKeySourceIP
	ctxKeyUserAgent
	ctxKeySession
	ctxKeyViaCookie
	ctxKeyIdentity
)

// identity carries the authenticated principal to the access log, which runs
// outside the request context that authenticate builds. It is written once, before
// the handler, and read after the response; the mutex keeps that safe under -race
// even if a handler hands the request to a goroutine.
type identity struct {
	mu   sync.Mutex
	user string
	role Role
}

func (i *identity) set(p principal) {
	i.mu.Lock()
	i.user, i.role = p.Username, p.Role
	i.mu.Unlock()
}

func (i *identity) get() (string, Role) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.user, i.role
}

// identityFrom returns the per-request identity holder, if requestID installed one.
func identityFrom(ctx context.Context) (*identity, bool) {
	id, ok := ctx.Value(ctxKeyIdentity).(*identity)
	return id, ok
}

// principal is the authenticated caller.
type principal struct {
	UserID   string
	Username string
	Role     Role
}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(ctxKeyPrincipal).(principal)
	return p, ok
}

func requestIDFrom(ctx context.Context) string {
	s, _ := ctx.Value(ctxKeyRequestID).(string)
	return s
}

func sourceIPFrom(ctx context.Context) string {
	s, _ := ctx.Value(ctxKeySourceIP).(string)
	return s
}

func userAgentFrom(ctx context.Context) string {
	s, _ := ctx.Value(ctxKeyUserAgent).(string)
	return s
}

// statusRecorder keeps the status code for the access log and the audit
// completion row without re-reading the response.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Status() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}

// recoverer turns a panic into a 500 with the error envelope. Without it net/http
// would close the connection and the audit middleware would never see a status.
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				s.log.Error("panic in management handler",
					slog.String("request_id", requestIDFrom(r.Context())),
					slog.String("path", r.URL.Path),
					slog.Any("panic", rec))
				writeError(w, &Error{Status: http.StatusInternalServerError, Code: CodeInternal, Message: "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// requestID accepts a caller-supplied id (useful for end-to-end tracing) and
// generates one otherwise. It is stored in every audit row, so a support ticket
// resolves to an exact set of actions.
func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get(RequestIDHeader))
		if id == "" || len(id) > 128 || !validRequestID(id) {
			generated, err := newSessionToken()
			if err != nil {
				generated = fmt.Sprintf("req-%d", s.now().UnixNano())
			}
			id = generated
		}
		w.Header().Set(RequestIDHeader, id)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, id)
		ctx = context.WithValue(ctx, ctxKeyIdentity, &identity{})
		ctx = context.WithValue(ctx, ctxKeySourceIP, clientIP(r))
		ctx = context.WithValue(ctx, ctxKeyUserAgent, truncate(r.UserAgent(), 200))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// securityHeaders applies the browser-side baseline. The API returns JSON only, so
// the CSP can be maximally restrictive.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// The console needs none of these browser capabilities. Denying them by
		// policy means a future XSS has no geolocation, camera or clipboard to
		// reach for even if it gets script execution.
		h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
		// Isolate the console from cross-origin window references (tab-nabbing /
		// opener abuse) and forbid legacy plugin cross-domain policy files.
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		// A management console has nothing to index and must not leak its paths
		// to crawlers that follow a link from an operator's browser history.
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// hostCheck rejects requests whose Host is not in the allowlist: the mitigation for
// DNS rebinding against a management UI on a flat network.
func (s *Server) hostCheck(next http.Handler) http.Handler {
	if len(s.cfg.AllowedHosts) == 0 {
		return next
	}
	allowed := make(map[string]bool, len(s.cfg.AllowedHosts))
	for _, h := range s.cfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !allowed[host] {
			s.auditDenial(r.Context(), "host:"+clientIP(r), AuditEntry{
				Action: ActionAuthDenied, ResourceType: "route", ResourceID: r.URL.Path,
				Outcome: OutcomeDenied, Method: r.Method, Path: r.URL.Path,
				StatusCode: http.StatusBadRequest,
				Detail:     string(mustJSON(map[string]string{"reason": "unexpected Host header"})),
			})
			writeError(w, newError(http.StatusBadRequest, CodeInvalidArgument, "unexpected Host header"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// accessLog emits one structured line per request. Secrets never appear: the query
// string is dropped and only the path is logged.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		// The principal is stored in the context authenticate builds for the inner
		// request, so this outer context can only see it through the holder that
		// authenticate fills in.
		user, role := "anonymous", roleNone
		if id, ok := identityFrom(r.Context()); ok {
			user, role = id.get()
		}
		s.log.Info("management request",
			slog.String("request_id", requestIDFrom(r.Context())),
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.Status()),
			slog.String("user", user),
			slog.String("role", role.String()),
			slog.String("ip", sourceIPFrom(r.Context())),
			slog.Int64("duration_ms", s.now().Sub(start).Milliseconds()))
	})
}

// bodyLimit caps the request body. A policy document is a few KiB; 1 MiB by
// default leaves room for a large ruleset without allowing a memory DoS.
func (s *Server) bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.BodyLimit)
		next.ServeHTTP(w, r)
	})
}

// clientIP returns the peer address. X-Forwarded-For is deliberately ignored: a
// management plane that trusts it lets any client forge the source IP recorded in
// the audit trail. A deployment behind a proxy must terminate the connection
// there.
func clientIP(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// validRequestID accepts only the characters a correlation id may contain. The
// header is client-supplied and lands in every audit row, so letting it carry
// quotes, newlines or control bytes would let a caller shape the trail (and the
// log). Anything else is replaced by a generated id rather than rejected.
func validRequestID(s string) bool {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// errNoSession signals that no credential was presented at all.
var errNoSession = errors.New("management: no session token")
