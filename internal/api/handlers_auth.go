package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AuthModeHeader is the request header that asks for a bearer token instead of a
// session cookie. Browser clients never send it, so the UI keeps its credential out
// of JavaScript's reach; a CLI sends it once and stores the token itself.
const (
	AuthModeHeader = "X-CrossGuard-Auth-Mode"
	AuthModeBearer = "bearer"
)

// loginRequest is the POST /auth/login body.
type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// MFACode is the reserved second factor (AI_CONTEXT.md 8.1).
	MFACode string `json:"mfaCode,omitempty"`
}

// loginResponse is what a successful login returns. Token is populated only in
// bearer mode; in cookie mode the credential exists solely as an HttpOnly cookie.
type loginResponse struct {
	User      User      `json:"user"`
	CSRF      string    `json:"csrfToken"`
	ExpiresAt time.Time `json:"expiresAt"`
	Token     string    `json:"token,omitempty"`
}

// sessionResponse is the GET /auth/session body: enough for a UI to render itself
// without a second round trip, and nothing that would help an attacker.
type sessionResponse struct {
	User        User         `json:"user"`
	Role        Role         `json:"role"`
	Permissions []Permission `json:"permissions"`
	CSRF        string       `json:"csrfToken"`
	ExpiresAt   time.Time    `json:"expiresAt"`
	AuthMode    string       `json:"authMode"`
}

// decodeJSON reads one JSON value, rejecting unknown fields and trailing data.
func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return invalidArg("invalid JSON body: %v", err)
	}
	if dec.More() {
		return invalidArg("unexpected trailing data in the request body")
	}
	return nil
}

// handleLogin authenticates a user.
//
// It is the one public route, so it is written defensively: constant work for
// unknown users, no distinction between "no such user" and "wrong password", an
// audit row for every attempt (failures included), and a per-IP rate limit applied
// by the router.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		// A malformed login body is still an authentication attempt. It cannot
		// name a username, so the row carries the request metadata and a reason.
		_ = s.auditLogin(r, "", OutcomeFailed, "malformed login request", http.StatusBadRequest)
		writeError(w, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "missing username or password", http.StatusUnauthorized)
		writeError(w, unauthenticated("invalid credentials"))
		return
	}
	if ok, wait := s.loginGuard.allow(req.Username); !ok {
		secs := int((wait + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		_ = s.auditLogin(r, req.Username, OutcomeDenied, "locked out after repeated failures", http.StatusTooManyRequests)
		writeError(w, rateLimited("too many failed sign-in attempts for this account; retry in %ds", secs))
		return
	}

	user, err := s.store.UserByUsername(r.Context(), req.Username)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			// Burn the same PBKDF2 work an existing account would cost, so login
			// latency does not reveal which usernames exist.
			_, _ = VerifyPassword(timingEqualizer, req.Password)
			s.loginGuard.fail(req.Username)
			_ = s.auditLogin(r, req.Username, OutcomeFailed, "unknown username", http.StatusUnauthorized)
			writeError(w, unauthenticated("invalid credentials"))
			return
		}
		s.log.ErrorContext(r.Context(), "management: look up user failed", "error", err)
		writeError(w, internalErr(err))
		return
	}

	ok, err := VerifyPassword(user.PasswordHash, req.Password)
	if err != nil {
		// A malformed hash is an integrity fault, not a wrong password: log it
		// loudly, but still answer with the generic credential error.
		s.log.ErrorContext(r.Context(), "management: stored password hash is malformed",
			"user", user.ID, "error", err)
		s.loginGuard.fail(req.Username)
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "malformed password hash", http.StatusUnauthorized)
		writeError(w, unauthenticated("invalid credentials"))
		return
	}
	if user.Disabled {
		s.loginGuard.fail(req.Username)
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "account is disabled", http.StatusUnauthorized)
		writeError(w, unauthenticated("invalid credentials"))
		return
	}
	if !ok {
		s.loginGuard.fail(req.Username)
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "wrong password", http.StatusUnauthorized)
		writeError(w, unauthenticated("invalid credentials"))
		return
	}

	if user.MFAEnabled {
		if err := s.verifyMFA(r, user, req.MFACode); err != nil {
			s.loginGuard.fail(req.Username)
			_ = s.auditLogin(r, req.Username, OutcomeFailed, "mfa refused: "+err.Error(), err.Status)
			writeError(w, err)
			return
		}
	}

	s.loginGuard.reset(req.Username)

	token, err := newSessionToken()
	if err != nil {
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "session token generation failed", http.StatusInternalServerError)
		writeError(w, internalErr(err))
		return
	}
	csrf, err := newCSRFToken()
	if err != nil {
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "csrf token generation failed", http.StatusInternalServerError)
		writeError(w, internalErr(err))
		return
	}
	now := s.now()
	sess := Session{
		UserID: user.ID, Username: user.Username, Role: user.Role,
		CSRF: csrf, CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionTTL),
	}
	if err := s.sessions.Create(r.Context(), token, sess); err != nil {
		_ = s.auditLogin(r, req.Username, OutcomeFailed, "session creation failed", http.StatusInternalServerError)
		writeError(w, internalErr(err))
		return
	}
	// A successful login must not exist without its audit row: if the append
	// fails, revoke the just-created session and fail closed.
	if err := s.auditLoginAs(r, &user, user.Username, OutcomeSucceeded, "", http.StatusOK); err != nil {
		_ = s.sessions.Delete(context.Background(), token)
		writeError(w, errAuditUnavailable)
		return
	}
	if err := s.store.MarkLogin(r.Context(), user.ID, now); err != nil {
		// Not fatal: the session is valid and the audit row exists; the
		// "last login" column is cosmetic.
		s.log.WarnContext(r.Context(), "management: mark login failed", "user", user.ID, "error", err)
	}

	bearer := strings.EqualFold(strings.TrimSpace(r.Header.Get(AuthModeHeader)), AuthModeBearer)
	if !bearer {
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookie,
			Value:    token,
			Path:     "/api/v1",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			Expires:  sess.ExpiresAt,
			MaxAge:   int(sess.ExpiresAt.Sub(now).Seconds()),
		})
	}

	user.LastLoginAt = &now
	resp := loginResponse{User: user, CSRF: csrf, ExpiresAt: sess.ExpiresAt}
	if bearer {
		resp.Token = token
	}
	writeJSON(w, http.StatusOK, resp)
}

// verifyMFA fails closed: an MFA-enabled account cannot log in unless a verifier is
// configured and accepts the code.
func (s *Server) verifyMFA(r *http.Request, u User, code string) *Error {
	if s.cfg.MFA == nil {
		s.log.ErrorContext(r.Context(),
			"management: account requires MFA but no verifier is configured", "user", u.ID)
		return forbidden("multi-factor authentication is required for this account but not configured")
	}
	if strings.TrimSpace(code) == "" {
		return unauthenticated("multi-factor authentication code required")
	}
	if err := s.cfg.MFA.Verify(r.Context(), u, strings.TrimSpace(code)); err != nil {
		return unauthenticated("multi-factor authentication failed")
	}
	return nil
}

// auditLogin records one failed/denied attempt. Login is self-audited because the
// generic middleware cannot know the username being attempted.
func (s *Server) auditLogin(r *http.Request, username, outcome, detail string, status int) error {
	return s.auditLoginAs(r, nil, username, outcome, detail, status)
}

// auditLoginAs records a login attempt with an optional authenticated user. A
// successful login must carry the real actor id/role: recording it as anonymous
// makes the trail unusable for "which admin logged in" investigations.
func (s *Server) auditLoginAs(r *http.Request, user *User, username, outcome, detail string, status int) error {
	if user != nil {
		username = user.Username
	}
	body := map[string]string{"username": username}
	if detail != "" {
		body["reason"] = detail
	}
	e := AuditEntry{
		ActorID: "anonymous", ActorName: username, ActorRole: roleNone,
		Action: ActionLogin, ResourceType: "session", ResourceID: username,
		Outcome: outcome, Method: r.Method, Path: r.URL.Path, StatusCode: status,
		Detail: string(mustJSON(body)),
	}
	if user != nil {
		e.ActorID, e.ActorName, e.ActorRole = user.ID, user.Username, user.Role
		e.ResourceID = user.ID
	}
	return s.record(r.Context(), e)
}

// handleLogout revokes the presented session and clears the cookie.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token, _ := sessionToken(r)
	if token != "" {
		if err := s.sessions.Delete(r.Context(), token); err != nil {
			s.log.WarnContext(r.Context(), "management: delete session failed", "error", err)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/api/v1",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusNoContent, nil)
}

// handleSession reports the current principal.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r.Context())
	if !ok {
		writeError(w, unauthenticated("authentication required"))
		return
	}
	sess, _ := r.Context().Value(ctxKeySession).(Session)
	user := User{ID: p.UserID, Username: p.Username, Role: p.Role}
	if stored, err := s.store.UserByUsername(r.Context(), p.Username); err == nil {
		user = stored
	}
	mode := "cookie"
	if viaCookie, _ := r.Context().Value(ctxKeyViaCookie).(bool); !viaCookie {
		mode = "bearer"
	}
	writeJSON(w, http.StatusOK, sessionResponse{
		User: user, Role: p.Role, Permissions: Permissions(p.Role),
		CSRF: sess.CSRF, ExpiresAt: sess.ExpiresAt, AuthMode: mode,
	})
}
