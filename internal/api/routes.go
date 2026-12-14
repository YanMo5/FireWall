package api

import (
	"context"
	"net/http"
	"time"
)

// routeMeta carries the authorisation and audit metadata of one route.
//
// Keeping it in data (rather than inside each handler) is what lets a test assert
// that every mutating route has an audit action and an explicit permission. A new
// endpoint cannot silently escape either gate: the table is the only place routes
// are registered.
type routeMeta struct {
	// perm is the permission required; "" means "authenticated only".
	perm Permission
	// action is the audit action written for the route; "" means no audit row.
	action string
	// resourceType is the audit resource class.
	resourceType string
	// selfAudited means the handler writes its own started/completed rows with
	// operation-specific detail (apply, rollback, validate, dry-run, login).
	selfAudited bool
	// public means no authentication at all (login only).
	public bool
}

// route is one registration.
type route struct {
	pattern string
	meta    routeMeta
	handler http.HandlerFunc
}

// routeTable is the complete API surface (AI_CONTEXT.md 8.2) in one place.
func (s *Server) routeTable() []route {
	return []route{
		// Authentication.
		{"POST /api/v1/auth/login", routeMeta{public: true, selfAudited: true, action: ActionLogin, resourceType: "session"}, s.handleLogin},
		{"POST /api/v1/auth/logout", routeMeta{action: ActionLogout, resourceType: "session"}, s.handleLogout},
		{"GET /api/v1/auth/session", routeMeta{}, s.handleSession},

		// Policies.
		{"GET /api/v1/policies", routeMeta{perm: PermPolicyRead, resourceType: "policy"}, s.handleListPolicies},
		{"POST /api/v1/policies", routeMeta{perm: PermPolicyWrite, action: ActionPolicyCreate, resourceType: "policy"}, s.handleCreatePolicy},
		{"GET /api/v1/policies/{id}", routeMeta{perm: PermPolicyRead, resourceType: "policy"}, s.handleGetPolicy},
		{"PUT /api/v1/policies/{id}", routeMeta{perm: PermPolicyWrite, action: ActionPolicyUpdate, resourceType: "policy"}, s.handleUpdatePolicy},
		{"POST /api/v1/policies/{id}/validate", routeMeta{perm: PermPolicyValidate, selfAudited: true, action: ActionPolicyValidate, resourceType: "policy"}, s.handleValidate},
		{"POST /api/v1/policies/{id}/dry-run", routeMeta{perm: PermPolicyValidate, selfAudited: true, action: ActionPolicyDryRun, resourceType: "policy"}, s.handleDryRun},
		{"POST /api/v1/policies/{id}/apply", routeMeta{perm: PermPolicyApply, selfAudited: true, action: ActionPolicyApply, resourceType: "policy"}, s.handleApply},
		{"POST /api/v1/policies/{id}/rollback", routeMeta{perm: PermPolicyRollback, selfAudited: true, action: ActionPolicyRollback, resourceType: "policy"}, s.handleRollback},

		// Agents.
		{"GET /api/v1/agents", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleListAgents},
		{"GET /api/v1/agents/{id}/stats", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleAgentStats},
		{"GET /api/v1/agents/{id}/traffic", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleAgentTraffic},
		{"GET /api/v1/agents/{id}/drift", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleAgentDrift},

		// Identity. Admin only: an auditor reads the trail, but cannot mint users.
		{"GET /api/v1/users", routeMeta{perm: PermUserManage, resourceType: "user"}, s.handleListUsers},
		{"POST /api/v1/users", routeMeta{perm: PermUserManage, selfAudited: true, action: ActionUserCreate, resourceType: "user"}, s.handleCreateUser},
		{"PATCH /api/v1/users/{id}", routeMeta{perm: PermUserManage, action: ActionUserUpdate, resourceType: "user"}, s.handleUpdateUser},
		{"DELETE /api/v1/users/{id}", routeMeta{perm: PermUserManage, action: ActionUserDelete, resourceType: "user"}, s.handleDeleteUser},
		{"POST /api/v1/users/{id}/revoke-sessions", routeMeta{perm: PermUserManage, action: ActionUserRevoke, resourceType: "user"}, s.handleRevokeUserSessions},

		// Hardening profile: the protections the console can switch on and off.
		{"GET /api/v1/hardening", routeMeta{perm: PermUserManage, resourceType: "hardening"}, s.handleGetHardening},
		{"PUT /api/v1/hardening", routeMeta{perm: PermUserManage, selfAudited: true, action: "hardening.update", resourceType: "hardening"}, s.handlePutHardening},

		// Observability.
		// Exposure is the server-firewall headline (ADR-0006 S2): which
		// services each host actually exposes, taken from the confirmed version.
		{"GET /api/v1/exposure", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleExposure},
		// The 23-item server baseline and the 0-hit rule audit are read-only
		// compliance views; they never mutate a host.
		{"GET /api/v1/ops/summary", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleOpsSummary},
		{"GET /api/v1/protection/modules", routeMeta{perm: PermAgentRead, resourceType: "protection"}, s.handleProtectionModules},
		{"GET /api/v1/protection/manual", routeMeta{perm: PermAgentRead, resourceType: "protection"}, s.handleProtectionManual},
		{"GET /api/v1/protection/modules/{id}", routeMeta{perm: PermAgentRead, resourceType: "protection"}, s.handleProtectionModule},
		{"POST /api/v1/protection/modules/{id}/verify", routeMeta{perm: PermPolicyApply, selfAudited: true, action: "protection.verify", resourceType: "protection"}, s.handleProtectionVerify},
		{"GET /api/v1/baseline", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleBaseline},
		{"GET /api/v1/rules/audit", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleRuleAudit},
		{"GET /api/v1/traffic", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleTrafficOverview},
		{"GET /api/v1/posture", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handlePosture},
		{"GET /api/v1/metrics", routeMeta{perm: PermAgentRead, resourceType: "agent"}, s.handleMetrics},
		{"GET /api/v1/logs", routeMeta{perm: PermLogRead, resourceType: "log"}, s.handleListLogs},
		{"GET /api/v1/audit", routeMeta{perm: PermAuditRead, action: ActionAuditRead, resourceType: "audit"}, s.handleListAudit},
		{"GET /api/v1/audit/export", routeMeta{perm: PermAuditRead, action: ActionAuditRead, resourceType: "audit"}, s.handleExportAudit},
		{"GET /api/v1/audit/verify", routeMeta{perm: PermAuditRead, action: ActionAuditRead, resourceType: "audit"}, s.handleVerifyAudit},
	}
}

// routes builds the mux and the middleware chain.
//
// Chain order, outermost first:
//
//	recoverer → requestID → securityHeaders → hostCheck → accessLog → bodyLimit
//	→ rateLimit(anon) → authenticate → requireCSRF → rateLimit(api) → authorize
//	→ auditRequest → handler
//
// The order is load bearing:
//   - recoverer is outermost so a panic anywhere still yields the error envelope;
//   - requestID precedes everything that logs, because every log line and every
//     audit row carries it;
//   - rateLimit(anon) is a per-source-IP ceiling that runs before authenticate, so
//     a credential-free flood cannot buy a session lookup and an audit append per
//     request (the per-denial budget in middleware_auth.go bounds the store);
//   - authenticate precedes authorize (authorize needs a principal);
//   - requireCSRF sits between them so a forged cookie request is rejected before
//     the RBAC decision is consulted, and is audited as a CSRF failure;
//   - rateLimit(api) is per principal, so it must run after authenticate.
func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.routeTable() {
		mux.Handle(rt.pattern, s.wrap(rt))
	}
	// The dashboard is static and unauthenticated; it authenticates itself against
	// the API, so no session is ever baked into the assets.
	s.registerUIRoutes(mux)
	// Liveness and readiness are unauthenticated on purpose: a probe that needs a
	// credential cannot report "the credential store is down".
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	// The catch-all is reachable without a credential, so it gets the same
	// pre-authentication ceiling as everything else instead of being the one
	// unthrottled entry point.
	mux.Handle("/", s.rateLimit(s.anonLimit, anonKey, http.HandlerFunc(s.handleNotFound)))

	var h http.Handler = mux
	h = s.bodyLimit(h)
	h = s.accessLog(h)
	h = s.hostCheck(h)
	h = s.securityHeaders(h)
	h = s.requestID(h)
	h = s.recoverer(h)
	return h
}

// wrap applies the per-route chain.
func (s *Server) wrap(rt route) http.Handler {
	var h http.Handler = rt.handler
	if !rt.meta.selfAudited {
		h = s.auditRequest(rt.meta, h)
	}
	if rt.meta.perm != "" {
		h = s.authorize(rt.meta.perm, h)
	}
	if rt.meta.public {
		// Login is the only unauthenticated route; it is limited per source IP so
		// a credential-stuffing run cannot outrun a PBKDF2 verification budget.
		return s.rateLimit(s.loginLimit, loginKey, h)
	}
	h = s.rateLimit(s.apiLimit, principalKey, h)
	h = s.requireCSRF(h)
	h = s.authenticate(h)
	return s.rateLimit(s.anonLimit, anonKey, h)
}

// anonKey keys every limiter that runs without a principal. Source IP is the only
// identity available before authentication, and it is deliberately taken from the
// connection, never from a header (see clientIP).
func anonKey(r *http.Request) string { return "ip:" + clientIP(r) }

// loginKey separates the login bucket from the pre-authentication API bucket, so a
// client that exhausts one does not lock itself out of the other.
func loginKey(r *http.Request) string { return "login:" + clientIP(r) }

// principalKey keys the API rate limiter. Machine clients are keyed by user id, not
// by IP: several operators may share a jump host, and one busy client must not
// starve the others.
func principalKey(r *http.Request) string {
	if p, ok := principalFrom(r.Context()); ok && p.UserID != "" {
		return "user:" + p.UserID
	}
	return "ip:" + clientIP(r)
}

// auditRequest writes the generic audit rows for a route.
//
// Mutating requests get two rows sharing a request id: "started" before the handler
// runs and "succeeded"/"failed" after it. The pre-row is written first on purpose —
// if the audit append fails, the mutation is refused with 500 instead of happening
// unlogged. Read routes with an action (audit.read) get one completion row, because
// reading the audit trail is itself security-relevant.
func (s *Server) auditRequest(meta routeMeta, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if meta.action == "" {
			next.ServeHTTP(w, r)
			return
		}
		resourceID := r.PathValue("id")
		unsafe := !isSafeMethod(r.Method)
		if unsafe {
			err := s.record(r.Context(), AuditEntry{
				Action: meta.action, ResourceType: meta.resourceType, ResourceID: resourceID,
				Outcome: OutcomeStarted, Method: r.Method, Path: r.URL.Path,
			})
			if err != nil {
				writeError(w, errAuditUnavailable)
				return
			}
		}
		rec := &statusRecorder{ResponseWriter: w}
		// The completion row must survive a handler panic and a client
		// disconnect. WithoutCancel keeps the request id/actor values but not
		// the cancelled deadline.
		defer func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			if p := recover(); p != nil {
				_ = s.record(ctx, AuditEntry{
					Action: meta.action, ResourceType: meta.resourceType, ResourceID: resourceID,
					Outcome: OutcomeFailed, Method: r.Method, Path: r.URL.Path,
					StatusCode: http.StatusInternalServerError,
					Detail:     string(mustJSON(map[string]string{"reason": "handler panic"})),
				})
				panic(p)
			}
			outcome := OutcomeSucceeded
			status := rec.Status()
			if status == 0 {
				status = http.StatusOK
			}
			if status >= 400 {
				outcome = OutcomeFailed
			}
			if err := s.record(ctx, AuditEntry{
				Action: meta.action, ResourceType: meta.resourceType, ResourceID: resourceID,
				Outcome: outcome, Method: r.Method, Path: r.URL.Path, StatusCode: status,
			}); err != nil && unsafe {
				// The response is already written; the operator still needs to know
				// the trail is incomplete, so the failure is logged with the request id.
				s.log.Error("audit completion row missing for a mutation",
					"request_id", requestIDFrom(r.Context()), "action", meta.action)
			}
		}()
		next.ServeHTTP(rec, r)
	})
}

// handleNotFound answers unknown paths with the error envelope instead of the
// net/http text/plain default, so a client never has to parse two formats.
func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, notFound("no route for %s %s", r.Method, r.URL.Path))
}
