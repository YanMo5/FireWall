package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// minUserPasswordLen mirrors the bootstrap rule in cmd/serverfw: a placeholder
// credential is worse than no account at all.
const minUserPasswordLen = 12

// userView is the JSON shape of an account: never the hash, never the session.
type userView struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	Role       Role   `json:"role"`
	Disabled   bool   `json:"disabled"`
	MFAEnabled bool   `json:"mfaEnabled"`
}

func viewOf(u User) userView {
	return userView{ID: u.ID, Username: u.Username, Role: u.Role, Disabled: u.Disabled, MFAEnabled: u.MFAEnabled}
}

// handleListUsers implements GET /api/v1/users.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, internalErr(err))
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, viewOf(u))
	}
	writeJSON(w, http.StatusOK, listResponse{Items: out})
}

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     Role   `json:"role"`
}

// handleCreateUser implements POST /api/v1/users.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	role, err := ParseRole(string(req.Role))
	if err != nil {
		writeError(w, invalidArg("%v", err))
		return
	}
	if req.Username == "" {
		writeError(w, invalidArg("username is required"))
		return
	}
	if len(req.Password) < minUserPasswordLen {
		writeError(w, invalidArg("password must be at least %d characters", minUserPasswordLen))
		return
	}
	hash, herr := HashPassword(req.Password)
	if herr != nil {
		writeError(w, internalErr(herr))
		return
	}
	u := User{ID: NewID("usr"), Username: req.Username, PasswordHash: hash, Role: role, CreatedAt: s.now()}
	detail := string(mustJSON(map[string]string{"role": string(u.Role)}))
	// POST /users has no path id, so the generic route row could not name the
	// account. This route is self-audited and writes the target explicitly.
	if err := s.record(r.Context(), AuditEntry{
		Action: ActionUserCreate, ResourceType: "user", ResourceID: u.Username,
		Outcome: OutcomeStarted, Detail: detail,
	}); err != nil {
		writeError(w, errAuditUnavailable)
		return
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		_ = s.record(r.Context(), AuditEntry{
			Action: ActionUserCreate, ResourceType: "user", ResourceID: u.Username,
			Outcome: OutcomeFailed, Detail: string(mustJSON(map[string]string{"error": err.Error()})),
		})
		writeError(w, err)
		return
	}
	if err := s.record(r.Context(), AuditEntry{
		Action: ActionUserCreate, ResourceType: "user", ResourceID: u.Username,
		Outcome: OutcomeSucceeded, Detail: detail,
	}); err != nil {
		s.log.ErrorContext(r.Context(), "management: user creation completion audit row missing", "error", err)
	}
	writeJSON(w, http.StatusCreated, viewOf(u))
}

type updateUserRequest struct {
	Role     *Role `json:"role,omitempty"`
	Disabled *bool `json:"disabled,omitempty"`
}

// handleUpdateUser implements PATCH /api/v1/users/{id}.
//
// A role change or a disable revokes the account's sessions in the same call: the
// per-request re-read already makes demotion immediate, and revoking removes the
// sessions outright so a stolen cookie cannot keep a dead identity alive.
func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	var req updateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, err)
		return
	}
	if req.Role == nil && req.Disabled == nil {
		writeError(w, invalidArg("nothing to update: supply role and/or disabled"))
		return
	}
	ctx := r.Context()
	cur, err := s.store.UserByID(ctx, r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	next := cur
	if req.Role != nil {
		role, rerr := ParseRole(string(*req.Role))
		if rerr != nil {
			writeError(w, invalidArg("%v", rerr))
			return
		}
		next.Role = role
	}
	if req.Disabled != nil {
		next.Disabled = *req.Disabled
	}
	// Guard: the deployment must never end up with zero usable administrators.
	if cur.Role == RoleAdmin && !cur.Disabled && (next.Role != RoleAdmin || next.Disabled) {
		others, aerr := s.otherAdmins(ctx, cur.ID)
		if aerr != nil {
			writeError(w, httpErrFromStore(aerr))
			return
		}
		if others == 0 {
			writeError(w, conflict("refusing to remove the last administrator"))
			return
		}
	}
	if err := s.store.UpdateUser(ctx, next); err != nil {
		writeError(w, err)
		return
	}
	revoked := 0
	if next.Role != cur.Role || next.Disabled {
		revoked, _ = s.sessions.DeleteByUser(ctx, next.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": viewOf(next), "revokedSessions": revoked})
}

// handleDeleteUser implements DELETE /api/v1/users/{id}.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	cur, err := s.store.UserByID(ctx, id)
	if err != nil {
		writeError(w, err)
		return
	}
	if p, ok := principalFrom(ctx); ok && p.UserID == id {
		writeError(w, conflict("refusing to delete your own account; disable it from another administrator instead"))
		return
	}
	if cur.Role == RoleAdmin && !cur.Disabled {
		others, aerr := s.otherAdmins(ctx, id)
		if aerr != nil {
			writeError(w, httpErrFromStore(aerr))
			return
		}
		if others == 0 {
			writeError(w, conflict("refusing to delete the last administrator"))
			return
		}
	}
	if err := s.store.DeleteUser(ctx, id); err != nil {
		writeError(w, err)
		return
	}
	revoked, _ := s.sessions.DeleteByUser(ctx, id)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": viewOf(cur), "revokedSessions": revoked})
}

// handleRevokeUserSessions implements POST /api/v1/users/{id}/revoke-sessions.
func (s *Server) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := s.store.UserByID(ctx, id)
	if err != nil {
		writeError(w, err)
		return
	}
	n, serr := s.sessions.DeleteByUser(ctx, id)
	if serr != nil {
		writeError(w, internalErr(serr))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": viewOf(u), "revokedSessions": n})
}

// otherAdmins counts usable administrators other than id.
func (s *Server) otherAdmins(ctx context.Context, id string) (int, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range users {
		if u.ID != id && u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n, nil
}

// httpErrFromStore keeps handler code readable when only the status matters.
func httpErrFromStore(err error) *Error {
	if err == nil {
		return nil
	}
	if e := httpError(err); e != nil {
		return e
	}
	return internalErr(err)
}

var _ = errors.Is
