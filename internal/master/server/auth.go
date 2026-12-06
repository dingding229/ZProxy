package server

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// withAPIGuard 负责 /api/* 的会话认证与防 CSRF 的 Content-Type 检查。
func (s *Server) withAPIGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") || p == wire.AgentWSPath {
			next.ServeHTTP(w, r)
			return
		}

		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete

		if p == "/api/auth/login" {
			if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		admin, tokenHash, err := s.auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthorized) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.log.Error("authenticate session failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}

		next.ServeHTTP(w, r.WithContext(auth.WithSession(r.Context(), admin, tokenHash)))
	})
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "username and password are required")
		return
	}

	ip := clientIPString(r)
	admin, token, err := s.auth.Login(r.Context(), req.Username, req.Password, ip, r.UserAgent())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			s.audit(r.Context(), req.Username, "auth.login_failed", req.Username, map[string]any{"reason": "rate_limited"}, ip)
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.audit(r.Context(), req.Username, "auth.login_failed", req.Username, map[string]any{"reason": "invalid_credentials"}, ip)
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		default:
			s.log.Error("login failed", "username", req.Username, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		}
		return
	}

	s.auth.SetSessionCookie(w, r, token)
	s.audit(r.Context(), admin.Username, "auth.login", admin.Username, nil, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       admin.ID,
			"username": admin.Username,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.auth.Logout(r.Context(), tokenHash); err != nil {
		s.log.Error("logout failed", "admin_id", admin.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.auth.ClearSessionCookie(w, r)
	s.audit(r.Context(), admin.Username, "auth.logout", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	admin, _, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       admin.ID,
		"username": admin.Username,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.OldPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "old_password and new_password are required")
		return
	}
	if len([]rune(req.NewPassword)) < 8 {
		writeError(w, http.StatusBadRequest, "weak_password", "new password must be at least 8 characters")
		return
	}

	if err := s.auth.ChangePassword(r.Context(), admin.ID, tokenHash, req.OldPassword, req.NewPassword); err != nil {
		if errors.Is(err, auth.ErrInvalidPassword) {
			writeError(w, http.StatusBadRequest, "invalid_password", "old password is incorrect")
			return
		}
		s.log.Error("change password failed", "admin_id", admin.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "auth.password_change", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type sessionDTO struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Current   bool   `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	sessions, err := s.store.ListSessionsByAdmin(r.Context(), admin.ID, store.Now())
	if err != nil {
		s.log.Error("list sessions failed", "admin_id", admin.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	out := make([]sessionDTO, 0, len(sessions))
	for _, sess := range sessions {
		id := sess.TokenHash
		if len(id) > 8 {
			id = id[:8]
		}
		out = append(out, sessionDTO{
			ID:        id,
			CreatedAt: sess.CreatedAt,
			ExpiresAt: sess.ExpiresAt,
			IP:        sess.IP,
			UserAgent: sess.UserAgent,
			Current:   sess.TokenHash == currentHash,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if len(id) != 8 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if len(currentHash) >= 8 && strings.EqualFold(currentHash[:8], id) {
		writeError(w, http.StatusBadRequest, "cannot_revoke_current", "cannot revoke current session")
		return
	}
	deleted, err := s.store.DeleteSessionByPrefix(r.Context(), admin.ID, id)
	if err != nil {
		s.log.Error("revoke session failed", "admin_id", admin.ID, "session_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	s.audit(r.Context(), admin.Username, "auth.session_revoke", id, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.store.DeleteOtherSessions(r.Context(), admin.ID, currentHash); err != nil {
		s.log.Error("revoke other sessions failed", "admin_id", admin.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), admin.Username, "auth.sessions_revoke_others", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(dst)
}
