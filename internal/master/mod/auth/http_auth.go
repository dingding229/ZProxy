package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	"zproxy/internal/wire"
)

type (
	authDBGenCtxKey        struct{}
	authDBInstanceIDCtxKey struct{}
)

func withAuthDBInstanceID(ctx context.Context, instID string) context.Context {
	return context.WithValue(ctx, authDBInstanceIDCtxKey{}, instID)
}

func isRestoreEndpoint(method, path string) bool {
	return method == http.MethodPost && (path == "/api/backups/restore" || path == "/api/backups/remote/restore")
}

func writeBarrierCategory(path string) string {
	switch {
	case path == "/api/auth/login" || path == "/api/auth/login/totp" || path == "/api/auth/setup":
		return "admin_login"
	case path == "/api/portal/auth/login" || path == "/api/portal/auth/login/totp":
		return "portal_login"
	case strings.HasPrefix(path, "/api/portal/"):
		return "portal_write"
	case path == "/api/users/batch":
		return "batch_users"
	default:
		return "admin_write"
	}
}

// releaseBeforeWriteRW 在响应头或响应体写入客户端前释放短期读代次票（H08），
// 确保鉴权至所有数据库读取与派生写入都在同一实例代次下完成，同时不持票等待慢客户端收完响应。
type releaseBeforeWriteRW struct {
	http.ResponseWriter
	release func()
}

func (w *releaseBeforeWriteRW) WriteHeader(code int) {
	if w.release != nil {
		w.release()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *releaseBeforeWriteRW) Write(b []byte) (int, error) {
	if w.release != nil {
		w.release()
	}
	return w.ResponseWriter.Write(b)
}

func (w *releaseBeforeWriteRW) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Flush 在刷新流式响应前先释放短期读代次票，并通过 ResponseController 向下转发 Flush（R5-16）。
func (w *releaseBeforeWriteRW) Flush() {
	if w.release != nil {
		w.release()
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// WithAPIGuard 负责 /api/* 的会话认证、数据库恢复写屏障与防 CSRF 的 Content-Type 检查。
func (s *HTTP) WithAPIGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if hasDotSegment(p) {
			if s.StatusPageEnabled() {
				s.Fake404(w, r)
				return
			}
			s.WriteError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		if !strings.HasPrefix(p, "/api/") || p == wire.AgentWSPath || strings.HasPrefix(p, s.AgentIPListPathPrefix) {
			next.ServeHTTP(w, r)
			return
		}

		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete

		if strings.HasPrefix(p, "/api/portal/") {
			if isMutating {
				if !s.PreReadBoundedBody(w, r) {
					return
				}
				if s.Acquire != nil {
					release, ok := s.Acquire(writeBarrierCategory(p))
					if !ok {
						s.WriteError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
						return
					}
					defer release()
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		hasPortalCookie := false
		if pc, perr := r.Cookie(s.PortalSessionCookieName); perr == nil && pc.Value != "" {
			hasPortalCookie = true
		}

		if p == "/api/auth/login" || p == "/api/auth/login/totp" || p == "/api/auth/setup" {
			if p == "/api/auth/setup" && hasPortalCookie {
				s.WriteError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			if isMutating && !IsJSONContentType(r.Header.Get("Content-Type")) {
				s.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
			if isMutating {
				if !s.PreReadBoundedBody(w, r) {
					return
				}
				if s.Acquire != nil {
					release, ok := s.Acquire(writeBarrierCategory(p))
					if !ok {
						s.WriteError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
						return
					}
					defer release()
				}
			}
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(SessionCookieName)
		if err != nil || cookie.Value == "" {
			if hasPortalCookie {
				// 用户门户会话访问任意管理接口（含 /api/users/{id}/access*）一律返回 404，不暴露管理接口存在
				s.WriteError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		authDBGen := s.Store.RestoreGeneration()
		authDBInstanceID := s.Store.CurrentDBInstanceID()
		admin, tokenHash, err := s.Auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, ErrUnauthorized) {
				if hasPortalCookie {
					s.WriteError(w, http.StatusNotFound, "not_found", "not found")
					return
				}
				s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.ServerError(w, r, "withAPIGuard", err)
			return
		}

		isMultipartRestore := r.Method == http.MethodPost && p == "/api/backups/restore" && IsMultipartContentType(r.Header.Get("Content-Type"))
		if isMultipartRestore {
			if r.Header.Get("X-ZProxy-Request") != "1" {
				s.WriteError(w, http.StatusForbidden, "csrf_required", "missing X-ZProxy-Request header")
				return
			}
		} else if isMutating && !IsJSONContentType(r.Header.Get("Content-Type")) {
			s.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}

		if s.AfterAuth != nil {
			s.AfterAuth()
		}

		// R2-06/N18/H08：
		// - 非恢复类写请求：先有界读取请求体，再获取写屏障，若代次变化则重新鉴权；
		// - 非恢复类只读请求（GET/HEAD）：获取短期读代次票（在写入响应前自动释放），防止鉴权与数据读取跨库。
		if isMutating && !isRestoreEndpoint(r.Method, p) {
			if !s.PreReadBoundedBody(w, r) {
				return
			}
			if s.Acquire != nil {
				release, ok := s.Acquire(writeBarrierCategory(p))
				if !ok {
					s.WriteError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
					return
				}
				defer release()

				if curGen := s.Store.RestoreGeneration(); curGen != authDBGen {
					authDBGen = curGen
					authDBInstanceID = s.Store.CurrentDBInstanceID()
					admin, tokenHash, err = s.Auth.Authenticate(r.Context(), cookie.Value)
					if err != nil {
						if errors.Is(err, ErrUnauthorized) {
							if hasPortalCookie {
								s.WriteError(w, http.StatusNotFound, "not_found", "not found")
								return
							}
							s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
							return
						}
						s.ServerError(w, r, "withAPIGuard", err)
						return
					}
				}
			}
		} else if !isMutating && !isRestoreEndpoint(r.Method, p) && s.Acquire != nil {
			release, ok := s.Acquire("admin_get")
			if !ok {
				s.WriteError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
				return
			}
			defer release()

			if curGen := s.Store.RestoreGeneration(); curGen != authDBGen {
				authDBGen = curGen
				authDBInstanceID = s.Store.CurrentDBInstanceID()
				admin, tokenHash, err = s.Auth.Authenticate(r.Context(), cookie.Value)
				if err != nil {
					if errors.Is(err, ErrUnauthorized) {
						if hasPortalCookie {
							s.WriteError(w, http.StatusNotFound, "not_found", "not found")
							return
						}
						s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
						return
					}
					s.ServerError(w, r, "withAPIGuard", err)
					return
				}
			}
			w = &releaseBeforeWriteRW{ResponseWriter: w, release: release}
		}

		s.SetRequestAdminName(r, admin.Username)
		ctx := WithSession(r.Context(), admin, tokenHash)
		ctx = WithAuthDBGen(ctx, authDBGen)
		ctx = withAuthDBInstanceID(ctx, authDBInstanceID)
		ctx = s.WithHistory(ctx, admin.Username, s.ClientIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *HTTP) handleGetSetupStatus(w http.ResponseWriter, r *http.Request) {
	needs, err := s.Auth.NeedsSetup(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleGetSetupStatus", err)
		return
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{"needs_setup": needs})
}

func (s *HTTP) handleSetupAdmin(w http.ResponseWriter, r *http.Request) {
	// 先校验是否处于待注册状态：已有管理员时直接返回 404，不解析或泄露任何状态。
	needs, err := s.Auth.NeedsSetup(r.Context())
	if err != nil {
		s.ServerError(w, r, "handleSetupAdmin", err)
		return
	}
	if !needs {
		s.WriteError(w, http.StatusNotFound, "not_found", "not found")
		return
	}

	var req struct {
		SetupKey string `json:"setup_key"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.SetupKey = strings.TrimSpace(req.SetupKey)
	if len(req.Username) > MaxAdminUsernameBytes {
		s.WriteError(w, http.StatusUnauthorized, "invalid_setup_key", "invalid setup key")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.SetupKey == "" || req.Username == "" || req.Password == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "setup_key, username and password are required")
		return
	}

	ip := s.ClientIP(r)
	ua := r.UserAgent()
	admin, token, err := s.Auth.SetupAdmin(r.Context(), req.SetupKey, req.Username, req.Password, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, ErrSetupNotAvailable):
			s.WriteError(w, http.StatusNotFound, "not_found", "not found")
		case errors.Is(err, ErrRateLimited):
			s.AuditLogin429(r.Context(), "", req.Username, "auth.setup_failed", "rate_limited", ua, ip)
			s.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts, please try again later")
		case errors.Is(err, ErrInvalidSetupKey):
			s.AuditLoginFailure(r.Context(), "", req.Username, "auth.setup_failed", ua, ip, map[string]any{"reason": "invalid_setup_key"})
			s.WriteError(w, http.StatusUnauthorized, "invalid_setup_key", "invalid setup key")
		case errors.Is(err, ErrInvalidUsername):
			s.WriteError(w, http.StatusBadRequest, "invalid_username", "username must be 2-32 characters starting with a letter or digit (letters, digits, _, ., -)")
		case errors.Is(err, ErrWeakPassword):
			s.WriteError(w, http.StatusBadRequest, "weak_password", "password must be at least 8 characters")
		case errors.Is(err, ErrPasswordTooLong):
			s.WriteError(w, http.StatusBadRequest, "password_too_long", "password must not exceed 72 bytes")
		default:
			s.ServerError(w, r, "handleSetupAdmin", err)
		}
		return
	}

	s.Auth.SetSessionCookie(w, r, token)
	s.Audit(r.Context(), admin.Username, "auth.admin_setup", admin.Username, map[string]any{"user_agent": ua}, ip)
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       admin.ID,
			"username": admin.Username,
		},
	})
}

func (s *HTTP) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if len(req.Username) > MaxAdminUsernameBytes {
		s.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "username and password are required")
		return
	}

	ip := s.ClientIP(r)
	ua := r.UserAgent()
	res, err := s.Auth.LoginStep1(r.Context(), req.Username, req.Password, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, ErrAccountLocked):
			s.AuditLogin429(r.Context(), "", req.Username, "auth.login_failed", "account_locked", ua, ip)
			if s.Alerts != nil {
				s.Alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "account_locked")
			}
			s.WriteError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		case errors.Is(err, ErrRateLimited):
			s.AuditLogin429(r.Context(), "", req.Username, "auth.login_failed", "rate_limited", ua, ip)
			if s.Alerts != nil {
				s.Alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "rate_limited")
			}
			s.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		case errors.Is(err, ErrInvalidCredentials):
			s.AuditLoginFailure(r.Context(), "", req.Username, "auth.login_failed", ua, ip, map[string]any{"reason": "invalid_credentials"})
			if s.Alerts != nil {
				s.Alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "invalid_credentials")
			}
			s.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		default:
			s.ServerError(w, r, "handleLogin", err)
		}
		return
	}

	if res.TOTPRequired {
		s.WriteJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"challenge":     res.Challenge,
		})
		return
	}

	s.Auth.SetSessionCookie(w, r, res.Token)
	if s.Alerts != nil {
		s.Alerts.CheckAndEmitAdminLoginNewIP(r.Context(), res.Admin.Username, ip, ua)
	}
	s.Audit(r.Context(), res.Admin.Username, "auth.login", res.Admin.Username, map[string]any{"user_agent": ua}, ip)
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       res.Admin.ID,
			"username": res.Admin.Username,
		},
	})
}

func (s *HTTP) handleLogout(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.Auth.Logout(r.Context(), tokenHash); err != nil {
		s.ServerError(w, r, "handleLogout", err)
		return
	}
	s.Auth.ClearSessionCookie(w, r)
	s.Audit(r.Context(), admin.Username, "auth.logout", admin.Username, nil, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *HTTP) handleMe(w http.ResponseWriter, r *http.Request) {
	admin, _, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	recoveryLeft := 0
	if admin.TOTPEnabled {
		var err error
		recoveryLeft, err = s.Store.CountUnusedRecoveryCodes(r.Context(), admin.ID)
		if err != nil {
			s.ServerError(w, r, "handleMe", err)
			return
		}
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"id":                  admin.ID,
		"username":            admin.Username,
		"totp_enabled":        admin.TOTPEnabled,
		"recovery_codes_left": recoveryLeft,
	})
}

func (s *HTTP) AllowSensitiveOp(tokenHash, ip string) bool {
	if s.SensitiveLimiter == nil {
		return true
	}
	key := tokenHash + "|" + ip
	return s.SensitiveLimiter.AllowAndRecord(key)
}

func (s *HTTP) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if !s.AllowSensitiveOp(tokenHash, s.ClientIP(r)) {
		s.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		Code        string `json:"code"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.OldPassword == "" || req.NewPassword == "" {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "old_password and new_password are required")
		return
	}
	if len([]rune(req.NewPassword)) < 8 {
		s.WriteError(w, http.StatusBadRequest, "weak_password", "new password must be at least 8 characters")
		return
	}
	if len(req.NewPassword) > 72 {
		s.WriteError(w, http.StatusBadRequest, "password_too_long", "new password must not exceed 72 bytes")
		return
	}

	if err := s.Auth.ChangePasswordWithTOTP(r.Context(), admin.ID, tokenHash, req.OldPassword, req.NewPassword, req.Code); err != nil {
		switch {
		case errors.Is(err, ErrInvalidPassword):
			s.WriteError(w, http.StatusBadRequest, "invalid_password", "old password is incorrect")
			return
		case errors.Is(err, ErrInvalidTOTP):
			s.WriteError(w, http.StatusBadRequest, "invalid_totp", "invalid totp or recovery code")
			return
		default:
			s.ServerError(w, r, "handleChangePassword", err)
			return
		}
	}
	s.Audit(r.Context(), admin.Username, "auth.password_change", admin.Username, nil, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type sessionDTO struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	Current   bool   `json:"current"`
}

func (s *HTTP) handleListSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	sessions, err := s.Store.ListSessionsByAdmin(r.Context(), admin.ID, s.Now())
	if err != nil {
		s.ServerError(w, r, "handleListSessions", err)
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
	s.WriteJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *HTTP) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if len(id) != 8 {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if len(currentHash) >= 8 && strings.EqualFold(currentHash[:8], id) {
		s.WriteError(w, http.StatusBadRequest, "cannot_revoke_current", "cannot revoke current session")
		return
	}
	deleted, err := s.Store.DeleteSessionByPrefix(r.Context(), admin.ID, id)
	if err != nil {
		s.ServerError(w, r, "handleRevokeSession", err)
		return
	}
	if !deleted {
		s.WriteError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	s.Auth.InvalidateSessionPrefix(admin.ID, id)
	s.Audit(r.Context(), admin.Username, "auth.session_revoke", id, nil, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *HTTP) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	admin, currentHash, ok := SessionFromContext(r.Context())
	if !ok {
		s.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if err := s.Store.DeleteOtherSessions(r.Context(), admin.ID, currentHash); err != nil {
		s.ServerError(w, r, "handleRevokeOtherSessions", err)
		return
	}
	s.Auth.InvalidateOtherAdminSessions(admin.ID, currentHash)
	s.Audit(r.Context(), admin.Username, "auth.sessions_revoke_others", admin.Username, nil, s.ClientIP(r))
	s.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
