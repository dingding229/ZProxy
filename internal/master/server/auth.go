package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// restoreWriteBarrier 在数据库恢复前停止接收新的写请求与登录签发，并排空所有在途写/登录请求（R2-06）。
type restoreWriteBarrier struct {
	mu          sync.Mutex
	maintaining bool
	inFlight    int
	drained     chan struct{}
}

func newRestoreWriteBarrier() *restoreWriteBarrier {
	return &restoreWriteBarrier{}
}

func (b *restoreWriteBarrier) Acquire() (func(), bool) {
	if b == nil {
		return func() {}, true
	}
	b.mu.Lock()
	if b.maintaining {
		b.mu.Unlock()
		return nil, false
	}
	b.inFlight++
	b.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			b.inFlight--
			if b.inFlight == 0 && b.drained != nil {
				close(b.drained)
				b.drained = nil
			}
			b.mu.Unlock()
		})
	}, true
}

func (b *restoreWriteBarrier) BeginMaintenance(ctx context.Context) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	b.maintaining = true
	if b.inFlight == 0 {
		b.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	b.drained = ch
	b.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		b.mu.Lock()
		b.maintaining = false
		if b.drained == ch {
			b.drained = nil
		}
		b.mu.Unlock()
		return ctx.Err()
	}
}

func (b *restoreWriteBarrier) EndMaintenance() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.maintaining = false
	b.drained = nil
	b.mu.Unlock()
}

type authDBGenCtxKey struct{}

func withAuthDBGen(ctx context.Context, gen uint64) context.Context {
	return context.WithValue(ctx, authDBGenCtxKey{}, gen)
}

func authDBGenFromContext(ctx context.Context) (uint64, bool) {
	v, ok := ctx.Value(authDBGenCtxKey{}).(uint64)
	return v, ok
}

func isRestoreEndpoint(method, path string) bool {
	return method == http.MethodPost && (path == "/api/backups/restore" || path == "/api/backups/remote/restore")
}

// withAPIGuard 负责 /api/* 的会话认证、数据库恢复写屏障与防 CSRF 的 Content-Type 检查。
func (s *Server) withAPIGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if hasDotSegment(p) {
			if s.StatusPageEnabled() {
				s.writeFake404(w, r)
				return
			}
			writeError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		if !strings.HasPrefix(p, "/api/") || p == wire.AgentWSPath || strings.HasPrefix(p, AgentIPListPathPrefix) {
			next.ServeHTTP(w, r)
			return
		}

		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete

		if strings.HasPrefix(p, "/api/portal/") {
			if isMutating && s.writeBarrier != nil {
				release, ok := s.writeBarrier.Acquire()
				if !ok {
					writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
					return
				}
				defer release()
			}
			next.ServeHTTP(w, r)
			return
		}

		hasPortalCookie := false
		if pc, perr := r.Cookie(PortalSessionCookieName); perr == nil && pc.Value != "" {
			hasPortalCookie = true
		}

		if p == "/api/auth/login" || p == "/api/auth/login/totp" {
			if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
				writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
				return
			}
			if isMutating && s.writeBarrier != nil {
				release, ok := s.writeBarrier.Acquire()
				if !ok {
					writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
					return
				}
				defer release()
			}
			next.ServeHTTP(w, r)
			return
		}

		cookie, err := r.Cookie(auth.SessionCookieName)
		if err != nil || cookie.Value == "" {
			if hasPortalCookie {
				// 用户门户会话访问任意管理接口（含 /api/users/{id}/access*）一律返回 404，不暴露管理接口存在
				writeError(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}

		authDBGen := s.store.RestoreGeneration()
		admin, tokenHash, err := s.auth.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			if errors.Is(err, auth.ErrUnauthorized) {
				if hasPortalCookie {
					writeError(w, http.StatusNotFound, "not_found", "not found")
					return
				}
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.serverError(w, r, "withAPIGuard", err)
			return
		}

		isMultipartRestore := r.Method == http.MethodPost && p == "/api/backups/restore" && isMultipartContentType(r.Header.Get("Content-Type"))
		if isMultipartRestore {
			if r.Header.Get("X-ZProxy-Request") != "1" {
				writeError(w, http.StatusForbidden, "csrf_required", "missing X-ZProxy-Request header")
				return
			}
		} else if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}

		if s.afterAuthHook != nil {
			s.afterAuthHook()
		}

		// R2-06：非恢复类的写请求必须先获取恢复写屏障；拿到屏障后若数据库代次已变化，必须重新鉴权。
		if isMutating && !isRestoreEndpoint(r.Method, p) && s.writeBarrier != nil {
			release, ok := s.writeBarrier.Acquire()
			if !ok {
				writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
				return
			}
			defer release()

			if curGen := s.store.RestoreGeneration(); curGen != authDBGen {
				authDBGen = curGen
				admin, tokenHash, err = s.auth.Authenticate(r.Context(), cookie.Value)
				if err != nil {
					if errors.Is(err, auth.ErrUnauthorized) {
						if hasPortalCookie {
							writeError(w, http.StatusNotFound, "not_found", "not found")
							return
						}
						writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
						return
					}
					s.serverError(w, r, "withAPIGuard", err)
					return
				}
			}
		}

		ctx := auth.WithSession(r.Context(), admin, tokenHash)
		ctx = withAuthDBGen(ctx, authDBGen)
		ctx = store.WithHistoryMeta(ctx, store.HistoryMeta{
			Actor: admin.Username,
			IP:    clientIPString(r),
		})
		next.ServeHTTP(w, r.WithContext(ctx))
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

func isMultipartContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "multipart/form-data")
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
	ua := r.UserAgent()
	res, err := s.auth.LoginStep1(r.Context(), req.Username, req.Password, ip, ua)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrAccountLocked):
			s.auditLogin429(r.Context(), "", req.Username, "auth.login_failed", "account_locked", ua, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "account_locked")
			}
			writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		case errors.Is(err, auth.ErrRateLimited):
			s.auditLogin429(r.Context(), "", req.Username, "auth.login_failed", "rate_limited", ua, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "rate_limited")
			}
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		case errors.Is(err, auth.ErrInvalidCredentials):
			s.audit(r.Context(), req.Username, "auth.login_failed", req.Username, map[string]any{"reason": "invalid_credentials", "user_agent": ua}, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), req.Username, ip, "invalid_credentials")
			}
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		default:
			s.serverError(w, r, "handleLogin", err)
		}
		return
	}

	if res.TOTPRequired {
		writeJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"challenge":     res.Challenge,
		})
		return
	}

	s.auth.SetSessionCookie(w, r, res.Token)
	if s.alerts != nil {
		s.alerts.CheckAndEmitAdminLoginNewIP(r.Context(), res.Admin.Username, ip, ua)
	}
	s.audit(r.Context(), res.Admin.Username, "auth.login", res.Admin.Username, map[string]any{"user_agent": ua}, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       res.Admin.ID,
			"username": res.Admin.Username,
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
		s.serverError(w, r, "handleLogout", err)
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
	recoveryLeft := 0
	if admin.TOTPEnabled {
		var err error
		recoveryLeft, err = s.store.CountUnusedRecoveryCodes(r.Context(), admin.ID)
		if err != nil {
			s.serverError(w, r, "handleMe", err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                  admin.ID,
		"username":            admin.Username,
		"totp_enabled":        admin.TOTPEnabled,
		"recovery_codes_left": recoveryLeft,
	})
}

func (s *Server) allowSensitiveOp(tokenHash, ip string) bool {
	if s.sensitiveLimiter == nil {
		return true
	}
	key := tokenHash + "|" + ip
	return s.sensitiveLimiter.AllowAndRecord(key)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	admin, tokenHash, ok := auth.SessionFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}
	if !s.allowSensitiveOp(tokenHash, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		Code        string `json:"code"`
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
	if len(req.NewPassword) > 72 {
		writeError(w, http.StatusBadRequest, "password_too_long", "new password must not exceed 72 bytes")
		return
	}

	if err := s.auth.ChangePasswordWithTOTP(r.Context(), admin.ID, tokenHash, req.OldPassword, req.NewPassword, req.Code); err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidPassword):
			writeError(w, http.StatusBadRequest, "invalid_password", "old password is incorrect")
			return
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeError(w, http.StatusBadRequest, "invalid_totp", "invalid totp or recovery code")
			return
		default:
			s.serverError(w, r, "handleChangePassword", err)
			return
		}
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
		s.serverError(w, r, "handleListSessions", err)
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
		s.serverError(w, r, "handleRevokeSession", err)
		return
	}
	if !deleted {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	s.auth.InvalidateSessionPrefix(admin.ID, id)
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
		s.serverError(w, r, "handleRevokeOtherSessions", err)
		return
	}
	s.auth.InvalidateOtherAdminSessions(admin.ID, currentHash)
	s.audit(r.Context(), admin.Username, "auth.sessions_revoke_others", admin.Username, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// decodeOptionalJSON 解析可选的 JSON 请求体（支持 Content-Length 未知的 chunked 传输；空请求体视作未传参数）。
func decodeOptionalJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	body := r.Body
	if _, ok := body.(*maxBytesBodyTracker); !ok {
		body = http.MaxBytesReader(nil, body, defaultMaxBodyBytes)
	}
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}
