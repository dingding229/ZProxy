package server

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const (
	PortalSessionCookieName = "zproxy_portal_session"
	portalSessionTTL        = 7 * 24 * time.Hour
	portalPendingTTL        = 5 * time.Minute
	portalTOTPSetupTTL      = 10 * time.Minute
	portalMaxFails          = 5
	portalLockoutDuration   = 15 * time.Minute
	portalMinPasswordLen    = 8
	portalMaxPasswordLen    = 72
	portalMaxPendingLogin   = 4096
	portalMaxPendingTOTP    = 4096
	portalMaxFailEntries    = 16384
)

type portalPendingLogin struct {
	userID    int64
	username  string
	expiresAt time.Time
	attempts  int
}

type portalPendingTOTP struct {
	secret    []byte
	expiresAt time.Time
}

type portalFailState struct {
	count       int
	lockedUntil time.Time
	lastFailAt  time.Time
}

type portalManager struct {
	dataDir          string
	limiter          *auth.RateLimiter
	sensitiveLimiter *auth.RateLimiter
	dummyHash        string
	mu               sync.Mutex
	totpKey          []byte
	totpKeyErr       error
	pendingLogin     map[string]portalPendingLogin
	pendingTOTP      map[int64]portalPendingTOTP
	fails            map[string]portalFailState
	lastStep         map[int64]int64
}

func newPortalManager(dataDir string) *portalManager {
	pm := &portalManager{
		dataDir:          dataDir,
		limiter:          auth.NewRateLimiter(10, 5*time.Minute, nil),
		sensitiveLimiter: auth.NewRateLimiter(10, 5*time.Minute, nil),
		pendingLogin:     make(map[string]portalPendingLogin),
		pendingTOTP:      make(map[int64]portalPendingTOTP),
		fails:            make(map[string]portalFailState),
		lastStep:         make(map[int64]int64),
	}
	if dh, err := bcrypt.GenerateFromPassword([]byte("zproxy-portal-dummy-timing-password"), bcrypt.DefaultCost); err == nil {
		pm.dummyHash = string(dh)
	}
	pm.reloadKeyLocked()
	return pm
}

func (pm *portalManager) reloadKeyLocked() {
	if pm.dataDir != "" {
		mk, err := auth.LoadOrCreateSecretKey(pm.dataDir)
		if err != nil {
			pm.totpKey = nil
			pm.totpKeyErr = err
			return
		}
		pm.totpKey = auth.DeriveSubKey(mk, "portal-totp")
		pm.totpKeyErr = nil
		return
	}
	if len(pm.totpKey) == 0 {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		pm.totpKey = k
	}
}

func (pm *portalManager) getTOTPKey() ([]byte, error) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if len(pm.totpKey) == 0 && pm.dataDir != "" {
		pm.reloadKeyLocked()
	}
	if pm.totpKeyErr != nil {
		return nil, pm.totpKeyErr
	}
	if len(pm.totpKey) == 0 {
		return nil, errors.New("portal totp key unavailable")
	}
	return pm.totpKey, nil
}

// Reset 清空内存态登录挑战/失败计数/TOTP 防重放缓存并重载密钥（供数据库恢复后调用）。
func (pm *portalManager) Reset() {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	clear(pm.pendingLogin)
	clear(pm.pendingTOTP)
	clear(pm.fails)
	clear(pm.lastStep)
	if pm.dataDir != "" {
		pm.reloadKeyLocked()
	}
}

func (pm *portalManager) isLocked(username string, now time.Time) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	st, ok := pm.fails[username]
	if !ok {
		return false
	}
	if !st.lockedUntil.IsZero() && now.Before(st.lockedUntil) {
		return true
	}
	return false
}

func (pm *portalManager) recordFail(username string, now time.Time) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	st := pm.fails[username]
	if !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil) {
		st = portalFailState{}
	}
	st.count++
	st.lastFailAt = now
	if st.count >= portalMaxFails {
		st.lockedUntil = now.Add(portalLockoutDuration)
	}
	pm.fails[username] = st
	if len(pm.fails) > portalMaxFailEntries {
		pm.pruneFailsLocked(now)
	}
}

func (pm *portalManager) pruneFailsLocked(now time.Time) {
	for k, v := range pm.fails {
		if (!v.lockedUntil.IsZero() && !now.Before(v.lockedUntil)) || now.Sub(v.lastFailAt) > portalLockoutDuration {
			delete(pm.fails, k)
		}
	}
	if len(pm.fails) > portalMaxFailEntries {
		target := portalMaxFailEntries / 2
		for k := range pm.fails {
			if len(pm.fails) <= target {
				break
			}
			delete(pm.fails, k)
		}
	}
}

func (pm *portalManager) prunePendingLoginLocked(now time.Time) {
	for k, v := range pm.pendingLogin {
		if now.After(v.expiresAt) {
			delete(pm.pendingLogin, k)
		}
	}
	if len(pm.pendingLogin) >= portalMaxPendingLogin {
		target := portalMaxPendingLogin / 2
		for k := range pm.pendingLogin {
			if len(pm.pendingLogin) <= target {
				break
			}
			delete(pm.pendingLogin, k)
		}
	}
}

func (pm *portalManager) prunePendingTOTPLocked(now time.Time) {
	for k, v := range pm.pendingTOTP {
		if now.After(v.expiresAt) {
			delete(pm.pendingTOTP, k)
		}
	}
	if len(pm.pendingTOTP) >= portalMaxPendingTOTP {
		target := portalMaxPendingTOTP / 2
		for k := range pm.pendingTOTP {
			if len(pm.pendingTOTP) <= target {
				break
			}
			delete(pm.pendingTOTP, k)
		}
	}
}

func (pm *portalManager) clearFail(username string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	delete(pm.fails, username)
}

func (s *Server) isPortalSecureRequest(r *http.Request) bool {
	if s.auth != nil {
		return s.auth.IsSecureRequest(r)
	}
	return r.TLS != nil
}

func (s *Server) allowPortalSensitiveOp(userID int64, ip string) bool {
	if s.portal == nil || s.portal.sensitiveLimiter == nil {
		return true
	}
	key := strconv.FormatInt(userID, 10) + "|" + ip
	return s.portal.sensitiveLimiter.AllowAndRecord(key)
}

func (s *Server) portalCookiePath() string {
	if s.cfg == nil || s.cfg.BasePath == "" {
		return "/"
	}
	return s.cfg.BasePath
}

func (s *Server) setPortalSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     PortalSessionCookieName,
		Value:    rawToken,
		Path:     s.portalCookiePath(),
		Expires:  expiresAt,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isPortalSecureRequest(r),
	})
}

func (s *Server) clearPortalSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     PortalSessionCookieName,
		Value:    "",
		Path:     s.portalCookiePath(),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.isPortalSecureRequest(r),
	})
}

func (s *Server) registerPortalRoutes(mux *http.ServeMux) {
	// 管理员侧配置用户门户登录（由 withAPIGuard 保护）
	mux.HandleFunc("PUT /api/users/{id}/portal", s.handleAdminUpdateUserPortal)

	// 公开门户接口（豁免 admin_path，不走管理员会话）
	mux.HandleFunc("GET /api/portal/config", s.handlePortalConfig)
	mux.HandleFunc("POST /api/portal/auth/login", s.withPortalJSON(s.handlePortalLogin))
	mux.HandleFunc("POST /api/portal/auth/login/totp", s.withPortalJSON(s.handlePortalLoginTOTP))

	// 需用户门户会话的接口（完全独立于管理员会话；绝不暴露任何访问记录接口）
	mux.HandleFunc("POST /api/portal/auth/logout", s.withPortalAuth(s.handlePortalLogout))
	mux.HandleFunc("GET /api/portal/me", s.withPortalAuth(s.handlePortalMe))
	mux.HandleFunc("PUT /api/portal/password", s.withPortalAuth(s.handlePortalChangePassword))
	mux.HandleFunc("GET /api/portal/sessions", s.withPortalAuth(s.handlePortalListSessions))
	mux.HandleFunc("DELETE /api/portal/sessions/{id}", s.withPortalAuth(s.handlePortalDeleteSession))
	mux.HandleFunc("POST /api/portal/sessions/revoke-others", s.withPortalAuth(s.handlePortalRevokeOtherSessions))
	mux.HandleFunc("POST /api/portal/totp/setup", s.withPortalAuth(s.handlePortalTOTPSetup))
	mux.HandleFunc("POST /api/portal/totp/confirm", s.withPortalAuth(s.handlePortalTOTPConfirm))
	mux.HandleFunc("POST /api/portal/totp/disable", s.withPortalAuth(s.handlePortalTOTPDisable))
	mux.HandleFunc("GET /api/portal/overview", s.withPortalAuth(s.handlePortalOverview))
	mux.HandleFunc("GET /api/portal/subscription", s.withPortalAuth(s.handlePortalSubscription))
	mux.HandleFunc("POST /api/portal/subscription/reset", s.withPortalAuth(s.handlePortalResetSubToken))
	mux.HandleFunc("GET /api/portal/online-devices", s.withPortalAuth(s.handlePortalOnlineDevices))
}

func (s *Server) withPortalJSON(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}
		next(w, r)
	}
}

type portalAuthHandler func(w http.ResponseWriter, r *http.Request, user store.User, sess store.UserSession)

func (s *Server) withPortalAuth(next portalAuthHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete
		if isMutating && !isJSONContentType(r.Header.Get("Content-Type")) {
			writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}
		cookie, err := r.Cookie(PortalSessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "portal authentication required")
			return
		}
		tokenHash := auth.HashToken(cookie.Value)
		sess, err := s.store.GetUserSessionByHash(r.Context(), tokenHash)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.log.Error("portal get session failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		now := store.Now()
		if sess.ExpiresAt <= now {
			_ = s.store.DeleteUserSessionByHash(r.Context(), tokenHash)
			writeError(w, http.StatusUnauthorized, "unauthorized", "session expired")
			return
		}
		user, err := s.store.GetUser(r.Context(), sess.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				_ = s.store.DeleteUserSessionByHash(r.Context(), tokenHash)
				writeError(w, http.StatusUnauthorized, "unauthorized", "account disabled")
				return
			}
			s.log.Error("portal get user failed", "user_id", sess.UserID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if !user.Enabled || !user.LoginEnabled {
			_ = s.store.DeleteUserSessionByHash(r.Context(), tokenHash)
			writeError(w, http.StatusUnauthorized, "unauthorized", "account disabled")
			return
		}
		if now-sess.LastSeenAt > 60 {
			_ = s.store.TouchUserSession(r.Context(), sess.ID, now)
			sess.LastSeenAt = now
		}
		next(w, r, user, sess)
	}
}

// ---------- 管理员配置用户门户 ----------

func (s *Server) handleAdminUpdateUserPortal(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	var req struct {
		LoginEnabled *bool   `json:"login_enabled"`
		Password     *string `json:"password"`
		ResetTOTP    bool    `json:"reset_totp"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	var passwordHash *string
	if req.Password != nil {
		p := *req.Password
		if len([]rune(p)) < portalMinPasswordLen {
			writeError(w, http.StatusBadRequest, "weak_password", "password must be at least 8 characters")
			return
		}
		if len(p) > portalMaxPasswordLen {
			writeError(w, http.StatusBadRequest, "password_too_long", "password must be at most 72 bytes")
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost)
		if err != nil {
			s.log.Error("hash user portal password failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		hs := string(h)
		passwordHash = &hs
	}

	u, err := s.store.UpdateUserPortalConfig(r.Context(), id, req.LoginEnabled, passwordHash, req.ResetTOTP)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		s.log.Error("update user portal config failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.audit(r.Context(), admin.Username, "user.portal_update", u.Name, map[string]any{
		"user_id":          u.ID,
		"login_enabled":    u.LoginEnabled,
		"password_updated": passwordHash != nil,
		"totp_reset":       req.ResetTOTP,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, s.toUserDetailDTO(u))
}

// ---------- 公开门户接口 ----------

func (s *Server) handlePortalConfig(w http.ResponseWriter, _ *http.Request) {
	custom := s.AdminPath() != "/"
	portalBase := "/portal"
	if custom {
		portalBase = "/"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"admin_path_custom": custom,
		"portal_base":       portalBase,
	})
}

type portalUserDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	LastActiveAt int64  `json:"last_active_at"`
}

func toPortalUserDTO(u store.User) portalUserDTO {
	return portalUserDTO{
		ID:           u.ID,
		Name:         u.Name,
		Enabled:      u.Enabled,
		TOTPEnabled:  u.TOTPEnabled,
		LastActiveAt: u.LastActiveAt,
	}
}

func (s *Server) handlePortalLogin(w http.ResponseWriter, r *http.Request) {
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
	if len(req.Password) > portalMaxPasswordLen {
		writeError(w, http.StatusBadRequest, "password_too_long", "password must be at most 72 bytes")
		return
	}

	ip := clientIPString(r)
	ua := r.UserAgent()
	now := time.Unix(store.Now(), 0)
	if !s.portal.limiter.Allow("portal-ip:" + ip) {
		s.audit(r.Context(), "portal:"+req.Username, "portal.login_failed", req.Username, map[string]any{"reason": "rate_limited", "user_agent": ua}, ip)
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		return
	}
	if s.portal.isLocked(req.Username, now) {
		s.audit(r.Context(), "portal:"+req.Username, "portal.login_failed", req.Username, map[string]any{"reason": "account_locked", "user_agent": ua}, ip)
		writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		return
	}

	user, err := s.store.GetUserByName(r.Context(), req.Username)
	if err != nil || !user.Enabled || !user.LoginEnabled || user.PasswordHash == "" {
		if s.portal.dummyHash != "" {
			_ = bcrypt.CompareHashAndPassword([]byte(s.portal.dummyHash), []byte(req.Password))
		}
		s.portal.limiter.RecordFailure("portal-ip:" + ip)
		if err == nil {
			s.portal.recordFail(req.Username, now)
		}
		s.audit(r.Context(), "portal:"+req.Username, "portal.login_failed", req.Username, map[string]any{"reason": "invalid_credentials", "user_agent": ua}, ip)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		s.portal.limiter.RecordFailure("portal-ip:" + ip)
		s.portal.recordFail(req.Username, now)
		s.audit(r.Context(), "portal:"+req.Username, "portal.login_failed", req.Username, map[string]any{"reason": "invalid_credentials", "user_agent": ua}, ip)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}

	if user.TOTPEnabled {
		rawPending, err := auth.RandomToken()
		if err != nil {
			s.log.Error("generate portal pending token failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		s.portal.mu.Lock()
		if len(s.portal.pendingLogin) >= portalMaxPendingLogin {
			s.portal.prunePendingLoginLocked(now)
		}
		s.portal.pendingLogin[rawPending] = portalPendingLogin{
			userID:    user.ID,
			username:  user.Name,
			expiresAt: now.Add(portalPendingTTL),
		}
		s.portal.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"pending_token": rawPending,
		})
		return
	}

	s.portal.clearFail(user.Name)
	s.finishPortalLogin(w, r, user, ip, ua, false, 0)
}

func (s *Server) handlePortalLoginTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PendingToken string `json:"pending_token"`
		Code         string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.PendingToken = strings.TrimSpace(req.PendingToken)
	req.Code = strings.TrimSpace(req.Code)
	if req.PendingToken == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "pending_token and code are required")
		return
	}

	ip := clientIPString(r)
	ua := r.UserAgent()
	now := time.Unix(store.Now(), 0)
	if !s.portal.limiter.Allow("portal-totp:" + ip) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}

	s.portal.mu.Lock()
	pending, ok := s.portal.pendingLogin[req.PendingToken]
	if ok && now.After(pending.expiresAt) {
		delete(s.portal.pendingLogin, req.PendingToken)
		ok = false
	}
	s.portal.mu.Unlock()
	if !ok {
		s.portal.limiter.RecordFailure("portal-totp:" + ip)
		writeError(w, http.StatusUnauthorized, "invalid_pending_token", "login session expired, please sign in again")
		return
	}
	if s.portal.isLocked(pending.username, now) {
		s.portal.mu.Lock()
		delete(s.portal.pendingLogin, req.PendingToken)
		s.portal.mu.Unlock()
		s.audit(r.Context(), "portal:"+pending.username, "portal.login_failed", pending.username, map[string]any{"reason": "account_locked", "user_agent": ua}, ip)
		writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		return
	}

	user, err := s.store.GetUser(r.Context(), pending.userID)
	if err != nil || !user.Enabled || !user.LoginEnabled || !user.TOTPEnabled {
		s.portal.mu.Lock()
		delete(s.portal.pendingLogin, req.PendingToken)
		s.portal.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "unauthorized", "account disabled")
		return
	}

	usedRecovery, left, ok := s.verifyPortalTOTPOrRecovery(r.Context(), user, req.Code, now, true)
	if !ok {
		s.portal.limiter.RecordFailure("portal-totp:" + ip)
		s.portal.recordFail(user.Name, now)
		s.portal.mu.Lock()
		if p, exists := s.portal.pendingLogin[req.PendingToken]; exists {
			p.attempts++
			if p.attempts >= portalMaxFails {
				delete(s.portal.pendingLogin, req.PendingToken)
			} else {
				s.portal.pendingLogin[req.PendingToken] = p
			}
		}
		s.portal.mu.Unlock()
		s.audit(r.Context(), "portal:"+user.Name, "portal.login_failed", user.Name, map[string]any{"reason": "invalid_totp", "user_agent": ua}, ip)
		writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid verification code")
		return
	}

	s.portal.mu.Lock()
	delete(s.portal.pendingLogin, req.PendingToken)
	s.portal.mu.Unlock()

	s.portal.clearFail(user.Name)
	s.finishPortalLogin(w, r, user, ip, ua, usedRecovery, left)
}

func (s *Server) finishPortalLogin(w http.ResponseWriter, r *http.Request, user store.User, ip, ua string, usedRecovery bool, recoveryLeft int) {
	rawToken, err := auth.RandomToken()
	if err != nil {
		s.log.Error("generate portal session token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	tokenHash := auth.HashToken(rawToken)
	now := store.Now()
	exp := time.Unix(now, 0).Add(portalSessionTTL)
	if _, err := s.store.CreateUserSession(r.Context(), store.UserSession{
		TokenHash:  tokenHash,
		UserID:     user.ID,
		IP:         ip,
		UserAgent:  ua,
		CreatedAt:  now,
		ExpiresAt:  exp.Unix(),
		LastSeenAt: now,
	}); err != nil {
		s.log.Error("create user portal session failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	s.setPortalSessionCookie(w, r, rawToken, exp)
	s.audit(r.Context(), "portal:"+user.Name, "portal.login", user.Name, map[string]any{
		"user_id":            user.ID,
		"user_agent":         ua,
		"used_recovery_code": usedRecovery,
	}, ip)

	resp := map[string]any{
		"user": toPortalUserDTO(user),
	}
	if usedRecovery {
		resp["used_recovery_code"] = true
		resp["recovery_codes_left"] = recoveryLeft
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) verifyPortalTOTPOrRecovery(ctx context.Context, user store.User, code string, now time.Time, consumeStep bool) (usedRecovery bool, left int, ok bool) {
	if user.TOTPSecretEnc != "" {
		if key, err := s.portal.getTOTPKey(); err == nil {
			if secret, err := auth.DecryptSecret(key, user.TOTPSecretEnc); err == nil {
				if step, valid := auth.VerifyTOTP(secret, code, now, auth.TOTPSkew); valid {
					if consumeStep {
						s.portal.mu.Lock()
						last := s.portal.lastStep[user.ID]
						if step <= last {
							s.portal.mu.Unlock()
							return false, 0, false
						}
						s.portal.lastStep[user.ID] = step
						s.portal.mu.Unlock()
					}
					return false, 0, true
				}
			}
		} else {
			s.log.Error("portal load totp key failed", "user_id", user.ID, "err", err)
		}
	}
	hash := auth.HashRecoveryCode(code)
	if hash == "" {
		return false, 0, false
	}
	consumed, remaining, err := s.store.ConsumeUserRecoveryCode(ctx, user.ID, hash)
	if err != nil || !consumed {
		return false, 0, false
	}
	return true, remaining, true
}

// ---------- 已登录门户接口 ----------

func (s *Server) handlePortalLogout(w http.ResponseWriter, r *http.Request, user store.User, sess store.UserSession) {
	_ = s.store.DeleteUserSessionByHash(r.Context(), sess.TokenHash)
	s.clearPortalSessionCookie(w, r)
	s.audit(r.Context(), "portal:"+user.Name, "portal.logout", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalMe(w http.ResponseWriter, _ *http.Request, user store.User, _ store.UserSession) {
	writeJSON(w, http.StatusOK, map[string]any{"user": toPortalUserDTO(user)})
}

func (s *Server) handlePortalChangePassword(w http.ResponseWriter, r *http.Request, user store.User, sess store.UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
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
	if len([]rune(req.NewPassword)) < portalMinPasswordLen {
		writeError(w, http.StatusBadRequest, "weak_password", "new password must be at least 8 characters")
		return
	}
	if len(req.NewPassword) > portalMaxPasswordLen {
		writeError(w, http.StatusBadRequest, "password_too_long", "password must be at most 72 bytes")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.OldPassword)); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_password", "current password is incorrect")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		s.log.Error("portal hash password failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.SetUserPasswordHash(r.Context(), user.ID, string(hash), sess.TokenHash); err != nil {
		s.log.Error("portal update password failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.audit(r.Context(), "portal:"+user.Name, "portal.password_changed", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalListSessions(w http.ResponseWriter, r *http.Request, user store.User, cur store.UserSession) {
	list, err := s.store.ListUserSessions(r.Context(), user.ID)
	if err != nil {
		s.log.Error("portal list sessions failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	type item struct {
		ID         int64  `json:"id"`
		IP         string `json:"ip"`
		UserAgent  string `json:"user_agent"`
		CreatedAt  int64  `json:"created_at"`
		ExpiresAt  int64  `json:"expires_at"`
		LastSeenAt int64  `json:"last_seen_at"`
		Current    bool   `json:"current"`
	}
	out := make([]item, 0, len(list))
	for _, x := range list {
		out = append(out, item{
			ID:         x.ID,
			IP:         x.IP,
			UserAgent:  x.UserAgent,
			CreatedAt:  x.CreatedAt,
			ExpiresAt:  x.ExpiresAt,
			LastSeenAt: x.LastSeenAt,
			Current:    x.TokenHash == cur.TokenHash,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handlePortalDeleteSession(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	idStr := r.PathValue("id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid session id")
		return
	}
	if err := s.store.DeleteUserSession(r.Context(), user.ID, id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "session not found")
		return
	} else if err != nil {
		s.log.Error("portal delete session failed", "user_id", user.ID, "session_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalRevokeOtherSessions(w http.ResponseWriter, r *http.Request, user store.User, cur store.UserSession) {
	n, err := s.store.DeleteOtherUserSessions(r.Context(), user.ID, cur.TokenHash)
	if err != nil {
		s.log.Error("portal revoke other sessions failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": n})
}

func (s *Server) handlePortalTOTPSetup(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	if user.TOTPEnabled {
		writeError(w, http.StatusConflict, "totp_already_enabled", "TOTP is already enabled")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		s.log.Error("portal generate totp secret failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	b32 := auth.EncodeTOTPSecret(secret)
	uri := auth.BuildOTPAuthURI(auth.TOTPIssuer+" Portal", user.Name, b32)

	now := time.Unix(store.Now(), 0)
	s.portal.mu.Lock()
	if len(s.portal.pendingTOTP) >= portalMaxPendingTOTP {
		s.portal.prunePendingTOTPLocked(now)
	}
	s.portal.pendingTOTP[user.ID] = portalPendingTOTP{
		secret:    secret,
		expiresAt: now.Add(portalTOTPSetupTTL),
	}
	s.portal.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      b32,
		"otpauth_uri": uri,
	})
}

func (s *Server) handlePortalTOTPConfirm(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	if user.TOTPEnabled {
		writeError(w, http.StatusConflict, "totp_already_enabled", "TOTP is already enabled")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	now := time.Unix(store.Now(), 0)
	s.portal.mu.Lock()
	pending, ok := s.portal.pendingTOTP[user.ID]
	if ok && now.After(pending.expiresAt) {
		delete(s.portal.pendingTOTP, user.ID)
		ok = false
	}
	s.portal.mu.Unlock()
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "TOTP setup expired, please start again")
		return
	}
	if _, valid := auth.VerifyTOTP(pending.secret, req.Code, now, auth.TOTPSkew); !valid {
		writeError(w, http.StatusBadRequest, "invalid_totp", "invalid verification code")
		return
	}
	key, err := s.portal.getTOTPKey()
	if err != nil {
		s.log.Error("portal load totp key failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	enc, err := auth.EncryptSecret(key, pending.secret)
	if err != nil {
		s.log.Error("portal encrypt totp secret failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	plainCodes, hashes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		s.log.Error("portal generate recovery codes failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if err := s.store.EnableUserTOTP(r.Context(), user.ID, enc, hashes); err != nil {
		s.log.Error("portal enable totp failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.portal.mu.Lock()
	delete(s.portal.pendingTOTP, user.ID)
	s.portal.mu.Unlock()

	s.audit(r.Context(), "portal:"+user.Name, "portal.totp_enabled", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"recovery_codes": plainCodes,
	})
}

func (s *Server) handlePortalTOTPDisable(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	if user.TOTPEnabled {
		if _, _, ok := s.verifyPortalTOTPOrRecovery(r.Context(), user, req.Code, time.Unix(store.Now(), 0), false); !ok {
			writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid verification code")
			return
		}
	}
	if err := s.store.DisableUserTOTP(r.Context(), user.ID); err != nil {
		s.log.Error("portal disable totp failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.portal.mu.Lock()
	delete(s.portal.lastStep, user.ID)
	s.portal.mu.Unlock()
	s.audit(r.Context(), "portal:"+user.Name, "portal.totp_disabled", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalOverview(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	loc := s.store.LoadTimezone(ctx)
	now := store.Now()

	plans, err := s.store.ListUserPlans(ctx, user.ID, now, loc)
	if err != nil {
		s.log.Error("portal list user plans failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	type planItem struct {
		ID             int64   `json:"id"`
		PlanName       string  `json:"plan_name"`
		Status         string  `json:"status"`
		QuotaBytes     int64   `json:"quota_bytes"`
		UsedBytes      int64   `json:"used_bytes"`
		RemainingBytes int64   `json:"remaining_bytes"`
		ExpiresAt      int64   `json:"expires_at"`
		PeriodKind     string  `json:"period_kind"`
		NextResetAt    int64   `json:"next_reset_at"`
		RateMbps       float64 `json:"rate_mbps"`
	}
	planDTOs := make([]planItem, 0, len(plans))
	var totalQuota, totalUsed int64
	unlimited := false
	for _, p := range plans {
		effQuota := p.QuotaBytes + p.ExtraBytes
		rem := int64(-1)
		if effQuota > 0 {
			rem = effQuota - p.UsedBytes
			if rem < 0 {
				rem = 0
			}
			totalQuota += effQuota
		} else {
			unlimited = true
		}
		totalUsed += p.UsedBytes
		planDTOs = append(planDTOs, planItem{
			ID:             p.ID,
			PlanName:       p.PlanName,
			Status:         p.Status,
			QuotaBytes:     effQuota,
			UsedBytes:      p.UsedBytes,
			RemainingBytes: rem,
			ExpiresAt:      p.ExpiresAt,
			PeriodKind:     p.PeriodKind,
			NextResetAt:    p.PeriodEnd,
			RateMbps:       p.RateMbps,
		})
	}

	totalUp, totalDown, _ := s.store.GetUserTotalTraffic(ctx, user.ID)

	// 近 30 天按天流量趋势
	nowT := time.Unix(now, 0).In(loc)
	endDay := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 23, 59, 59, 0, loc).Unix()
	startDay := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -29).Unix()
	series, err := s.store.QueryTrafficSeries(ctx, user.ID, 0, 0, startDay, endDay, "day")
	if err != nil {
		s.log.Error("portal query traffic series failed", "user_id", user.ID, "err", err)
		series = nil
	}
	type dailyPoint struct {
		Ts   int64 `json:"ts"`
		Up   int64 `json:"up"`
		Down int64 `json:"down"`
	}
	daily := make([]dailyPoint, 0, len(series))
	for _, pt := range series {
		daily = append(daily, dailyPoint{Ts: pt.Time, Up: pt.Up, Down: pt.Down})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user":        toPortalUserDTO(user),
		"plans":       planDTOs,
		"total_quota": totalQuota,
		"total_used":  totalUsed,
		"unlimited":   unlimited,
		"total_up":    totalUp,
		"total_down":  totalDown,
		"daily_30d":   daily,
	})
}

func (s *Server) handlePortalSubscription(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	baseSubURL := s.buildUserSubURL(r, user.SubToken)
	allTargets := subscription.AllTargets()
	targetDTOs := make([]userSubTargetDTO, 0, len(allTargets))
	for _, t := range allTargets {
		targetDTOs = append(targetDTOs, userSubTargetDTO{
			Name:        t.Name,
			DisplayName: t.DisplayName,
			Implemented: t.Implemented,
			URL:         baseSubURL + "?target=" + t.Name,
		})
	}
	resp := map[string]any{
		"url":         baseSubURL,
		"sub_entries": user.SubEntries,
		"targets":     targetDTOs,
	}
	if r.URL.Query().Get("preview") == "1" {
		rawTarget := r.URL.Query().Get("target")
		target := subscription.TargetURI
		if rawTarget != "" {
			if parsed, ok := subscription.ParseTarget(rawTarget); ok {
				target = parsed
			}
		}
		if nodes, err := subscription.BuildNodesForUser(ctx, s.store, user, s.log); err == nil {
			rendered := subscription.Render(target, nodes)
			resp["target"] = string(rendered.EffectiveTarget)
			resp["nodes"] = rendered.Nodes
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePortalResetSubToken(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	if !s.allowPortalSensitiveOp(user.ID, clientIPString(r)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, please try again later")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid_password", "password is incorrect")
		return
	}
	newToken, err := auth.RandomToken()
	if err != nil {
		s.log.Error("portal generate sub token failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if _, err := s.store.ResetUserSubToken(r.Context(), user.ID, newToken); err != nil {
		s.log.Error("portal reset sub token failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if s.subLeak != nil {
		s.subLeak.clearUserAlertCooldown(user.ID)
	}
	s.audit(r.Context(), "portal:"+user.Name, "portal.sub_token_reset", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"sub_token": newToken,
		"url":       s.buildUserSubURL(r, newToken),
	})
}

// handlePortalOnlineDevices 返回当前登录用户的在线设备列表（接入 V9B 在线 IP 数据源，仅本人只读，不暴露踢出等管理操作）。
func (s *Server) handlePortalOnlineDevices(w http.ResponseWriter, r *http.Request, user store.User, _ store.UserSession) {
	ctx := r.Context()
	nodes := s.hub.UserOnlineNodes(user.ID)
	var conns int
	for _, n := range nodes {
		conns += n.Conns
	}
	entries := s.hub.ListUserOnlineIPs(ctx, user.ID)
	ipStrs := make([]string, 0, len(entries))
	for _, e := range entries {
		ipStrs = append(ipStrs, e.IP)
	}
	locByIP := make(map[string]string, len(ipStrs))
	if s.ipgeo != nil && len(ipStrs) > 0 {
		if res, gerr := s.ipgeo.LookupBatch(ipStrs); gerr == nil {
			for ip, info := range res {
				parts := make([]string, 0, 3)
				if info.Country != "" {
					parts = append(parts, info.Country)
				}
				if info.Region != "" && info.Region != info.Country {
					parts = append(parts, info.Region)
				}
				if info.City != "" && info.City != info.Region {
					parts = append(parts, info.City)
				}
				locByIP[ip] = strings.Join(parts, " ")
			}
		}
	}
	type portalDeviceDTO struct {
		IP         string `json:"ip"`
		Location   string `json:"location,omitempty"`
		LastSeenAt int64  `json:"last_seen_at,omitempty"`
	}
	devices := make([]portalDeviceDTO, 0, len(entries))
	for _, e := range entries {
		devices = append(devices, portalDeviceDTO{
			IP:         e.IP,
			Location:   locByIP[e.IP],
			LastSeenAt: e.LastSeen,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available":    true,
		"devices":      devices,
		"online_conns": conns,
	})
}
