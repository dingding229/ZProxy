package users

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/crypto/bcrypt"
	"zproxy/internal/master/mod/auth"
	"zproxy/internal/platform/db"
)

type portalPendingLogin struct {
	userID            int64
	username          string
	credentialVersion int64
	dbInstanceID      string
	restoreGen        uint64
	expiresAt         time.Time
	attempts          int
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

func newPortalManager(dataDir string, bcryptCost int) *PortalManager {
	if bcryptCost < bcrypt.MinCost || bcryptCost > bcrypt.MaxCost {
		bcryptCost = bcrypt.DefaultCost
	}
	pm := &PortalManager{
		dataDir:          dataDir,
		BcryptCost:       bcryptCost,
		limiter:          auth.NewRateLimiter(10, 5*time.Minute, nil),
		sensitiveLimiter: auth.NewRateLimiter(10, 5*time.Minute, nil),
		pendingLogin:     make(map[string]portalPendingLogin),
		pendingTOTP:      make(map[int64]portalPendingTOTP),
		fails:            make(map[[32]byte]portalFailState),
		globalFails:      make(map[[32]byte]portalFailState),
		inFlight:         make(map[string]int),
		lastStep:         make(map[int64]int64),
	}
	if dh, err := bcrypt.GenerateFromPassword([]byte("zproxy-portal-dummy-timing-password"), bcryptCost); err == nil {
		pm.dummyHash = string(dh)
	}
	pm.reloadKeyLocked()
	return pm
}

func (pm *PortalManager) reloadKeyLocked() {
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

func (pm *PortalManager) getTOTPKey() ([]byte, error) {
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
func (pm *PortalManager) Reset() {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	clear(pm.pendingLogin)
	clear(pm.pendingTOTP)
	clear(pm.fails)
	clear(pm.globalFails)
	clear(pm.lastStep)
	if pm.dataDir != "" {
		pm.reloadKeyLocked()
	}
}

func portalFailKey(username, ip string) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(username))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(ip))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func portalGlobalFailKey(username string) [32]byte {
	return sha256.Sum256([]byte(username))
}

func (pm *PortalManager) isLocked(username, ip string, now time.Time) bool {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if st, ok := pm.fails[portalFailKey(username, ip)]; ok && !st.lockedUntil.IsZero() && now.Before(st.lockedUntil) {
		return true
	}
	if st, ok := pm.globalFails[portalGlobalFailKey(username)]; ok && !st.lockedUntil.IsZero() && now.Before(st.lockedUntil) {
		return true
	}
	return false
}

func recordFailInto(m map[[32]byte]portalFailState, key [32]byte, limit int, now time.Time) {
	st := m[key]
	if (!st.lockedUntil.IsZero() && !now.Before(st.lockedUntil)) ||
		(!st.lastFailAt.IsZero() && now.Sub(st.lastFailAt) > portalLockoutDuration) {
		st = portalFailState{}
	}
	st.count++
	st.lastFailAt = now
	if st.count >= limit {
		st.lockedUntil = now.Add(portalLockoutDuration)
	}
	m[key] = st
}

func pruneFailMap(m map[[32]byte]portalFailState, now time.Time) {
	for k, v := range m {
		if (!v.lockedUntil.IsZero() && !now.Before(v.lockedUntil)) || now.Sub(v.lastFailAt) > portalLockoutDuration {
			delete(m, k)
		}
	}
	if len(m) > portalMaxFailEntries {
		target := portalMaxFailEntries / 2
		for k := range m {
			if len(m) <= target {
				break
			}
			delete(m, k)
		}
	}
}

func (pm *PortalManager) recordFail(username, ip string, now time.Time) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	recordFailInto(pm.fails, portalFailKey(username, ip), PortalMaxFails, now)
	recordFailInto(pm.globalFails, portalGlobalFailKey(username), portalGlobalMaxFails, now)
	if len(pm.fails) > portalMaxFailEntries {
		pruneFailMap(pm.fails, now)
	}
	if len(pm.globalFails) > portalMaxFailEntries {
		pruneFailMap(pm.globalFails, now)
	}
}

func (pm *PortalManager) prunePendingLoginLocked(now time.Time) {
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

func (pm *PortalManager) prunePendingTOTPLocked(now time.Time) {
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

func (pm *PortalManager) clearFail(username, ip string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	delete(pm.fails, portalFailKey(username, ip))
}

func (pm *PortalManager) acquireInFlight(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if pm.inFlight[ip] >= 2 {
		return false
	}
	pm.inFlight[ip]++
	return true
}

func (pm *PortalManager) releaseInFlight(ip string) {
	if ip == "" {
		ip = "unknown"
	}
	pm.mu.Lock()
	if n := pm.inFlight[ip]; n <= 1 {
		delete(pm.inFlight, ip)
	} else {
		pm.inFlight[ip] = n - 1
	}
	pm.mu.Unlock()
}

func (pm *PortalManager) clearUserPendingLogins(userID int64) {
	pm.mu.Lock()
	for k, p := range pm.pendingLogin {
		if p.userID == userID {
			delete(pm.pendingLogin, k)
		}
	}
	pm.mu.Unlock()
}

func (s *HTTP) isPortalSecureRequest(r *http.Request) bool {
	if s.Auth != nil {
		return s.Auth.IsSecureRequest(r)
	}
	return r.TLS != nil
}

func (s *HTTP) allowPortalSensitiveOp(userID int64, ip string) bool {
	if s.Portal == nil || s.Portal.sensitiveLimiter == nil {
		return true
	}
	key := strconv.FormatInt(userID, 10) + "|" + ip
	return s.Portal.sensitiveLimiter.AllowAndRecord(key)
}

func (s *HTTP) portalCookiePath() string {
	if s.Config == nil || s.Config.BasePath == "" {
		return "/"
	}
	return s.Config.BasePath
}

func (s *HTTP) setPortalSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string, expiresAt time.Time) {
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

func (s *HTTP) clearPortalSessionCookie(w http.ResponseWriter, r *http.Request) {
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

func (s *HTTP) RegisterPortal(mux *http.ServeMux) {
	// 管理员侧配置用户门户登录（由 withAPIGuard 保护）
	mux.HandleFunc("PUT /api/users/{id}/portal", s.handleAdminUpdateUserPortal)

	// 公开门户接口（豁免 admin_path，不走管理员会话）
	mux.HandleFunc("GET /api/portal/config", s.handlePortalConfig)
	mux.HandleFunc("POST /api/portal/auth/login", s.withPortalJSON(s.HandlePortalLogin))
	mux.HandleFunc("POST /api/portal/auth/login/totp", s.withPortalJSON(s.handlePortalLoginTOTP))

	// 需用户门户会话的接口（完全独立于管理员会话；绝不暴露任何访问记录接口）
	mux.HandleFunc("POST /api/portal/auth/logout", s.WithPortalAuth(s.handlePortalLogout))
	mux.HandleFunc("GET /api/portal/me", s.WithPortalAuth(s.handlePortalMe))
	mux.HandleFunc("PUT /api/portal/password", s.WithPortalAuth(s.handlePortalChangePassword))
	mux.HandleFunc("GET /api/portal/sessions", s.WithPortalAuth(s.handlePortalListSessions))
	mux.HandleFunc("DELETE /api/portal/sessions/{id}", s.WithPortalAuth(s.handlePortalDeleteSession))
	mux.HandleFunc("POST /api/portal/sessions/revoke-others", s.WithPortalAuth(s.handlePortalRevokeOtherSessions))
	mux.HandleFunc("POST /api/portal/totp/setup", s.WithPortalAuth(s.handlePortalTOTPSetup))
	mux.HandleFunc("POST /api/portal/totp/confirm", s.WithPortalAuth(s.handlePortalTOTPConfirm))
	mux.HandleFunc("POST /api/portal/totp/disable", s.WithPortalAuth(s.handlePortalTOTPDisable))
	mux.HandleFunc("GET /api/portal/overview", s.WithPortalAuth(s.handlePortalOverview))
	mux.HandleFunc("GET /api/portal/subscription", s.WithPortalAuth(s.handlePortalSubscription))
	mux.HandleFunc("POST /api/portal/subscription/reset", s.WithPortalAuth(s.handlePortalResetSubToken))
	mux.HandleFunc("GET /api/portal/online-devices", s.WithPortalAuth(s.handlePortalOnlineDevices))
}

func (s *HTTP) withPortalJSON(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsJSONContentType(r.Header.Get("Content-Type")) {
			s.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}
		next(w, r)
	}
}

func (s *HTTP) WithPortalAuth(next PortalAuthHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		isMutating := r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete
		if isMutating && !auth.IsJSONContentType(r.Header.Get("Content-Type")) {
			s.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
			return
		}
		cookie, err := r.Cookie(PortalSessionCookieName)
		if err != nil || cookie.Value == "" {
			s.WriteError(w, http.StatusUnauthorized, "unauthorized", "portal authentication required")
			return
		}
		// H08：非写请求的门户鉴权持有短期读代次票，覆盖会话校验、用户读取、派生清理/touch 与业务读，
		// 并在写入 HTTP 响应前释放（不持票等待慢客户端）；写请求已在 withAPIGuard 中持有写屏障。
		if !isMutating && s.Acquire != nil {
			release, ok := s.Acquire("portal_get")
			if !ok {
				s.WriteError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
				return
			}
			defer release()
			w = auth.ReleaseBeforeWrite(w, release)
		}
		tokenHash := auth.HashToken(cookie.Value)
		reqDBInstID := s.Store.CurrentDBInstanceID()
		sess, err := s.Store.GetUserSessionByHash(r.Context(), tokenHash)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
			s.ServerError(w, r, "withPortalAuth", err)
			return
		}
		deletePortalSessionSafe := func(reason string) {
			// FA-B-M02：GET 路径清理门户会话同样纳入恢复写屏障并在事务内校验 db_instance_id。
			if release, ok := s.Acquire("portal_cleanup"); ok {
				if derr := s.Store.DeleteUserSessionByHashForInstance(r.Context(), reqDBInstID, tokenHash); derr != nil && !errors.Is(derr, db.ErrDBInstanceMismatch) {
					s.Log.Warn("delete portal session failed", "reason", reason, "request_id", s.RequestID(r), "err", derr)
				}
				release()
			}
		}
		now := s.Now()
		if sess.ExpiresAt <= now {
			deletePortalSessionSafe("expired")
			s.WriteError(w, http.StatusUnauthorized, "unauthorized", "session expired")
			return
		}
		user, err := s.Store.GetUser(r.Context(), sess.UserID)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				deletePortalSessionSafe("user_not_found")
				s.WriteError(w, http.StatusUnauthorized, "unauthorized", "account disabled")
				return
			}
			s.ServerError(w, r, "withPortalAuth", err)
			return
		}
		if !user.Enabled || !user.LoginEnabled {
			deletePortalSessionSafe("account_disabled")
			s.WriteError(w, http.StatusUnauthorized, "unauthorized", "account disabled")
			return
		}
		if now-sess.LastSeenAt > 60 {
			// N07/H08：门户 touch 会话在写事务内校验 db_instance_id；若实例不匹配则直接拒绝，绝不继续调用业务处理器。
			if err := s.Store.TouchUserSessionForInstance(r.Context(), reqDBInstID, sess.ID, now); err == nil {
				sess.LastSeenAt = now
			} else if errors.Is(err, db.ErrDBInstanceMismatch) {
				s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
				return
			}
		}
		if s.Store.CurrentDBInstanceID() != reqDBInstID {
			s.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired session")
			return
		}
		next(w, r, user, sess)
	}
}

// ---------- 管理员配置用户门户 ----------

func (s *HTTP) handleAdminUpdateUserPortal(w http.ResponseWriter, r *http.Request) {
	id, err := s.ParseIDParam(r, "id")
	if err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	var req struct {
		LoginEnabled *bool   `json:"login_enabled"`
		Password     *string `json:"password"`
		ResetTOTP    bool    `json:"reset_totp"`
	}
	if err := s.DecodeJSON(r, &req); err != nil {
		s.WriteError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}

	passwordHash, ok := s.portalPasswordHash(w, r, req.Password)
	if !ok {
		return
	}

	u, err := s.Store.UpdateUserPortalConfig(r.Context(), id, req.LoginEnabled, passwordHash, req.ResetTOTP)
	if errors.Is(err, db.ErrNotFound) {
		s.WriteError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		s.ServerError(w, r, "handleAdminUpdateUserPortal", err)
		return
	}

	admin, _, _ := auth.SessionFromContext(r.Context())
	s.Audit(r.Context(), admin.Username, "user.portal_update", u.Name, map[string]any{
		"user_id":          u.ID,
		"login_enabled":    u.LoginEnabled,
		"password_updated": passwordHash != nil,
		"totp_reset":       req.ResetTOTP,
	}, s.ClientIP(r))

	s.WriteJSON(w, http.StatusOK, s.toUserDetailDTO(u))
}

// ---------- 公开门户接口 ----------

func (s *HTTP) handlePortalConfig(w http.ResponseWriter, _ *http.Request) {
	custom := s.AdminPath() != "/"
	pp := s.PortalPath()
	portalBase := "/portal"
	if pp != "/" {
		portalBase = pp
	} else if custom {
		portalBase = "/"
	}
	s.WriteJSON(w, http.StatusOK, map[string]any{
		"admin_path_custom":   custom,
		"portal_base":         portalBase,
		"portal_path":         pp,
		"status_page_enabled": s.StatusPageEnabled(),
	})
}

type portalUserDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	LastActiveAt int64  `json:"last_active_at"`
}

func toPortalUserDTO(u User) portalUserDTO {
	return portalUserDTO{
		ID:           u.ID,
		Name:         u.Name,
		Enabled:      u.Enabled,
		TOTPEnabled:  u.TOTPEnabled,
		LastActiveAt: u.LastActiveAt,
	}
}

// portalPasswordHash 三个管理端入口共用密码规则；nil 表示不写密码。
func (s *HTTP) portalPasswordHash(w http.ResponseWriter, r *http.Request, password *string) (*string, bool) {
	var passwordHash *string
	if password != nil {
		p := *password
		if len([]rune(p)) < portalMinPasswordLen {
			s.WriteError(w, http.StatusBadRequest, "weak_password", "password must be at least 8 characters")
			return nil, false
		}
		if len(p) > portalMaxPasswordLen {
			s.WriteError(w, http.StatusBadRequest, "password_too_long", "password must be at most 72 bytes")
			return nil, false
		}
		h, err := bcrypt.GenerateFromPassword([]byte(p), s.Portal.BcryptCost)
		if err != nil {
			s.ServerError(w, r, "portalPasswordHash", err)
			return nil, false
		}
		hs := string(h)
		passwordHash = &hs
	}

	return passwordHash, true
}
