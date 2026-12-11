package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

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
	if s.portal.isLocked(req.Username, ip, now) {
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
			s.portal.recordFail(req.Username, ip, now)
		}
		s.audit(r.Context(), "portal:"+req.Username, "portal.login_failed", req.Username, map[string]any{"reason": "invalid_credentials", "user_agent": ua}, ip)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		s.portal.limiter.RecordFailure("portal-ip:" + ip)
		s.portal.recordFail(req.Username, ip, now)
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

	s.portal.clearFail(user.Name, ip)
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
	if s.portal.isLocked(pending.username, ip, now) {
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
		s.portal.recordFail(user.Name, ip, now)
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

	s.portal.clearFail(user.Name, ip)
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
	if err := s.store.DeleteUserSessionByHash(r.Context(), sess.TokenHash); err != nil {
		s.log.Error("portal delete session on logout failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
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
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), s.portal.bcryptCost)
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
		if _, _, ok := s.verifyPortalTOTPOrRecovery(r.Context(), user, req.Code, time.Unix(store.Now(), 0), true); !ok {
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
