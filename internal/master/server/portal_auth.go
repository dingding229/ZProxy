package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// H14：在查库、哈希、计数与审计前按真实用户名上限拒绝超长用户名，防止内存和审计写入放大。
	if utf8.RuneCountInString(req.Username) > maxUserNameLen || len(req.Username) > portalMaxUsernameBytes {
		writeError(w, http.StatusBadRequest, "username_too_long", "username must be at most 128 characters")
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
		s.auditLogin429(r.Context(), "portal:", req.Username, "portal.login_failed", "rate_limited", ua, ip)
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		return
	}
	if !s.portal.acquireInFlight(ip) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many concurrent login attempts, please try again later")
		return
	}
	defer s.portal.releaseInFlight(ip)

	if s.portal.isLocked(req.Username, ip, now) {
		s.auditLogin429(r.Context(), "portal:", req.Username, "portal.login_failed", "account_locked", ua, ip)
		writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		return
	}

	loginRestoreGen := s.store.RestoreGeneration()
	loginDBInstanceID := s.store.CurrentDBInstanceID()
	user, err := s.store.GetUserByName(r.Context(), req.Username)
	// L10：存储错误不得当作凭据错误，也不计入失败次数或账户锁定，直接返回可诊断的服务错误。
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, "handlePortalLogin", err)
		return
	}
	if errors.Is(err, store.ErrNotFound) || !user.Enabled || !user.LoginEnabled || user.PasswordHash == "" {
		if s.portal.dummyHash != "" {
			_ = bcrypt.CompareHashAndPassword([]byte(s.portal.dummyHash), []byte(req.Password))
		}
		s.portal.limiter.RecordFailure("portal-ip:" + ip)
		// SEC-03：对不存在的用户名同样按 (username, ip) 计失败，消除登录锁定差异导致的用户名枚举
		s.portal.recordFail(req.Username, ip, now)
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
	if s.portal.afterPasswordVerifyHook != nil {
		s.portal.afterPasswordVerifyHook()
	}

	if user.TOTPEnabled {
		// M02/R2-06：签发 pending_token 前复核数据库代次、实例 ID、凭据版本、启用状态与 TOTP 状态未在校验期间变更。
		if s.store.RestoreGeneration() != loginRestoreGen || s.store.CurrentDBInstanceID() != loginDBInstanceID {
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		}
		latest, lerr := s.store.GetUser(r.Context(), user.ID)
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
				return
			}
			s.serverError(w, r, "handlePortalLogin", lerr)
			return
		}
		if !latest.Enabled || !latest.LoginEnabled || !latest.TOTPEnabled || latest.CredentialVersion != user.CredentialVersion {
			writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
			return
		}

		rawPending, err := auth.RandomToken()
		if err != nil {
			s.serverError(w, r, "handlePortalLogin", err)
			return
		}
		s.portal.mu.Lock()
		if len(s.portal.pendingLogin) >= portalMaxPendingLogin {
			s.portal.prunePendingLoginLocked(now)
		}
		s.portal.pendingLogin[rawPending] = portalPendingLogin{
			userID:            user.ID,
			username:          user.Name,
			credentialVersion: user.CredentialVersion,
			dbInstanceID:      loginDBInstanceID,
			restoreGen:        loginRestoreGen,
			expiresAt:         now.Add(portalPendingTTL),
		}
		s.portal.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"totp_required": true,
			"pending_token": rawPending,
		})
		return
	}

	if s.store.RestoreGeneration() != loginRestoreGen || s.store.CurrentDBInstanceID() != loginDBInstanceID {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "credentials changed during login, please sign in again")
		return
	}
	s.finishPortalLogin(w, r, user, loginDBInstanceID, ip, ua, false, 0)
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

	// SEC-04：在校验 TOTP 前于锁内原子递增 attempts 并在超限时立即移除，防止并发竞态绕过 5 次尝试上限
	var exhausted bool
	s.portal.mu.Lock()
	pending, ok := s.portal.pendingLogin[req.PendingToken]
	if ok && now.After(pending.expiresAt) {
		delete(s.portal.pendingLogin, req.PendingToken)
		ok = false
	} else if ok {
		pending.attempts++
		if pending.attempts >= portalMaxFails {
			exhausted = true
			delete(s.portal.pendingLogin, req.PendingToken)
		} else {
			s.portal.pendingLogin[req.PendingToken] = pending
		}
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
		s.auditLogin429(r.Context(), "portal:", pending.username, "portal.login_failed", "account_locked", ua, ip)
		writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		return
	}

	if s.store.RestoreGeneration() != pending.restoreGen || (pending.dbInstanceID != "" && s.store.CurrentDBInstanceID() != pending.dbInstanceID) {
		s.portal.mu.Lock()
		delete(s.portal.pendingLogin, req.PendingToken)
		s.portal.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "invalid_pending_token", "login session expired, please sign in again")
		return
	}

	user, err := s.store.GetUser(r.Context(), pending.userID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, "handlePortalLoginTOTP", err)
		return
	}
	if errors.Is(err, store.ErrNotFound) || !user.Enabled || !user.LoginEnabled || !user.TOTPEnabled || user.CredentialVersion != pending.credentialVersion {
		s.portal.mu.Lock()
		delete(s.portal.pendingLogin, req.PendingToken)
		s.portal.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "invalid_pending_token", "login session expired, please sign in again")
		return
	}

	usedRecovery, left, ok, verr := s.verifyPortalTOTPOrRecovery(r.Context(), user, req.Code, now, true)
	if verr != nil {
		s.serverError(w, r, "handlePortalLoginTOTP", verr, "user_id", user.ID)
		return
	}
	if !ok {
		s.portal.limiter.RecordFailure("portal-totp:" + ip)
		s.portal.recordFail(user.Name, ip, now)
		if exhausted {
			s.portal.mu.Lock()
			delete(s.portal.pendingLogin, req.PendingToken)
			s.portal.mu.Unlock()
		}
		s.audit(r.Context(), "portal:"+user.Name, "portal.login_failed", user.Name, map[string]any{"reason": "invalid_totp", "user_agent": ua}, ip)
		writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid verification code")
		return
	}
	if s.portal.afterPasswordVerifyHook != nil {
		s.portal.afterPasswordVerifyHook()
	}

	s.portal.mu.Lock()
	delete(s.portal.pendingLogin, req.PendingToken)
	s.portal.mu.Unlock()

	if s.store.RestoreGeneration() != pending.restoreGen || (pending.dbInstanceID != "" && s.store.CurrentDBInstanceID() != pending.dbInstanceID) {
		writeError(w, http.StatusUnauthorized, "invalid_pending_token", "login session expired, please sign in again")
		return
	}

	s.finishPortalLogin(w, r, user, pending.dbInstanceID, ip, ua, usedRecovery, left)
}

func (s *Server) finishPortalLogin(w http.ResponseWriter, r *http.Request, user store.User, expectedDBInstanceID, ip, ua string, usedRecovery bool, recoveryLeft int) {
	rawToken, err := auth.RandomToken()
	if err != nil {
		s.serverError(w, r, "finishPortalLogin", err)
		return
	}
	tokenHash := auth.HashToken(rawToken)
	now := store.Now()
	exp := time.Unix(now, 0).Add(portalSessionTTL)
	// M02/R2-06：在事务内原子校验数据库实例 ID、启用状态、门户登录开关、二步验证状态与凭据版本均仍匹配再签发会话。
	_, matched, err := s.store.CreateUserSessionIfCredentialMatches(r.Context(), store.UserSession{
		TokenHash:  tokenHash,
		UserID:     user.ID,
		IP:         ip,
		UserAgent:  ua,
		CreatedAt:  now,
		ExpiresAt:  exp.Unix(),
		LastSeenAt: now,
	}, user.CredentialVersion, user.TOTPEnabled, expectedDBInstanceID)
	if err != nil {
		s.serverError(w, r, "finishPortalLogin", err)
		return
	}
	if !matched {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "credentials changed during login, please sign in again")
		return
	}
	s.portal.clearFail(user.Name, ip)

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

func (s *Server) verifyPortalTOTPOrRecovery(ctx context.Context, user store.User, code string, now time.Time, consumeStep bool) (usedRecovery bool, left int, ok bool, err error) {
	key, keyErr := s.portal.getTOTPKey()
	if keyErr != nil {
		return false, 0, false, fmt.Errorf("portal load totp key: %w", keyErr)
	}
	var decryptErr error
	if user.TOTPSecretEnc != "" {
		secret, derr := auth.DecryptSecret(key, user.TOTPSecretEnc)
		if derr != nil {
			decryptErr = fmt.Errorf("portal decrypt totp secret: %w", derr)
		} else if step, valid := auth.VerifyTOTP(secret, code, now, auth.TOTPSkew); valid {
			if consumeStep {
				consumed, serr := s.store.ConsumeUserTOTPStep(ctx, user.ID, step)
				if serr != nil {
					return false, 0, false, fmt.Errorf("portal consume totp step: %w", serr)
				}
				if !consumed {
					return false, 0, false, nil
				}
				s.portal.mu.Lock()
				if step > s.portal.lastStep[user.ID] {
					s.portal.lastStep[user.ID] = step
				}
				s.portal.mu.Unlock()
			}
			return false, 0, true, nil
		}
	}
	if len(key) > 0 {
		if h2 := auth.HashRecoveryCodeHMAC(key, code); h2 != "" {
			consumed, remaining, rerr := s.store.ConsumeUserRecoveryCode(ctx, user.ID, h2)
			if rerr != nil {
				return false, 0, false, fmt.Errorf("portal consume recovery code (hmac): %w", rerr)
			}
			if consumed {
				return true, remaining, true, nil
			}
		}
	}
	if hash := auth.HashRecoveryCode(code); hash != "" {
		consumed, remaining, rerr := s.store.ConsumeUserRecoveryCode(ctx, user.ID, hash)
		if rerr != nil {
			return false, 0, false, fmt.Errorf("portal consume recovery code: %w", rerr)
		}
		if consumed {
			return true, remaining, true, nil
		}
	}
	if decryptErr != nil {
		return false, 0, false, decryptErr
	}
	return false, 0, false, nil
}

// ---------- 已登录门户接口 ----------

func (s *Server) handlePortalLogout(w http.ResponseWriter, r *http.Request, user store.User, sess store.UserSession) {
	if err := s.store.DeleteUserSessionByHash(r.Context(), sess.TokenHash); err != nil {
		s.serverError(w, r, "handlePortalLogout", err)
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
	if user.TOTPEnabled {
		_, _, ok, verr := s.verifyPortalTOTPOrRecovery(r.Context(), user, strings.TrimSpace(req.Code), time.Unix(store.Now(), 0), true)
		if verr != nil {
			s.serverError(w, r, "handlePortalChangePassword", verr, "user_id", user.ID)
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid verification code")
			return
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), s.portal.bcryptCost)
	if err != nil {
		s.serverError(w, r, "handlePortalChangePassword", err)
		return
	}
	if err := s.store.SetUserPasswordHash(r.Context(), user.ID, string(hash), sess.TokenHash); err != nil {
		s.serverError(w, r, "handlePortalChangePassword", err)
		return
	}
	s.portal.clearUserPendingLogins(user.ID)
	s.audit(r.Context(), "portal:"+user.Name, "portal.password_changed", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalListSessions(w http.ResponseWriter, r *http.Request, user store.User, cur store.UserSession) {
	list, err := s.store.ListUserSessions(r.Context(), user.ID)
	if err != nil {
		s.serverError(w, r, "handlePortalListSessions", err)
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
		s.serverError(w, r, "handlePortalDeleteSession", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePortalRevokeOtherSessions(w http.ResponseWriter, r *http.Request, user store.User, cur store.UserSession) {
	n, err := s.store.DeleteOtherUserSessions(r.Context(), user.ID, cur.TokenHash)
	if err != nil {
		s.serverError(w, r, "handlePortalRevokeOtherSessions", err)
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
		s.serverError(w, r, "handlePortalTOTPSetup", err)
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
	step, valid := auth.VerifyTOTP(pending.secret, req.Code, now, auth.TOTPSkew)
	if !valid {
		writeError(w, http.StatusBadRequest, "invalid_totp", "invalid verification code")
		return
	}
	key, err := s.portal.getTOTPKey()
	if err != nil {
		s.serverError(w, r, "handlePortalTOTPConfirm", err)
		return
	}
	enc, err := auth.EncryptSecret(key, pending.secret)
	if err != nil {
		s.serverError(w, r, "handlePortalTOTPConfirm", err)
		return
	}
	plainCodes, hashes, err := auth.GenerateRecoveryCodesWithKey(key, auth.RecoveryCodeCount)
	if err != nil {
		s.serverError(w, r, "handlePortalTOTPConfirm", err)
		return
	}
	if err := s.store.EnableUserTOTPWithStep(r.Context(), user.ID, enc, hashes, step); err != nil {
		s.serverError(w, r, "handlePortalTOTPConfirm", err)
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
		_, _, ok, verr := s.verifyPortalTOTPOrRecovery(r.Context(), user, req.Code, time.Unix(store.Now(), 0), true)
		if verr != nil {
			s.serverError(w, r, "handlePortalTOTPDisable", verr, "user_id", user.ID)
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid verification code")
			return
		}
	}
	if err := s.store.DisableUserTOTP(r.Context(), user.ID); err != nil {
		s.serverError(w, r, "handlePortalTOTPDisable", err)
		return
	}
	s.portal.mu.Lock()
	delete(s.portal.lastStep, user.ID)
	s.portal.mu.Unlock()
	s.audit(r.Context(), "portal:"+user.Name, "portal.totp_disabled", user.Name, map[string]any{"user_id": user.ID}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
