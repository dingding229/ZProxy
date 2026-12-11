package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"zproxy/internal/master/auth"
)

func (s *Server) registerAuthTOTPRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login/totp", s.handleLoginTOTP)
	mux.HandleFunc("POST /api/auth/totp/setup", s.handleTOTPSetup)
	mux.HandleFunc("POST /api/auth/totp/enable", s.handleTOTPEnable)
	mux.HandleFunc("POST /api/auth/totp/disable", s.handleTOTPDisable)
	mux.HandleFunc("POST /api/auth/totp/recovery-codes", s.handleTOTPRegenerateRecoveryCodes)
	mux.HandleFunc("GET /api/auth/login-history", s.handleLoginHistory)
}

func (s *Server) handleLoginTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Challenge = strings.TrimSpace(req.Challenge)
	req.Code = strings.TrimSpace(req.Code)
	if req.Challenge == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "challenge and code are required")
		return
	}

	ip := clientIPString(r)
	ua := r.UserAgent()
	res, err := s.auth.VerifyLoginTOTP(r.Context(), req.Challenge, req.Code, ip, ua)
	if err != nil {
		actor := res.Admin.Username
		if actor == "" {
			actor = "unknown"
		}
		switch {
		case errors.Is(err, auth.ErrAccountLocked):
			s.audit(r.Context(), actor, "auth.login_failed", actor, map[string]any{"reason": "account_locked", "user_agent": ua}, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), actor, ip, "account_locked")
			}
			writeError(w, http.StatusTooManyRequests, "account_locked", "account temporarily locked due to too many failed login attempts")
		case errors.Is(err, auth.ErrRateLimited):
			s.audit(r.Context(), actor, "auth.login_failed", actor, map[string]any{"reason": "rate_limited", "user_agent": ua}, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), actor, ip, "rate_limited")
			}
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many failed login attempts, please try again later")
		case errors.Is(err, auth.ErrInvalidChallenge):
			s.audit(r.Context(), actor, "auth.login_failed", actor, map[string]any{"reason": "invalid_totp", "detail": "invalid_challenge", "user_agent": ua}, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), actor, ip, "invalid_challenge")
			}
			writeError(w, http.StatusUnauthorized, "invalid_challenge", "invalid or expired login challenge")
		case errors.Is(err, auth.ErrInvalidTOTP):
			s.audit(r.Context(), actor, "auth.login_failed", actor, map[string]any{"reason": "invalid_totp", "user_agent": ua}, ip)
			if s.alerts != nil {
				s.alerts.RecordAdminLoginFailure(r.Context(), actor, ip, "invalid_totp")
			}
			writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid totp or recovery code")
		default:
			s.serverError(w, r, "handleLoginTOTP", nil)
		}
		return
	}

	s.auth.SetSessionCookie(w, r, res.Token)
	detail := map[string]any{
		"method":     "totp",
		"user_agent": ua,
	}
	if res.UsedRecoveryCode {
		detail["method"] = "recovery_code"
		detail["recovery_codes_left"] = res.RecoveryCodesLeft
	}
	if s.alerts != nil {
		s.alerts.CheckAndEmitAdminLoginNewIP(r.Context(), res.Admin.Username, ip, ua)
	}
	s.audit(r.Context(), res.Admin.Username, "auth.login", res.Admin.Username, detail, ip)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": map[string]any{
			"id":       res.Admin.ID,
			"username": res.Admin.Username,
		},
	})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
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
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "password is required")
		return
	}
	if len(req.Password) > 72 {
		writeError(w, http.StatusBadRequest, "password_too_long", "password must be at most 72 bytes")
		return
	}
	if !auth.VerifyPassword(admin.PasswordHash, req.Password) {
		writeError(w, http.StatusUnauthorized, "invalid_password", "current password is incorrect")
		return
	}
	res, err := s.auth.SetupTOTP(r.Context(), admin.ID)
	if err != nil {
		if errors.Is(err, auth.ErrTOTPAlreadyEnabled) {
			writeError(w, http.StatusConflict, "totp_already_enabled", "TOTP is already enabled")
			return
		}
		s.serverError(w, r, "handleTOTPSetup", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      res.Secret,
		"otpauth_uri": res.OTPAuthURI,
	})
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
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
		Code string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "code is required")
		return
	}

	codes, err := s.auth.EnableTOTP(r.Context(), admin.ID, req.Code)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
			writeError(w, http.StatusConflict, "totp_already_enabled", "TOTP is already enabled")
		case errors.Is(err, auth.ErrTOTPSetupExpired):
			writeError(w, http.StatusBadRequest, "totp_setup_expired", "TOTP setup not found or expired, please run setup again")
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeError(w, http.StatusBadRequest, "invalid_totp", "invalid verification code")
		default:
			s.serverError(w, r, "handleTOTPEnable", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "auth.totp_enable", admin.Username, map[string]any{"user_agent": r.UserAgent()}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": codes,
	})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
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
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if req.Password == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "password and code are required")
		return
	}

	if err := s.auth.DisableTOTP(r.Context(), admin.ID, req.Password, req.Code); err != nil {
		switch {
		case errors.Is(err, auth.ErrTOTPNotEnabled):
			writeError(w, http.StatusBadRequest, "totp_not_enabled", "TOTP is not enabled")
		case errors.Is(err, auth.ErrInvalidPassword):
			writeError(w, http.StatusBadRequest, "invalid_password", "password is incorrect")
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeError(w, http.StatusBadRequest, "invalid_totp", "invalid totp or recovery code")
		default:
			s.serverError(w, r, "handleTOTPDisable", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "auth.totp_disable", admin.Username, map[string]any{"user_agent": r.UserAgent()}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTOTPRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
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
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if req.Password == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "password and code are required")
		return
	}

	codes, err := s.auth.RegenerateRecoveryCodes(r.Context(), admin.ID, req.Password, req.Code)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrTOTPNotEnabled):
			writeError(w, http.StatusBadRequest, "totp_not_enabled", "TOTP is not enabled")
		case errors.Is(err, auth.ErrInvalidPassword):
			writeError(w, http.StatusBadRequest, "invalid_password", "password is incorrect")
		case errors.Is(err, auth.ErrInvalidTOTP):
			writeError(w, http.StatusBadRequest, "invalid_totp", "invalid totp or recovery code")
		default:
			s.serverError(w, r, "handleTOTPRegenerateRecoveryCodes", err)
		}
		return
	}

	s.audit(r.Context(), admin.Username, "auth.totp_recovery_regenerate", admin.Username, map[string]any{"user_agent": r.UserAgent()}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": codes,
	})
}

type loginHistoryDTO struct {
	ID                int64  `json:"id"`
	Time              int64  `json:"time"`
	Actor             string `json:"actor"`
	Action            string `json:"action"`
	IP                string `json:"ip"`
	UserAgent         string `json:"user_agent"`
	Result            string `json:"result"`
	Reason            string `json:"reason"`
	RecoveryCodesLeft *int   `json:"recovery_codes_left,omitempty"`
}

func (s *Server) handleLoginHistory(w http.ResponseWriter, r *http.Request) {
	limit, beforeID, errMsg := parseCursorPagination(r, 50)
	if errMsg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", errMsg)
		return
	}

	logs, err := s.store.ListAdminLoginHistory(r.Context(), limit, beforeID)
	if err != nil {
		s.serverError(w, r, "handleLoginHistory", err)
		return
	}

	out := make([]loginHistoryDTO, 0, len(logs))
	for _, l := range logs {
		var detail struct {
			UserAgent         string `json:"user_agent"`
			Reason            string `json:"reason"`
			Method            string `json:"method"`
			Via               string `json:"via"`
			RecoveryCodesLeft *int   `json:"recovery_codes_left"`
		}
		if l.DetailJSON != "" {
			_ = json.Unmarshal([]byte(l.DetailJSON), &detail)
		}

		result := "success"
		if l.Action == "auth.login_failed" {
			result = "failed"
		}
		reason := detail.Reason
		if reason == "" {
			if detail.Method != "" {
				reason = detail.Method
			} else if detail.Via != "" {
				reason = detail.Via
			}
		}

		out = append(out, loginHistoryDTO{
			ID:                l.ID,
			Time:              l.CreatedAt,
			Actor:             l.Actor,
			Action:            l.Action,
			IP:                l.IP,
			UserAgent:         detail.UserAgent,
			Result:            result,
			Reason:            reason,
			RecoveryCodesLeft: detail.RecoveryCodesLeft,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"history": out})
}
