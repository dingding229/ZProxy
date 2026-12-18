package server

import (
	"errors"
	"net/http"
	"strings"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

func (s *Server) handleGetSubSecuritySettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.subSec.Settings())
}

func (s *Server) handlePutSubSecuritySettings(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	cur := s.subSec.Settings()
	var req struct {
		DisableLongLink       *bool `json:"disable_long_link"`
		BruteForceEnabled     *bool `json:"brute_force_enabled"`
		BruteForceMaxAttempts *int  `json:"brute_force_max_attempts"`
		BruteForceWindowSec   *int  `json:"brute_force_window_sec"`
		BruteForceBanMin      *int  `json:"brute_force_ban_min"`
		RateLimitEnabled      *bool `json:"rate_limit_enabled"`
		RateLimitMax          *int  `json:"rate_limit_max"`
		RateLimitWindowSec    *int  `json:"rate_limit_window_sec"`
		SkipPrivateIP         *bool `json:"skip_private_ip"`
		OnlyProxyClients      *bool `json:"only_proxy_clients"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.DisableLongLink != nil {
		if *req.DisableLongLink {
			writeError(w, http.StatusBadRequest, "bad_request", "short links have been removed; disable_long_link cannot be enabled")
			return
		}
		cur.DisableLongLink = false
	}
	if req.BruteForceEnabled != nil {
		cur.BruteForceEnabled = *req.BruteForceEnabled
	}
	if req.BruteForceMaxAttempts != nil {
		cur.BruteForceMaxAttempts = *req.BruteForceMaxAttempts
	}
	if req.BruteForceWindowSec != nil {
		cur.BruteForceWindowSec = *req.BruteForceWindowSec
	}
	if req.BruteForceBanMin != nil {
		cur.BruteForceBanMin = *req.BruteForceBanMin
	}
	if req.RateLimitEnabled != nil {
		cur.RateLimitEnabled = *req.RateLimitEnabled
	}
	if req.RateLimitMax != nil {
		cur.RateLimitMax = *req.RateLimitMax
	}
	if req.RateLimitWindowSec != nil {
		cur.RateLimitWindowSec = *req.RateLimitWindowSec
	}
	if req.SkipPrivateIP != nil {
		cur.SkipPrivateIP = *req.SkipPrivateIP
	}
	if req.OnlyProxyClients != nil {
		cur.OnlyProxyClients = *req.OnlyProxyClients
	}
	if err := s.subSec.UpdateSettings(r.Context(), cur); err != nil {
		if errors.Is(err, errSubSecInvalidInput) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handlePutSubSecuritySettings", err)
		return
	}
	s.audit(r.Context(), admin.Username, "settings.sub_security_update", "sub_security", cur, clientIPString(r))
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleListSubIPBans(w http.ResponseWriter, r *http.Request) {
	bans, err := s.subSec.ListActiveBans(r.Context())
	if err != nil {
		s.serverError(w, r, "handleListSubIPBans", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": bans})
}

func (s *Server) handleCreateSubIPBan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	var req struct {
		IP          string `json:"ip"`
		DurationMin int    `json:"duration_min"` // 0 表示永久封禁
		Reason      string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	if req.DurationMin < 0 || req.DurationMin > 525600 {
		writeError(w, http.StatusBadRequest, "bad_request", "duration_min must be between 0 and 525600")
		return
	}
	if len([]rune(req.Reason)) > 256 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason too long (max 256 chars)")
		return
	}
	sources, err := s.sourceIndex(r.Context(), nil)
	if err != nil {
		s.serverError(w, r, "ban sources", err)
		return
	}
	if sources.classify(req.IP).SourceKind != "visitor" {
		writeError(w, http.StatusConflict, "protected_ip", "不能屏蔽中转服务器或外部入口地址")
		return
	}
	ban, err := s.subSec.ManualBan(r.Context(), req.IP, req.DurationMin, req.Reason, admin.Username)
	if err != nil {
		if errors.Is(err, errSubSecInvalidInput) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handleCreateSubIPBan", err)
		return
	}
	s.audit(r.Context(), admin.Username, "sub_security.ban_add", ban.IP, map[string]any{
		"ban_id":       ban.ID,
		"duration_min": req.DurationMin,
		"reason":       ban.Reason,
	}, clientIPString(r))
	writeJSON(w, http.StatusCreated, ban)
}

func (s *Server) handleDeleteSubIPBan(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid ban id")
		return
	}
	ip, err := s.subSec.UnbanByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "ban not found")
			return
		}
		s.serverError(w, r, "handleDeleteSubIPBan", err)
		return
	}
	s.audit(r.Context(), admin.Username, "sub_security.ban_remove", ip, map[string]any{"ban_id": id}, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleDeleteSubIPBanByIP(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "ip query parameter is required")
		return
	}
	if err := s.subSec.UnbanByIP(r.Context(), ip); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "ban not found")
			return
		}
		if errors.Is(err, errSubSecInvalidInput) {
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		s.serverError(w, r, "handleDeleteSubIPBanByIP", err)
		return
	}
	s.audit(r.Context(), admin.Username, "sub_security.ban_remove", ip, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
