package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

const (
	settingSubSecurityKey   = "sub.security"
	shortCodeLength         = 8
	shortCodeAlphabet       = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	subFailTrackerMaxCap    = 16384
	eventTypeSubIPBanned    = "sub.ip_banned"
)

// SubSecuritySettings 保存 SEC1 订阅安全全部阈值与开关（存于 settings 表，修改即时生效）。
type SubSecuritySettings struct {
	DisableLongLink       bool `json:"disable_long_link"`
	BruteForceEnabled     bool `json:"brute_force_enabled"`
	BruteForceMaxAttempts int  `json:"brute_force_max_attempts"`
	BruteForceWindowSec   int  `json:"brute_force_window_sec"`
	BruteForceBanMin      int  `json:"brute_force_ban_min"`
	RateLimitEnabled      bool `json:"rate_limit_enabled"`
	RateLimitMax          int  `json:"rate_limit_max"`
	RateLimitWindowSec    int  `json:"rate_limit_window_sec"`
	SkipPrivateIP         bool `json:"skip_private_ip"`
	OnlyProxyClients      bool `json:"only_proxy_clients"`
}

func DefaultSubSecuritySettings() SubSecuritySettings {
	return SubSecuritySettings{
		DisableLongLink:       false,
		BruteForceEnabled:     true,
		BruteForceMaxAttempts: 10,
		BruteForceWindowSec:   600,
		BruteForceBanMin:      60,
		RateLimitEnabled:      true,
		RateLimitMax:          60,
		RateLimitWindowSec:    600,
		SkipPrivateIP:         true,
		OnlyProxyClients:      false,
	}
}

func validateSubSecuritySettings(cfg SubSecuritySettings) error {
	if cfg.BruteForceMaxAttempts < 1 || cfg.BruteForceMaxAttempts > 1000 {
		return errors.New("brute_force_max_attempts must be between 1 and 1000")
	}
	if cfg.BruteForceWindowSec < 10 || cfg.BruteForceWindowSec > 86400 {
		return errors.New("brute_force_window_sec must be between 10 and 86400")
	}
	if cfg.BruteForceBanMin < 1 || cfg.BruteForceBanMin > 525600 {
		return errors.New("brute_force_ban_min must be between 1 and 525600")
	}
	if cfg.RateLimitMax < 1 || cfg.RateLimitMax > 10000 {
		return errors.New("rate_limit_max must be between 1 and 10000")
	}
	if cfg.RateLimitWindowSec < 10 || cfg.RateLimitWindowSec > 86400 {
		return errors.New("rate_limit_window_sec must be between 10 and 86400")
	}
	return nil
}

// subSecurityManager 统一管理订阅安全配置、IP 频率限制、内存暴力尝试计数与持久化封禁缓存。
type subSecurityManager struct {
	store *store.Store
	log   *slog.Logger
	now   func() time.Time

	mu       sync.RWMutex
	cfg      SubSecuritySettings
	ipLimit  *subRateLimiter
	bans     map[string]store.SubIPBan
	failures map[string][]time.Time
}

func newSubSecurityManager(st *store.Store, log *slog.Logger, nowFn func() time.Time, maxCap int) *subSecurityManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	if maxCap <= 0 {
		maxCap = subRateLimitMaxEntries
	}
	cfg := DefaultSubSecuritySettings()
	m := &subSecurityManager{
		store:    st,
		log:      log,
		now:      nowFn,
		cfg:      cfg,
		ipLimit:  newSubRateLimiterWithCap(cfg.RateLimitMax, time.Duration(cfg.RateLimitWindowSec)*time.Second, maxCap, nowFn),
		bans:     make(map[string]store.SubIPBan),
		failures: make(map[string][]time.Time),
	}
	if st != nil {
		m.loadInitial(context.Background())
	}
	return m
}

func (m *subSecurityManager) loadInitial(ctx context.Context) {
	if raw, err := m.store.GetSetting(ctx, settingSubSecurityKey); err == nil && strings.TrimSpace(raw) != "" {
		loaded := DefaultSubSecuritySettings()
		if err := json.Unmarshal([]byte(raw), &loaded); err == nil && validateSubSecuritySettings(loaded) == nil {
			m.mu.Lock()
			m.cfg = loaded
			m.ipLimit.UpdateLimits(loaded.RateLimitMax, time.Duration(loaded.RateLimitWindowSec)*time.Second)
			m.mu.Unlock()
		}
	}
	nowUnix := m.now().Unix()
	if bans, err := m.store.ListActiveSubIPBans(ctx, nowUnix); err == nil {
		m.mu.Lock()
		for _, b := range bans {
			m.bans[b.IP] = b
		}
		m.mu.Unlock()
	} else if m.log != nil {
		m.log.Warn("load active sub ip bans failed", "err", err)
	}
}

func (m *subSecurityManager) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = fn
	if m.ipLimit != nil {
		m.ipLimit.SetClock(fn)
	}
}

func (m *subSecurityManager) SetCap(maxCap int) {
	if maxCap <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ipLimit = newSubRateLimiterWithCap(m.cfg.RateLimitMax, time.Duration(m.cfg.RateLimitWindowSec)*time.Second, maxCap, m.now)
}

func (m *subSecurityManager) Settings() SubSecuritySettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *subSecurityManager) UpdateSettings(ctx context.Context, cfg SubSecuritySettings) error {
	if err := validateSubSecuritySettings(cfg); err != nil {
		return err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if m.store != nil {
		if err := m.store.SetSetting(ctx, settingSubSecurityKey, string(b)); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.cfg = cfg
	if m.ipLimit != nil {
		m.ipLimit.UpdateLimits(cfg.RateLimitMax, time.Duration(cfg.RateLimitWindowSec)*time.Second)
	}
	m.mu.Unlock()
	return nil
}

func isPrivateOrLoopbackIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()
}

func (m *subSecurityManager) AllowIPRate(ip string) bool {
	m.mu.RLock()
	cfg := m.cfg
	lim := m.ipLimit
	m.mu.RUnlock()

	if !cfg.RateLimitEnabled || lim == nil {
		return true
	}
	if cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip) {
		return true
	}
	key := ip
	if key == "" {
		key = "unknown"
	}
	return lim.Allow(key)
}

func (m *subSecurityManager) IsBanned(ip string) bool {
	if ip == "" {
		return false
	}
	nowUnix := m.now().Unix()

	m.mu.RLock()
	cfg := m.cfg
	b, ok := m.bans[ip]
	m.mu.RUnlock()
	if !ok {
		return false
	}
	if b.ExpiresAt > 0 && nowUnix >= b.ExpiresAt {
		m.mu.Lock()
		if cur, exists := m.bans[ip]; exists && cur.ExpiresAt > 0 && nowUnix >= cur.ExpiresAt {
			delete(m.bans, ip)
		}
		m.mu.Unlock()
		return false
	}
	// 「不封禁内网 IP」跳过自动封禁；管理员显式手动封禁的内网 IP 仍生效。
	if b.Source != "manual" && cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip) {
		return false
	}
	return true
}

// RecordInvalidAttempt 记录一次无效订阅令牌/短码访问；达到阈值时持久化封禁并写入 events。
func (m *subSecurityManager) RecordInvalidAttempt(ctx context.Context, ip, kind string) {
	if ip == "" {
		return
	}
	nowTime := m.now()
	nowUnix := nowTime.Unix()

	m.mu.Lock()
	cfg := m.cfg
	if !cfg.BruteForceEnabled || (cfg.SkipPrivateIP && isPrivateOrLoopbackIP(ip)) {
		m.mu.Unlock()
		return
	}
	if cur, exists := m.bans[ip]; exists && (cur.ExpiresAt == 0 || cur.ExpiresAt > nowUnix) {
		m.mu.Unlock()
		return
	}

	window := time.Duration(cfg.BruteForceWindowSec) * time.Second
	cutoff := nowTime.Add(-window)

	list, exists := m.failures[ip]
	if !exists && len(m.failures) >= subFailTrackerMaxCap {
		for k, v := range m.failures {
			idx := 0
			for idx < len(v) && !v[idx].After(cutoff) {
				idx++
			}
			if idx == len(v) {
				delete(m.failures, k)
			} else if idx > 0 {
				m.failures[k] = append([]time.Time(nil), v[idx:]...)
			}
		}
		if len(m.failures) >= subFailTrackerMaxCap {
			m.mu.Unlock()
			return
		}
	}

	i := 0
	for i < len(list) && !list[i].After(cutoff) {
		i++
	}
	if i > 0 {
		list = append([]time.Time(nil), list[i:]...)
	}
	list = append(list, nowTime)
	attempts := len(list)
	if attempts < cfg.BruteForceMaxAttempts {
		m.failures[ip] = list
		m.mu.Unlock()
		return
	}

	// 达到阈值：清除内存计数并写入内存 + 持久化封禁
	delete(m.failures, ip)
	expiresAt := nowUnix + int64(cfg.BruteForceBanMin)*60
	ban := store.SubIPBan{
		IP:        ip,
		Reason:    fmt.Sprintf("brute_force_%s", kind),
		Source:    "auto",
		Attempts:  attempts,
		BannedAt:  nowUnix,
		ExpiresAt: expiresAt,
	}
	m.bans[ip] = ban
	m.mu.Unlock()

	if m.store != nil {
		if saved, err := m.store.UpsertSubIPBan(ctx, ban); err == nil {
			m.mu.Lock()
			if cur, ok := m.bans[ip]; ok && cur.BannedAt == ban.BannedAt {
				m.bans[ip] = saved
			}
			m.mu.Unlock()
		} else if m.log != nil {
			m.log.Error("persist sub ip ban failed", "ip", ip, "err", err)
		}

		if err := m.store.CreateEvent(ctx, eventTypeSubIPBanned, 0, 0, 0, map[string]any{
			"ip":          ip,
			"kind":        kind,
			"attempts":    attempts,
			"ban_minutes": cfg.BruteForceBanMin,
			"expires_at":  expiresAt,
		}); err != nil && m.log != nil {
			m.log.Warn("insert sub ip banned event failed", "ip", ip, "err", err)
		}
	}
	if m.log != nil {
		m.log.Warn("subscription brute-force ip banned",
			"ip", ip, "kind", kind, "attempts", attempts, "ban_minutes", cfg.BruteForceBanMin)
	}
}

func (m *subSecurityManager) ManualBan(ctx context.Context, ip string, durationMin int, reason, adminName string) (store.SubIPBan, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return store.SubIPBan{}, errors.New("invalid ip address")
	}
	normIP := addr.Unmap().String()
	nowUnix := m.now().Unix()
	var expiresAt int64
	if durationMin > 0 {
		expiresAt = nowUnix + int64(durationMin)*60
	}
	ban := store.SubIPBan{
		IP:        normIP,
		Reason:    strings.TrimSpace(reason),
		Source:    "manual",
		BannedAt:  nowUnix,
		ExpiresAt: expiresAt,
		CreatedBy: adminName,
	}
	if ban.Reason == "" {
		ban.Reason = "manual_ban"
	}
	saved, err := m.store.UpsertSubIPBan(ctx, ban)
	if err != nil {
		return store.SubIPBan{}, err
	}
	m.mu.Lock()
	m.bans[normIP] = saved
	delete(m.failures, normIP)
	m.mu.Unlock()
	return saved, nil
}

func (m *subSecurityManager) UnbanByID(ctx context.Context, id int64) (string, error) {
	b, err := m.store.GetSubIPBanByID(ctx, id)
	if err != nil {
		return "", err
	}
	if err := m.store.DeleteSubIPBan(ctx, id); err != nil {
		return "", err
	}
	m.mu.Lock()
	delete(m.bans, b.IP)
	delete(m.failures, b.IP)
	m.mu.Unlock()
	return b.IP, nil
}

func (m *subSecurityManager) UnbanByIP(ctx context.Context, ip string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return errors.New("invalid ip address")
	}
	normIP := addr.Unmap().String()
	if err := m.store.DeleteSubIPBanByIP(ctx, normIP); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.bans, normIP)
	delete(m.failures, normIP)
	m.mu.Unlock()
	return nil
}

func (m *subSecurityManager) ListActiveBans(ctx context.Context) ([]store.SubIPBan, error) {
	nowUnix := m.now().Unix()
	_, _ = m.store.PruneExpiredSubIPBans(ctx, nowUnix)
	bans, err := m.store.ListActiveSubIPBans(ctx, nowUnix)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.bans = make(map[string]store.SubIPBan, len(bans))
	for _, b := range bans {
		m.bans[b.IP] = b
	}
	m.mu.Unlock()
	return bans, nil
}

func generateShortCode(length int) (string, error) {
	if length < 6 || length > 10 {
		length = shortCodeLength
	}
	max := big.NewInt(int64(len(shortCodeAlphabet)))
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = shortCodeAlphabet[n.Int64()]
	}
	return string(out), nil
}

// ---------- 管理端 HTTP 处理 ----------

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
		cur.DisableLongLink = *req.DisableLongLink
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
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(r.Context(), admin.Username, "settings.sub_security_update", "sub_security", cur, clientIPString(r))
	writeJSON(w, http.StatusOK, cur)
}

func (s *Server) handleListSubIPBans(w http.ResponseWriter, r *http.Request) {
	bans, err := s.subSec.ListActiveBans(r.Context())
	if err != nil {
		s.log.Error("list sub ip bans failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
	ban, err := s.subSec.ManualBan(r.Context(), req.IP, req.DurationMin, req.Reason, admin.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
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
		s.log.Error("delete sub ip ban failed", "id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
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
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	s.audit(r.Context(), admin.Username, "sub_security.ban_remove", ip, nil, clientIPString(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGenerateUserShortCode(w http.ResponseWriter, r *http.Request) {
	admin, _, _ := auth.SessionFromContext(r.Context())
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	user, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("get user for short code failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	var code string
	for attempt := 0; attempt < 5; attempt++ {
		cand, err := generateShortCode(shortCodeLength)
		if err != nil {
			s.log.Error("generate short code failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		if err := s.store.SetUserShortCode(r.Context(), user.ID, cand); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue
			}
			s.log.Error("save short code failed", "user_id", user.ID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		code = cand
		break
	}
	if code == "" {
		writeError(w, http.StatusInternalServerError, "internal_error", "failed to allocate unique short code")
		return
	}

	s.audit(r.Context(), admin.Username, "user.reset_sub_short_code", user.Name, map[string]any{
		"user_id": user.ID,
	}, clientIPString(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"short_code": code,
		"short_url":  s.buildUserShortSubURL(r, code),
	})
}
