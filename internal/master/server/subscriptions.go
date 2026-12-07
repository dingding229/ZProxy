package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/master/subscription"
)

const (
	subRateLimitMax        = 30
	subIPRateLimitMax      = 60
	subRateLimitWindow     = time.Minute
	subRateLimitMaxEntries = 16384
)

// subRateLimiter 执行滑动窗口限流并强制容量上限（满载时先 GC，仍满则拒绝）。
// 内部仅以键的 SHA-256 哈希为 key，避免明文令牌驻留内存或泄露。
type subRateLimiter struct {
	mu         sync.Mutex
	max        int
	window     time.Duration
	maxEntries int
	now        func() time.Time
	hits       map[string][]time.Time
}

func newSubRateLimiter(max int, window time.Duration, now func() time.Time) *subRateLimiter {
	return newSubRateLimiterWithCap(max, window, subRateLimitMaxEntries, now)
}

func newSubRateLimiterWithCap(max int, window time.Duration, maxEntries int, now func() time.Time) *subRateLimiter {
	if now == nil {
		now = time.Now
	}
	if maxEntries <= 0 {
		maxEntries = subRateLimitMaxEntries
	}
	return &subRateLimiter{
		max:        max,
		window:     window,
		maxEntries: maxEntries,
		now:        now,
		hits:       make(map[string][]time.Time),
	}
}

func (l *subRateLimiter) Allow(rawKey string) bool {
	sum := sha256.Sum256([]byte(rawKey))
	key := hex.EncodeToString(sum[:])

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	cutoff := now.Add(-l.window)
	list, exists := l.hits[key]
	if !exists && len(l.hits) >= l.maxEntries {
		l.gcLocked(cutoff)
		if len(l.hits) >= l.maxEntries {
			return false
		}
	}

	i := 0
	for i < len(list) && !list[i].After(cutoff) {
		i++
	}
	if i > 0 {
		trimmed := make([]time.Time, len(list)-i)
		copy(trimmed, list[i:])
		list = trimmed
	}
	if len(list) >= l.max {
		l.hits[key] = list
		return false
	}
	l.hits[key] = append(list, now)
	if len(l.hits) > l.maxEntries/2 {
		l.gcLocked(cutoff)
	}
	return true
}

func (l *subRateLimiter) gcLocked(cutoff time.Time) {
	for k, list := range l.hits {
		i := 0
		for i < len(list) && !list[i].After(cutoff) {
			i++
		}
		if i == len(list) {
			delete(l.hits, k)
		} else if i > 0 {
			trimmed := make([]time.Time, len(list)-i)
			copy(trimmed, list[i:])
			l.hits[k] = trimmed
		}
	}
}

func (l *subRateLimiter) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.now = fn
	l.mu.Unlock()
}

func (l *subRateLimiter) UpdateLimits(max int, window time.Duration) {
	l.mu.Lock()
	if max > 0 {
		l.max = max
	}
	if window > 0 {
		l.window = window
	}
	l.mu.Unlock()
}

// WithSubRateLimitNow 注入订阅限流器时钟（用于测试）。
func WithSubRateLimitNow(fn func() time.Time) Option {
	return func(s *Server) {
		if fn != nil {
			s.subLimiter = newSubRateLimiter(subRateLimitMax, subRateLimitWindow, fn)
			s.subIPLimiter = newSubRateLimiter(subIPRateLimitMax, subRateLimitWindow, fn)
			if s.subSec != nil {
				s.subSec.SetClock(fn)
			}
		}
	}
}

// WithSubRateLimitCap 注入订阅限流器容量上限（用于测试验证满载拒绝）。
func WithSubRateLimitCap(maxEntries int) Option {
	return func(s *Server) {
		if maxEntries > 0 {
			var nowFn func() time.Time
			if s.subLimiter != nil {
				nowFn = s.subLimiter.now
			}
			s.subLimiter = newSubRateLimiterWithCap(subRateLimitMax, subRateLimitWindow, maxEntries, nowFn)
			s.subIPLimiter = newSubRateLimiterWithCap(subIPRateLimitMax, subRateLimitWindow, maxEntries, nowFn)
			if s.subSec != nil {
				s.subSec.SetCap(maxEntries)
			}
		}
	}
}

func (s *Server) registerSubscriptionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /sub/{token}", s.handlePublicSubscription)
	mux.HandleFunc("GET /s/{code}", s.handlePublicShortSubscription)
	mux.HandleFunc("GET /api/users/{id}/subscription", s.handleGetUserSubscription)
	mux.HandleFunc("POST /api/users/{id}/sub-short-code", s.handleGenerateUserShortCode)
	mux.HandleFunc("GET /api/subscription/targets", s.handleListSubscriptionTargets)
	mux.HandleFunc("GET /api/settings/sub-security", s.handleGetSubSecuritySettings)
	mux.HandleFunc("PUT /api/settings/sub-security", s.handlePutSubSecuritySettings)
	mux.HandleFunc("GET /api/sub-security/bans", s.handleListSubIPBans)
	mux.HandleFunc("POST /api/sub-security/bans", s.handleCreateSubIPBan)
	mux.HandleFunc("DELETE /api/sub-security/bans/{id}", s.handleDeleteSubIPBan)
	mux.HandleFunc("DELETE /api/sub-security/bans", s.handleDeleteSubIPBanByIP)
}

func (s *Server) handlePublicSubscription(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.PathValue("token"))
	s.servePublicSubscription(w, r, token, false)
}

func (s *Server) handlePublicShortSubscription(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.PathValue("code"))
	s.servePublicSubscription(w, r, code, true)
}

func (s *Server) servePublicSubscription(w http.ResponseWriter, r *http.Request, cred string, isShort bool) {
	if cred == "" {
		writeError(w, http.StatusNotFound, "not_found", "subscription not found")
		return
	}

	// 1. 真实 IP（已由 withRealIP 按信任代理头解析）+ 频率限制（查库前执行）
	ip := clientIPString(r)
	if s.subSec != nil {
		if !s.subSec.AllowIPRate(ip) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many subscription requests, please try again later")
			return
		}
	} else if s.subIPLimiter != nil {
		ipKey := ip
		if ipKey == "" {
			ipKey = "unknown"
		}
		if !s.subIPLimiter.Allow(ipKey) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many subscription requests, please try again later")
			return
		}
	}

	// 单令牌/短码限流（30 次/分）
	if s.subLimiter != nil && !s.subLimiter.Allow(cred) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many subscription requests, please try again later")
		return
	}

	var secCfg SubSecuritySettings
	if s.subSec != nil {
		secCfg = s.subSec.Settings()
	}

	// 2. 仅限代理客户端开关（复用 M7 UA 识别）
	if secCfg.OnlyProxyClients && !subscription.IsProxyClientUA(r.UserAgent()) {
		writeError(w, http.StatusForbidden, "forbidden", "proxy client required")
		return
	}

	ctx := r.Context()

	// 3. IP 封禁检查：与令牌不存在返回完全一致的 404，并执行同等轻查库避免明显时间差
	if s.subSec != nil && s.subSec.IsBanned(ip) {
		_, _ = s.store.GetUserBySubToken(ctx, "")
		writeError(w, http.StatusNotFound, "not_found", "subscription not found")
		return
	}

	// 4. 关闭长链接开关：长链返回与不存在完全一致的 404
	if !isShort && secCfg.DisableLongLink {
		_, _ = s.store.GetUserBySubToken(ctx, "")
		writeError(w, http.StatusNotFound, "not_found", "subscription not found")
		return
	}

	var (
		user store.User
		err  error
		kind = "token"
	)
	if isShort {
		kind = "short_code"
		user, err = s.store.GetUserByShortCode(ctx, cred)
	} else {
		user, err = s.store.GetUserBySubToken(ctx, cred)
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if s.subSec != nil {
				s.subSec.RecordInvalidAttempt(ctx, ip, kind)
			}
			writeError(w, http.StatusNotFound, "not_found", "subscription not found")
			return
		}
		// 日志中严禁打印明文 token / 短码
		s.log.Error("lookup subscription user failed", "kind", kind, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	if !user.Enabled {
		// 与令牌不存在返回完全一致的 404，不区分两者，同样计入暴力防护
		if s.subSec != nil {
			s.subSec.RecordInvalidAttempt(ctx, ip, kind)
		}
		writeError(w, http.StatusNotFound, "not_found", "subscription not found")
		return
	}

	target := subscription.DetectTarget(r.URL.Query().Get("target"), r.URL.Query().Get("flag"), r.UserAgent())
	nodes, err := subscription.BuildNodesForUser(ctx, s.store, user, s.log)
	if err != nil {
		s.log.Error("build subscription nodes failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	res := subscription.Render(target, nodes)

	up, down, err := s.store.GetUserTotalTraffic(ctx, user.ID)
	if err != nil {
		s.log.Warn("load user traffic for subscription failed", "user_id", user.ID, "err", err)
	}

	var planInfo subscription.PlanInfo
	loc := s.store.LoadTimezone(ctx)
	if userPlans, err := s.store.ListUserPlans(ctx, user.ID, store.Now(), loc); err != nil {
		s.log.Warn("load user plans for subscription failed", "user_id", user.ID, "err", err)
	} else {
		planInfo = subscription.SummarizeUserPlans(userPlans)
	}
	userInfoHeader := subscription.FormatUserInfoHeader(planInfo, up, down)

	siteName := "ZProxy"
	if v, err := s.store.GetSetting(ctx, "site_name"); err == nil && strings.TrimSpace(v) != "" {
		siteName = strings.TrimSpace(v)
	}

	if err := s.store.RecordSubFetch(ctx, user.ID, ip, r.UserAgent(), string(res.EffectiveTarget)); err != nil {
		s.log.Warn("record subscription fetch failed", "user_id", user.ID, "err", err)
	}

	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("subscription-userinfo", userInfoHeader)
	w.Header().Set("profile-update-interval", "24")
	w.Header().Set("content-disposition", "attachment; filename*=UTF-8''"+url.PathEscape(siteName))
	w.Header().Set("cache-control", "no-store")
	if res.Fallback != "" {
		w.Header().Set("X-ZProxy-Fallback", res.Fallback)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(res.Content))
}

type userSubTargetDTO struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Implemented bool   `json:"implemented"`
	URL         string `json:"url"`
}

func (s *Server) handleGetUserSubscription(w http.ResponseWriter, r *http.Request) {
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	ctx := r.Context()
	user, err := s.store.GetUser(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.log.Error("get user for subscription failed", "user_id", id, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	baseSubURL := s.buildUserSubURL(r, user.SubToken)
	shortCode, err := s.store.GetUserShortCode(ctx, user.ID)
	if err != nil {
		s.log.Warn("get user short code failed", "user_id", user.ID, "err", err)
	}
	shortURL := ""
	if shortCode != "" {
		shortURL = s.buildUserShortSubURL(r, shortCode)
	}
	disableLong := false
	if s.subSec != nil {
		disableLong = s.subSec.Settings().DisableLongLink
	}

	allTargets := subscription.AllTargets()
	targetDTOs := make([]userSubTargetDTO, 0, len(allTargets))
	for _, t := range allTargets {
		targetBase := baseSubURL
		if disableLong && shortURL != "" {
			targetBase = shortURL
		}
		targetDTOs = append(targetDTOs, userSubTargetDTO{
			Name:        t.Name,
			DisplayName: t.DisplayName,
			Implemented: t.Implemented,
			URL:         targetBase + "?target=" + url.QueryEscape(t.Name),
		})
	}

	fetches, err := s.store.ListSubFetches(ctx, user.ID, 20)
	if err != nil {
		s.log.Error("list sub fetches failed", "user_id", user.ID, "err", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}

	resp := map[string]any{
		"url":               baseSubURL,
		"short_code":        shortCode,
		"short_url":         shortURL,
		"disable_long_link": disableLong,
		"sub_entries":       user.SubEntries,
		"targets":           targetDTOs,
		"fetches":           fetches,
	}

	if r.URL.Query().Get("preview") == "1" || strings.EqualFold(r.URL.Query().Get("preview"), "true") {
		rawTarget := r.URL.Query().Get("target")
		if rawTarget == "" {
			rawTarget = r.URL.Query().Get("flag")
		}
		target := subscription.TargetURI
		if rawTarget != "" {
			if parsed, ok := subscription.ParseTarget(rawTarget); ok {
				target = parsed
			}
		}
		nodes, err := subscription.BuildNodesForUser(ctx, s.store, user, s.log)
		if err != nil {
			s.log.Error("build subscription preview failed", "user_id", user.ID, "err", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}
		rendered := subscription.Render(target, nodes)
		resp["target"] = string(rendered.EffectiveTarget)
		if rendered.Fallback != "" {
			resp["fallback"] = rendered.Fallback
		}
		resp["nodes"] = rendered.Nodes
		resp["content"] = rendered.Content
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListSubscriptionTargets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"targets": subscription.AllTargets(),
	})
}

func (s *Server) buildSubOriginAndBasePath(r *http.Request) string {
	ctx := r.Context()
	origin := ""
	if v, err := s.store.GetSetting(ctx, "sub_url"); err == nil && strings.TrimSpace(v) != "" {
		origin = strings.TrimRight(strings.TrimSpace(v), "/")
	}
	if origin == "" && s.cfg != nil && s.cfg.SubURL != "" {
		origin = strings.TrimRight(s.cfg.SubURL, "/")
	}
	if origin == "" {
		if v, err := s.store.GetSetting(ctx, "panel_url"); err == nil && strings.TrimSpace(v) != "" {
			origin = strings.TrimRight(strings.TrimSpace(v), "/")
		}
	}
	if origin == "" && s.cfg != nil && s.cfg.PublicURL != "" {
		origin = strings.TrimRight(s.cfg.PublicURL, "/")
	}
	if origin == "" && r.Host != "" {
		scheme := "http"
		if s.auth != nil && s.auth.IsSecureRequest(r) {
			scheme = "https"
		}
		origin = scheme + "://" + r.Host
	}

	basePath := ""
	if s.cfg != nil && s.cfg.BasePath != "" && s.cfg.BasePath != "/" {
		basePath = strings.TrimRight(s.cfg.BasePath, "/")
	}
	return origin + basePath
}

func (s *Server) buildUserSubURL(r *http.Request, token string) string {
	return s.buildSubOriginAndBasePath(r) + "/sub/" + token
}

func (s *Server) buildUserShortSubURL(r *http.Request, code string) string {
	return s.buildSubOriginAndBasePath(r) + "/s/" + code
}
