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
	lastGC     time.Time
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
		l.lastGC = now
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
		// L1 节流常规 GC，避免活跃条目超过 maxEntries/2 时每次请求全表 O(N) 扫描。
		gcInt := l.window / 4
		if gcInt < 10*time.Second && l.window >= 40*time.Second {
			gcInt = 10 * time.Second
		}
		if l.lastGC.IsZero() || now.Sub(l.lastGC) >= gcInt {
			l.gcLocked(cutoff)
			l.lastGC = now
		}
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
	mux.HandleFunc("GET /api/users/{id}/subscription", s.handleGetUserSubscription)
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
	s.servePublicSubscription(w, r, token)
}

func (s *Server) writeSubNotFound(w http.ResponseWriter, r *http.Request) {
	if s.StatusPageEnabled() {
		s.writeFake404(w, r)
		return
	}
	writeError(w, http.StatusNotFound, "not_found", "subscription not found")
}

func (s *Server) servePublicSubscription(w http.ResponseWriter, r *http.Request, cred string) {
	if cred == "" {
		s.writeSubNotFound(w, r)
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

	ctx := r.Context()
	policyBeforeGen := s.store.RestoreGeneration()

	// 2. IP 封禁检查（置于单令牌限流与 OnlyProxyClients 之前，L3）：
	// 被封禁 IP 统一返回 404，既不消耗目标令牌配额，也无法通过 403/429 差异探测令牌是否存在。
	if s.subSec != nil && s.subSec.IsBanned(ip) {
		_, _ = s.store.GetUserBySubToken(ctx, "")
		s.writeSubNotFound(w, r)
		return
	}

	var secCfg SubSecuritySettings
	if s.subSec != nil {
		secCfg = s.subSec.Settings()
	}

	// 3. 仅限代理客户端开关（复用 M7 UA 识别，置于单令牌限流之前避免非代理 UA 消耗合法令牌配额）
	if secCfg.OnlyProxyClients && !subscription.IsProxyClientUA(r.UserAgent()) {
		writeError(w, http.StatusForbidden, "forbidden", "proxy client required")
		return
	}

	// H08：公共订阅 GET 持有短期读代次票，覆盖用户查找、节点/用量/套餐读取以及派生副作用写入（封禁、事件、拉取记录），
	// 并在写入 HTTP 响应前显式释放，既杜绝跨库混读/误写，又不持票等待客户端接收响应。
	releaseSubRead := func() {}
	if s.writeBarrier != nil {
		var ok bool
		releaseSubRead, ok = s.writeBarrier.AcquireCategory("sub_get")
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "maintenance_in_progress", "database restore is in progress, please try again later")
			return
		}
		defer releaseSubRead()
	}
	if afterGen := s.store.RestoreGeneration(); afterGen != policyBeforeGen {
		s.log.Error("public subscription policy evaluated across database restore boundary",
			"request_id", RequestID(r),
			"ip", ip,
			"before_restore_gen", policyBeforeGen,
			"after_restore_gen", afterGen)
	}

	kind := "token"
	reqDBInstID := s.store.CurrentDBInstanceID()
	user, err := s.store.GetUserBySubToken(ctx, cred)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			if s.subSec != nil {
				s.subSec.RecordInvalidAttemptForInstance(ctx, reqDBInstID, ip, kind)
			}
			releaseSubRead()
			s.writeSubNotFound(w, r)
			return
		}
		// 日志中严禁打印明文 token
		releaseSubRead()
		s.serverError(w, r, "servePublicSubscription", err)
		return
	}

	// 4. 单令牌限流（30 次/分，仅对合法令牌计数，防止随机无效令牌打满 16384 上限导致全局 429，SEC-12）
	if s.subLimiter != nil && !s.subLimiter.Allow(cred) {
		releaseSubRead()
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many subscription requests, please try again later")
		return
	}
	if !user.Enabled {
		// 与令牌不存在返回完全一致的 404，不区分两者，同样计入暴力防护
		if s.subSec != nil {
			s.subSec.RecordInvalidAttemptForInstance(ctx, reqDBInstID, ip, kind)
		}
		releaseSubRead()
		s.writeSubNotFound(w, r)
		return
	}

	target := subscription.DetectTarget(r.URL.Query().Get("target"), r.URL.Query().Get("flag"), r.UserAgent())
	nodes, err := s.buildUserNodesWithExternal(ctx, user)
	if err != nil {
		releaseSubRead()
		s.serverError(w, r, "servePublicSubscription", err)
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

	// N07/H08：写事务内复核 db_instance_id，防止旧库请求写入新库。
	if err := s.store.RecordSubFetchForInstance(ctx, reqDBInstID, user.ID, ip, r.UserAgent(), string(res.EffectiveTarget)); err != nil && !errors.Is(err, store.ErrDBInstanceMismatch) {
		s.log.Warn("record subscription fetch failed", "user_id", user.ID, "err", err)
	}
	if s.store.CurrentDBInstanceID() == reqDBInstID {
		s.recordSubFetchIPAndCheckLeakForInstance(ctx, reqDBInstID, user, ip, r.UserAgent())
	}
	// 所有数据库读/写完成后、向客户端输出响应前释放读代次票。
	releaseSubRead()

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

// adminPreviewNodeDTO 是管理端 GET /api/users/{id}/subscription?preview=1 专用节点视图，
// 显式输出含用户凭据的单节点配置 link；其他接口直接序列化 subscription.PreviewNode 时不会带上 link。
type adminPreviewNodeDTO struct {
	Name      string `json:"name"`
	Entry     string `json:"entry"`
	RelayNode string `json:"relay_node"`
	Protocol  string `json:"protocol"`
	Included  bool   `json:"included"`
	Reason    string `json:"reason"`
	Link      string `json:"link,omitempty"`
}

func toAdminPreviewNodes(nodes []subscription.PreviewNode) []adminPreviewNodeDTO {
	out := make([]adminPreviewNodeDTO, len(nodes))
	for i, n := range nodes {
		out[i] = adminPreviewNodeDTO{
			Name:      n.Name,
			Entry:     n.Entry,
			RelayNode: n.RelayNode,
			Protocol:  n.Protocol,
			Included:  n.Included,
			Reason:    n.Reason,
			Link:      n.Link,
		}
	}
	return out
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
		s.serverError(w, r, "handleGetUserSubscription", err)
		return
	}

	baseSubURL := s.buildUserSubURL(r, user.SubToken)

	allTargets := subscription.AllTargets()
	targetDTOs := make([]userSubTargetDTO, 0, len(allTargets))
	for _, t := range allTargets {
		targetDTOs = append(targetDTOs, userSubTargetDTO{
			Name:        t.Name,
			DisplayName: t.DisplayName,
			Implemented: t.Implemented,
			URL:         baseSubURL + "?target=" + url.QueryEscape(t.Name),
		})
	}

	fetches, err := s.store.ListSubFetches(ctx, user.ID, 20)
	if err != nil {
		s.serverError(w, r, "handleGetUserSubscription", err)
		return
	}

	resp := map[string]any{
		"url":         baseSubURL,
		"sub_entries": user.SubEntries,
		"targets":     targetDTOs,
		"fetches":     fetches,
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
		// C24: 管理端预览不合并用户个人外部节点，仅输出 ZProxy 自身节点
		nodes, err := subscription.BuildNodesForUserWithResolver(ctx, s.store, user, s.log, s.nodeCountryResolver())
		if err != nil {
			s.serverError(w, r, "handleGetUserSubscription", err)
			return
		}
		rendered := subscription.Render(target, nodes)
		resp["target"] = string(rendered.EffectiveTarget)
		if rendered.Fallback != "" {
			resp["fallback"] = rendered.Fallback
		}
		resp["nodes"] = toAdminPreviewNodes(rendered.Nodes)
		resp["content"] = rendered.Content
	}

	w.Header().Set("Cache-Control", "no-store")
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
