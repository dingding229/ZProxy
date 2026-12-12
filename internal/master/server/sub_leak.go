package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/store"
)

const (
	subLeakNodeCacheTTL     = 5 * time.Minute
	subLeakAlertCooldownSec = 24 * 3600
)

// subLeakDetector 负责订阅拉取来源 IP 的节点出口识别（带 TTL 缓存与并发安全）及 24 小时告警去重。
type subLeakDetector struct {
	mu        sync.RWMutex
	refreshMu sync.Mutex
	gen       uint64
	nodeIPs   map[string]struct{}
	expires   time.Time
	ttl       time.Duration
	lookupFn  func(ctx context.Context, host string) ([]string, error)
	loadHook  func() // 仅测试用：在 buildNodeIPSet 返回后、回填缓存前触发屏障

	alertMu     sync.Mutex
	lastAlerted map[int64]int64
}

func newSubLeakDetector() *subLeakDetector {
	return &subLeakDetector{
		ttl: subLeakNodeCacheTTL,
		lookupFn: func(ctx context.Context, host string) ([]string, error) {
			dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			return net.DefaultResolver.LookupHost(dctx, host)
		},
		lastAlerted: make(map[int64]int64),
	}
}

// WithSubLeakLookup 允许测试替换域名解析函数（用于验证域名型节点 address/relay_address 排除）。
func WithSubLeakLookup(fn func(ctx context.Context, host string) ([]string, error)) Option {
	return func(s *Server) {
		s.SetSubLeakLookup(fn)
	}
}

// SetSubLeakLookup 替换域名解析函数并清空节点 IP 缓存（用于测试）。
func (s *Server) SetSubLeakLookup(fn func(ctx context.Context, host string) ([]string, error)) {
	if s.subLeak == nil {
		s.subLeak = newSubLeakDetector()
	}
	if fn != nil {
		s.subLeak.mu.Lock()
		s.subLeak.gen++
		s.subLeak.lookupFn = fn
		s.subLeak.nodeIPs = nil
		s.subLeak.expires = time.Time{}
		s.subLeak.mu.Unlock()
	}
}

func normalizeIPString(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		return a.Unmap().String()
	}
	return raw
}

func (d *subLeakDetector) isNodeIP(ctx context.Context, st *store.Store, rawIP string) bool {
	norm := normalizeIPString(rawIP)
	if norm == "" {
		return false
	}
	now := time.Now()
	d.mu.RLock()
	if d.nodeIPs != nil && now.Before(d.expires) {
		_, ok := d.nodeIPs[norm]
		d.mu.RUnlock()
		return ok
	}
	d.mu.RUnlock()

	// 串行化缓存重建，避免 TTL 过期瞬间多个并发订阅请求同时触发重复 DNS 解析风暴。
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()

	now = time.Now()
	d.mu.RLock()
	if d.nodeIPs != nil && now.Before(d.expires) {
		_, ok := d.nodeIPs[norm]
		d.mu.RUnlock()
		return ok
	}
	gen := d.gen
	lookup := d.lookupFn
	hook := d.loadHook
	d.mu.RUnlock()

	// 使用独立超时且不受单次请求取消影响的 ctx 重建共享缓存，避免断连或瞬时 DB 错误污染全局缓存 5 分钟（M2）。
	buildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	refreshed, err := d.buildNodeIPSet(buildCtx, st, lookup)
	if hook != nil {
		hook()
	}
	d.mu.Lock()
	var ok bool
	if err == nil {
		if d.gen == gen {
			d.nodeIPs = refreshed
			d.expires = time.Now().Add(d.ttl)
		}
		_, ok = refreshed[norm]
	} else {
		_, ok = d.nodeIPs[norm]
	}
	d.mu.Unlock()
	return ok
}

func (d *subLeakDetector) invalidateNodeCache() {
	d.mu.Lock()
	d.gen++
	d.nodeIPs = nil
	d.expires = time.Time{}
	d.mu.Unlock()
}

func (d *subLeakDetector) buildNodeIPSet(ctx context.Context, st *store.Store, lookup func(ctx context.Context, host string) ([]string, error)) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	if st == nil {
		return out, nil
	}
	nodes, err := st.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	domains := make(map[string]struct{})
	addCandidate := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if a, err := netip.ParseAddr(raw); err == nil {
			out[a.Unmap().String()] = struct{}{}
			return
		}
		// 去除可能带有的端口或方括号
		if h, _, err := net.SplitHostPort(raw); err == nil {
			raw = h
		}
		raw = strings.Trim(raw, "[]")
		if a, err := netip.ParseAddr(raw); err == nil {
			out[a.Unmap().String()] = struct{}{}
			return
		}
		domains[strings.ToLower(raw)] = struct{}{}
	}
	for _, n := range nodes {
		addCandidate(n.Address)
		addCandidate(n.ReportedIPv4)
		addCandidate(n.ReportedIPv6)
		addCandidate(n.RelayAddress)
	}
	if lookup != nil && len(domains) > 0 {
		const maxDNSConcurrency = 8
		sem := make(chan struct{}, maxDNSConcurrency)
		var outMu sync.Mutex
		var wg sync.WaitGroup
		for host := range domains {
			wg.Add(1)
			sem <- struct{}{}
			go func(h string) {
				defer wg.Done()
				defer func() { <-sem }()
				addrs, err := lookup(ctx, h)
				if err != nil {
					return
				}
				var parsed []string
				for _, a := range addrs {
					if ip, perr := netip.ParseAddr(strings.TrimSpace(a)); perr == nil {
						parsed = append(parsed, ip.Unmap().String())
					}
				}
				if len(parsed) > 0 {
					outMu.Lock()
					for _, ip := range parsed {
						out[ip] = struct{}{}
					}
					outMu.Unlock()
				}
			}(host)
		}
		wg.Wait()
	}
	return out, nil
}

func (d *subLeakDetector) shouldEmitAlert(userID int64, nowUnix int64) bool {
	d.alertMu.Lock()
	defer d.alertMu.Unlock()
	if last, ok := d.lastAlerted[userID]; ok && nowUnix-last < subLeakAlertCooldownSec {
		return false
	}
	d.lastAlerted[userID] = nowUnix
	return true
}

func (d *subLeakDetector) clearUserAlertCooldown(userID int64) {
	d.alertMu.Lock()
	delete(d.lastAlerted, userID)
	d.alertMu.Unlock()
}

// recordSubFetchIPAndCheckLeak 在订阅拉取时写入 sub_fetch_ips，识别节点出口 IP 并在超阈时发送 subscription_leak 告警。
func (s *Server) recordSubFetchIPAndCheckLeak(ctx context.Context, user store.User, rawIP, ua string) {
	s.recordSubFetchIPAndCheckLeakForInstance(ctx, "", user, rawIP, ua)
}

// recordSubFetchIPAndCheckLeakForInstance 在写事务内校验 db_instance_id 后记录订阅拉取来源 IP 并检测泄露（H08）。
func (s *Server) recordSubFetchIPAndCheckLeakForInstance(ctx context.Context, expectedDBInstanceID string, user store.User, rawIP, ua string) {
	ip := normalizeIPString(rawIP)
	if ip == "" {
		return
	}
	var countryCode string
	if s.ipgeo != nil {
		if resMap, err := s.ipgeo.LookupBatch([]string{ip}); err == nil {
			if r, ok := resMap[ip]; ok && !r.Private && r.CountryCode != "" {
				countryCode = strings.ToUpper(strings.TrimSpace(r.CountryCode))
			}
		}
	}
	if s.subLeak == nil {
		s.subLeak = newSubLeakDetector()
	}
	viaNode := s.subLeak.isNodeIP(ctx, s.store, ip)
	if err := s.store.UpsertSubFetchIPForInstance(ctx, expectedDBInstanceID, user.ID, ip, countryCode, ua, viaNode); err != nil {
		if errors.Is(err, store.ErrDBInstanceMismatch) {
			return
		}
		s.log.Warn("upsert sub_fetch_ips failed", "user_id", user.ID, "err", err)
		return
	}
	if viaNode {
		return
	}

	cfg := s.store.LoadSubLeakConfig(ctx)
	risk, err := s.store.ComputeUserSubRisk(ctx, user.ID, cfg)
	if err != nil {
		s.log.Warn("compute user sub risk failed", "user_id", user.ID, "err", err)
		return
	}
	if risk.Risk != store.SubRiskWarn {
		return
	}
	if !s.subLeak.shouldEmitAlert(user.ID, store.Now()) {
		return
	}

	countryStr := "未知"
	if len(risk.Countries) > 0 {
		countryStr = strings.Join(risk.Countries, ", ")
	}
	alerts.Emit(ctx, alerts.Event{
		Type:     alerts.EventSubscriptionLeak,
		Severity: alerts.SeverityWarning,
		Subject: alerts.Subject{
			Kind: "user",
			ID:   strconv.FormatInt(user.ID, 10),
			Name: user.Name,
		},
		Message: fmt.Sprintf(
			"用户 %s 订阅疑似泄露：最近 %d 小时内检测到 %d 个来源 IP、%d 个国家/地区（%s），建议尽快重置订阅链接",
			user.Name, risk.WindowHours, risk.DistinctIPs, risk.DistinctCountries, countryStr,
		),
		Fields: map[string]string{
			"user":               user.Name,
			"distinct_ips":       strconv.Itoa(risk.DistinctIPs),
			"distinct_countries": strconv.Itoa(risk.DistinctCountries),
			"countries":          countryStr,
			"window_hours":       strconv.Itoa(risk.WindowHours),
			"suggestion":         "建议在用户详情页重置订阅链接",
		},
		DedupKey: fmt.Sprintf("sub_leak:%d", user.ID),
	})
}

func (s *Server) registerSubLeakRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/users/{id}/sub-ips", s.handleGetUserSubIPs)
	mux.HandleFunc("POST /api/users/{id}/subscription/reset", s.handleResetUserSubToken)
}

func parseSubIPsWindow(raw string) (label string, durSec int64, ok bool) {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "", "24h":
		return "24h", 24 * 3600, true
	case "7d":
		return "7d", 7 * 86400, true
	case "30d":
		return "30d", 30 * 86400, true
	default:
		return "", 0, false
	}
}

func (s *Server) handleGetUserSubIPs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := parseIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid user id")
		return
	}
	if _, err := s.store.GetUser(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		s.serverError(w, r, "handleGetUserSubIPs", err)
		return
	}

	winLabel, winSec, ok := parseSubIPsWindow(r.URL.Query().Get("window"))
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "window must be one of 24h, 7d, 30d")
		return
	}

	since := store.Now() - winSec
	items, err := s.store.ListSubFetchIPs(ctx, id, since)
	if err != nil {
		s.serverError(w, r, "handleGetUserSubIPs", err)
		return
	}

	cfg := s.store.LoadSubLeakConfig(ctx)
	risk, err := s.store.ComputeUserSubRisk(ctx, id, cfg)
	if err != nil {
		s.serverError(w, r, "handleGetUserSubIPs", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"window": winLabel,
		"items":  items,
		"risk":   risk,
	})
}
