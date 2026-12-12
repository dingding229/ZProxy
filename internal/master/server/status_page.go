package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"zproxy/internal/master/auth"
	"zproxy/internal/master/store"
)

const (
	statusJSONCacheTTL     = 5 * time.Second
	statusJSONRateLimitMax = 30
	statusJSONRateWindow   = time.Minute
	statusPageMaxNodes     = 200
)

type statusPageManager struct {
	mu          sync.RWMutex
	cfg         store.StatusPageConfig
	portalPath  atomic.Value
	now         func() time.Time
	limiter     *auth.RateLimiter
	refreshMu   sync.Mutex
	cachedBytes []byte
	cachedAt    time.Time
}

func newStatusPageManager(nowFn func() time.Time) *statusPageManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	m := &statusPageManager{
		cfg:     store.DefaultStatusPageConfig(),
		now:     nowFn,
		limiter: auth.NewRateLimiter(statusJSONRateLimitMax, statusJSONRateWindow, nowFn),
	}
	m.portalPath.Store("/")
	return m
}

// WithStatusPageNow 注入状态页缓存与限流时钟（供单元测试使用）。
func WithStatusPageNow(fn func() time.Time) Option {
	return func(s *Server) {
		if fn != nil {
			s.statusPage = newStatusPageManager(fn)
		}
	}
}

func (m *statusPageManager) invalidateCache() {
	m.mu.Lock()
	m.cachedBytes = nil
	m.cachedAt = time.Time{}
	m.mu.Unlock()
}

// knownAdminSPASegments 与 web/src/api/http.ts 的 KNOWN_SPA_SEGMENTS 保持一致。
// 当 admin_path 为 "/" 时，portal_path 首段不得与这些后台页面路由重名。
var knownAdminSPASegments = map[string]struct{}{
	"login":        {},
	"nodes":        {},
	"logs":         {},
	"audit":        {},
	"users":        {},
	"inbounds":     {},
	"forwards":     {},
	"traffic":      {},
	"connections":  {},
	"probes":       {},
	"certificates": {},
	"routing":      {},
	"access-rules": {},
	"history":      {},
	"plans":        {},
	"settings":     {},
	"portal":       {},
}

// IsPortalPathConflictingWithRootAdmin 判断非根 portal_path 首段是否与根后台页面路由重名（IPLIST1 §1.1）。
func IsPortalPathConflictingWithRootAdmin(portalPath string) bool {
	p := strings.TrimSpace(portalPath)
	if p == "" || p == "/" {
		return false
	}
	seg := strings.TrimPrefix(p, "/")
	if idx := strings.IndexByte(seg, '/'); idx >= 0 {
		seg = seg[:idx]
	}
	_, ok := knownAdminSPASegments[strings.ToLower(seg)]
	return ok
}

// ValidatePortalPath 校验用户门户路径：允许 "/" 或 "/[A-Za-z0-9_-]{4,64}"，拒绝保留路径。
func ValidatePortalPath(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" || v == "/" {
		return "/", nil
	}
	v = strings.TrimRight(v, "/")
	if !adminPathRe.MatchString(v) {
		return "", fmt.Errorf("portal_path must be \"/\" or \"/[A-Za-z0-9_-]{4,64}\"")
	}
	if _, reserved := reservedAdminPaths[strings.ToLower(v)]; reserved {
		return "", fmt.Errorf("portal_path %q is reserved", v)
	}
	return v, nil
}

func (s *Server) initStatusPage(ctx context.Context) {
	if s.statusPage == nil {
		s.statusPage = newStatusPageManager(nil)
	}
	if s.store == nil {
		return
	}
	pp := "/"
	if raw, err := s.store.GetSetting(ctx, store.SettingPortalPath); err == nil && raw != "" {
		if valid, verr := ValidatePortalPath(raw); verr == nil {
			pp = valid
		}
	}
	s.statusPage.portalPath.Store(pp)

	cfg, err := s.store.LoadStatusPageConfig(ctx)
	if err != nil {
		if s.log != nil {
			s.log.Warn("load status page config failed", "err", err)
		}
		return
	}
	s.statusPage.mu.Lock()
	s.statusPage.cfg = cfg
	s.statusPage.cachedBytes = nil
	s.statusPage.cachedAt = time.Time{}
	s.statusPage.mu.Unlock()
}

// StatusPageEnabled 返回当前是否启用首页探针伪装。
func (s *Server) StatusPageEnabled() bool {
	if s.statusPage == nil {
		return false
	}
	s.statusPage.mu.RLock()
	en := s.statusPage.cfg.Enabled
	s.statusPage.mu.RUnlock()
	return en
}

// PortalPath 返回当前生效的用户门户路径（"/" 表示默认，非根为 "/xxx"）。
func (s *Server) PortalPath() string {
	if s.statusPage == nil {
		return "/"
	}
	if v, ok := s.statusPage.portalPath.Load().(string); ok && v != "" {
		return v
	}
	return "/"
}

// SetPortalPath 原子更新内存态用户门户路径。
func (s *Server) SetPortalPath(pp string) {
	if s.statusPage == nil {
		s.statusPage = newStatusPageManager(nil)
	}
	if pp == "" {
		pp = "/"
	}
	s.statusPage.portalPath.Store(pp)
}

type statusPageSettingsInput struct {
	PortalPath         *string                     `json:"portal_path"`
	StatusPageEnabled  *bool                       `json:"status_page_enabled"`
	StatusPageTitle    *string                     `json:"status_page_title"`
	StatusPageSubtitle *string                     `json:"status_page_subtitle"`
	StatusPageNodes    *[]store.StatusPageNodeItem `json:"status_page_nodes"`
	StatusPageFields   *store.StatusPageFields     `json:"status_page_fields"`
}

// validatePathAndStatusPageInvariants 统一校验 admin_path、portal_path 与 status_page_enabled 的路径冲突及防锁死不变量（B-H03）。
func validatePathAndStatusPageInvariants(adminPath, portalPath string, statusPageEnabled bool) string {
	if adminPath == "" {
		adminPath = "/"
	}
	if portalPath == "" {
		portalPath = "/"
	}
	// 非根 admin_path 与 portal_path 绝不能冲突
	if adminPath != "/" && portalPath != "/" && strings.EqualFold(adminPath, portalPath) {
		return "portal_path must not be the same as admin_path"
	}
	// admin_path 为 "/" 时，portal_path 首段不得与后台页面路由重名（IPLIST1 §1.1）
	if adminPath == "/" && IsPortalPathConflictingWithRootAdmin(portalPath) {
		return fmt.Sprintf("管理后台路径为 / 时，门户路径 %s 与后台页面路由重名，请先修改门户路径或设置自定义后台路径", portalPath)
	}
	// 启用状态页时必须同时配置非根 admin_path 与 portal_path
	if statusPageEnabled && (adminPath == "/" || portalPath == "/") {
		return "enabling status page requires both custom admin_path and custom portal_path"
	}
	return ""
}

// applyStatusPageSettingsUpdate 校验并准备写入状态页与 portal_path 相关设置。
// 返回 (statusPageChanged, nextPortalPath, statusPageAuditDetail, errMsg)。
func applyStatusPageSettingsUpdate(
	cur settingsDTO,
	nextAdminPath string,
	in statusPageSettingsInput,
	updates map[string]string,
	changed map[string]any,
) (bool, string, map[string]any, string) {
	spAudit := make(map[string]any)
	nextPortalPath := cur.PortalPath
	if nextPortalPath == "" {
		nextPortalPath = "/"
	}
	if in.PortalPath != nil {
		v, err := ValidatePortalPath(*in.PortalPath)
		if err != nil {
			return false, "", nil, err.Error()
		}
		if v != nextPortalPath {
			updates[store.SettingPortalPath] = v
			changed["portal_path"] = v
			spAudit["portal_path"] = v
			nextPortalPath = v
		}
	}

	nextEnabled := cur.StatusPageEnabled
	if in.StatusPageEnabled != nil {
		nextEnabled = *in.StatusPageEnabled
		if nextEnabled != cur.StatusPageEnabled {
			updates[store.SettingStatusPageEnabled] = strconv.FormatBool(nextEnabled)
			changed["status_page_enabled"] = nextEnabled
			spAudit["status_page_enabled"] = nextEnabled
		}
	}

	if msg := validatePathAndStatusPageInvariants(nextAdminPath, nextPortalPath, nextEnabled); msg != "" {
		return false, "", nil, msg
	}

	if in.StatusPageTitle != nil {
		title := strings.TrimSpace(*in.StatusPageTitle)
		if title == "" {
			title = store.DefaultStatusPageTitle
		}
		if utf8.RuneCountInString(title) > 64 {
			return false, "", nil, "status_page_title must be at most 64 characters"
		}
		updates[store.SettingStatusPageTitle] = title
		changed["status_page_title"] = title
		spAudit["status_page_title"] = title
	}
	if in.StatusPageSubtitle != nil {
		sub := strings.TrimSpace(*in.StatusPageSubtitle)
		if utf8.RuneCountInString(sub) > 128 {
			return false, "", nil, "status_page_subtitle must be at most 128 characters"
		}
		updates[store.SettingStatusPageSubtitle] = sub
		changed["status_page_subtitle"] = sub
		spAudit["status_page_subtitle"] = sub
	}
	if in.StatusPageNodes != nil {
		list := *in.StatusPageNodes
		if len(list) > statusPageMaxNodes {
			return false, "", nil, fmt.Sprintf("status_page_nodes allows at most %d items", statusPageMaxNodes)
		}
		seen := make(map[int64]bool, len(list))
		clean := make([]store.StatusPageNodeItem, 0, len(list))
		for _, item := range list {
			if item.NodeID <= 0 {
				return false, "", nil, "status_page_nodes item node_id must be positive"
			}
			if seen[item.NodeID] {
				continue
			}
			seen[item.NodeID] = true
			alias := strings.TrimSpace(item.Alias)
			if alias == "" || utf8.RuneCountInString(alias) > 64 {
				return false, "", nil, "status_page_nodes alias must be 1 to 64 characters"
			}
			region := strings.TrimSpace(item.RegionLabel)
			if utf8.RuneCountInString(region) > 32 {
				return false, "", nil, "status_page_nodes region_label must be at most 32 characters"
			}
			clean = append(clean, store.StatusPageNodeItem{
				NodeID:      item.NodeID,
				Alias:       alias,
				RegionLabel: region,
			})
		}
		b, _ := json.Marshal(clean)
		updates[store.SettingStatusPageNodes] = string(b)
		changed["status_page_nodes_count"] = len(clean)
		spAudit["status_page_nodes_count"] = len(clean)
	}
	if in.StatusPageFields != nil {
		b, _ := json.Marshal(*in.StatusPageFields)
		updates[store.SettingStatusPageFields] = string(b)
		changed["status_page_fields"] = *in.StatusPageFields
		spAudit["status_page_fields"] = *in.StatusPageFields
	}

	return len(spAudit) > 0, nextPortalPath, spAudit, ""
}

// ---------- 公开 /status.json ----------

type publicStatusResponse struct {
	Title           string                 `json:"title"`
	Subtitle        string                 `json:"subtitle,omitempty"`
	UpdatedAt       int64                  `json:"updated_at"`
	PollIntervalSec int                    `json:"poll_interval_sec"`
	Fields          store.StatusPageFields `json:"fields"`
	Servers         []publicStatusServer   `json:"servers"`
}

type publicStatusServer struct {
	Alias      string    `json:"alias"`
	Region     string    `json:"region,omitempty"`
	Online     *bool     `json:"online,omitempty"`
	CPU        *float64  `json:"cpu,omitempty"`
	Mem        *float64  `json:"mem,omitempty"`
	Disk       *float64  `json:"disk,omitempty"`
	Load       []float64 `json:"load,omitempty"`
	Uptime     *int64    `json:"uptime,omitempty"`
	NetIn      *uint64   `json:"net_in,omitempty"`
	NetOut     *uint64   `json:"net_out,omitempty"`
	TrafficIn  *uint64   `json:"traffic_in,omitempty"`
	TrafficOut *uint64   `json:"traffic_out,omitempty"`
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		v = 100
	}
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*100) / 100
}

func (s *Server) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	if !s.StatusPageEnabled() {
		s.writeFake404(w, r)
		return
	}

	ip := clientIPString(r)
	if ip == "" {
		ip = "unknown"
	}
	if !s.statusPage.limiter.AllowAndRecord(ip) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("Too Many Requests\n"))
		return
	}

	payload := s.getStatusJSONBytes(r.Context())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=5")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (s *Server) getStatusJSONBytes(ctx context.Context) []byte {
	m := s.statusPage
	now := m.now()

	m.mu.RLock()
	if len(m.cachedBytes) > 0 && now.Sub(m.cachedAt) < statusJSONCacheTTL {
		out := m.cachedBytes
		m.mu.RUnlock()
		return out
	}
	m.mu.RUnlock()

	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()

	now = m.now()
	m.mu.RLock()
	if len(m.cachedBytes) > 0 && now.Sub(m.cachedAt) < statusJSONCacheTTL {
		out := m.cachedBytes
		m.mu.RUnlock()
		return out
	}
	cfg := m.cfg
	m.mu.RUnlock()

	resp := s.buildPublicStatusResponse(ctx, cfg, now.Unix())
	raw, _ := json.Marshal(resp)

	m.mu.Lock()
	m.cachedBytes = raw
	m.cachedAt = now
	m.mu.Unlock()
	return raw
}

func (s *Server) buildPublicStatusResponse(ctx context.Context, cfg store.StatusPageConfig, nowUnix int64) publicStatusResponse {
	var nodeRegionMap map[int64]string
	if cfg.Fields.Region && s.store != nil && len(cfg.Nodes) > 0 {
		if allNodes, err := s.store.ListNodes(ctx); err == nil {
			nodeRegionMap = make(map[int64]string, len(allNodes))
			for _, n := range allNodes {
				cc := strings.TrimSpace(n.CountryCode)
				if cc != "" {
					nodeRegionMap[n.ID] = cc
				}
			}
		}
	}

	servers := make([]publicStatusServer, 0, len(cfg.Nodes))
	for _, item := range cfg.Nodes {
		srv := publicStatusServer{
			Alias: item.Alias,
		}
		if cfg.Fields.Region {
			reg := strings.TrimSpace(item.RegionLabel)
			if reg == "" && nodeRegionMap != nil {
				reg = nodeRegionMap[item.NodeID]
			}
			srv.Region = reg
		}

		var online bool
		var hb *struct {
			cpuPct     float64
			memPct     float64
			diskPct    float64
			load       []float64
			uptime     int64
			netIn      uint64
			netOut     uint64
			trafficIn  uint64
			trafficOut uint64
		}
		if s.hub != nil {
			if st, ok := s.hub.Status(item.NodeID); ok {
				online = st.Online
				if st.Heartbeat != nil {
					var memPct, diskPct float64
					if st.Heartbeat.MemTotal > 0 {
						memPct = float64(st.Heartbeat.MemUsed) * 100 / float64(st.Heartbeat.MemTotal)
					}
					if st.Heartbeat.DiskTotal > 0 {
						diskPct = float64(st.Heartbeat.DiskUsed) * 100 / float64(st.Heartbeat.DiskTotal)
					}
					hb = &struct {
						cpuPct     float64
						memPct     float64
						diskPct    float64
						load       []float64
						uptime     int64
						netIn      uint64
						netOut     uint64
						trafficIn  uint64
						trafficOut uint64
					}{
						cpuPct:     round1(st.Heartbeat.CPUPct),
						memPct:     round1(memPct),
						diskPct:    round1(diskPct),
						load:       []float64{round2(st.Heartbeat.Load1), round2(st.Heartbeat.Load5), round2(st.Heartbeat.Load15)},
						uptime:     st.Heartbeat.Uptime,
						netIn:      st.Heartbeat.NetRxBps,
						netOut:     st.Heartbeat.NetTxBps,
						trafficIn:  st.Heartbeat.NetRxTotal,
						trafficOut: st.Heartbeat.NetTxTotal,
					}
				}
			}
		}

		if cfg.Fields.Online {
			v := online
			srv.Online = &v
		}
		if cfg.Fields.CPU {
			v := 0.0
			if online && hb != nil {
				v = hb.cpuPct
			}
			srv.CPU = &v
		}
		if cfg.Fields.Mem {
			v := 0.0
			if online && hb != nil {
				v = hb.memPct
			}
			srv.Mem = &v
		}
		if cfg.Fields.Disk {
			v := 0.0
			if online && hb != nil {
				v = hb.diskPct
			}
			srv.Disk = &v
		}
		if cfg.Fields.Load {
			if online && hb != nil {
				srv.Load = hb.load
			} else {
				srv.Load = []float64{0, 0, 0}
			}
		}
		if cfg.Fields.Uptime {
			var v int64
			if online && hb != nil {
				v = hb.uptime
			}
			srv.Uptime = &v
		}
		if cfg.Fields.NetSpeed {
			var inV, outV uint64
			if online && hb != nil {
				inV = hb.netIn
				outV = hb.netOut
			}
			srv.NetIn = &inV
			srv.NetOut = &outV
		}
		if cfg.Fields.Traffic {
			var inV, outV uint64
			if hb != nil {
				inV = hb.trafficIn
				outV = hb.trafficOut
			}
			srv.TrafficIn = &inV
			srv.TrafficOut = &outV
		}
		servers = append(servers, srv)
	}

	title := cfg.Title
	if title == "" {
		title = store.DefaultStatusPageTitle
	}
	return publicStatusResponse{
		Title:           title,
		Subtitle:        cfg.Subtitle,
		UpdatedAt:       nowUnix,
		PollIntervalSec: int(statusJSONCacheTTL.Seconds()),
		Fields:          cfg.Fields,
		Servers:         servers,
	}
}
