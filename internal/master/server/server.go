// Package server 是主控的 HTTP 接口层：管理 API、Agent WebSocket、订阅、安装包下载与健康检查。
//
// 路由约定（内部一律以 "/" 为根，由前置 nginx 剥离 base_path 后转发）：
//
//	/api/auth/*      管理员登录（无需会话）
//	/api/*           管理 API（需会话，JSON）
//	/api/agent/ws    Agent 长连接（节点令牌）
//	/sub/{token}     订阅输出（订阅令牌）
//	/dl/*            Agent 安装脚本与二进制
//	/healthz         健康检查（无需会话）
//
// API 统一返回 JSON；错误格式：{"error": {"code": "...", "message": "..."}}。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/alerts"
	"zproxy/internal/master/auth"
	"zproxy/internal/master/backup"
	"zproxy/internal/master/certs"
	"zproxy/internal/master/cfips"
	"zproxy/internal/master/config"
	"zproxy/internal/master/errlog"
	"zproxy/internal/master/extsub"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/ipgeo"
	"zproxy/internal/master/plans"
	"zproxy/internal/master/releasesync"
	"zproxy/internal/master/routing"
	"zproxy/internal/master/store"
	"zproxy/internal/master/updatecheck"
	"zproxy/internal/watchdog"
	"zproxy/internal/wire"
)

type Server struct {
	cfg              *config.Config
	store            *store.Store
	auth             *auth.Service
	hub              *hub.Hub
	backup           *backup.Service
	ipgeo            *ipgeo.Service
	certs            *certs.Service
	plans            *plans.Service
	alerts           *alerts.Service
	releaseSync      *releasesync.Service
	updateCheck      *updatecheck.Service
	cfips            *cfips.Service
	routingCrypto    *routing.CryptoManager
	geoSvc           *routing.GeoService
	warpClient       *routing.WarpClient
	warpMgr          *routing.WarpManager
	subLimiter       *subRateLimiter
	subIPLimiter     *subRateLimiter
	subSec           *subSecurityManager
	subLeak          *subLeakDetector
	sensitiveLimiter *auth.RateLimiter
	loginAudit       *loginAuditThrottler
	nodeTokenKey     []byte
	log              *slog.Logger
	historyReg       *historyRegistry
	handler          http.Handler
	http             *http.Server

	probeMu              sync.Mutex
	probeInFlight        map[int64]bool
	relayDetectMu        sync.Mutex
	relayDetectInFlight  map[int64]bool
	settingsMu           sync.Mutex
	runtimeSettingsMu    sync.Mutex
	runtimeSettingsSeq   atomic.Uint64
	runtimeSettingsVer   uint64
	diagCache            *nodeDiagCache
	adminPath            atomic.Value
	portal               *portalManager
	extSub               *extsub.Service
	statusPage           *statusPageManager
	ipBlock              *ipBlockManager
	ipBlockNow           func() time.Time
	ipBlockDebounce      time.Duration
	ipList               *ipListManager
	portGuard            *portGuardManager
	userBatch            *userBatchManager
	writeBarrier         *restoreWriteBarrier
	bgJobs               *restoreBgJobTracker
	writeBodyReadTimeout time.Duration
	afterAuthHook        func() // 仅测试用：在 withAPIGuard 鉴权之后、获取写屏障之前触发（R2-06）
	baseCtx              context.Context
	baseCancel           context.CancelFunc
	bgWg                 sync.WaitGroup
	bgShutdownTimeout    time.Duration
	upgradeInFlight      atomic.Bool
	accessRulesPush      accessRulesDebouncer

	startedAt        time.Time
	errCollector     *errlog.Collector
	watchdog         *watchdog.Registry
	logLevel         *slog.LevelVar
	baseLogLevel     slog.Level
	logLevelMu       sync.Mutex
	debugExpiresAt   int64
	debugResetTimer  *time.Timer
	debugTimerGen    uint64
	clientErrLimiter *clientErrorLimiter

	diagSem              chan struct{}
	exportSem            chan struct{}
	sseLimiter           *sseConnLimiter
	connRequests         connRequestGroup
	connListNodeTimeout  time.Duration
	connListTotalTimeout time.Duration
	sseAuthCheckInterval time.Duration
	reqLogNow            func() time.Time // 仅测试用：覆盖 withRequestLog 计时时钟
	topologyOnce         sync.Once
	topology             *topologyManager
}

type Option func(*Server)

// WithConnListTimeout 设置 conn.list RPC 的单节点超时与多节点聚合总超时（DIAGFIX-A2）。
func WithConnListTimeout(perNode, total time.Duration) Option {
	return func(s *Server) {
		if perNode > 0 {
			s.connListNodeTimeout = perNode
		}
		if total > 0 {
			s.connListTotalTimeout = total
		}
	}
}

// WithSSEAuthCheckInterval 设置 SSE 实时日志流周期性复核管理员会话的间隔（默认 30s，FIX107-T05）。
func WithSSEAuthCheckInterval(d time.Duration) Option {
	return func(s *Server) {
		if d > 0 {
			s.sseAuthCheckInterval = d
		}
	}
}

// WithBackup 注入备份服务实例。
func WithBackup(b *backup.Service) Option {
	return func(s *Server) {
		if b != nil {
			s.backup = b
		}
	}
}

// WithIPGeo 注入 IP 归属地服务实例。
func WithIPGeo(g *ipgeo.Service) Option {
	return func(s *Server) {
		if g != nil {
			s.ipgeo = g
		}
	}
}

// WithCerts 注入证书管理服务实例。
func WithCerts(c *certs.Service) Option {
	return func(s *Server) {
		if c != nil {
			s.certs = c
		}
	}
}

// WithPlans 注入套餐状态机服务实例。
func WithPlans(p *plans.Service) Option {
	return func(s *Server) {
		if p != nil {
			s.plans = p
		}
	}
}

// WithAlerts 注入告警通知服务实例。
func WithAlerts(a *alerts.Service) Option {
	return func(s *Server) {
		if a != nil {
			s.alerts = a
		}
	}
}

// WithReleaseSync 注入 Agent 发布源同步服务实例。
func WithReleaseSync(rs *releasesync.Service) Option {
	return func(s *Server) {
		if rs != nil {
			s.releaseSync = rs
		}
	}
}

// WithUpdateCheck 注入主控版本更新检查服务实例。
func WithUpdateCheck(uc *updatecheck.Service) Option {
	return func(s *Server) {
		if uc != nil {
			s.updateCheck = uc
		}
	}
}

// WithCFIPs 注入 Cloudflare 回源 IP 更新服务实例。
func WithCFIPs(c *cfips.Service) Option {
	return func(s *Server) {
		if c != nil {
			s.cfips = c
		}
	}
}

// WithRoutingCrypto 注入 E2 出站加解密管理器。
func WithRoutingCrypto(c *routing.CryptoManager) Option {
	return func(s *Server) {
		if c != nil {
			s.routingCrypto = c
		}
	}
}

// WithGeoService 注入 E2 geoip/geosite 数据服务。
func WithGeoService(g *routing.GeoService) Option {
	return func(s *Server) {
		if g != nil {
			s.geoSvc = g
		}
	}
}

// WithWarpClient 注入 WARP 注册客户端（测试可替换 BaseURL）。
func WithWarpClient(w *routing.WarpClient) Option {
	return func(s *Server) {
		if w != nil {
			s.warpClient = w
		}
	}
}

func New(cfg *config.Config, st *store.Store, authSvc *auth.Service, h *hub.Hub, log *slog.Logger, opts ...Option) *Server {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:              cfg,
		store:            st,
		auth:             authSvc,
		hub:              h,
		log:              log,
		baseCtx:          baseCtx,
		baseCancel:       baseCancel,
		startedAt:        time.Now(),
		clientErrLimiter: newClientErrorLimiter(),
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.certs == nil && cfg != nil && st != nil {
		s.certs = certs.NewService(st, cfg.DataDir, log, certs.WithOnNodesChanged(func(nodeIDs []int64) {
			if h != nil {
				for _, nid := range nodeIDs {
					h.NotifyConfigChanged(nid)
				}
			}
		}))
	}
	if s.backup == nil && cfg != nil && st != nil {
		onRestored := func() {
			if st != nil {
				st.InvalidateTimezoneCache()
			}
			if h != nil {
				h.ResetLastActiveTouch()
				h.KickAll()
			}
			if authSvc != nil {
				authSvc.OnDatabaseRestored(context.Background())
			}
		}
		s.backup = backup.NewService(st, cfg.DataDir, log, backup.WithOnRestored(onRestored))
	}
	if s.subLimiter == nil {
		s.subLimiter = newSubRateLimiter(subRateLimitMax, subRateLimitWindow, nil)
	}
	if s.subIPLimiter == nil {
		s.subIPLimiter = newSubRateLimiter(subIPRateLimitMax, subRateLimitWindow, nil)
	}
	if s.subSec == nil {
		var nowFn func() time.Time
		maxCap := subRateLimitMaxEntries
		if s.subIPLimiter != nil {
			nowFn = s.subIPLimiter.now
			maxCap = s.subIPLimiter.maxEntries
		}
		s.subSec = newSubSecurityManager(st, log, nowFn, maxCap)
	}
	if s.subLeak == nil {
		s.subLeak = newSubLeakDetector()
	}
	if s.userBatch == nil {
		s.userBatch = newUserBatchManager()
	}
	if s.writeBarrier == nil {
		s.writeBarrier = newRestoreWriteBarrier(log)
	}
	if s.bgJobs == nil {
		s.bgJobs = newRestoreBgJobTracker(baseCtx, log)
	}
	if s.sensitiveLimiter == nil {
		s.sensitiveLimiter = auth.NewRateLimiter(5, 5*time.Minute, nil)
	}
	if s.loginAudit == nil {
		s.loginAudit = newLoginAuditThrottler(loginAuditThrottleWindow, loginAuditThrottleMaxKeys)
	}
	if s.alerts == nil && cfg != nil && st != nil {
		s.alerts = alerts.NewService(st, cfg.DataDir, log)
	}
	if s.routingCrypto == nil && cfg != nil && st != nil {
		s.routingCrypto = routing.NewCryptoManager(st, cfg.DataDir, log)
	}
	if s.geoSvc == nil && cfg != nil && st != nil {
		s.geoSvc = routing.NewGeoService(st, cfg.DataDir, log, nil)
	}
	if s.releaseSync == nil && cfg != nil && st != nil {
		s.releaseSync = releasesync.New(st, cfg.DataDir, log)
	}
	if s.updateCheck == nil && st != nil {
		s.updateCheck = updatecheck.New(st, log)
	}
	if s.warpClient == nil {
		s.warpClient = &routing.WarpClient{}
	}
	if s.plans == nil && st != nil {
		s.plans = plans.NewService(st, log,
			plans.WithOnNodeChanged(func(nid int64) {
				if h != nil {
					h.NotifyConfigChanged(nid)
				}
			}),
			plans.WithOnKillUserOnNode(func(nid, uid int64) {
				if h != nil {
					_ = h.Send(nid, wire.TypeConnKill, wire.ConnKill{UserID: uid})
				}
			}),
		)
	}
	if s.plans != nil {
		s.plans.SetOnPlanStatusChanged(s.schedulePlanAccessRulesPush)
	}
	if s.warpMgr == nil && st != nil && s.routingCrypto != nil {
		s.warpMgr = routing.NewWarpManager(st, s.routingCrypto, s.warpClient, log, func(ctx context.Context, nodeID int64) {
			s.applyChange(ctx, nodeID)
		})
	}
	if len(s.nodeTokenKey) == 0 && cfg != nil && cfg.DataDir != "" {
		if mk, err := auth.LoadOrCreateSecretKey(cfg.DataDir); err == nil {
			s.nodeTokenKey = auth.DeriveSubKey(mk, "node-token")
		} else if log != nil {
			log.Warn("load secret key for node token encryption failed", "err", err)
		}
	}
	if s.ipBlock == nil {
		s.ipBlock = newIPBlockManager(cfg, st, h, log, s.ipBlockNow)
		if s.ipBlockDebounce > 0 {
			s.ipBlock.debounce = s.ipBlockDebounce
		}
		s.ipBlock.initRevision(context.Background())
	}
	if s.ipList == nil {
		dataDir := ""
		if cfg != nil {
			dataDir = cfg.DataDir
		}
		s.ipList = newIPListManager(st, h, s.ipgeo, dataDir, log, s.ipBlockNow)
		if s.ipBlockDebounce > 0 {
			s.ipList.debounce = s.ipBlockDebounce
		}
		s.ipList.initRevision(context.Background())
	}
	if s.portGuard == nil {
		s.portGuard = newPortGuardManager(st, h, log, s.ipBlockNow)
	}
	if s.topology == nil {
		s.topology = newTopologyManager()
	}
	s.ipBlock.sources = s.sourceIndex
	if h != nil {
		h.SetRelayDNS(s.relayDNS)
	}
	if s.extSub == nil {
		dataDir := ""
		if cfg != nil {
			dataDir = cfg.DataDir
		}
		s.extSub = extsub.NewService(st, dataDir, log)
	}
	if s.extSub != nil && s.bgJobs != nil {
		s.extSub.SetBgJobStarter(s.bgJobs.TryStart)
	}
	if h != nil && st != nil {
		h.SetOnNodePublicIP(func(ctx context.Context, nodeID int64) {
			s.BackfillInboundNamesForNode(ctx, nodeID)
			if s.ipBlock != nil {
				s.ipBlock.SchedulePushAll()
			}
		})
		h.SetOnAgentOnline(func(ctx context.Context, nodeID int64) {
			s.pushAccessRulesToNode(ctx, nodeID)
			if s.ipBlock != nil {
				s.ipBlock.PushNodeNow(ctx, nodeID)
			}
			if s.ipList != nil {
				s.ipList.OnNodeOnline(ctx, nodeID)
			}
		})
		h.SetOnPortGuardOnline(func(nodeID int64) {
			if s.portGuard != nil {
				s.portGuard.OnNodeOnline(context.Background(), nodeID)
			}
		})
		h.SetOnIPBlockReport(func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPBlockReport) {
			if s.ipBlock != nil {
				s.ipBlock.HandleReport(ctx, nodeID, nodeName, rep)
			}
		})
		h.SetOnIPListReport(func(ctx context.Context, nodeID int64, nodeName string, rep wire.IPListReport) {
			if s.ipList != nil {
				s.ipList.HandleReport(ctx, nodeID, nodeName, rep)
			}
		})
		h.SetOnPortGuardReport(func(ctx context.Context, nodeID int64, nodeName string, rep wire.PortGuardReport) {
			if s.portGuard != nil {
				s.portGuard.HandleReport(ctx, nodeID, nodeName, rep)
			}
		})
		h.SetOnLogReport(func(ctx context.Context, nodeID int64, nodeName, agentVersion string, rep wire.LogReport) {
			for _, it := range rep.Items {
				entry := errlog.Entry{
					Source:       store.ErrorSourceAgent,
					AgentVersion: agentVersion,
					NodeID:       nodeID,
					NodeName:     nodeName,
					Level:        it.Level,
					Component:    it.Component,
					Message:      it.Message,
					Count:        it.Count,
					FirstAt:      it.FirstAt,
					LastAt:       it.LastAt,
					Detail:       it.Detail,
				}
				if s.errCollector != nil {
					s.errCollector.Record(entry)
				}
			}
		})
	}
	if s.ipgeo != nil && st != nil {
		s.ipgeo.SetOnUpdated(func() {
			s.BackfillAllInboundNames(context.Background())
		})
		if s.ipList != nil {
			s.ipgeo.AddOnUpdated(func() {
				s.ipList.OnIPGeoUpdated()
			})
		}
	}
	if st != nil {
		s.BackfillAllInboundNames(context.Background())
	}
	if s.portal == nil {
		dataDir := ""
		if cfg != nil {
			dataDir = cfg.DataDir
		}
		s.portal = newPortalManager(dataDir, authSvc.BcryptCost())
	}
	if s.statusPage == nil {
		s.statusPage = newStatusPageManager(nil)
	}
	s.initAdminPath(context.Background())
	s.initStatusPage(context.Background())
	s.diagSem = make(chan struct{}, diagMaxConcurrent)
	s.exportSem = make(chan struct{}, exportMaxConcurrent)
	s.sseLimiter = newSSEConnLimiter(sseMaxTotal, sseMaxPerIP)
	if s.backup != nil {
		// R2-06/N18：恢复前先停止接收并排空所有写请求、登录签发与门户写操作。
		if s.writeBarrier != nil {
			s.backup.AddRestoreBarrier(s.writeBarrier.BeginMaintenance, s.writeBarrier.EndMaintenance)
		}
		// N07：恢复前取消并排空旧数据库代次启动的有状态后台作业（如批量升级）。
		if s.bgJobs != nil {
			s.backup.AddRestoreBarrier(s.bgJobs.BeginMaintenance, s.bgJobs.EndMaintenance)
		}
		// H04：恢复与批量任务共用维护屏障（先禁止新批次、等在途批次退出再换库）。
		if s.userBatch != nil {
			s.backup.AddRestoreBarrier(s.userBatch.BeginMaintenance, s.userBatch.EndMaintenance)
		}
		// H03：在开放新库连接池前的同一屏障内清空内存鉴权缓存与挑战，避免新库开放瞬间旧缓存命中。
		s.backup.AddBeforeResume(func() {
			if s.auth != nil {
				s.auth.ClearMemoryStateOnRestore()
			}
			if s.portal != nil {
				s.portal.Reset()
			}
			if s.userBatch != nil {
				s.userBatch.Reset()
			}
			if s.topology != nil {
				s.topology.resetForRestore()
			}
			if s.hub != nil {
				s.hub.ResetLastActiveTouch()
				s.hub.KickAll()
			}
		})
		s.backup.AddOnRestored(func() {
			s.OnDatabaseRestored(s.baseCtx)
		})
	}
	s.handler = s.routes()
	s.http = &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
		IdleTimeout:       120 * time.Second,
	}
	return s
}

// Handler 返回完整的 HTTP 处理器（用于测试）。
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// 认证
	mux.HandleFunc("GET /api/auth/setup", s.handleGetSetupStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleSetupAdmin)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/auth/me", s.handleMe)
	mux.HandleFunc("PUT /api/auth/password", s.handleChangePassword)
	mux.HandleFunc("GET /api/auth/sessions", s.handleListSessions)
	mux.HandleFunc("DELETE /api/auth/sessions/{id}", s.handleRevokeSession)
	mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.handleRevokeOtherSessions)
	s.registerAuthTOTPRoutes(mux)

	// 元信息
	mux.HandleFunc("GET /api/meta", s.handleMeta)

	// 节点
	mux.HandleFunc("GET /api/nodes", s.handleListNodes)
	mux.HandleFunc("POST /api/nodes", s.handleCreateNode) // 返回一次性明文令牌与安装命令
	mux.HandleFunc("GET /api/nodes/{id}", s.handleGetNode)
	mux.HandleFunc("PUT /api/nodes/reorder", s.handleReorderNodes)
	mux.HandleFunc("PUT /api/nodes/{id}", s.handleUpdateNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.handleDeleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/token", s.handleResetNodeToken) // 重置节点令牌
	mux.HandleFunc("GET /api/nodes/{id}/status", s.handleNodeStatus)     // 最近心跳与 config.result
	mux.HandleFunc("GET /api/nodes/metrics", s.handleBatchNodeMetrics)   // 批量查询多节点最近 60 分钟心跳指标（WEB-08）
	mux.HandleFunc("GET /api/nodes/{id}/metrics", s.handleNodeMetrics)   // 最近 60 分钟心跳指标
	mux.HandleFunc("POST /api/nodes/{id}/resync", s.handleResyncNode)    // 手动重新下发配置
	mux.HandleFunc("GET /api/nodes/{id}/conns", s.handleNodeConns)       // conn.list
	mux.HandleFunc("POST /api/nodes/{id}/conns/kill", s.handleNodeConnsKill)
	mux.HandleFunc("GET /api/nodes/{id}/quota", s.handleGetNodeQuota)
	mux.HandleFunc("POST /api/nodes/{id}/quota/reset", s.handleResetNodeQuota)
	mux.HandleFunc("GET /api/nodes/{id}/random-port", s.handleRandomNodePort)
	mux.HandleFunc("GET /api/nodes/{id}/check-port", s.handleCheckNodePort)

	// 入站
	mux.HandleFunc("GET /api/inbounds", s.handleListAllInbounds)
	mux.HandleFunc("PUT /api/inbounds/reorder", s.handleReorderInbounds)
	mux.HandleFunc("GET /api/nodes/{id}/inbounds", s.handleListNodeInbounds)
	mux.HandleFunc("POST /api/nodes/{id}/inbounds", s.handleCreateInbound)
	mux.HandleFunc("GET /api/inbounds/{id}", s.handleGetInbound)
	mux.HandleFunc("GET /api/inbounds/{id}/socks-accounts", s.handleListInboundSocksAccounts)
	mux.HandleFunc("PUT /api/inbounds/{id}", s.handleUpdateInbound)
	mux.HandleFunc("DELETE /api/inbounds/{id}", s.handleDeleteInbound)
	mux.HandleFunc("POST /api/inbounds/reality-keypair", s.handleRealityKeypair)     // 生成 x25519 密钥对
	mux.HandleFunc("POST /api/inbounds/vless-enc-keypair", s.handleVLESSEncKeypair)  // 生成 VLESS Encryption 服务端/客户端密钥串
	mux.HandleFunc("POST /api/inbounds/anytls-selfsigned", s.handleAnyTLSSelfSigned) // 生成 AnyTLS 自签证书

	// 端口转发（F1 / F1b）
	mux.HandleFunc("GET /api/forwards", s.handleListForwards)
	mux.HandleFunc("POST /api/forwards", s.handleCreateForward)
	mux.HandleFunc("GET /api/forwards/{id}", s.handleGetForward)
	mux.HandleFunc("PUT /api/forwards/{id}", s.handleUpdateForward)
	mux.HandleFunc("DELETE /api/forwards/{id}", s.handleDeleteForward)
	mux.HandleFunc("POST /api/forwards/{id}/enable", s.handleSetForwardEnabled(true))
	mux.HandleFunc("POST /api/forwards/{id}/disable", s.handleSetForwardEnabled(false))
	mux.HandleFunc("GET /api/forwards/{id}/traffic", s.handleForwardTraffic)
	mux.HandleFunc("GET /api/forwards/{id}/conn-logs", s.handleForwardConnLogs)
	mux.HandleFunc("GET /api/forward-conn-logs", s.handleAllForwardConnLogs)

	// 中转入口（F1b / NF2 多层转发）
	mux.HandleFunc("GET /api/inbounds/{id}/relays", s.handleListInboundRelays)
	mux.HandleFunc("POST /api/inbounds/{id}/relays", s.handleCreateInboundRelays)
	mux.HandleFunc("GET /api/inbounds/{id}/relays/port-suggest", s.handleSuggestRelayPorts)
	mux.HandleFunc("POST /api/forwards/{id}/relays", s.handleCreateChainedRelays)
	mux.HandleFunc("GET /api/forwards/{id}/relays/port-suggest", s.handleSuggestChainedRelayPorts)

	// 外部入口（EXTENTRY）
	s.registerExtEntryRoutes(mux)

	// 订阅节点
	s.registerSubNodeRoutes(mux)

	// 用户
	mux.HandleFunc("GET /api/users", s.handleListUsers)
	mux.HandleFunc("POST /api/users", s.handleCreateUser)
	mux.HandleFunc("POST /api/users/batch", s.handleBatchUsers)
	mux.HandleFunc("GET /api/users/{id}/access", s.handleUserAccess)
	mux.HandleFunc("GET /api/users/{id}/access/export.csv", s.handleUserAccessExportCSV)
	mux.HandleFunc("GET /api/users/{id}", s.handleGetUser)
	mux.HandleFunc("PUT /api/users/{id}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)
	mux.HandleFunc("PUT /api/users/{id}/socks-credentials", s.handleUpdateUserSocksCredentials)
	mux.HandleFunc("POST /api/users/{id}/reset-credentials", s.handleResetUserCredentials)
	mux.HandleFunc("POST /api/users/{id}/reset-sub-token", s.handleResetUserSubToken)

	// 统计 / 日志 / 设置
	mux.HandleFunc("GET /api/conns", s.handleListAllConns)
	mux.HandleFunc("GET /api/stats/overview", s.handleStatsOverview)
	mux.HandleFunc("GET /api/stats/sub-nodes", s.handleStatsSubNodes) // ?range=today|7d|month
	mux.HandleFunc("GET /api/stats/traffic", s.handleStatsTraffic)     // ?user_id=&node_id=&inbound_id=&group_by=&from=&to=&granularity=hour|day
	s.registerTrafficDimensionRoutes(mux)
	s.registerAccessStatsRoutes(mux)
	mux.HandleFunc("GET /api/audit-logs", s.handleListAuditLogs)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handlePutSettings)
	mux.HandleFunc("POST /api/settings/cloudflare-ips/update", s.handleUpdateCloudflareIPs)
	s.registerBackupRoutes(mux)
	s.registerProbeRoutes(mux)
	s.registerTopologyRoutes(mux)
	s.registerIPGeoRoutes(mux)
	s.registerUpgradeRoutes(mux)
	s.registerUpdateRoutes(mux)
	s.registerCertRoutes(mux)
	s.registerLogRoutes(mux)
	s.registerSystemLogRoutes(mux)
	s.registerInstallRoutes(mux)
	s.registerRoutingRoutes(mux)
	s.registerPlanRoutes(mux)
	s.registerAlertRoutes(mux)
	s.registerConfigHistoryRoutes(mux)
	s.registerSubLeakRoutes(mux)
	s.registerV9BRoutes(mux)
	s.registerV9CRoutes(mux)
	s.registerIPBlockRoutes(mux)
	s.registerIPListRoutes(mux)
	s.registerPortGuardRoutes(mux)
	s.registerDiagRoutes(mux)
	s.registerPortalRoutes(mux)
	s.registerExtSourceRoutes(mux)

	// 状态页公开接口（STATUSPAGE1）
	mux.HandleFunc("GET /status.json", s.handleStatusJSON)

	// Agent / 订阅
	mux.HandleFunc("GET "+wire.AgentWSPath, func(w http.ResponseWriter, r *http.Request) {
		if s.StatusPageEnabled() && !s.isValidAgentWSRequest(r) {
			s.writeFake404(w, r)
			return
		}
		s.hub.ServeWS(w, r, clientIPString(r))
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if s.StatusPageEnabled() {
			s.writeFake404(w, r)
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "not found")
	})
	s.registerSubscriptionRoutes(mux)

	// 健康检查（须同时满足真实 TCP 对端为回环且解析出的客户端 IP 为回环，
	// 既防止外部直连/跨代理伪造 X-Forwarded-For: 127.0.0.1，又防止单镜像内置 Nginx 将外网 /healthz 经 127.0.0.1 转发后误放行）
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.store != nil && s.store.UnavailableError() != nil {
			if s.StatusPageEnabled() && !(remoteAddr(r).IsLoopback() && ClientIP(r).IsLoopback()) {
				s.writeFake404(w, r)
				return
			}
			writeError(w, http.StatusServiceUnavailable, "database_unavailable", "database is unavailable after failed restore rollback")
			return
		}
		if s.StatusPageEnabled() {
			if remoteAddr(r).IsLoopback() && ClientIP(r).IsLoopback() {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok\n"))
				return
			}
			s.writeFake404(w, r)
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	// 其他所有路径由状态页/SPA/404 统一分发
	mux.HandleFunc("/", s.handleFallbackRoute)

	var h http.Handler = mux
	h = s.withBodyLimit(h)
	h = s.withAPIGuard(h)
	h = s.withAdminPath(h)
	h = s.withRecover(h)
	h = s.withRequestLog(h)
	h = s.withRealIP(h)
	return h
}

// parseCursorPagination 解析基于 before_id 的游标分页参数（limit 与 before_id）。
func parseCursorPagination(r *http.Request, defaultLimit int) (limit int, beforeID int64, errMsg string) {
	q := r.URL.Query()
	limit = defaultLimit
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return 0, 0, "invalid limit"
		}
		limit = v
	}
	if raw := q.Get("before_id"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return 0, 0, "invalid before_id"
		}
		beforeID = v
	}
	return limit, beforeID, ""
}

// OnDatabaseRestored 在数据库恢复后刷新所有服务端内存态缓存（admin_path、门户、订阅安全/泄露、诊断缓存、可信反代）。
func (s *Server) OnDatabaseRestored(ctx context.Context) {
	if ctx == nil || ctx.Err() != nil {
		ctx = context.Background()
	}
	// R2-16：与 handlePutSettings / restoreSettingFromHistory 共用 settingsMu 和带提交版本的发布函数，
	// 避免整库恢复与并发设置写入交错导致数据库与运行态不一致。
	s.settingsMu.Lock()
	snap := runtimeSettingsSnapshot{
		UpdateAdminPath:  true,
		AdminPath:        s.readAdminPathFromStore(ctx),
		ReloadStatusPage: true,
	}
	if s.store != nil && s.cfg != nil {
		tp, autoEnabled, cfEnabled := s.readTrustedProxiesFromStore(ctx)
		snap.UpdateTrustedProxies = true
		snap.TrustedProxies = tp
		snap.TrustedProxiesAuto = autoEnabled
		snap.TrustedProxiesCF = cfEnabled
	}
	ver := s.nextRuntimeSettingsVersion()
	s.publishRuntimeSettings(ctx, ver, snap)
	s.settingsMu.Unlock()

	if s.portal != nil {
		s.portal.Reset()
	}
	if s.extSub != nil {
		s.extSub.ResetOnRestore()
	}
	if s.loginAudit != nil {
		s.loginAudit.Reset()
	}
	if s.userBatch != nil {
		s.userBatch.Reset()
	}
	if s.store != nil {
		if err := s.store.ClearUserBatchRequests(ctx); err != nil {
			s.log.Warn("clear user_batch_requests after restore failed", "err", err)
		}
	}
	if s.subSec != nil {
		s.subSec.Reload(ctx)
	}
	if s.subLeak != nil {
		s.subLeak.invalidateNodeCache()
	}
	if s.diagCache != nil {
		s.diagCache.Clear()
	}
	if s.ipBlock != nil {
		s.ipBlock.ResetState(ctx)
		s.ipBlock.SchedulePushAll()
	}
	if s.ipList != nil {
		s.ipList.OnDatabaseRestored(ctx)
	}
	if s.portGuard != nil {
		s.portGuard.OnDatabaseRestored(ctx)
	}
}

func (s *Server) Run(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.log.Info("http listening", "addr", ln.Addr().String(), "base_path", s.cfg.BasePath, "admin_path", s.AdminPath())
	if s.ipBlock != nil {
		s.ipBlock.StartExpiryWatcher(s.baseCtx, &s.bgWg)
		defer s.ipBlock.Stop()
	}
	if s.ipList != nil {
		s.ipList.Start(s.baseCtx, &s.bgWg)
		defer s.ipList.Stop()
	}
	if s.extSub != nil {
		s.extSub.Start(s.baseCtx)
		defer s.extSub.Stop()
	}
	defer s.stopDebugResetTimer()
	errc := make(chan error, 1)
	go func() { errc <- s.http.Serve(ln) }()
	select {
	case <-ctx.Done():
		s.baseCancel()
		s.hub.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := s.http.Shutdown(shutCtx)
		s.waitBgTasks()
		return err
	case err := <-errc:
		s.baseCancel()
		s.waitBgTasks()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

const defaultBgShutdownTimeout = 15 * time.Second

func (s *Server) waitBgTasks() {
	timeout := s.bgShutdownTimeout
	if timeout <= 0 {
		timeout = defaultBgShutdownTimeout
	}
	done := make(chan struct{})
	go func() {
		s.bgWg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		if s.log != nil {
			s.log.Error("background tasks did not finish before shutdown timeout", "timeout", timeout)
		}
	}
}

// ---------- 真实 IP ----------

type ctxKey int

const ctxClientIP ctxKey = iota

// withRealIP 仅当直连来源在 trusted_proxies 中时才采信 X-Real-IP / X-Forwarded-For（取最右侧不可信地址）。
func (s *Server) withRealIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := remoteAddr(r)
		if ip.IsValid() && s.cfg.IsTrustedProxy(ip) {
			if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
				xff := strings.Join(xffVals, ",")
				parts := strings.Split(xff, ",")
				for i := len(parts) - 1; i >= 0; i-- {
					raw := strings.TrimSpace(parts[i])
					if raw == "" {
						continue
					}
					a, err := netip.ParseAddr(raw)
					if err != nil {
						break
					}
					ip = a.Unmap()
					if !s.cfg.IsTrustedProxy(ip) {
						break
					}
				}
			} else if xr := r.Header.Get("X-Real-IP"); xr != "" {
				if a, err := netip.ParseAddr(strings.TrimSpace(xr)); err == nil {
					ip = a.Unmap()
				}
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxClientIP, ip.Unmap())))
	})
}

func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// ClientIP 返回经过可信反代修正后的客户端 IP。
func ClientIP(r *http.Request) netip.Addr {
	ip, _ := r.Context().Value(ctxClientIP).(netip.Addr)
	return ip
}

func clientIPString(r *http.Request) string {
	ip := ClientIP(r)
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// ---------- 响应 ----------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, errCode, msg string) {
	errObj := map[string]string{"code": errCode, "message": msg}
	if code >= 500 {
		if reqID := w.Header().Get("X-Request-Id"); reqID != "" {
			errObj["request_id"] = reqID
		}
	}
	writeJSON(w, code, map[string]any{"error": errObj})
}
