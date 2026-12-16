// Package manager 负责 Agent 侧入站配置差异计算、热更新、重建与 applied.json 持久化。
package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/agent/decoy"
	"zproxy/internal/agent/forward"
	"zproxy/internal/agent/geodata"
	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/ondemand"
	"zproxy/internal/agent/portguard"
	"zproxy/internal/agent/snell"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/outbound/direct"
	obmgr "zproxy/internal/core/outbound/manager"
	"zproxy/internal/core/proto/socks5"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

type certUpdater interface {
	UpdateCertificate(certPEM, keyPEM string) error
}

type managedInbound struct {
	spec    wire.InboundSpec
	inbound core.Inbound
}

type Manager struct {
	dataDir     string
	appliedPath string
	log         *slog.Logger

	outbound  *direct.Outbound
	outbounds *obmgr.Manager
	geoCache  atomic.Pointer[geodata.Cache]
	stats     *stats.Stats
	tracker   *tracker.Tracker
	router    *router.Router
	nftMgr    *nft.Manager
	snellMgr  *snell.Manager
	decoyMgr  *decoy.Manager
	forwards   *forward.Manager
	accessLog  atomic.Pointer[accesslog.Logger]
	fdStore    *upgrade.FDStore
	ipBlocker    *ipblock.Blocker
	ipBlockNFT   *nft.IPBlockManager
	ipListNFT    *nft.IPListManager
	portGuardNFT *nft.PortGuardManager
	pgScanner    *portguard.Scanner

	pgMu                   sync.Mutex
	pgSyncMu               sync.Mutex
	pgDisk                 portGuardDiskState
	pgHasDiskRecord        bool
	pgPersistedState       string // M27: 最近一次成功落盘的状态（用于与内核状态区分上报）
	pgPersistError         string // M27: 最近一次持久化失败原因
	pgRuntimeSafeOffPath   string // B-04: 可选覆盖运行期 tmpfs 安全标记路径（默认 /run/zproxy-agent/portguard.safe-off）
	pgMonoDeadline         time.Time
	pgRenewDur             time.Duration
	pgLastLeaseUnix        atomic.Int64
	pgNeedDeleteRetry      atomic.Bool
	pgExtraTCP             []int
	pgExtraUDP             []int
	pgTempRelayProbeTCP    int
	pgPendingDrops         []wire.PortGuardDrop
	pgTickDur              time.Duration
	pgLoop                 ondemand.Loop
	onPortGuardStateChange func()

	ipBlockSyncMu       sync.Mutex
	ipBlockRepMu        sync.Mutex
	pendingIPBlockRep   *wire.IPBlockReport
	nftSyncMu           sync.Mutex
	onlineIPPolicyMu         sync.Mutex
	onlineIPPolicyRev        atomic.Int64
	onlineIPPolicyGen        uint64
	applySnellOnlineIPPolicy func(context.Context, wire.OnlineIPPolicy) error // 测试可注入 Snell nft 应用钩子（R2-14）
	applyMu                  sync.Mutex                                       // FA-A-M09：串行化 Apply 含 pgExtra 预放行生命周期
	closed              atomic.Bool
	nftSyncWG           sync.WaitGroup
	ipBlockNextExpiry   atomic.Int64
	ipBlockLastSyncUnix atomic.Int64
	ipBlockRetryMu      sync.Mutex
	ipBlockNeedRetry    bool
	ipBlockRetryAt      time.Time
	ipBlockBackoff      time.Duration
	ipBlockLeaseDur     time.Duration
	ipBlockRenewDur     time.Duration
	ipBlockTickDur      time.Duration
	ipBlockLoop         ondemand.Loop
	portHopTickDur      time.Duration
	portHopLoop         ondemand.Loop
	onRuntimeWarnChange func()

	ipListSyncMu        sync.Mutex
	ipListLastLeaseUnix atomic.Int64
	ipListRetryMu       sync.Mutex
	ipListNFTNeedRetry  bool
	ipListNFTRetryAt    time.Time
	ipListNFTBackoff    time.Duration
	ipListWorkMu        sync.Mutex
	ipListQueued        *wire.IPListApply
	ipListActiveRev     int64
	ipListCurCancel     context.CancelFunc
	ipListWakeCh        chan struct{}
	ipListWorkerStop    context.CancelFunc
	ipListWorkerDone    chan struct{}
	ipListStateMu       sync.Mutex
	ipListDLCfg         ipListDownloadCfg
	ipListAppliedRev    int64
	ipListReportedRev   int64
	ipListItems         []nft.IPListSyncItem
	ipListState         string
	ipListErr           string
	ipListPendingApply  *wire.IPListApply
	ipListDLBackoff     time.Duration
	ipListDLRetryAt     time.Time
	ipListLastSentState string
	ipListLastSentRev   int64
	ipListLastSentErr   string
	onIPListStateChange func()

	mu               sync.Mutex
	inbounds         map[string]*managedInbound
	drainingInbounds []core.Inbound
	lastRouting  *wire.RoutingSpec
	lastGeoData  *wire.GeoDataSpec
	lastDNS      []string
	lastApplyRes      wire.ConfigResult
	hasApplyRes       bool
	pendingAppliedCfg *wire.ConfigApply // R2-20：运行态已成功但 applied.json 持久化失败时暂存，供单独重试
	revision          atomic.Int64      // 已成功落盘 applied.json 的版本号（重启可恢复）
	runtimeRev        atomic.Int64      // 运行态已生效的版本号
	receivedRev       atomic.Int64
}

func New(dataDir string, log *slog.Logger) *Manager {
	out := direct.New(direct.Config{BlockPrivateIP: true})
	om := obmgr.New(out, log)
	st := stats.New()
	tr := tracker.New()
	rt := router.New(out, tr, st, log)
	rt.SetOutboundResolver(om)

	nftMgr := nft.New(log)
	ipBlockPath := ""
	if dataDir != "" {
		ipBlockPath = filepath.Join(dataDir, "ip-blocks.json")
	}
	ib := ipblock.New(ipBlockPath)
	ibNFT := nft.NewIPBlockManager(log)
	ilNFT := nft.NewIPListManager(log)
	pgNFT := nft.NewPortGuardManager(log)
	rt.SetIPBlocker(ib)

	snellMgr := snell.NewManager(dataDir, snell.BinPaths{
		V5: "/usr/local/bin/snell-server-v5",
		V6: "/usr/local/bin/snell-server-v6",
	}, nftMgr, st, log)
	snellMgr.SetIPBlocker(ib)

	fwdMgr := forward.NewManager(tr, log)
	fwdMgr.SetIPBlocker(ib)

	leaseDur := resolveIPBlockLeaseDuration()
	ibNFT.SetLeaseDuration(leaseDur)
	ilNFT.SetLeaseDuration(leaseDur)
	renewDur, tickDur := ipBlockLoopTimings(leaseDur)
	pgLeaseDur := resolvePortGuardLeaseDuration()
	pgNFT.SetLeaseDuration(pgLeaseDur)
	pgRenewDur, _ := ipBlockLoopTimings(pgLeaseDur)

	m := &Manager{
		dataDir:         dataDir,
		appliedPath:     filepath.Join(dataDir, "applied.json"),
		log:             log,
		outbound:        out,
		outbounds:       om,
		stats:           st,
		tracker:         tr,
		router:          rt,
		nftMgr:          nftMgr,
		snellMgr:        snellMgr,
		decoyMgr:        decoy.NewManager(log),
		forwards:        fwdMgr,
		ipBlocker:       ib,
		ipBlockNFT:      ibNFT,
		ipListNFT:       ilNFT,
		portGuardNFT:    pgNFT,
		pgScanner:       portguard.DefaultScanner(),
		pgRenewDur:      pgRenewDur,
		ipBlockLeaseDur: leaseDur,
		ipBlockRenewDur: renewDur,
		ipBlockTickDur:  tickDur,
		ipListWakeCh:    make(chan struct{}, 1),
		inbounds:        make(map[string]*managedInbound),
	}
	// portguard 1s 轮询与 ipblock 维护循环均按需启动（仅在启用/有条目/需重试时运行），空载零唤醒。
	m.startIPListWorker()
	return m
}

// SetAccessLogger 绑定连接级访问日志记录器（通过 tracker.SetOnClose 覆盖所有内置/Xray/Hysteria2 引擎，并注入 Snell 审计器）。
func (m *Manager) SetAccessLogger(al *accesslog.Logger) {
	m.accessLog.Store(al)
	if al != nil {
		m.tracker.SetOnClose(al.Log)
	} else {
		m.tracker.SetOnClose(nil)
	}
	if m.snellMgr != nil {
		m.snellMgr.SetAccessLogger(al)
	}
}

// QueryAccessLog 在本地 JSONL 访问日志上执行按用户筛选或按注册域/按天聚合查询（NF3 / ALS1）。
func (m *Manager) QueryAccessLog(ctx context.Context, req wire.AccessLogQuery) wire.AccessLogQueryResp {
	al := m.accessLog.Load()
	if al == nil {
		switch req.GroupBy {
		case "domain":
			return wire.AccessLogQueryResp{Domains: []wire.AccessLogDomainAgg{}}
		case "day":
			return wire.AccessLogQueryResp{Days: []wire.AccessLogDayAgg{}}
		default:
			return wire.AccessLogQueryResp{Entries: []wire.AccessLogEntry{}}
		}
	}
	return al.Query(ctx, req)
}

// AccessLogStats 返回本地访问日志目录占用字节数与天数（内部带 10 分钟缓存，ALS1）。
func (m *Manager) AccessLogStats() (uint64, int) {
	al := m.accessLog.Load()
	if al == nil {
		return 0, 0
	}
	return al.DiskStats()
}

// CurrentConfigResult 返回最近一次配置应用结果叠加当前运行期告警后的快照（用于运行期告警上报与清除）。
func (m *Manager) CurrentConfigResult() (wire.ConfigResult, bool) {
	m.mu.Lock()
	if !m.hasApplyRes {
		m.mu.Unlock()
		return wire.ConfigResult{}, false
	}
	res := m.lastApplyRes
	baseErrs := make([]wire.InboundError, 0, len(m.lastApplyRes.Errors))
	for _, e := range m.lastApplyRes.Errors {
		if e.Tag == "nft:port_hops" {
			continue
		}
		baseErrs = append(baseErrs, e)
	}
	sm := m.snellMgr
	nm := m.nftMgr
	m.mu.Unlock()

	if sm != nil {
		if rtWarns := sm.RuntimeWarnings(); len(rtWarns) > 0 {
			baseErrs = append(baseErrs, rtWarns...)
		}
	}
	if nm != nil {
		if ph := nm.PortHopStatus(); ph.Pending && !ph.Unavailable && !ph.NoPermission {
			baseErrs = append(baseErrs, wire.InboundError{
				Tag:   "nft:port_hops",
				Error: fmt.Sprintf("warning: port hopping stale chain reconciliation pending (failures=%d): %s", ph.Failures, ph.LastError),
			})
		}
	}
	res.Errors = baseErrs
	return res, true
}

func (m *Manager) Stats() *stats.Stats { return m.stats }

// SnellSniffStatus 返回节点 Snell 透明协议识别的理论能力与当前运行状态（N11）。
func (m *Manager) SnellSniffStatus() *wire.SnellSniffStatus {
	if m == nil || m.snellMgr == nil {
		return nil
	}
	return m.snellMgr.SniffStatus()
}
func (m *Manager) Tracker() *tracker.Tracker  { return m.tracker }
func (m *Manager) Forwards() *forward.Manager { return m.forwards }
func (m *Manager) Revision() int64            { return m.revision.Load() }
func (m *Manager) RuntimeRevision() int64     { return m.runtimeRev.Load() }

// RetryPersistApplied 仅重试将运行态已生效的配置落盘到 applied.json，不干扰正在运行的入站监听（R2-20）。
// 返回 (ConfigResult, persisted)；若当前无待补落盘配置返回 (zero, false)。
func (m *Manager) RetryPersistApplied() (wire.ConfigResult, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pendingAppliedCfg == nil {
		return wire.ConfigResult{}, false
	}
	cfg := *m.pendingAppliedCfg
	if err := m.saveApplied(cfg); err != nil {
		res := wire.ConfigResult{
			Revision: cfg.Revision,
			OK:       false,
			Errors: []wire.InboundError{{
				Tag:   "applied.json",
				Error: fmt.Sprintf("persist applied.json failed: %v", err),
			}},
		}
		m.lastApplyRes = res
		m.hasApplyRes = true
		return res, false
	}
	m.pendingAppliedCfg = nil
	m.revision.Store(cfg.Revision)
	res := wire.ConfigResult{
		Revision: cfg.Revision,
		OK:       true,
	}
	m.lastApplyRes = res
	m.hasApplyRes = true
	return res, true
}

// LoadApplied 在启动时从 DataDir/applied.json 恢复上次已应用的配置。
func (m *Manager) LoadApplied(ctx context.Context) error {
	b, err := os.ReadFile(m.appliedPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("manager: read applied.json: %w", err)
	}
	var cfg wire.ConfigApply
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("manager: parse applied.json: %w", err)
	}
	res := m.Apply(ctx, cfg)
	if !res.OK {
		m.log.Warn("restored applied.json with inbound errors", "revision", cfg.Revision, "errors", len(res.Errors))
		for _, ie := range res.Errors {
			m.log.Warn("restored applied.json inbound error", "revision", cfg.Revision, "inbound", ie.Tag, "err", ie.Error)
		}
	} else {
		m.log.Info("restored applied.json", "revision", cfg.Revision, "inbounds", len(cfg.Inbounds))
	}
	return nil
}

// Apply 计算期望配置与当前状态的差异，按需新增、关闭、热更新用户或重建入站。
func (m *Manager) Apply(ctx context.Context, cfg wire.ConfigApply) wire.ConfigResult {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	// 端口防护：先将期望端口存入 Manager.pgExtra 并同步放行，再启动新监听（防止 Apply 期间并发 Sync 抹掉预放行端口）
	pgExtraCleared := false
	clearPGExtraOnce := func() {
		if !pgExtraCleared && m.portGuardNFT != nil {
			pgExtraCleared = true
			m.clearPortGuardExtraPorts()
		}
	}
	if m.portGuardNFT != nil {
		wantTCP, wantUDP := collectDesiredZProxyPorts(cfg)
		m.setPortGuardExtraPorts(wantTCP, wantUDP)
		defer clearPGExtraOnce()
		if m.portGuardNFT.Active() {
			m.SyncPortGuardNFT(context.Background())
		}
	}

	m.mu.Lock()
	muLocked := true
	defer func() {
		if muLocked {
			m.mu.Unlock()
		}
	}()

	m.outbound.UpdateConfig(direct.Config{
		DisableIPv6:    cfg.Outbound.DisableIPv6,
		BlockPrivateIP: cfg.Outbound.BlockPrivateIP,
		DNS:            cfg.Outbound.DNS,
	})

	// 0. 同步 Reality「偷自己」本机诱饵站点，并将对应入站的 Reality.Dest 重写为本机回环地址。
	effectiveInbounds, decoyErrs := m.prepareDecoyInbounds(cfg.Inbounds)

	desired := make(map[string]wire.InboundSpec, len(effectiveInbounds))
	accessTags := make(map[string]bool)
	var snellSpecs []wire.InboundSpec
	for _, spec := range effectiveInbounds {
		if spec.AccessLog {
			accessTags[spec.Tag] = true
		}
		if spec.Protocol == wire.ProtoSnell {
			snellSpecs = append(snellSpecs, spec)
			continue
		}
		desired[spec.Tag] = spec
	}
	if al := m.accessLog.Load(); al != nil {
		al.SetConfig(accessTags, cfg.Log.AccessLogKeepDays)
	}
	if m.router != nil {
		m.router.SetAccessLogInbounds(accessTags)
	}

	var errs []wire.InboundError
	hasFatalErr := false
	if len(decoyErrs) > 0 {
		hasFatalErr = true
		errs = append(errs, decoyErrs...)
	}

	// 1-2. 关闭已删除入站，并新增/热更新/重建活跃入站
	inbErrs, inbFatal := m.reconcileInboundsLocked(ctx, effectiveInbounds, desired)
	if inbFatal {
		hasFatalErr = true
	}
	errs = append(errs, inbErrs...)

	// 2.5 同步 Snell 外部子进程入站及其 nftables 端口计数
	if m.snellMgr != nil {
		snellFatals, snellWarns := m.snellMgr.Apply(ctx, snellSpecs)
		if len(snellFatals) > 0 {
			hasFatalErr = true
			errs = append(errs, snellFatals...)
		}
		if len(snellWarns) > 0 {
			// 已纳入 RuntimeWarnings 的动态告警（如 nft 缺失）不固化到 lastApplyRes.Errors，
			// 由后续 res.Errors / CurrentConfigResult 动态叠加，确保自动恢复后能立即清除。
			rtSet := make(map[wire.InboundError]struct{})
			for _, rw := range m.snellMgr.RuntimeWarnings() {
				rtSet[rw] = struct{}{}
			}
			for _, sw := range snellWarns {
				if _, dynamic := rtSet[sw]; !dynamic {
					errs = append(errs, sw)
				}
			}
		}
	}

	// 3. 同步 Hysteria2 端口跳跃 nftables 规则（无 nft 或无权限时报告 warning，不影响入站运行；N20 驱动到期重试与可见状态）
	needPortHopLoop := false
	if m.nftMgr != nil {
		hops := collectPortHops(m.inbounds)
		if err := m.nftMgr.SyncPortHops(ctx, hops); err != nil {
			m.log.Warn("sync nft port hops failed", "err", err)
			for _, h := range hops {
				errs = append(errs, wire.InboundError{
					Tag:   h.Tag,
					Error: fmt.Sprintf("warning: port hopping unavailable: %v", err),
				})
			}
		}
		if ph := m.nftMgr.PortHopStatus(); ph.Pending {
			needPortHopLoop = true
			if len(hops) == 0 && !ph.Unavailable && !ph.NoPermission {
				errs = append(errs, wire.InboundError{
					Tag:   "nft:port_hops",
					Error: fmt.Sprintf("warning: port hopping stale chain reconciliation pending (failures=%d): %s", ph.Failures, ph.LastError),
				})
			}
		}
	}

	// 4. 同步端口转发规则（F1）
	if m.forwards != nil {
		if fwdErrs := m.forwards.Apply(ctx, cfg.Forwards, cfg.Outbound); len(fwdErrs) > 0 {
			hasFatalErr = true
			errs = append(errs, fwdErrs...)
		}
	}

	// 5. 同步自定义出站与路由分流（E2）
	if m.outbounds != nil {
		if obErrs := m.outbounds.Apply(cfg.Outbounds, cfg.Outbound); len(obErrs) > 0 {
			hasFatalErr = true
			errs = append(errs, obErrs...)
		}
	}
	m.lastRouting = cfg.Routing
	m.lastGeoData = cfg.GeoData
	m.lastDNS = append([]string(nil), cfg.Outbound.DNS...)
	if rErrs, rFatal := m.compileAndSwapRoutingLocked(ctx); len(rErrs) > 0 {
		if rFatal {
			hasFatalErr = true
		}
		errs = append(errs, rErrs...)
	}

	m.receivedRev.Store(cfg.Revision)
	persistFailed := false
	if !hasFatalErr {
		m.runtimeRev.Store(cfg.Revision)

		if err := m.saveApplied(cfg); err != nil {
			persistFailed = true
			cfgCopy := cfg
			m.pendingAppliedCfg = &cfgCopy
			errs = append(errs, wire.InboundError{
				Tag:   "applied.json",
				Error: fmt.Sprintf("persist applied.json failed: %v", err),
			})
			m.log.Warn("persist applied.json failed; runtime updated but keeping last persisted revision for retry",
				"runtime_revision", cfg.Revision, "persisted_revision", m.revision.Load(), "err", err)
		} else {
			m.pendingAppliedCfg = nil
			m.revision.Store(cfg.Revision)
		}
	} else {
		m.log.Warn("config apply failed; keeping last applied revision and applied.json",
			"received_revision", cfg.Revision, "applied_revision", m.revision.Load(), "errors", len(errs))
		for _, ie := range errs {
			m.log.Warn("config apply item error", "revision", cfg.Revision, "inbound", ie.Tag, "err", ie.Error)
		}
	}

	res := wire.ConfigResult{
		Revision: cfg.Revision,
		OK:       !hasFatalErr && !persistFailed,
		Errors:   errs,
	}
	m.lastApplyRes = wire.ConfigResult{
		Revision: res.Revision,
		OK:       res.OK,
		Errors:   append([]wire.InboundError(nil), res.Errors...),
	}
	m.hasApplyRes = true
	if m.snellMgr != nil {
		if rtWarns := m.snellMgr.RuntimeWarnings(); len(rtWarns) > 0 {
			res.Errors = append(res.Errors, rtWarns...)
		}
	}
	if needPortHopLoop {
		m.startPortHopReconcileLoop(ctx)
	}
	// FA-A-M09：在释放 m.mu 后、派生异步 nft 同步协程前清理 pgExtra，避免异步 SyncPortGuardNFT 读到失败/已移除入站的预放行端口。
	muLocked = false
	m.mu.Unlock()
	clearPGExtraOnce()

	// 端口集合可能因入站/Snell/转发变更而改变，或启动时需幂等清理可能残留的旧表，始终异步同步各 nft 表（端口防护先停监听再收口）。
	if m.ipBlocker != nil {
		m.nftSyncMu.Lock()
		if !m.closed.Load() {
			m.nftSyncWG.Add(1)
			m.nftSyncMu.Unlock()
			go func() {
				defer m.nftSyncWG.Done()
				if m.closed.Load() {
					return
				}
				m.SyncIPBlockNFT(context.Background())
				m.SyncIPListNFT(context.Background())
				m.SyncPortGuardNFT(context.Background())
			}()
		} else {
			m.nftSyncMu.Unlock()
		}
	}
	return res
}

func (m *Manager) startPortHopReconcileLoop(ctx context.Context) {
	if m.closed.Load() || m.nftMgr == nil || !m.nftMgr.PortHopReconcilePending() {
		return
	}
	interval := m.portHopTickDur
	if interval <= 0 {
		interval = time.Second
	}
	var lastErrMu sync.Mutex
	var lastErrMsg string
	m.portHopLoop.Start(ctx, interval, func() {
		if m.closed.Load() || m.nftMgr == nil {
			return
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		reconciled, err := m.nftMgr.RetryPendingPortHops(rctx)
		cancel()
		if err != nil {
			msg := err.Error()
			lastErrMu.Lock()
			same := msg == lastErrMsg
			lastErrMsg = msg
			lastErrMu.Unlock()
			if !same {
				m.log.Warn("retry pending nft port hops failed", "err", err)
			} else {
				m.log.Debug("retry pending nft port hops failed", "err", err)
			}
		}
		if reconciled {
			lastErrMu.Lock()
			lastErrMsg = ""
			lastErrMu.Unlock()
			m.log.Info("nft port hop stale chain reconciliation completed")
			m.notifyRuntimeWarnChange()
		}
	}, func() bool {
		return !m.closed.Load() && m.nftMgr != nil && m.nftMgr.PortHopReconcilePending()
	})
}

func (m *Manager) notifyRuntimeWarnChange() {
	m.mu.Lock()
	cb := m.onRuntimeWarnChange
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Manager) reconcileInboundsLocked(
	ctx context.Context,
	effectiveInbounds []wire.InboundSpec,
	desired map[string]wire.InboundSpec,
) (errs []wire.InboundError, hasFatalErr bool) {
	// 1. 关闭已删除的入站
	for tag, cur := range m.inbounds {
		if _, ok := desired[tag]; !ok {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close removed inbound failed", "inbound", tag, "err", err)
			}
			m.tracker.KillUsersNotIn(tag, nil)
			m.router.RemoveInboundLimits(tag)
			delete(m.inbounds, tag)
		}
	}

	// 2. 新增、热更新或重建入站（FA-A-M08 两阶段：先校验并统一关闭所有待重建旧入站释放端口，再统一启动，支持互换/迁移端口且校验失败不毁旧入站）
	var toStart []wire.InboundSpec
	for _, spec := range effectiveInbounds {
		if spec.Protocol == wire.ProtoSnell {
			continue
		}
		cur, exists := m.inbounds[spec.Tag]
		if exists && sameNonUserSpec(cur.spec, spec) {
			if !sameUsers(cur.spec.Users, spec.Users) {
				if err := m.hotUpdateInboundUsersLocked(cur, spec); err != nil {
					hasFatalErr = true
					errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
					continue
				}
				cur.spec = spec
			}
			continue
		}

		// Hysteria2 仅证书变更时直接热替换，不重建 listener
		if exists && onlyHysteria2CertChanged(cur.spec, spec) {
			if cu, ok := cur.inbound.(certUpdater); ok {
				var hs wire.Hysteria2Settings
				if err := json.Unmarshal(spec.Settings, &hs); err == nil {
					if err := cu.UpdateCertificate(hs.CertPEM, hs.KeyPEM); err != nil {
						hasFatalErr = true
						errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
						continue
					}
					if !sameUsers(cur.spec.Users, spec.Users) {
						if err := m.hotUpdateInboundUsersLocked(cur, spec); err != nil {
							hasFatalErr = true
							errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
							continue
						}
					}
					cur.spec = spec
					continue
				}
			}
		}

		// C-05：先校验 SOCKS5 单端口 UDP 冲突，校验失败时直接报错跳过，不销毁原有正常运行的旧入站。
		if spec.Protocol == wire.ProtoSocks5 {
			if err := validateSocks5UDPPortConflicts(spec, effectiveInbounds); err != nil {
				hasFatalErr = true
				errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
				continue
			}
		}

		// 非用户字段有变更：先统一关闭所有待重建旧入站，释放全部待迁移/互换端口
		if exists {
			if err := cur.inbound.Close(); err != nil {
				m.log.Warn("close inbound before rebuild failed", "inbound", spec.Tag, "err", err)
			}
			m.tracker.KillUsersNotIn(spec.Tag, nil)
			m.router.RemoveInboundLimits(spec.Tag)
			delete(m.inbounds, spec.Tag)
		}
		toStart = append(toStart, spec)
	}

	for _, spec := range toStart {
		inb, err := m.startInboundWithRetry(ctx, spec)
		if err != nil {
			hasFatalErr = true
			errs = append(errs, wire.InboundError{Tag: spec.Tag, Error: err.Error()})
			continue
		}
		if s5, ok := inb.(interface{ SetRequireAllowedFallbackRange(bool) }); ok {
			s5.SetRequireAllowedFallbackRange(m.portGuardNFT != nil && m.portGuardNFT.Active())
		}
		m.router.UpdateInboundLimits(spec.Tag, toCoreUsers(spec.Users))
		m.inbounds[spec.Tag] = &managedInbound{
			spec:    spec,
			inbound: inb,
		}
	}
	return errs, hasFatalErr
}

func (m *Manager) hotUpdateInboundUsersLocked(cur *managedInbound, spec wire.InboundSpec) error {
	coreUsers := toCoreUsers(spec.Users)
	if stlsUpdater, ok := cur.inbound.(shadowTLSUserUpdater); ok {
		if err := stlsUpdater.UpdateShadowTLSUsers(spec.Users); err != nil {
			return err
		}
	} else if err := cur.inbound.UpdateUsers(coreUsers); err != nil {
		return err
	}
	m.router.UpdateInboundLimits(spec.Tag, coreUsers)
	allowed := make(map[int64]bool, len(spec.Users))
	for _, u := range spec.Users {
		allowed[u.ID] = true
	}
	m.tracker.KillUsersNotIn(spec.Tag, allowed)
	return nil
}

func (m *Manager) startInboundWithRetry(ctx context.Context, spec wire.InboundSpec) (core.Inbound, error) {
	inbCfg := core.InboundConfig{
		Tag:      spec.Tag,
		Protocol: spec.Protocol,
		Listen:   spec.Listen,
		Port:     spec.Port,
		Settings: spec.Settings,
		Users:    toCoreUsers(spec.Users),
	}
	env := core.Env{
		Handler: m.router,
		Logger:  m.log,
	}

	startCtx := ipblock.WithBlocker(fdpass.WithProvider(ctx, m.fdStore), m.ipBlocker)
	if stlsCfg, perUser, ok := extractShadowTLSSpec(spec); ok {
		var lastErr error
		for attempt := 0; attempt < 5; attempt++ {
			var inb core.Inbound
			var err error
			if perUser {
				inb, err = startShadowTLSPerUserInbound(startCtx, spec, stlsCfg, env)
			} else {
				inb, err = startShadowTLSSingleInbound(startCtx, spec, stlsCfg, env, m.fdStore)
			}
			if err == nil {
				return inb, nil
			}
			lastErr = err
			if attempt < 4 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
		return nil, lastErr
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		inb, err := core.NewInbound(inbCfg, env)
		if err != nil {
			return nil, err
		}
		if err := inb.Start(startCtx); err != nil {
			lastErr = err
			if attempt < 4 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(100 * time.Millisecond):
				}
			}
			continue
		}
		return inb, nil
	}
	return nil, lastErr
}

func (m *Manager) saveApplied(cfg wire.ConfigApply) error {
	if m.dataDir == "" {
		return nil
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return safego.WriteFileAtomicSync(m.appliedPath, b, 0o600)
}

func leaseRenewDue(now time.Time, lastUnix int64, renewDur time.Duration) bool {
	if lastUnix <= 0 {
		return false
	}
	// 系统墙钟回拨时立即续租并刷新基准，避免按单调时钟计时的内核 nftables 租约静默过期。
	if now.Unix() < lastUnix {
		return true
	}
	return now.Sub(time.Unix(lastUnix, 0)) >= renewDur
}

func (m *Manager) Close() {
	m.nftSyncMu.Lock()
	m.closed.Store(true)
	m.nftSyncMu.Unlock()
	m.stopPortGuardLoop()
	m.stopIPListWorker()
	m.stopIPBlockMaintenanceLoop()
	m.portHopLoop.Stop()
	m.nftSyncWG.Wait()
	m.mu.Lock()
	inbounds := make([]core.Inbound, 0, len(m.inbounds)+len(m.drainingInbounds))
	for tag, cur := range m.inbounds {
		inbounds = append(inbounds, cur.inbound)
		delete(m.inbounds, tag)
	}
	inbounds = append(inbounds, m.drainingInbounds...)
	m.drainingInbounds = nil
	nm := m.nftMgr
	sm := m.snellMgr
	dm := m.decoyMgr
	fm := m.forwards
	om := m.outbounds
	m.mu.Unlock()

	if sm != nil {
		sm.Close()
	}
	if dm != nil {
		dm.Close()
	}
	if fm != nil {
		fm.Close()
	}
	if om != nil {
		om.Close()
	}
	for _, inb := range inbounds {
		_ = inb.Close()
	}
	if nm != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = nm.Close(ctx)
		cancel()
	}
	if m.ipBlockNFT != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = m.ipBlockNFT.Close(ctx)
		cancel()
	}
	if m.ipListNFT != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = m.ipListNFT.Close(ctx)
		cancel()
	}
	if m.portGuardNFT != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = m.portGuardNFT.Close(ctx)
		cancel()
	}
}

// validateSocks5UDPPortConflicts 校验启用 UDP 的 SOCKS5 入站主 UDP 端口及可选回退范围不与同节点其他入站端口冲突（C-05 / ADV-01）。
func validateSocks5UDPPortConflicts(spec wire.InboundSpec, all []wire.InboundSpec) error {
	udpPort, fbStart, fbEnd, err := socks5.ResolveUDPRelayPorts(spec.Port, spec.Settings)
	if err != nil {
		return err
	}
	if udpPort == 0 {
		return nil
	}
	overlaps := func(port int) bool {
		if port <= 0 {
			return false
		}
		if port == udpPort {
			return true
		}
		return fbStart > 0 && port >= fbStart && port <= fbEnd
	}
	for _, other := range all {
		if other.Tag == spec.Tag {
			continue
		}
		if overlaps(other.Port) {
			return fmt.Errorf("socks5 udp relay port(s) conflict with inbound %q port %d", other.Tag, other.Port)
		}
		if other.Protocol == wire.ProtoSocks5 {
			if otherUDP, oStart, oEnd, oerr := socks5.ResolveUDPRelayPorts(other.Port, other.Settings); oerr == nil {
				if overlaps(otherUDP) {
					return fmt.Errorf("socks5 udp relay port(s) conflict with inbound %q udp port %d", other.Tag, otherUDP)
				}
				if fbStart > 0 && oStart > 0 && fbStart <= oEnd && oStart <= fbEnd {
					return fmt.Errorf("socks5 udp fallback range [%d-%d] conflicts with inbound %q fallback range [%d-%d]", fbStart, fbEnd, other.Tag, oStart, oEnd)
				}
			}
		}
	}
	return nil
}
