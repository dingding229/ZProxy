package snell

import (
	"context"
	"log/slog"
	"os/exec"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/agent/nft"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

const (
	initialBackoff          = 1 * time.Second
	maxBackoff              = 60 * time.Second
	stableRunTime           = 30 * time.Second
	stopGraceTime           = 5 * time.Second
	defaultHealthyClearTime = 2 * time.Second
	defaultAuditFastExitWin = 2 * time.Second
	auditFastExitThresh     = 2
	runtimeWarnFailThresh   = 3
)

var validSnellTagRegexp = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// BinPaths 指定不同 Snell 版本的服务端二进制路径与可选 glibc 运行时（供 OpenWrt/musl 使用）。
type BinPaths struct {
	V5          string // 承载 Snell v4 / v5
	V6          string // 承载 Snell v6
	GlibcLoader string // 可选：OpenWrt/musl 下的动态链接器路径（ld-linux-*.so.*）
	GlibcLibDir string // 可选：传给 --library-path 的最小 glibc 运行库目录
}

type procKey struct {
	tag    string
	userID int64
}

type portOwner struct {
	tag    string
	userID int64
}

type desiredProc struct {
	key             procKey
	port            int
	psk             string
	binPath         string
	glibcLoader     string
	glibcLibDir     string
	configText      string
	configPath      string
	hash            [32]byte
	rateUpBps       uint64
	rateDownBps     uint64
	maxConns        int
	auditEnabled    bool
	auditUID        uint32
	auditGID        uint32
	auditSlot       AuditSlot
	plainConfigText string
	plainConfigPath string
	shadowTLS       *wire.ShadowTLSSettings
	shadowTLSListen string
	shadowTLSUser   string
	shadowTLSPass   string
	internalPort    int
}

type userProc struct {
	spec desiredProc

	cancel   context.CancelFunc
	done     chan struct{}
	detached atomic.Bool

	mu  sync.Mutex
	pid int
}

func (p *userProc) PID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pid
}

func (p *userProc) setPID(pid int) {
	p.mu.Lock()
	p.pid = pid
	p.mu.Unlock()
}

func (p *userProc) getSpec() desiredProc {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.spec
}

func (p *userProc) updateSpec(fn func(*desiredProc)) desiredProc {
	p.mu.Lock()
	fn(&p.spec)
	cp := p.spec
	p.mu.Unlock()
	return cp
}

func (p *userProc) stop() {
	if p.cancel != nil {
		p.cancel()
	}
	if p.done != nil {
		<-p.done
	}
}

type runtimeWarn struct {
	msg      string
	fallback bool // true 表示审计降级告警（持续到下次 Apply 配置变更或移除）
}

// Manager 管理 Agent 上的所有 Snell 入站子进程及其 nftables 流量计数。
type Manager struct {
	dataDir string
	stats   *stats.Stats
	log     *slog.Logger

	collectMu          sync.Mutex
	nftSyncMu          sync.Mutex // 串行化 Apply 与 nftRecoverLoop 的期望读取与 nft 写入，杜绝旧恢复覆盖新配置（DIAGFIX2-#2）
	mu                 sync.Mutex
	bins         BinPaths
	auditBinDir  string
	auditWorkDir string
	nftMgr       *nft.Manager
	ipBlocker    atomic.Pointer[ipblock.Blocker]
	audit        *AuditController
	procs        map[procKey]*userProc
	stlsServers  map[procKey]*snellSTLSServer
	portOwners         map[int]portOwner
	prevCounter        map[int]nft.PortCounter
	nftBroken          bool
	auditNFTBroken     bool
	lastPortNFTFailMsg string
	lastActiveTags     []string
	lastAuditBindings  []auditUserBinding
	closed             bool

	nftRecoverMu      sync.Mutex
	nftRecoverRunning bool
	nftRecoverDone    chan struct{}
	nftRecoverBase    time.Duration
	nftRecoverMax     time.Duration

	auditPathWarnAt     time.Time
	warnMu              sync.Mutex
	runtimeWarns        map[procKey]runtimeWarn
	portNFTWarns        []wire.InboundError
	auditNFTWarns       []wire.InboundError
	onRuntimeWarnChange func()

	ipLimitMu       sync.Mutex
	ipLimitNFTState uint8 // 0=unknown（启动后首次需幂等清理残留表）, 1=active, 2=clean

	runCtx    context.Context
	runCancel context.CancelFunc

	connMu      sync.Mutex
	firstSeen   map[string]int64
	stlsConns   map[string]*snellSTLSConn
	stlsConnSeq atomic.Uint64
	enumFn      func(ports map[int]struct{}) []rawSocket
	enumErrFn   func(ports map[int]struct{}) ([]rawSocket, error)
	destroyFn   func(key snellConnKey) error
	nowFn       func() time.Time

	targets targetCache

	connCacheMu       sync.Mutex
	connCacheTTL      time.Duration
	connCacheMaxStale time.Duration
	connScanTimeout   time.Duration
	cachedAt          time.Time
	cachedConns       []wire.ConnInfo
	cacheRefreshing   bool
	cacheRefreshDone  chan struct{}

	sourceMu           sync.Mutex
	sourceWindow       time.Duration
	sourceMaxRetention time.Duration
	recentSources      map[procKey]map[string]time.Time
	sourceSnap         atomic.Pointer[snellSourceSnapshot]

	// 供单元测试覆盖退避参数，生产环境使用默认常量。
	baseBackoff      time.Duration
	maxBackoff       time.Duration
	healthyClearTime time.Duration
	auditFastExitWin time.Duration
	startCmdFn       func(cmd *exec.Cmd) error
}

func NewManager(dataDir string, bins BinPaths, nftMgr *nft.Manager, st *stats.Stats, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	m := &Manager{
		dataDir:            dataDir,
		bins:               bins,
		auditBinDir:        defaultAuditBinDir,
		auditWorkDir:       DeriveAuditWorkDir(dataDir),
		nftMgr:             nftMgr,
		audit:              NewAuditController(dataDir, nil, log),
		stats:              st,
		log:                log.With("component", "snell"),
		procs:              make(map[procKey]*userProc),
		portOwners:         make(map[int]portOwner),
		prevCounter:        make(map[int]nft.PortCounter),
		runtimeWarns:       make(map[procKey]runtimeWarn),
		runCtx:             runCtx,
		runCancel:          runCancel,
		firstSeen:          make(map[string]int64),
		connCacheTTL:       defaultConnCacheTTL,
		connCacheMaxStale:  defaultConnCacheMaxStale,
		connScanTimeout:    defaultConnScanTimeout,
		sourceWindow:       defaultSourceWindow,
		sourceMaxRetention: defaultSourceMaxRetention,
		recentSources:      make(map[procKey]map[string]time.Time),
		baseBackoff:        initialBackoff,
		maxBackoff:         maxBackoff,
		healthyClearTime:   defaultHealthyClearTime,
		auditFastExitWin:   defaultAuditFastExitWin,
		nftRecoverBase:     defaultNFTRecoverBase,
		nftRecoverMax:      defaultNFTRecoverMax,
	}
	m.audit.SetSourceLookup(m.LookupUniqueSourceIP)
	return m
}

// SetAuditBinDir 设置审计模式二进制副本的自管根目录（默认为 /usr/local/lib/zproxy-agent/snell-audit）。
func (m *Manager) SetAuditBinDir(dir string) {
	m.mu.Lock()
	if dir != "" {
		m.auditBinDir = dir
	} else {
		m.auditBinDir = defaultAuditBinDir
	}
	m.mu.Unlock()
}

// SetAuditWorkDir 设置审计模式用户配置与工作根目录（默认与 dataDir 同级的 <base>-audit，不修改 dataDir 权限）。
func (m *Manager) SetAuditWorkDir(dir string) {
	m.mu.Lock()
	if dir != "" {
		m.auditWorkDir = dir
	} else {
		m.auditWorkDir = DeriveAuditWorkDir(m.dataDir)
	}
	m.mu.Unlock()
}

// SetOnRuntimeWarnChange 注册运行期告警状态变化回调（用于实时上报主控）。
func (m *Manager) SetOnRuntimeWarnChange(fn func()) {
	m.warnMu.Lock()
	m.onRuntimeWarnChange = fn
	m.warnMu.Unlock()
}

// RuntimeWarnings 返回当前所有 Snell 子进程的运行期告警（如连续启动失败、审计降级或 nftables 不可用）。
func (m *Manager) RuntimeWarnings() []wire.InboundError {
	m.warnMu.Lock()
	total := len(m.runtimeWarns) + len(m.portNFTWarns) + len(m.auditNFTWarns)
	if total == 0 {
		m.warnMu.Unlock()
		return nil
	}
	out := make([]wire.InboundError, 0, total)
	for k, w := range m.runtimeWarns {
		out = append(out, wire.InboundError{
			Tag:   k.tag,
			Error: w.msg,
		})
	}
	out = append(out, m.portNFTWarns...)
	out = append(out, m.auditNFTWarns...)
	m.warnMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tag != out[j].Tag {
			return out[i].Tag < out[j].Tag
		}
		return out[i].Error < out[j].Error
	})
	return out
}

func (m *Manager) setRuntimeWarn(key procKey, msg string, fallback bool) {
	m.warnMu.Lock()
	prev, had := m.runtimeWarns[key]
	if had && prev.msg == msg && prev.fallback == fallback {
		m.warnMu.Unlock()
		return
	}
	m.runtimeWarns[key] = runtimeWarn{msg: msg, fallback: fallback}
	cb := m.onRuntimeWarnChange
	m.warnMu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Manager) clearRuntimeWarn(key procKey, includeFallback bool) {
	m.warnMu.Lock()
	prev, had := m.runtimeWarns[key]
	if !had || (!includeFallback && prev.fallback) {
		m.warnMu.Unlock()
		return
	}
	delete(m.runtimeWarns, key)
	cb := m.onRuntimeWarnChange
	m.warnMu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Manager) SetBinPaths(bins BinPaths) {
	m.mu.Lock()
	m.bins = bins
	m.mu.Unlock()
}

func (m *Manager) SetNFTManager(nm *nft.Manager) {
	m.mu.Lock()
	m.nftMgr = nm
	m.nftBroken = false
	m.mu.Unlock()
}

// SetAccessLogger 注入 Agent 访问日志记录器，供开启访问日志的 Snell 入站写入审计记录。
func (m *Manager) SetAccessLogger(al *accesslog.Logger) {
	if m.audit != nil {
		m.audit.SetAccessLogger(al)
	}
}

// SetIPBlocker 注入节点来源 IP 屏蔽器，用于 ShadowTLS 外层拦截与断开已有连接。
func (m *Manager) SetIPBlocker(b *ipblock.Blocker) {
	m.ipBlocker.Store(b)
}

// ListeningPorts 返回当前所有活跃 Snell 进程（含 ShadowTLS 外层）对外监听端口。
func (m *Manager) ListeningPorts() (tcpPorts, udpPorts []int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.procs {
		ps := p.getSpec()
		if ps.port > 0 {
			tcpPorts = append(tcpPorts, ps.port)
			if ps.shadowTLS == nil {
				udpPorts = append(udpPorts, ps.port)
			}
		}
	}
	return tcpPorts, udpPorts
}

// CollectTraffic 读取 nftables 中所有活跃 Snell 端口的计数器增量并写入 stats.Stats。
// 若计数器被重置（cur < prev），以 cur 作为增量，绝不产生负数或重复计数。
func (m *Manager) CollectTraffic(ctx context.Context) {
	m.collectMu.Lock()
	defer m.collectMu.Unlock()

	m.mu.Lock()
	nm := m.nftMgr
	broken := m.nftBroken
	if m.closed || nm == nil || broken || len(m.portOwners) == 0 {
		m.mu.Unlock()
		return
	}
	owners := make(map[int]portOwner, len(m.portOwners))
	for p, o := range m.portOwners {
		owners[p] = o
	}
	m.mu.Unlock()

	counters, err := nm.ReadPortCounters(ctx)
	if err != nil {
		m.log.Debug("read snell nft counters failed", "err", err)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	for p, owner := range owners {
		curOwner, stillOwned := m.portOwners[p]
		if !stillOwned || curOwner != owner {
			continue
		}
		cur, ok := counters[p]
		if !ok {
			continue
		}
		prev, hasPrev := m.prevCounter[p]
		upDelta, downDelta := computeCounterDelta(prev, cur, hasPrev)
		m.prevCounter[p] = cur
		if m.stats != nil {
			if upDelta > 0 {
				m.stats.AddUp(owner.userID, owner.tag, upDelta)
			}
			if downDelta > 0 {
				m.stats.AddDown(owner.userID, owner.tag, downDelta)
			}
		}
	}
}

func computeCounterDelta(prev, cur nft.PortCounter, hasPrev bool) (upDelta, downDelta uint64) {
	if !hasPrev {
		return cur.UpBytes, cur.DownBytes
	}
	if cur.UpBytes >= prev.UpBytes {
		upDelta = cur.UpBytes - prev.UpBytes
	} else {
		// 计数器被重置（如表重建）：取当前值，不产生负数。
		upDelta = cur.UpBytes
	}
	if cur.DownBytes >= prev.DownBytes {
		downDelta = cur.DownBytes - prev.DownBytes
	} else {
		downDelta = cur.DownBytes
	}
	return upDelta, downDelta
}

func (m *Manager) drainForShutdown(detach bool) ([]*userProc, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	m.CollectTraffic(ctx)
	cancel()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false
	}
	m.closed = true
	procs := make([]*userProc, 0, len(m.procs))
	for k, p := range m.procs {
		if detach {
			p.detached.Store(true)
		}
		procs = append(procs, p)
		delete(m.procs, k)
	}
	m.portOwners = make(map[int]portOwner)
	m.prevCounter = make(map[int]nft.PortCounter)
	if m.runCancel != nil {
		m.runCancel()
	}
	m.mu.Unlock()

	m.nftRecoverMu.Lock()
	recoverDone := m.nftRecoverDone
	m.nftRecoverMu.Unlock()
	if recoverDone != nil {
		<-recoverDone
	}

	m.closeAllShadowTLS()

	m.connMu.Lock()
	clear(m.firstSeen)
	m.connMu.Unlock()
	m.invalidateConnCache()

	m.warnMu.Lock()
	clear(m.runtimeWarns)
	m.portNFTWarns = nil
	m.auditNFTWarns = nil
	m.warnMu.Unlock()

	return procs, true
}

// Close 优雅停止所有 Snell 子进程（SIGTERM，5 秒后 SIGKILL），并在退出前刷出最后一次流量增量。
func (m *Manager) Close() {
	procs, ok := m.drainForShutdown(false)
	if !ok {
		return
	}
	var wg sync.WaitGroup
	for _, p := range procs {
		wg.Add(1)
		go func(up *userProc) {
			defer wg.Done()
			up.stop()
			removePIDRecord(up.getSpec().configPath)
		}(p)
	}
	wg.Wait()
	if m.audit != nil {
		m.audit.Close()
	}
}

// Detach 在平滑升级交接时释放对所有 Snell 子进程的监管，但不向其发送 SIGTERM，
// 保留运行中的子进程及其 .pid/.conf 文件供新 Agent 认领。
// PrepareSwitchover 在平滑升级拉起新进程前停止所有 Snell+ShadowTLS 监听（不中断存量连接，释放端口给新进程）。
// 若升级失败，RecoverSwitchover → LoadApplied → Apply 会自动重建。
func (m *Manager) PrepareSwitchover() {
	m.mu.Lock()
	servers := make([]*snellSTLSServer, 0, len(m.stlsServers))
	for key, srv := range m.stlsServers {
		servers = append(servers, srv)
		delete(m.stlsServers, key)
	}
	m.mu.Unlock()
	for _, srv := range servers {
		if srv != nil && srv.srv != nil {
			_ = srv.srv.StopAccepting()
		}
	}
}

func (m *Manager) Detach() {
	procs, ok := m.drainForShutdown(true)
	if !ok {
		return
	}
	for _, p := range procs {
		p.detached.Store(true)
		p.stop()
	}
	if m.audit != nil {
		m.audit.Detach()
	}
}
