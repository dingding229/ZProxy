package snell

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/agent/nft"
	"zproxy/internal/agent/shadowtls"
	"zproxy/internal/core/stats"
	"zproxy/internal/wire"
)

const (
	initialBackoff = 1 * time.Second
	maxBackoff     = 60 * time.Second
	stableRunTime  = 30 * time.Second
	stopGraceTime  = 5 * time.Second
)

var validSnellTagRegexp = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// BinPaths 指定不同 Snell 版本的服务端二进制路径。
type BinPaths struct {
	V5 string // 承载 Snell v4 / v5
	V6 string // 承载 Snell v6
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
	key          procKey
	port         int
	psk          string
	binPath      string
	configText   string
	configPath   string
	hash         [32]byte
	rateUpBps    uint64
	rateDownBps  uint64
	maxConns     int
	auditEnabled    bool
	auditUID        uint32
	auditGID        uint32
	auditSlot       AuditSlot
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

func (p *userProc) stop() {
	if p.cancel != nil {
		p.cancel()
	}
	if p.done != nil {
		<-p.done
	}
}

// Manager 管理 Agent 上的所有 Snell 入站子进程及其 nftables 流量计数。
type Manager struct {
	dataDir string
	stats   *stats.Stats
	log     *slog.Logger

	mu          sync.Mutex
	bins        BinPaths
	nftMgr      *nft.Manager
	audit       *AuditController
	procs       map[procKey]*userProc
	stlsServers map[procKey]*snellSTLSServer
	portOwners  map[int]portOwner
	prevCounter map[int]nft.PortCounter
	nftBroken   bool
	closed      bool

	runCtx    context.Context
	runCancel context.CancelFunc

	connMu      sync.Mutex
	firstSeen   map[string]int64
	stlsConns   map[string]*snellSTLSConn
	stlsConnSeq atomic.Uint64
	enumFn    func(ports map[int]struct{}) []rawSocket
	destroyFn func(key snellConnKey) error
	nowFn     func() time.Time

	// 供单元测试覆盖退避参数，生产环境使用默认常量。
	baseBackoff time.Duration
	maxBackoff  time.Duration
}

func NewManager(dataDir string, bins BinPaths, nftMgr *nft.Manager, st *stats.Stats, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	return &Manager{
		dataDir:     dataDir,
		bins:        bins,
		nftMgr:      nftMgr,
		audit:       NewAuditController(dataDir, nil, log),
		stats:       st,
		log:         log.With("component", "snell"),
		procs:       make(map[procKey]*userProc),
		portOwners:  make(map[int]portOwner),
		prevCounter: make(map[int]nft.PortCounter),
		runCtx:      runCtx,
		runCancel:   runCancel,
		firstSeen:   make(map[string]int64),
		baseBackoff: initialBackoff,
		maxBackoff:  maxBackoff,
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

// AuditWarnings 返回 Snell 访问审计当前的降级提示（如 nf_conntrack_acct 不可用）。
func (m *Manager) AuditWarnings() []string {
	if m.audit == nil {
		return nil
	}
	return m.audit.Warnings()
}

// HasUser 返回指定用户当前是否在任意 Snell 入站中运行。
func (m *Manager) HasUser(userID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.procs {
		if k.userID == userID {
			return true
		}
	}
	return false
}

// Apply 按期望状态对 Snell 入站执行差异更新，并同步 nftables 端口计数器。
// 返回值 fatalErrs 表示无法启动的入站错误（例如缺少 snell-server 二进制）；
// warnings 表示非致命告警（例如缺少 nft 或无权限，Snell 仍正常运行但流量不统计）。
func (m *Manager) Apply(ctx context.Context, specs []wire.InboundSpec) (fatalErrs []wire.InboundError, warnings []wire.InboundError) {
	// 先采集一次当前仍在运行端口的流量增量，避免被移除用户的尾部流量丢失。
	m.CollectTraffic(ctx)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, nil
	}
	bins := m.bins
	nm := m.nftMgr
	existingInternalPorts := make(map[procKey]int, len(m.procs))
	for k, p := range m.procs {
		if p.spec.shadowTLS != nil && p.spec.internalPort > 0 {
			existingInternalPorts[k] = p.spec.internalPort
		}
	}
	m.mu.Unlock()

	desired := make(map[procKey]desiredProc)
	activeTags := make([]string, 0, len(specs))

	for _, spec := range specs {
		if !validSnellTagRegexp.MatchString(spec.Tag) {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: fmt.Sprintf("snell: invalid inbound tag %q", spec.Tag),
			})
			continue
		}
		var ss wire.SnellSettings
		if err := json.Unmarshal(spec.Settings, &ss); err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: fmt.Sprintf("snell: parse settings: %v", err),
			})
			continue
		}
		ver := ss.Version
		if ver == 0 {
			ver = 6
		}
		binPath, err := resolveBinary(ver, bins)
		if err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   spec.Tag,
				Error: err.Error(),
			})
			continue
		}

		activeTags = append(activeTags, spec.Tag)
		var stlsCfg *wire.ShadowTLSSettings
		if ss.ShadowTLS != nil && ss.ShadowTLS.Enabled {
			cp := *ss.ShadowTLS
			stlsCfg = &cp
		}
		for _, u := range spec.Users {
			if u.Port <= 0 || u.PSK == "" {
				continue
			}
			if stlsCfg != nil && u.ShadowTLSPass == "" {
				continue
			}
			key := procKey{tag: spec.Tag, userID: u.ID}
			var auditSlot AuditSlot
			var auditDNS string
			var cfgPath string
			if spec.AccessLog && m.audit != nil {
				slot, err := m.audit.AllocateSlot(spec.Tag, u.ID)
				if err != nil {
					warnings = append(warnings, wire.InboundError{
						Tag:   spec.Tag,
						Error: fmt.Sprintf("warning: snell audit slot allocation failed: %v", err),
					})
				} else {
					auditSlot = slot
					auditDNS = slot.DNSIP
				}
			}
			listenAddr := spec.Listen
			snellPort := u.Port
			snellSettings := ss
			internalPort := 0
			if stlsCfg != nil {
				internalPort = existingInternalPorts[key]
				if internalPort <= 0 {
					p, err := shadowtls.AllocLoopbackPort()
					if err != nil {
						fatalErrs = append(fatalErrs, wire.InboundError{
							Tag:   spec.Tag,
							Error: fmt.Sprintf("snell shadowtls alloc loopback port for user %d: %v", u.ID, err),
						})
						continue
					}
					internalPort = p
				}
				listenAddr = "127.0.0.1"
				snellPort = internalPort
				snellSettings.IPv6 = false
			}
			cfgText := RenderConfigWithDNS(listenAddr, snellPort, u.PSK, snellSettings, auditDNS)
			auditFlag := "0"
			if auditSlot.Slot > 0 {
				auditFlag = fmt.Sprintf("1:%d", auditSlot.UID)
				cfgPath = filepath.Join(m.dataDir, "snell", spec.Tag, fmt.Sprintf("u-%d", u.ID), fmt.Sprintf("user-%d.conf", u.ID))
			} else {
				cfgPath = filepath.Join(m.dataDir, "snell", spec.Tag, fmt.Sprintf("user-%d.conf", u.ID))
			}
			h := sha256.Sum256([]byte(binPath + "\x00" + auditFlag + "\x00" + cfgText))
			stlsUserName := u.Name
			if stlsUserName == "" {
				stlsUserName = strconv.FormatInt(u.ID, 10)
			}
			desired[key] = desiredProc{
				key:             key,
				port:            u.Port,
				psk:             u.PSK,
				binPath:         binPath,
				configText:      cfgText,
				configPath:      cfgPath,
				hash:            h,
				rateUpBps:       u.RateUpBps,
				rateDownBps:     u.RateDownBps,
				maxConns:        u.MaxConns,
				auditEnabled:    auditSlot.Slot > 0,
				auditUID:        auditSlot.UID,
				auditGID:        auditSlot.GID,
				auditSlot:       auditSlot,
				shadowTLS:       stlsCfg,
				shadowTLSListen: spec.Listen,
				shadowTLSUser:   stlsUserName,
				shadowTLSPass:   u.ShadowTLSPass,
				internalPort:    internalPort,
			}
		}
	}

	// 计算差异：待停止、待重启、待新增
	var toStop []*userProc
	var toStart []desiredProc

	m.mu.Lock()
	for k, cur := range m.procs {
		want, ok := desired[k]
		if !ok {
			toStop = append(toStop, cur)
			delete(m.procs, k)
			continue
		}
		if cur.spec.hash != want.hash {
			if cur.spec.auditEnabled != want.auditEnabled {
				m.log.Info("restarting snell-server subprocess due to access_log toggle",
					"inbound", want.key.tag, "user_id", want.key.userID,
					"access_log_before", cur.spec.auditEnabled, "access_log_after", want.auditEnabled)
			}
			toStop = append(toStop, cur)
			delete(m.procs, k)
			toStart = append(toStart, want)
		} else {
			// 限速与并发上限变更无需重启 snell-server 子进程，原地更新供后续 nftables 同步。
			cur.spec.rateUpBps = want.rateUpBps
			cur.spec.rateDownBps = want.rateDownBps
			cur.spec.maxConns = want.maxConns
		}
	}
	for k, want := range desired {
		if _, exists := m.procs[k]; !exists {
			// 避免上面已加入 toStart 的重复添加
			alreadyQueued := false
			for _, q := range toStart {
				if q.key == k {
					alreadyQueued = true
					break
				}
			}
			if !alreadyQueued {
				toStart = append(toStart, want)
			}
		}
	}
	m.mu.Unlock()

	// 先停止需要移除或重启的旧进程（确保端口释放后再拉起新进程）
	for _, p := range toStop {
		p.stop()
		removePIDRecord(p.spec.configPath)
		_ = os.Remove(p.spec.configPath)
	}

	// 在启动已开启访问日志的 snell-server 前，先同步每用户 DNS 代理、inet zproxy_audit nft 规则与 conntrack 监听。
	if m.audit != nil {
		activeAudit := make([]auditUserBinding, 0)
		for _, dp := range desired {
			if dp.auditEnabled {
				activeAudit = append(activeAudit, auditUserBinding{
					Tag:    dp.key.tag,
					UserID: dp.key.userID,
					Slot:   dp.auditSlot,
				})
			}
		}
		if auditWarns := m.audit.Sync(ctx, activeAudit); len(auditWarns) > 0 {
			for _, w := range auditWarns {
				for _, tag := range activeTags {
					warnings = append(warnings, wire.InboundError{
						Tag:   tag,
						Error: "warning: " + w,
					})
				}
			}
		}
	}

	// 启动新增或变更的进程（优先认领升级遗留且配置未变的运行中子进程）
	for _, dp := range toStart {
		wantHash := hex.EncodeToString(dp.hash[:])
		if rec, ok := readPIDRecord(dp.configPath); ok && verifyProcess(rec.PID, dp.binPath, dp.configPath) {
			if rec.Hash == wantHash {
				proc := m.adoptProc(ctx, dp, rec.PID)
				m.mu.Lock()
				if m.closed {
					m.mu.Unlock()
					proc.stop()
					continue
				}
				m.procs[dp.key] = proc
				m.mu.Unlock()
				continue
			}
			// 配置已变化：先优雅停止旧遗留进程再重启
			m.log.Info("stopping stale adopted snell-server due to config change",
				"inbound", dp.key.tag, "user_id", dp.key.userID, "pid", rec.PID)
			stopPIDGracefully(rec.PID)
			removePIDRecord(dp.configPath)
		}

		if err := writeConfigFileForSpec(dp); err != nil {
			fatalErrs = append(fatalErrs, wire.InboundError{
				Tag:   dp.key.tag,
				Error: fmt.Sprintf("snell: write config for user %d: %v", dp.key.userID, err),
			})
			continue
		}
		proc := m.startProc(ctx, dp)
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			proc.stop()
			continue
		}
		m.procs[dp.key] = proc
		m.mu.Unlock()
	}

	// 同步 ShadowTLS v3 外层监听（按用户端口与本机 snell-server 回环端口一一对应）
	if stlsErrs := m.syncShadowTLSServers(ctx, desired); len(stlsErrs) > 0 {
		fatalErrs = append(fatalErrs, stlsErrs...)
	}

	// 更新端口归属表并同步 nftables 端口计数器与限速规则（启用 ShadowTLS 的用户流量由 Go 转发层精确计数，不走 nftables 避免重复计数与计入伪装流量）
	m.mu.Lock()
	newOwners := make(map[int]portOwner, len(m.procs))
	portRules := make([]nft.PortRule, 0, len(m.procs))
	newlyAdded := make([]int, 0)
	for _, p := range m.procs {
		if p.spec.shadowTLS != nil {
			continue
		}
		newOwners[p.spec.port] = portOwner{tag: p.spec.key.tag, userID: p.spec.key.userID}
		portRules = append(portRules, nft.PortRule{
			Port:        p.spec.port,
			RateUpBps:   p.spec.rateUpBps,
			RateDownBps: p.spec.rateDownBps,
			MaxConns:    p.spec.maxConns,
		})
		if _, had := m.portOwners[p.spec.port]; !had {
			newlyAdded = append(newlyAdded, p.spec.port)
		}
	}
	// 清理已下线端口的历史快照
	for oldPort := range m.prevCounter {
		if _, stillActive := newOwners[oldPort]; !stillActive {
			delete(m.prevCounter, oldPort)
		}
	}
	m.portOwners = newOwners
	m.mu.Unlock()

	sort.Slice(portRules, func(i, j int) bool { return portRules[i].Port < portRules[j].Port })

	if nm != nil {
		if err := nm.EnsurePortRules(ctx, portRules); err != nil {
			m.log.Warn("snell nft port counters unavailable; traffic will not be accounted", "err", err)
			m.mu.Lock()
			m.nftBroken = true
			m.mu.Unlock()
			for _, tag := range activeTags {
				warnings = append(warnings, wire.InboundError{
					Tag:   tag,
					Error: fmt.Sprintf("warning: snell traffic accounting unavailable: %v", err),
				})
			}
		} else {
			m.mu.Lock()
			m.nftBroken = false
			m.mu.Unlock()
			// 对新接入端口立即采集一次基线（若表在崩溃后残留旧计数器，不会重复计入历史字节）。
			if len(newlyAdded) > 0 {
				if cur, err := nm.ReadPortCounters(ctx); err == nil {
					m.mu.Lock()
					for _, p := range newlyAdded {
						if c, ok := cur[p]; ok {
							m.prevCounter[p] = c
						}
					}
					m.mu.Unlock()
				}
			}
		}
	}

	return fatalErrs, warnings
}

// CollectTraffic 读取 nftables 中所有活跃 Snell 端口的计数器增量并写入 stats.Stats。
// 若计数器被重置（cur < prev），以 cur 作为增量，绝不产生负数或重复计数。
func (m *Manager) CollectTraffic(ctx context.Context) {
	m.mu.Lock()
	nm := m.nftMgr
	broken := m.nftBroken
	if nm == nil || broken || len(m.portOwners) == 0 {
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
	for p, owner := range owners {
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

// Close 优雅停止所有 Snell 子进程（SIGTERM，5 秒后 SIGKILL），并在退出前刷出最后一次流量增量。
func (m *Manager) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	m.CollectTraffic(ctx)
	cancel()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	procs := make([]*userProc, 0, len(m.procs))
	for k, p := range m.procs {
		procs = append(procs, p)
		delete(m.procs, k)
	}
	m.portOwners = make(map[int]portOwner)
	m.prevCounter = make(map[int]nft.PortCounter)
	if m.runCancel != nil {
		m.runCancel()
	}
	m.mu.Unlock()

	m.closeAllShadowTLS()

	m.connMu.Lock()
	clear(m.firstSeen)
	m.connMu.Unlock()

	var wg sync.WaitGroup
	for _, p := range procs {
		wg.Add(1)
		go func(up *userProc) {
			defer wg.Done()
			up.stop()
			removePIDRecord(up.spec.configPath)
		}(p)
	}
	wg.Wait()
	if m.audit != nil {
		m.audit.Close()
	}
}

// Detach 在平滑升级交接时释放对所有 Snell 子进程的监管，但不向其发送 SIGTERM，
// 保留运行中的子进程及其 .pid/.conf 文件供新 Agent 认领。
func (m *Manager) Detach() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	m.CollectTraffic(ctx)
	cancel()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	procs := make([]*userProc, 0, len(m.procs))
	for k, p := range m.procs {
		procs = append(procs, p)
		delete(m.procs, k)
	}
	m.portOwners = make(map[int]portOwner)
	m.prevCounter = make(map[int]nft.PortCounter)
	if m.runCancel != nil {
		m.runCancel()
	}
	m.mu.Unlock()

	m.closeAllShadowTLS()

	m.connMu.Lock()
	clear(m.firstSeen)
	m.connMu.Unlock()

	for _, p := range procs {
		p.detached.Store(true)
		p.stop()
	}
	if m.audit != nil {
		m.audit.Detach()
	}
}

func (m *Manager) adoptProc(parentCtx context.Context, dp desiredProc, pid int) *userProc {
	pCtx, cancel := context.WithCancel(parentCtx)
	up := &userProc{
		spec:   dp,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	up.setPID(pid)
	m.log.Info("adopted running snell-server subprocess",
		"inbound", dp.key.tag,
		"user_id", dp.key.userID,
		"port", dp.port,
		"pid", pid,
	)
	go m.superviseAdopted(pCtx, up, pid)
	return up
}

func (m *Manager) superviseAdopted(ctx context.Context, up *userProc, pid int) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if !up.detached.Load() {
				stopPIDGracefully(pid)
				removePIDRecord(up.spec.configPath)
			}
			up.setPID(0)
			close(up.done)
			return
		case <-ticker.C:
			if !verifyProcess(pid, up.spec.binPath, up.spec.configPath) {
				m.log.Warn("adopted snell-server exited, switching to normal supervisor",
					"inbound", up.spec.key.tag,
					"user_id", up.spec.key.userID,
					"port", up.spec.port,
					"pid", pid,
				)
				up.setPID(0)
				removePIDRecord(up.spec.configPath)
				// 确保配置文件存在后进入常规拉起与退避循环
				_ = writeConfigFileForSpec(up.spec)
				m.supervise(ctx, up)
				return
			}
		}
	}
}

func (m *Manager) startProc(parentCtx context.Context, dp desiredProc) *userProc {
	pCtx, cancel := context.WithCancel(parentCtx)
	up := &userProc{
		spec:   dp,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go m.supervise(pCtx, up)
	return up
}

func (m *Manager) supervise(ctx context.Context, up *userProc) {
	defer close(up.done)

	backoff := m.baseBackoff
	if backoff <= 0 {
		backoff = initialBackoff
	}
	maxB := m.maxBackoff
	if maxB <= 0 {
		maxB = maxBackoff
	}
	consecutiveFails := 0

	for {
		if ctx.Err() != nil {
			return
		}
		startAt := time.Now()
		err := m.runOnce(ctx, up)
		if ctx.Err() != nil {
			return
		}
		ran := time.Since(startAt)
		if ran >= stableRunTime {
			backoff = m.baseBackoff
			if backoff <= 0 {
				backoff = initialBackoff
			}
			consecutiveFails = 0
		} else {
			consecutiveFails++
		}
		m.log.Warn("snell-server exited unexpectedly; scheduling restart",
			"inbound", up.spec.key.tag,
			"user_id", up.spec.key.userID,
			"port", up.spec.port,
			"consecutive_fails", consecutiveFails,
			"backoff", backoff.String(),
			"err", err,
		)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = nextBackoff(backoff, maxB)
	}
}

func (m *Manager) runOnce(ctx context.Context, up *userProc) error {
	cmd := exec.Command(up.spec.binPath, "-c", up.spec.configPath)
	setProcGroup(cmd)
	if up.spec.auditEnabled {
		cmd.Dir = filepath.Dir(up.spec.configPath)
		configureAuditProcess(cmd, up.spec)
	}

	// 将子进程输出定向至独立日志文件（而非父进程管道），避免旧 Agent 升级退出关闭管道读端后
	// snell-server 写日志触发 SIGPIPE 退出。
	logPath := logFilePath(up.spec.configPath)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}

	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return fmt.Errorf("start %s: %w", up.spec.binPath, err)
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	pid := cmd.Process.Pid
	up.setPID(pid)
	_ = writePIDRecord(up.spec.configPath, pidRecord{
		PID:        pid,
		BinPath:    up.spec.binPath,
		ConfigPath: up.spec.configPath,
		Hash:       hex.EncodeToString(up.spec.hash[:]),
		Port:       up.spec.port,
	})
	defer func() {
		up.setPID(0)
		if !up.detached.Load() {
			removePIDRecord(up.spec.configPath)
		}
	}()

	m.log.Info("snell-server started",
		"inbound", up.spec.key.tag,
		"user_id", up.spec.key.userID,
		"port", up.spec.port,
		"pid", pid,
	)

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case err := <-waitCh:
		return err
	case <-ctx.Done():
		if up.detached.Load() {
			return nil
		}
		_ = signalProcGroup(pid, syscall.SIGTERM)
		select {
		case err := <-waitCh:
			return err
		case <-time.After(stopGraceTime):
			_ = signalProcGroup(pid, syscall.SIGKILL)
			return <-waitCh
		}
	}
}

func nextBackoff(cur, max time.Duration) time.Duration {
	if cur <= 0 {
		return initialBackoff
	}
	n := cur * 2
	if n > max {
		return max
	}
	return n
}

func resolveBinary(version int, bins BinPaths) (string, error) {
	var path string
	switch version {
	case 4, 5:
		path = bins.V5
	case 6:
		path = bins.V6
	default:
		return "", fmt.Errorf("snell: unsupported version %d", version)
	}
	if path == "" {
		return "", fmt.Errorf("snell: binary path for version %d is not configured", version)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("snell: binary %q unavailable: %w", path, err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("snell: binary %q is a directory", path)
	}
	return path, nil
}

func writeConfigFileForSpec(dp desiredProc) error {
	if !dp.auditEnabled {
		return writeConfigFile(dp.configPath, dp.configText)
	}
	userDir := filepath.Dir(dp.configPath)
	tagDir := filepath.Dir(userDir)
	snellDir := filepath.Dir(tagDir)
	// 确保父目录对非 root UID 可穿越（0711，不可列目录），用户独立工作目录 0700 且属主为该 UID
	for _, d := range []string{snellDir, tagDir} {
		if err := os.MkdirAll(d, 0o711); err != nil {
			return err
		}
		_ = os.Chmod(d, 0o711)
	}
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		return err
	}
	if err := chownAuditPath(userDir, dp.auditUID, dp.auditGID, 0o700); err != nil {
		_ = err
	}
	if err := writeConfigFile(dp.configPath, dp.configText); err != nil {
		return err
	}
	_ = chownAuditPath(dp.configPath, dp.auditUID, dp.auditGID, 0o600)
	return nil
}

func writeConfigFile(path, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp." + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
