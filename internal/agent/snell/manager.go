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

	mu           sync.Mutex
	bins         BinPaths
	auditBinDir  string
	auditWorkDir string
	nftMgr       *nft.Manager
	audit       *AuditController
	procs       map[procKey]*userProc
	stlsServers map[procKey]*snellSTLSServer
	portOwners  map[int]portOwner
	prevCounter map[int]nft.PortCounter
	nftBroken   bool
	closed      bool

	warnMu              sync.Mutex
	runtimeWarns        map[procKey]runtimeWarn
	onRuntimeWarnChange func()

	runCtx    context.Context
	runCancel context.CancelFunc

	connMu      sync.Mutex
	firstSeen   map[string]int64
	stlsConns   map[string]*snellSTLSConn
	stlsConnSeq atomic.Uint64
	enumFn      func(ports map[int]struct{}) []rawSocket
	destroyFn   func(key snellConnKey) error
	nowFn       func() time.Time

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
	return &Manager{
		dataDir:          dataDir,
		bins:             bins,
		auditBinDir:      defaultAuditBinDir,
		auditWorkDir:     DeriveAuditWorkDir(dataDir),
		nftMgr:           nftMgr,
		audit:            NewAuditController(dataDir, nil, log),
		stats:            st,
		log:              log.With("component", "snell"),
		procs:            make(map[procKey]*userProc),
		portOwners:       make(map[int]portOwner),
		prevCounter:      make(map[int]nft.PortCounter),
		runtimeWarns:     make(map[procKey]runtimeWarn),
		runCtx:           runCtx,
		runCancel:        runCancel,
		firstSeen:        make(map[string]int64),
		baseBackoff:      initialBackoff,
		maxBackoff:       maxBackoff,
		healthyClearTime: defaultHealthyClearTime,
		auditFastExitWin: defaultAuditFastExitWin,
	}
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

// RuntimeWarnings 返回当前所有 Snell 子进程的运行期告警（如连续启动失败或审计降级）。
func (m *Manager) RuntimeWarnings() []wire.InboundError {
	m.warnMu.Lock()
	if len(m.runtimeWarns) == 0 {
		m.warnMu.Unlock()
		return nil
	}
	out := make([]wire.InboundError, 0, len(m.runtimeWarns))
	for k, w := range m.runtimeWarns {
		out = append(out, wire.InboundError{
			Tag:   k.tag,
			Error: w.msg,
		})
	}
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
	auditBinDir := m.auditBinDir
	auditWorkDir := m.auditWorkDir
	if auditWorkDir == "" {
		auditWorkDir = DeriveAuditWorkDir(m.dataDir)
	}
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
	type auditBinCacheKey struct {
		ver  int
		path string
	}
	type auditBinCacheVal struct {
		path string
		err  error
	}
	auditBinCache := make(map[auditBinCacheKey]auditBinCacheVal)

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
		auditExecBin := binPath
		auditBinFallbackErr := error(nil)
		if spec.AccessLog && m.audit != nil {
			if werr := ensureSafeRootDir(auditWorkDir, 0o711); werr != nil {
				auditBinFallbackErr = werr
				m.log.Warn("audit work dir failed safety check; falling back to non-audit mode",
					"inbound", spec.Tag, "audit_work_dir", auditWorkDir, "err", werr)
				warnings = append(warnings, wire.InboundError{
					Tag:   spec.Tag,
					Error: fmt.Sprintf("warning: snell audit work dir unavailable (%v); fell back to non-audit mode", werr),
				})
			} else {
				ck := auditBinCacheKey{ver: ver, path: binPath}
				cv, ok := auditBinCache[ck]
				if !ok {
					dst, copied, perr := prepareAuditBinary(binPath, ver, auditBinDir)
					if perr != nil {
						cv = auditBinCacheVal{err: perr}
						m.log.Warn("prepare audit-executable snell binary failed; falling back to non-audit mode",
							"inbound", spec.Tag, "src", binPath, "audit_bin_dir", auditBinDir, "err", perr)
					} else {
						cv = auditBinCacheVal{path: dst}
						if copied {
							m.log.Info("copied snell-server binary for audit UID execution",
								"inbound", spec.Tag, "src", binPath, "dst", dst)
						}
					}
					auditBinCache[ck] = cv
				}
				if cv.err != nil {
					auditBinFallbackErr = cv.err
					warnings = append(warnings, wire.InboundError{
						Tag:   spec.Tag,
						Error: fmt.Sprintf("warning: snell audit binary unavailable (%v); fell back to non-audit mode", cv.err),
					})
				} else {
					auditExecBin = cv.path
				}
			}
		}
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
			if spec.AccessLog && m.audit != nil && auditBinFallbackErr == nil {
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
			plainCfgText := RenderConfigWithDNS(listenAddr, snellPort, u.PSK, snellSettings, "")
			plainCfgPath := filepath.Join(m.dataDir, "snell", spec.Tag, fmt.Sprintf("user-%d.conf", u.ID))
			cfgText := plainCfgText
			procBinPath := binPath
			auditFlag := "0"
			if auditSlot.Slot > 0 {
				cfgText = RenderConfigWithDNS(listenAddr, snellPort, u.PSK, snellSettings, auditDNS)
				procBinPath = auditExecBin
				auditFlag = fmt.Sprintf("1:%d", auditSlot.UID)
				cfgPath = filepath.Join(auditWorkDir, spec.Tag, fmt.Sprintf("u-%d", u.ID), fmt.Sprintf("user-%d.conf", u.ID))
			} else {
				cfgPath = plainCfgPath
			}
			h := sha256.Sum256([]byte(procBinPath + "\x00" + auditFlag + "\x00" + cfgText))
			stlsUserName := u.Name
			if stlsUserName == "" {
				stlsUserName = strconv.FormatInt(u.ID, 10)
			}
			desired[key] = desiredProc{
				key:             key,
				port:            u.Port,
				psk:             u.PSK,
				binPath:         procBinPath,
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
				plainConfigText: plainCfgText,
				plainConfigPath: plainCfgPath,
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
		curSpec := cur.getSpec()
		if curSpec.hash != want.hash {
			if curSpec.auditEnabled != want.auditEnabled {
				m.log.Info("restarting snell-server subprocess due to access_log toggle",
					"inbound", want.key.tag, "user_id", want.key.userID,
					"access_log_before", curSpec.auditEnabled, "access_log_after", want.auditEnabled)
			}
			toStop = append(toStop, cur)
			delete(m.procs, k)
			toStart = append(toStart, want)
		} else {
			// 限速与并发上限变更无需重启 snell-server 子进程，原地更新供后续 nftables 同步。
			cur.updateSpec(func(s *desiredProc) {
				s.rateUpBps = want.rateUpBps
				s.rateDownBps = want.rateDownBps
				s.maxConns = want.maxConns
			})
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
		ps := p.getSpec()
		m.clearRuntimeWarn(ps.key, true)
		removePIDRecord(ps.configPath)
		_ = os.Remove(ps.configPath)
		_ = os.Remove(m.subprocessLogPath(ps.key))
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
		// 先清理该用户在其他路径（非审计/新审计/旧版 DataDir 内审计路径）上的遗留子进程，
		// 避免切换 access_log 或升级 Agent 后旧 root snell 进程继续占着端口不受管理。
		m.cleanupAlternateUserProcs(dp, auditWorkDir)

		wantHash := hex.EncodeToString(dp.hash[:])
		if rec, ok := readPIDRecord(dp.configPath); ok {
			recBin := rec.BinPath
			if recBin == "" {
				recBin = dp.binPath
			}
			if verifyProcess(rec.PID, recBin, dp.configPath) {
				if recBin == dp.binPath && rec.Hash == wantHash {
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
				// 配置或二进制路径已变化：先优雅停止旧遗留进程再重启
				m.log.Info("stopping stale adopted snell-server due to config change",
					"inbound", dp.key.tag, "user_id", dp.key.userID, "pid", rec.PID)
				stopPIDGracefully(rec.PID)
			}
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

	// 兜底扫描全部 snell / auditWorkDir 下的遗留 .pid 记录（包含整个入站被删除的残留），确保无孤儿 snell 进程占端口。
	m.cleanupOrphanPIDsAll(auditWorkDir, desired)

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
		ps := p.getSpec()
		if ps.shadowTLS != nil {
			continue
		}
		newOwners[ps.port] = portOwner{tag: ps.key.tag, userID: ps.key.userID}
		portRules = append(portRules, nft.PortRule{
			Port:        ps.port,
			RateUpBps:   ps.rateUpBps,
			RateDownBps: ps.rateDownBps,
			MaxConns:    ps.maxConns,
		})
		if _, had := m.portOwners[ps.port]; !had {
			newlyAdded = append(newlyAdded, ps.port)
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

	m.warnMu.Lock()
	clear(m.runtimeWarns)
	m.warnMu.Unlock()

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

	m.warnMu.Lock()
	clear(m.runtimeWarns)
	m.warnMu.Unlock()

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
	auditFastExits := 0
	fastExitWin := m.auditFastExitWin
	if fastExitWin <= 0 {
		fastExitWin = defaultAuditFastExitWin
	}

	fallbackToNonAudit := func(reason string) {
		updatedSpec := up.updateSpec(func(s *desiredProc) {
			s.auditEnabled = false
			s.auditUID = 0
			s.auditGID = 0
			if s.plainConfigText != "" {
				s.configText = s.plainConfigText
			}
			if s.plainConfigPath != "" {
				s.configPath = s.plainConfigPath
			}
		})
		if werr := writeConfigFileForSpec(updatedSpec); werr != nil {
			m.log.Warn("write fallback non-audit snell config failed",
				"inbound", updatedSpec.key.tag, "user_id", updatedSpec.key.userID, "err", werr)
		}
		m.setRuntimeWarn(updatedSpec.key, reason, true)
		consecutiveFails = 0
		auditFastExits = 0
	}

	for {
		if ctx.Err() != nil {
			return
		}
		startAt := time.Now()
		startErr, runErr := m.runOnce(ctx, up)
		if ctx.Err() != nil {
			return
		}
		ran := time.Since(startAt)
		curSpec := up.getSpec()
		// 1) 审计模式启动遇到权限/凭据错误（EACCES/EPERM）时，立即降级为非审计模式（root 运行、不写审计 DNS）
		if startErr != nil && curSpec.auditEnabled && isAuditStartPermErr(startErr) {
			m.log.Warn("snell-server audit start failed with permission error; falling back to non-audit mode",
				"inbound", curSpec.key.tag,
				"user_id", curSpec.key.userID,
				"port", curSpec.port,
				"bin", curSpec.binPath,
				"err", startErr,
			)
			fallbackToNonAudit(fmt.Sprintf("warning: snell audit start failed for user %d (%v); fell back to non-audit mode", curSpec.key.userID, startErr))
			continue
		}

		err := startErr
		if err == nil {
			err = runErr
		}

		// 2) 审计模式进程在短时间（默认 2s）内连续快速退出 >= 2 次（如配置目录不可穿越导致读取配置失败），
		//    同样自动降级为非审计模式，避免入站因审计问题持续断服。
		if curSpec.auditEnabled {
			if startErr != nil || ran < fastExitWin {
				auditFastExits++
				if auditFastExits >= auditFastExitThresh {
					m.log.Warn("snell-server audit process exited rapidly; falling back to non-audit mode",
						"inbound", curSpec.key.tag,
						"user_id", curSpec.key.userID,
						"port", curSpec.port,
						"fast_exits", auditFastExits,
						"err", err,
					)
					fallbackToNonAudit(fmt.Sprintf("warning: snell audit process exited quickly %d times for user %d (%v); fell back to non-audit mode", auditFastExits, curSpec.key.userID, err))
					continue
				}
			} else {
				auditFastExits = 0
			}
		}

		if startErr == nil && ran >= stableRunTime {
			backoff = m.baseBackoff
			if backoff <= 0 {
				backoff = initialBackoff
			}
			consecutiveFails = 0
		} else {
			consecutiveFails++
		}
		if consecutiveFails >= runtimeWarnFailThresh {
			m.setRuntimeWarn(curSpec.key,
				fmt.Sprintf("warning: snell-server failed %d consecutive times for user %d: %v", consecutiveFails, curSpec.key.userID, err),
				false,
			)
		}
		m.log.Warn("snell-server exited unexpectedly; scheduling restart",
			"inbound", curSpec.key.tag,
			"user_id", curSpec.key.userID,
			"port", curSpec.port,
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

const maxSnellSubprocLogBytes = 4 << 20 // 4 MiB

func (m *Manager) subprocessLogPath(key procKey) string {
	return filepath.Join(m.dataDir, "snell", key.tag, fmt.Sprintf("user-%d.log", key.userID))
}

func (m *Manager) openSubprocessLog(key procKey) *os.File {
	logPath := m.subprocessLogPath(key)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return nil
	}
	// 使用 O_NOFOLLOW 防止符号链接攻击，且放在 root 属主 dataDir 下而非 auditUID 目录内。
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		m.log.Warn("open snell subprocess log failed", "path", logPath, "err", err)
		return nil
	}
	if fi, serr := f.Stat(); serr == nil && fi.Size() > maxSnellSubprocLogBytes {
		_ = f.Truncate(0)
	}
	return f
}

func (m *Manager) runOnce(ctx context.Context, up *userProc) (startErr, runErr error) {
	spec := up.getSpec()
	cmd := exec.Command(spec.binPath, "-c", spec.configPath)
	setProcGroup(cmd)
	if spec.auditEnabled {
		cmd.Dir = filepath.Dir(spec.configPath)
		configureAuditProcess(cmd, spec)
	}

	// 将子进程输出定向至 root 属主 dataDir 下的独立日志文件（避免管道 SIGPIPE 与审计目录符号链接风险）。
	logFile := m.openSubprocessLog(spec.key)
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}

	startFn := m.startCmdFn
	if startFn == nil {
		startFn = func(c *exec.Cmd) error { return c.Start() }
	}
	if err := startFn(cmd); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return fmt.Errorf("start %s: %w", spec.binPath, err), nil
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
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
		if cmd.Process == nil {
			<-ctx.Done()
			waitCh <- nil
			return
		}
		waitCh <- cmd.Wait()
	}()

	clearDelay := m.healthyClearTime
	if clearDelay <= 0 {
		clearDelay = defaultHealthyClearTime
	}
	healthyTimer := time.NewTimer(clearDelay)
	defer healthyTimer.Stop()

	for {
		select {
		case err := <-waitCh:
			return nil, err
		case <-healthyTimer.C:
			// 进程稳定存活后清除此前的连续失败告警（若处于审计降级则保留降级提示直到配置变更）
			m.clearRuntimeWarn(up.spec.key, false)
		case <-ctx.Done():
			if up.detached.Load() {
				return nil, nil
			}
			if pid > 0 {
				_ = signalProcGroup(pid, syscall.SIGTERM)
			}
			select {
			case err := <-waitCh:
				return nil, err
			case <-time.After(stopGraceTime):
				if pid > 0 {
					_ = signalProcGroup(pid, syscall.SIGKILL)
				}
				return nil, <-waitCh
			}
		}
	}
}

func (m *Manager) cleanupAlternateUserProcs(dp desiredProc, auditWorkDir string) {
	candidates := []string{
		filepath.Join(m.dataDir, "snell", dp.key.tag, fmt.Sprintf("user-%d.conf", dp.key.userID)),
		filepath.Join(auditWorkDir, dp.key.tag, fmt.Sprintf("u-%d", dp.key.userID), fmt.Sprintf("user-%d.conf", dp.key.userID)),
		filepath.Join(m.dataDir, "snell", dp.key.tag, fmt.Sprintf("u-%d", dp.key.userID), fmt.Sprintf("user-%d.conf", dp.key.userID)),
	}
	wantClean := filepath.Clean(dp.configPath)
	for _, alt := range candidates {
		if filepath.Clean(alt) == wantClean {
			continue
		}
		rec, ok := readPIDRecord(alt)
		if !ok {
			continue
		}
		recBin := rec.BinPath
		if recBin == "" {
			recBin = dp.binPath
		}
		if rec.PID > 0 && verifyProcess(rec.PID, recBin, alt) {
			m.log.Info("stopping stale snell-server from alternate config path",
				"inbound", dp.key.tag, "user_id", dp.key.userID, "pid", rec.PID, "old_config", alt, "new_config", dp.configPath)
			stopPIDGracefully(rec.PID)
		}
		removePIDRecord(alt)
		_ = os.Remove(alt)
	}
}

func (m *Manager) cleanupOrphanPIDsAll(auditWorkDir string, desired map[procKey]desiredProc) {
	desiredCfg := make(map[string]struct{}, len(desired))
	for _, dp := range desired {
		desiredCfg[filepath.Clean(dp.configPath)] = struct{}{}
	}
	scanRoots := []string{
		filepath.Join(m.dataDir, "snell"),
		auditWorkDir,
	}
	for _, root := range scanRoots {
		if root == "" {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(p) != ".pid" {
				return nil
			}
			cfgPath := filepath.Clean(p[:len(p)-len(".pid")] + ".conf")
			if _, active := desiredCfg[cfgPath]; active {
				return nil
			}
			rec, ok := readPIDRecord(cfgPath)
			if !ok {
				_ = os.Remove(p)
				return nil
			}
			if rec.PID > 0 && rec.BinPath != "" && verifyProcess(rec.PID, rec.BinPath, cfgPath) {
				m.log.Info("stopping orphaned snell-server subprocess",
					"pid", rec.PID, "config", cfgPath)
				stopPIDGracefully(rec.PID)
			}
			removePIDRecord(cfgPath)
			return nil
		})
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
	workRoot := filepath.Dir(tagDir)
	// Lstat 校验审计工作根目录及 tag 目录（非符号链接、root 属主、不可被 group/other 写、0711 可穿越）
	if err := ensureSafeRootDir(workRoot, 0o711); err != nil {
		return err
	}
	if err := ensureSafeRootDir(tagDir, 0o711); err != nil {
		return err
	}
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		return err
	}
	if lfi, lerr := os.Lstat(userDir); lerr != nil {
		return lerr
	} else if lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return fmt.Errorf("audit user dir %s is not a regular directory", userDir)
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
	// 使用 O_EXCL 临时文件 + rename，避免跟随符号链接
	tmp, err := os.CreateTemp(dir, ".snell-conf-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}
