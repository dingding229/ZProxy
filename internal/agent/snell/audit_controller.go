package snell

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/agent/accesslog"
	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

type auditUserBinding struct {
	Tag    string
	UserID int64
	Slot   AuditSlot
	Port   int
	Gen    uint64 // 绑定代次，用户重建或槽位切换时递增（NS04）
}

// AuditController 协调开启访问日志的 Snell 入站所需的 UID 分配、每用户 DNS 代理、nftables 标记与 conntrack 监听。
// 未开启访问日志的 Snell 入站完全不经过此控制器。
type AuditController struct {
	dataDir   string
	allocator *SlotAllocator
	dnsCache  *DNSCache
	accessLog *accesslog.Logger
	log       *slog.Logger

	mu                sync.Mutex
	nftMu             sync.Mutex                  // 串行化 syncAuditNFT / cleanupAuditNFT，避免 Sync 与 SetAccessRules 乱序覆盖
	bindings          map[uint32]auditUserBinding // slot -> binding
	dnsProxies        map[uint32]*UserDNSProxy    // slot -> proxy
	ctMon             *conntrackMonitor
	sniffer           *snellSniffer
	sniffCapOK        bool
	sniffUDPOK        bool
	sniffProbed       bool
	sniffLastErr      string
	hadAuditNFT       bool
	idleReconciled    bool
	lastNFTFailMsg    string
	lastCTFailMsg     string
	lastSniffFailMsg  string
	warnings          []string
	closed            bool
	rawRules          wire.AccessRulesApply
	accessRules       atomic.Pointer[router.CompiledAccessRules]
	onRuleHit         atomic.Pointer[func(wire.AccessRuleHit)]
	sources           auditSources
	sourceLookup      atomic.Pointer[func(tag string, userID int64, flowStart time.Time) string]
	bindingGenSeq     atomic.Uint64
	policyGen         atomic.Uint64
	unattributedCount atomic.Uint64
	udpTruncatedCount atomic.Uint64
}

func NewAuditController(dataDir string, al *accesslog.Logger, log *slog.Logger) *AuditController {
	if log == nil {
		log = slog.Default()
	}
	return &AuditController{
		dataDir:    dataDir,
		allocator:  NewSlotAllocator(dataDir),
		dnsCache:   NewDNSCache(defaultMaxDNSCacheEntries),
		accessLog:  al,
		log:        log.With("component", "snell-audit"),
		bindings:   make(map[uint32]auditUserBinding),
		dnsProxies: make(map[uint32]*UserDNSProxy),
	}
}

func (c *AuditController) SetAccessLogger(al *accesslog.Logger) {
	c.mu.Lock()
	c.accessLog = al
	c.mu.Unlock()
}

// SetSourceLookup 注册只读无阻塞的 Snell 客户端来源 IP 查询回调（来自采样快照）。
func (c *AuditController) SetSourceLookup(fn func(tag string, userID int64, flowStart time.Time) string) {
	if fn != nil {
		c.sourceLookup.Store(&fn)
	} else {
		c.sourceLookup.Store(nil)
	}
}

func (c *AuditController) resolveSource(tag string, userID int64, flowStart time.Time) string {
	if c == nil || tag == "" || userID <= 0 {
		return ""
	}
	if fn := c.sourceLookup.Load(); fn != nil && *fn != nil {
		return (*fn)(tag, userID, flowStart)
	}
	return ""
}

func (c *AuditController) AllocateSlot(tag string, userID int64) (AuditSlot, error) {
	return c.allocator.Allocate(tag, userID)
}

func (c *AuditController) Warnings() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]string(nil), c.warnings...)
	if c.ctMon != nil {
		out = append(out, c.ctMon.Warnings()...)
	}
	return out
}

// ResetSniffProbe 重置嗅探能力探测缓存，供 nftables 自动恢复后重新探测嗅探器能力。
func (c *AuditController) ResetSniffProbe() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sniffProbed = false
	c.mu.Unlock()
}

// SniffStatus 返回节点 Snell 透明协议识别的理论支持能力、当前实际运行态与最近错误（N11）。
func (c *AuditController) SniffStatus() *wire.SnellSniffStatus {
	c.mu.Lock()
	if !c.sniffProbed {
		c.sniffCapOK, c.sniffUDPOK = ProbeSnellSniffCapabilities(c.log)
		c.sniffProbed = true
	}
	ports := c.sniffer.Ports()
	st := &wire.SnellSniffStatus{
		SupportedTCP: c.sniffCapOK,
		SupportedUDP: c.sniffUDPOK,
		ActiveTCP:    ports.hasTCP(),
		ActiveUDP:    ports.hasUDP(),
		ActiveUDPV4:  ports.UDPV4Port > 0,
		ActiveUDPV6:  ports.UDPV6Port > 0,
		LastError:    c.sniffLastErr,
	}
	c.mu.Unlock()
	return st
}

// Sync 按当前活跃的「已开启访问日志的 Snell 用户列表」事务化同步 DNS 代理、nftables 规则与 conntrack 监听（C01/C02/N02）。
// 锁顺序统一为 c.nftMu → c.mu（与 SetAccessRules 一致，避免 ABBA 死锁）。
func (c *AuditController) Sync(ctx context.Context, active []auditUserBinding) []string {
	c.nftMu.Lock()
	defer c.nftMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}

	var warns []string
	want := make(map[uint32]auditUserBinding, len(active))
	for _, b := range active {
		if prev, ok := c.bindings[b.Slot.Slot]; ok && prev.UserID == b.UserID && prev.Tag == b.Tag && prev.Slot.UID == b.Slot.UID {
			b.Gen = prev.Gen
		} else {
			b.Gen = c.bindingGenSeq.Add(1)
		}
		want[b.Slot.Slot] = b
	}

	// 1. 若无任何开启访问日志的 Snell 进程：
	//    C01：空载启动时不依赖内存标记，对本项目 zproxy_audit 表与策略路由标记统一对账；
	//    N02/C02：先清理 nft 确认成功，再关闭旧 DNS 代理、旧 sniffer 与 conntrack。
	if len(want) == 0 {
		hadNFT := c.hadAuditNFT
		needIdleReconcile := !c.idleReconciled
		oldCTMon := c.ctMon
		oldSniffer := c.sniffer
		c.mu.Unlock()

		var nftErr error
		idleReconcileOK := !needIdleReconcile
		var idleReconcileErr string
		if hadNFT || oldSniffer != nil {
			nftErr = cleanupAuditNFT(ctx)
			if nftErr == nil {
				idleReconcileOK = true
			}
		} else if needIdleReconcile {
			// D03：空载首次对账区分三态：
			// 1) 成功或表明确不存在 -> 标记完成；
			// 2) 本机未安装 nft（exec.ErrNotFound）-> 标记完成；
			// 3) 其他临时失败 -> 不标记完成，保留待重试状态并输出可诊断 WARN 日志。
			if err := cleanupAuditNFT(ctx); err == nil {
				idleReconcileOK = true
			} else if errors.Is(err, exec.ErrNotFound) {
				c.log.Debug("idle audit nft reconciliation skipped: nft binary not found")
				idleReconcileOK = true
			} else {
				idleReconcileErr = "idle audit nft reconciliation failed: " + err.Error()
				c.log.Warn("idle audit nft reconciliation failed; will retry on next sync", "err", err)
			}
		}
		if nftErr != nil {
			c.log.Warn("cleanup audit nft table failed; keeping previous state to prevent blackhole", "err", nftErr)
			c.mu.Lock()
			c.sniffLastErr = "cleanup audit nft: " + nftErr.Error()
			c.mu.Unlock()
			return []string{"cleanup audit nft table failed: " + nftErr.Error()}
		}

		c.mu.Lock()
		removedProxies := make([]*UserDNSProxy, 0, len(c.dnsProxies))
		for slot, p := range c.dnsProxies {
			removedProxies = append(removedProxies, p)
			delete(c.dnsProxies, slot)
		}
		c.sources.Store(nil)
		c.bindings = make(map[uint32]auditUserBinding)
		c.ctMon = nil
		c.sniffer = nil
		c.hadAuditNFT = false
		if idleReconcileOK {
			c.idleReconciled = true
			c.sniffLastErr = ""
		} else if idleReconcileErr != "" {
			c.sniffLastErr = idleReconcileErr
		}
		c.warnings = nil
		c.mu.Unlock()

		for _, p := range removedProxies {
			p.Close()
		}
		if oldSniffer != nil {
			oldSniffer.Close(ctx, true)
		} else {
			// C01/NT01：若上一代崩溃遗留了所有权标记，空载时精确对账清理；未曾启用过时为空操作
			reconcileOrphanedTProxyRoutes(ctx, c.dataDir, c.log)
		}
		if oldCTMon != nil {
			oldCTMon.Close()
		}
		if reclaimed, err := c.allocator.ReclaimUnused(nil); err != nil {
			c.log.Warn("reclaim unused snell audit slots failed", "err", err)
		} else if reclaimed > 0 {
			c.log.Debug("reclaimed unused snell audit slots", "count", reclaimed)
		}
		return nil
	}

	// 2. C02：构建候选 DNS 代理映射（仅启动新增槽位，不摘除旧代理、不修改 c.bindings）
	upstreams := DiscoverUpstreamDNS()
	newProxies := make(map[uint32]*UserDNSProxy)
	candidateProxies := make(map[uint32]*UserDNSProxy, len(want))
	for slot, b := range want {
		if existing, ok := c.dnsProxies[slot]; ok {
			candidateProxies[slot] = existing
			continue
		}
		p, err := StartUserDNSProxy(slot, b.Slot.DNSIP, upstreams, c.dnsCache, c.log, c.buildDNSHooks(b))
		if err != nil {
			msg := "snell audit dns proxy failed: " + err.Error()
			c.log.Warn(msg, "tag", b.Tag, "user_id", b.UserID, "dns_ip", b.Slot.DNSIP)
			warns = append(warns, msg)
			continue
		}
		newProxies[slot] = p
		candidateProxies[slot] = p
	}

	// 3. N02：准备候选透明嗅探器状态（尚不关闭旧 sniffer）
	needAny := false
	for _, b := range want {
		if userNeedsProtocolSniff(c.rawRules, b.UserID) {
			needAny = true
			break
		}
	}
	curSniffer := c.sniffer
	var newSniffer *snellSniffer
	var sniffWarn string
	var degradeReason string
	var targetPorts auditNFTSniffConfig

	if needAny {
		if curSniffer != nil {
			targetPorts = curSniffer.Ports()
			degradeReason = curSniffer.UDPDegradeReason()
		} else {
			if !c.sniffProbed {
				c.sniffCapOK, c.sniffUDPOK = ProbeSnellSniffCapabilities(c.log)
				c.sniffProbed = true
			}
			if c.sniffCapOK {
				sn, deg, err := startSnellSniffer(c, c.sniffUDPOK, c.dataDir, c.log)
				if err != nil {
					sniffWarn = "snell protocol sniffer start failed: " + err.Error()
					if c.lastSniffFailMsg != sniffWarn {
						c.log.Warn(sniffWarn)
						c.lastSniffFailMsg = sniffWarn
					} else {
						c.log.Debug(sniffWarn)
					}
					warns = append(warns, sniffWarn)
					degradeReason = sniffWarn
				} else {
					if c.lastSniffFailMsg != "" {
						c.log.Info("snell protocol sniffer recovered")
						c.lastSniffFailMsg = ""
					}
					newSniffer = sn
					targetPorts = sn.Ports()
					degradeReason = deg
				}
			}
		}
	}

	nftRules := c.buildAuditNFTRulesWithLocked(want, candidateProxies, c.rawRules, targetPorts)

	// 4. 确保 conntrack 监听已启动
	if c.ctMon == nil {
		mon, err := startConntrackMonitor(c.handleCompletedFlow, c.log, &c.sources)
		if err != nil {
			msg := "snell audit conntrack monitor failed: " + err.Error()
			if c.lastCTFailMsg != msg {
				c.log.Warn(msg)
				c.lastCTFailMsg = msg
			} else {
				c.log.Debug(msg)
			}
			warns = append(warns, msg)
		} else {
			if c.lastCTFailMsg != "" {
				c.log.Info("snell audit conntrack monitor recovered")
				c.lastCTFailMsg = ""
			}
			c.ctMon = mon
		}
	}
	c.mu.Unlock()

	// 5. C02 / N02 / DIAGFIX2-#6：先提交 nft；失败时完整回滚新增的 DNS 代理与新建的 sniffer，相同错误仅首次记 WARN 其余降为 DEBUG
	if nftErr := syncAuditNFT(ctx, nftRules, targetPorts); nftErr != nil {
		msg := "snell audit nft sync failed: " + nftErr.Error()
		warns = append(warns, msg)
		for _, p := range newProxies {
			p.Close()
		}
		if newSniffer != nil {
			newSniffer.Close(ctx, true)
		}
		c.mu.Lock()
		sameErr := c.lastNFTFailMsg == msg
		c.lastNFTFailMsg = msg
		c.sniffLastErr = msg
		c.warnings = warns
		out := c.WarningsLocked()
		c.mu.Unlock()
		if !sameErr {
			c.log.Warn(msg)
		} else {
			c.log.Debug(msg)
		}
		return out
	}

	// 6. nft 提交成功：此时内核 ct 规则已装载（触发 nf_conntrack 模块加载），再尝试开启 conntrack sysctl（B.4）
	c.mu.Lock()
	wasNFTFail := c.lastNFTFailMsg != ""
	c.lastNFTFailMsg = ""
	ctMon := c.ctMon
	c.mu.Unlock()
	if wasNFTFail {
		c.log.Info("snell audit nft sync recovered")
	}
	if ctMon != nil {
		ctMon.EnsureSysctls()
	}

	sourceIndex := c.sources.prepare(want, c.log)
	// 原子提交新 bindings 与新 DNS 代理，并摘除旧资源
	var removedProxies []*UserDNSProxy
	var revokedUserIDs []int64
	var stopOld *snellSniffer
	var activeSniffer *snellSniffer

	c.mu.Lock()
	for slot, prev := range c.bindings {
		next, ok := want[slot]
		if !ok || next.UserID != prev.UserID || next.Gen != prev.Gen {
			revokedUserIDs = append(revokedUserIDs, prev.UserID)
		}
	}
	for slot, p := range c.dnsProxies {
		if _, ok := want[slot]; !ok {
			removedProxies = append(removedProxies, p)
			delete(c.dnsProxies, slot)
		}
	}
	for slot, p := range newProxies {
		c.dnsProxies[slot] = p
	}
	c.bindings = want
	c.sources.Store(sourceIndex)
	c.hadAuditNFT = true
	c.idleReconciled = true
	if needAny {
		if newSniffer != nil {
			c.sniffer = newSniffer
		}
		activeSniffer = c.sniffer
		c.sniffLastErr = degradeReason
	} else {
		stopOld = c.sniffer
		c.sniffer = nil
		c.sniffLastErr = ""
	}
	c.warnings = warns
	out := c.WarningsLocked()
	c.mu.Unlock()

	for _, p := range removedProxies {
		p.Close()
	}
	if activeSniffer != nil {
		for _, uid := range revokedUserIDs {
			activeSniffer.CloseUserSessions(uid)
		}
	}
	if stopOld != nil {
		stopOld.Close(ctx, true)
	} else if !needAny {
		reconcileOrphanedTProxyRoutes(ctx, c.dataDir, c.log)
	}

	activeKeys := make(map[string]struct{}, len(active))
	for _, b := range active {
		activeKeys[slotKey(b.Tag, b.UserID)] = struct{}{}
	}
	if reclaimed, err := c.allocator.ReclaimUnused(activeKeys); err != nil {
		c.log.Warn("reclaim unused snell audit slots failed", "err", err)
	} else if reclaimed > 0 {
		c.log.Debug("reclaimed unused snell audit slots", "count", reclaimed)
	}
	return out
}

func (c *AuditController) WarningsLocked() []string {
	out := append([]string(nil), c.warnings...)
	if c.ctMon != nil {
		out = append(out, c.ctMon.Warnings()...)
	}
	return out
}

func (c *AuditController) handleCompletedFlow(f CompletedFlow) {
	c.mu.Lock()
	b, ok := c.bindings[f.Slot]
	al := c.accessLog
	c.mu.Unlock()
	if !ok || al == nil {
		return
	}

	dest := net.JoinHostPort(f.DestIP, strconv.Itoa(int(f.DestPort)))
	dom := c.dnsCache.Lookup(f.Slot, f.DestIP)
	if dom != "" {
		dest = net.JoinHostPort(dom, strconv.Itoa(int(f.DestPort)))
	}
	ts := f.StartTime
	if ts.IsZero() {
		ts = time.Now()
	}
	var ruleID int64
	var ruleAction string
	if ar := c.accessRules.Load(); ar != nil {
		if rule, hit := ar.Match(b.UserID, dom, f.DestIP, f.DestPort, ""); hit && rule.Action == wire.AccessRuleActionLog {
			ruleID = rule.ID
			ruleAction = rule.Action
			c.emitHit(wire.AccessRuleHit{
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				UserID:      b.UserID,
				Inbound:     b.Tag,
				Destination: dest,
				DestIP:      f.DestIP,
				Action:      rule.Action,
				Time:        ts.Unix(),
			})
		}
	}
	al.LogRecord(accesslog.Record{
		Time:        ts.Format(time.RFC3339),
		Inbound:     b.Tag,
		UserID:      b.UserID,
		Source:      c.resolveSource(b.Tag, b.UserID, ts),
		Destination: dest,
		DestIP:      f.DestIP,
		Network:     f.Network,
		Up:          f.Up,
		Down:        f.Down,
		DurationMs:  f.DurationMs,
		RuleID:      ruleID,
		Action:      ruleAction,
	})
}

// Detach 在平滑升级交接时仅停止本进程的本地监听、连接与协程，绝不撤销共享的 inet zproxy_audit nft 规则与策略路由（N01）。
// 锁顺序与 Sync / SetAccessRules 保持一致（c.nftMu → c.mu），避免与并发 Sync 乱序执行 nft。
func (c *AuditController) Detach() {
	c.nftMu.Lock()
	defer c.nftMu.Unlock()

	c.mu.Lock()
	c.closed = true
	proxies := make([]*UserDNSProxy, 0, len(c.dnsProxies))
	for slot, p := range c.dnsProxies {
		proxies = append(proxies, p)
		delete(c.dnsProxies, slot)
	}
	oldCTMon := c.ctMon
	c.ctMon = nil
	oldSniffer := c.sniffer
	c.sniffer = nil
	c.sources.Store(nil)
	c.bindings = make(map[uint32]auditUserBinding)
	c.mu.Unlock()

	for _, p := range proxies {
		p.Close()
	}
	if oldSniffer != nil {
		dCtx, dCancel := context.WithTimeout(context.Background(), 3*time.Second)
		// N01：cleanupShared=false，保留共享策略路由与所有权标记文件供新进程接管
		oldSniffer.Close(dCtx, false)
		dCancel()
	}
	if oldCTMon != nil {
		oldCTMon.Close()
	}
}

// Close 停止所有审计资源并按所有权清理（NS01/N02）：
// - 从未启用过审计/嗅探的实例绝不执行任何 nft 或路由清理；
// - 实际启用过时，先清理 nft 再关闭监听与仅属于本实例的精确策略路由。
func (c *AuditController) Close() {
	c.nftMu.Lock()
	defer c.nftMu.Unlock()

	c.mu.Lock()
	c.closed = true
	proxies := make([]*UserDNSProxy, 0, len(c.dnsProxies))
	for slot, p := range c.dnsProxies {
		proxies = append(proxies, p)
		delete(c.dnsProxies, slot)
	}
	oldCTMon := c.ctMon
	c.ctMon = nil
	oldSniffer := c.sniffer
	c.sniffer = nil
	hadNFT := c.hadAuditNFT
	c.hadAuditNFT = false
	c.sources.Store(nil)
	c.bindings = make(map[uint32]auditUserBinding)
	c.mu.Unlock()

	for _, p := range proxies {
		p.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// N02：先清理 nft，再关闭监听与本实例拥有的精确策略路由（NS01：删除无条件 cleanupSniffTProxyRoutes）
	if hadNFT || oldSniffer != nil {
		_ = cleanupAuditNFT(ctx)
	}
	if oldSniffer != nil {
		oldSniffer.Close(ctx, true)
	}
	if oldCTMon != nil {
		oldCTMon.Close()
	}
}
