package snell

import (
	"context"
	"log/slog"
	"net"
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
}

// AuditController 协调开启访问日志的 Snell 入站所需的 UID 分配、每用户 DNS 代理、nftables 标记与 conntrack 监听。
// 未开启访问日志的 Snell 入站完全不经过此控制器。
type AuditController struct {
	allocator *SlotAllocator
	dnsCache  *DNSCache
	accessLog *accesslog.Logger
	log       *slog.Logger

	mu          sync.Mutex
	nftMu       sync.Mutex // 串行化 syncAuditNFT / cleanupAuditNFT，避免 Sync 与 SetAccessRules 乱序覆盖
	bindings    map[uint32]auditUserBinding // slot -> binding
	dnsProxies  map[uint32]*UserDNSProxy    // slot -> proxy
	ctMon       *conntrackMonitor
	sniffer     *snellSniffer
	sniffCapOK  bool
	sniffUDPOK  bool
	sniffProbed bool
	warnings    []string
	closed      bool
	rawRules    wire.AccessRulesApply
	accessRules atomic.Pointer[router.CompiledAccessRules]
	onRuleHit   atomic.Pointer[func(wire.AccessRuleHit)]
}

func NewAuditController(dataDir string, al *accesslog.Logger, log *slog.Logger) *AuditController {
	if log == nil {
		log = slog.Default()
	}
	return &AuditController{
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

// Sync 按当前活跃的「已开启访问日志的 Snell 用户列表」同步 DNS 代理、nftables 规则与 conntrack 监听。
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
		want[b.Slot.Slot] = b
	}

	// 1. 摘出不再需要的每用户 DNS 代理，先解锁再关闭
	var removedProxies []*UserDNSProxy
	for slot, p := range c.dnsProxies {
		if _, ok := want[slot]; !ok {
			removedProxies = append(removedProxies, p)
			delete(c.dnsProxies, slot)
		}
	}

	// 2. 若无任何开启访问日志的 Snell 进程，摘出 conntrack 并在锁外关闭（避免与 handleCompletedFlow 互等 c.mu 死锁），随后清理 nft 表
	if len(want) == 0 {
		c.bindings = make(map[uint32]auditUserBinding)
		oldCTMon := c.ctMon
		c.ctMon = nil
		oldSniffer := c.sniffer
		c.sniffer = nil
		c.warnings = nil
		c.mu.Unlock()
		for _, p := range removedProxies {
			p.Close()
		}
		if oldSniffer != nil {
			oldSniffer.Close(ctx)
		}
		if oldCTMon != nil {
			oldCTMon.Close()
		}
		if err := cleanupAuditNFT(ctx); err != nil {
			c.log.Warn("cleanup audit nft table failed", "err", err)
		} else if reclaimed, err := c.allocator.ReclaimUnused(nil); err != nil {
			c.log.Warn("reclaim unused snell audit slots failed", "err", err)
		} else if reclaimed > 0 {
			c.log.Debug("reclaimed unused snell audit slots", "count", reclaimed)
		}
		return nil
	}

	// 3. 为新增槽位启动每用户本地 DNS 代理
	upstreams := DiscoverUpstreamDNS()
	for slot, b := range want {
		if _, ok := c.dnsProxies[slot]; !ok {
			p, err := StartUserDNSProxy(slot, b.Slot.DNSIP, upstreams, c.dnsCache, c.log, c.buildDNSHooks(b))
			if err != nil {
				msg := "snell audit dns proxy failed: " + err.Error()
				c.log.Warn(msg, "tag", b.Tag, "user_id", b.UserID, "dns_ip", b.Slot.DNSIP)
				warns = append(warns, msg)
				continue
			}
			c.dnsProxies[slot] = p
		}
	}
	c.bindings = want

	// 4. 按需启停透明协议嗅探器（仅当存在至少一位需要协议嗅探的审计用户时启动）
	var stopSniffer *snellSniffer
	sniffPorts, stopSniffer, sniffWarn := c.reconcileSnifferLocked()
	if sniffWarn != "" {
		warns = append(warns, sniffWarn)
	}
	nftRules := c.buildAuditNFTRulesLocked()

	// 5. 确保 conntrack 监听已启动
	if c.ctMon == nil {
		mon, err := startConntrackMonitor(c.handleCompletedFlow, c.log)
		if err != nil {
			msg := "snell audit conntrack monitor failed: " + err.Error()
			c.log.Warn(msg)
			warns = append(warns, msg)
		} else {
			c.ctMon = mon
		}
	}
	c.mu.Unlock()

	for _, p := range removedProxies {
		p.Close()
	}
	if stopSniffer != nil {
		stopSniffer.Close(ctx)
	}

	if nftErr := syncAuditNFT(ctx, nftRules, sniffPorts); nftErr != nil {
		msg := "snell audit nft sync failed: " + nftErr.Error()
		c.log.Warn(msg)
		warns = append(warns, msg)
	} else {
		activeKeys := make(map[string]struct{}, len(active))
		for _, b := range active {
			activeKeys[slotKey(b.Tag, b.UserID)] = struct{}{}
		}
		if reclaimed, err := c.allocator.ReclaimUnused(activeKeys); err != nil {
			c.log.Warn("reclaim unused snell audit slots failed", "err", err)
		} else if reclaimed > 0 {
			c.log.Debug("reclaimed unused snell audit slots", "count", reclaimed)
		}
	}

	c.mu.Lock()
	c.warnings = warns
	out := c.WarningsLocked()
	c.mu.Unlock()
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
		Source:      "", // Snell 审计基于 conntrack 出站流，本地地址为节点出口而非客户端地址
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

// Detach 在平滑升级交接时释放本地 DNS 监听与 conntrack socket，保留 inet zproxy_audit nft 规则供新 Agent 接管。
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
	c.bindings = make(map[uint32]auditUserBinding)
	c.mu.Unlock()

	for _, p := range proxies {
		p.Close()
	}
	if oldSniffer != nil {
		dCtx, dCancel := context.WithTimeout(context.Background(), 3*time.Second)
		oldSniffer.Close(dCtx)
		dCancel()
	}
	if oldCTMon != nil {
		oldCTMon.Close()
	}
}

// Close 停止所有审计资源并清理 inet zproxy_audit 表；与 Sync / SetAccessRules 共用 c.nftMu 串行，
// 确保 Close 完成后不再有滞后的 Sync 把表重建回来。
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
	c.bindings = make(map[uint32]auditUserBinding)
	c.mu.Unlock()

	for _, p := range proxies {
		p.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if oldSniffer != nil {
		oldSniffer.Close(ctx)
	}
	if oldCTMon != nil {
		oldCTMon.Close()
	}
	_ = cleanupAuditNFT(ctx)
	cleanupSniffTProxyRoutes(ctx)
}
