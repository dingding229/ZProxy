// Package router 实现 core.Handler：负责分流匹配、首包嗅探、多出站拨号、连接跟踪、流量与命中统计及双向转发。
package router

import (
	"context"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/logx"
	"zproxy/internal/wire"
)

const (
	defaultTCPIdleTimeout  = 5 * time.Minute
	defaultUDPIdleTimeout  = 60 * time.Second
	smallCopyBufSize       = 4 * 1024
	copyBufSize            = 32 * 1024
	udpBufSize             = 64 * 1024
	udpDNSCacheTTL         = 60 * time.Second
	udpDNSCacheMaxEntries  = 2048
	DefaultMaxGlobalConns  = 16384
	DefaultMaxPerUserConns = 4096
)

var smallBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, smallCopyBufSize)
		return &b
	},
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpBufSize)
		return &b
	},
}

// AddrResolver 可选接口，由 direct.Outbound 实现，用于 UDP 目标域名解析与内网拦截。
type AddrResolver interface {
	ResolveAddr(ctx context.Context, dst core.Destination) (netip.Addr, error)
}

// ProxyAddrResolver 可选接口，由 direct.Outbound 实现，用于代理出站 UDP 域名解析（复用自定义 DNS 与 DisableIPv6，不应用直连内网拦截）。
type ProxyAddrResolver interface {
	ResolveProxyAddr(ctx context.Context, host string) (netip.Addr, error)
}

// OutboundResolver 按 tag 获取出站并管理连接引用计数。
type OutboundResolver interface {
	Acquire(tag string) (core.Outbound, func(), bool)
}

type outboundCounter struct {
	up     atomic.Uint64
	down   atomic.Uint64
	active atomic.Int64
}

type udpDNSEntry struct {
	addr      netip.Addr
	expiresAt time.Time
}

// AccessControlMode 控制访问控制在代理出站与域名嗅探边界的安全模式（R2-11）。
type AccessControlMode int32

const (
	// AccessControlStrict 严格目的地址控制模式（默认，与 int19 的 H11/M26 语义一致）：
	//   - 代理出站存在 ip_cidr 规则且无法本地解析时 fail-closed 拒绝，解析成功后将已校验 IP 绑定为实际拨号目标；
	//   - 存在域名访问规则时即使原始目标已是域名也执行首包嗅探核验 TLS SNI / HTTP Host（M26）。
	AccessControlStrict AccessControlMode = 0
	// AccessControlRemoteDNSCompat 远端 DNS 兼容模式（需管理员显式开启）：
	//   - 代理出站存在 ip_cidr 规则时仅做本地尽力解析，解析失败按不匹配处理，仍向代理传原始域名；
	//   - 纯域名访问规则仅在原始目标为 IP 时触发嗅探。
	AccessControlRemoteDNSCompat AccessControlMode = 1
)

type Router struct {
	outbound   core.Outbound
	outMgr     OutboundResolver
	compiled   atomic.Pointer[CompiledRouter]
	tracker    *tracker.Tracker
	stats          *stats.Stats
	log            *slog.Logger
	warnRL         *logx.RateLimiter
	tcpTimeoutNano atomic.Int64
	udpTimeout     time.Duration

	statsMu    sync.Mutex
	outTraffic map[string]*outboundCounter
	ruleHits   map[int64]uint64

	udpDNSMu    sync.Mutex
	udpDNSCache map[string]udpDNSEntry

	limits *LimitTable

	accessLogTags   atomic.Pointer[map[string]bool]
	accessRules     atomic.Pointer[CompiledAccessRules]
	accessCtrlMode  atomic.Int32
	onAccessRuleHit atomic.Pointer[func(wire.AccessRuleHit)]
	onBlockedLog    atomic.Pointer[func(tracker.Info)]
	ipBlocker       atomic.Pointer[ipblock.Blocker]

	connMu              sync.Mutex
	maxGlobalConns      int
	maxPerUserConns     int
	tcpTotal            int
	tcpByUser           map[int64]int
	udpTotal            int
	udpByUser           map[int64]int
	byUserInbound       map[LimitKey]int
	rejectedTCP         atomic.Uint64
	rejectedUDP         atomic.Uint64
	rejectedUserInbound atomic.Uint64
}

func New(out core.Outbound, tr *tracker.Tracker, st *stats.Stats, log *slog.Logger) *Router {
	if log == nil {
		log = slog.Default()
	}
	r := &Router{
		outbound:        out,
		tracker:         tr,
		stats:           st,
		log:             log,
		warnRL:          logx.NewRateLimiter(time.Minute, 256),
		udpTimeout:      defaultUDPIdleTimeout,
		outTraffic:      make(map[string]*outboundCounter),
		ruleHits:        make(map[int64]uint64),
		udpDNSCache:     make(map[string]udpDNSEntry),
		limits:          newLimitTable(),
		maxGlobalConns:  DefaultMaxGlobalConns,
		maxPerUserConns: DefaultMaxPerUserConns,
		tcpByUser:       make(map[int64]int),
		udpByUser:       make(map[int64]int),
		byUserInbound:   make(map[LimitKey]int),
	}
	r.tcpTimeoutNano.Store(int64(defaultTCPIdleTimeout))
	return r
}

// SetAccessControlMode 显式切换「严格目的地址控制（默认）」与「远端 DNS 兼容」两种模式（R2-11）。
func (r *Router) SetAccessControlMode(mode AccessControlMode) {
	if mode != AccessControlRemoteDNSCompat {
		mode = AccessControlStrict
	}
	r.accessCtrlMode.Store(int32(mode))
}

// AccessControlMode 返回当前生效的访问控制模式。
func (r *Router) AccessControlMode() AccessControlMode {
	return AccessControlMode(r.accessCtrlMode.Load())
}

// SetTCPTimeout 设置 TCP 连接双向空闲超时时间（<=0 使用默认值）。
func (r *Router) SetTCPTimeout(d time.Duration) {
	if d > 0 {
		r.tcpTimeoutNano.Store(int64(d))
	} else {
		r.tcpTimeoutNano.Store(int64(defaultTCPIdleTimeout))
	}
}

func (r *Router) getTCPTimeout() time.Duration {
	return time.Duration(r.tcpTimeoutNano.Load())
}

// SetConnLimits 设置全局和单用户活跃连接上限（TCP 与 UDP 分别计数）；<=0 表示使用默认值。
func (r *Router) SetConnLimits(maxGlobal, maxPerUser int) {
	r.connMu.Lock()
	defer r.connMu.Unlock()
	if maxGlobal > 0 {
		r.maxGlobalConns = maxGlobal
	} else {
		r.maxGlobalConns = DefaultMaxGlobalConns
	}
	if maxPerUser > 0 {
		r.maxPerUserConns = maxPerUser
	} else {
		r.maxPerUserConns = DefaultMaxPerUserConns
	}
}

// SetAccessRules 热替换 V9C 访问控制规则表（优先于用户分流规则），并同步下发的访问控制模式（空值即严格模式）。
func (r *Router) SetAccessRules(apply wire.AccessRulesApply) {
	if strings.EqualFold(strings.TrimSpace(apply.AccessControlMode), wire.AccessControlModeRemoteDNSCompat) {
		r.accessCtrlMode.Store(int32(AccessControlRemoteDNSCompat))
	} else {
		r.accessCtrlMode.Store(int32(AccessControlStrict))
	}
	r.accessRules.Store(CompileAccessRules(apply))
}

// SetIPBlocker 注入节点来源 IP 屏蔽器（IPBLOCK1），用于真实客户端 IP 兜底拦截与成功认证记录。
func (r *Router) SetIPBlocker(b *ipblock.Blocker) {
	r.ipBlocker.Store(b)
}

func (r *Router) checkSourceIPBlock(meta core.Metadata) bool {
	b := r.ipBlocker.Load()
	if b == nil || !meta.Source.IsValid() {
		return true
	}
	srcIP := meta.Source.Addr().Unmap()
	if b.CheckAndHit(srcIP) {
		return false
	}
	b.RecordAuthOK(srcIP)
	return true
}

// SetAccessRuleCallbacks 注册 V9C 访问规则命中上报与 block 写访问日志回调。
func (r *Router) SetAccessRuleCallbacks(onHit func(wire.AccessRuleHit), onBlocked func(tracker.Info)) {
	if onHit != nil {
		r.onAccessRuleHit.Store(&onHit)
	} else {
		r.onAccessRuleHit.Store(nil)
	}
	if onBlocked != nil {
		r.onBlockedLog.Store(&onBlocked)
	} else {
		r.onBlockedLog.Store(nil)
	}
}

func (r *Router) emitAccessRuleHit(hit wire.AccessRuleHit) {
	if fn := r.onAccessRuleHit.Load(); fn != nil && *fn != nil {
		(*fn)(hit)
	}
}

func (r *Router) logBlockedAccess(info tracker.Info) {
	if fn := r.onBlockedLog.Load(); fn != nil && *fn != nil {
		(*fn)(info)
	}
}

// recordAccessRuleHit 统一处理 TCP/UDP 访问控制规则命中后的上报与 block 日志记录。
func (r *Router) recordAccessRuleHit(meta core.Metadata, network string, rule wire.AccessRuleSpec, dstStr, dstIPStr string) {
	now := time.Now().Unix()
	r.emitAccessRuleHit(wire.AccessRuleHit{
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		UserID:      meta.UserID,
		Inbound:     meta.Inbound,
		Destination: dstStr,
		DestIP:      dstIPStr,
		Action:      rule.Action,
		Time:        now,
	})
	if rule.Action != wire.AccessRuleActionBlock {
		return
	}
	srcStr := ""
	if meta.Source.IsValid() {
		srcStr = meta.Source.String()
	}
	r.logBlockedAccess(tracker.Info{
		UserID:      meta.UserID,
		InboundTag:  meta.Inbound,
		Network:     network,
		Source:      srcStr,
		Destination: dstStr,
		DestIP:      dstIPStr,
		Start:       now,
		RuleID:      rule.ID,
		Action:      rule.Action,
	})
	r.log.Debug("route "+network+" blocked by access rule",
		"inbound", meta.Inbound, "user_id", meta.UserID, "rule_id", rule.ID, "dst", dstStr)
}

// allowOnlineIP 检查 V9B 在线 IP/设备数限制：仅拒绝新连接，已建立连接不断开；主控不可达时 fail-open。
func (r *Router) allowOnlineIP(meta core.Metadata, network string) bool {
	if meta.UserID <= 0 || !meta.Source.IsValid() || r.tracker == nil {
		return true
	}
	srcIP := meta.Source.Addr().Unmap().String()
	if !r.tracker.AllowSourceIP(meta.UserID, srcIP) {
		r.log.Debug("router "+network+" rejected by online IP limit",
			"inbound", meta.Inbound, "user_id", meta.UserID, "src_ip", srcIP)
		return false
	}
	return true
}

func (r *Router) loadUserLimits(userID int64, inboundTag string) (maxUI int, upBucket, downBucket *Bucket) {
	lim := r.getLimitEntry(userID, inboundTag)
	if lim == nil {
		return 0, nil, nil
	}
	return int(lim.maxConns.Load()), &lim.up, &lim.down
}

// SetAccessLogInbounds 记录当前开启访问日志的入站 tag 集合，用于在目标为 IP 时启用 SNI/Host 嗅探。
func (r *Router) SetAccessLogInbounds(tags map[string]bool) {
	cp := make(map[string]bool, len(tags))
	for k, v := range tags {
		if v {
			cp[k] = true
		}
	}
	r.accessLogTags.Store(&cp)
}

func (r *Router) isAccessLogEnabled(tag string) bool {
	if tag == "" {
		return false
	}
	m := r.accessLogTags.Load()
	return m != nil && (*m)[tag]
}

// RejectedCounts 返回因超过连接上限而被拒绝的 TCP 与 UDP 累计次数。
func (r *Router) RejectedCounts() (tcp, udp uint64) {
	return r.rejectedTCP.Load(), r.rejectedUDP.Load()
}

// RejectedUserInboundCount 返回因超过单「用户 × 入站」MaxConns 上限而被拒绝的累计次数（TCP + UDP 合并）。
func (r *Router) RejectedUserInboundCount() uint64 {
	return r.rejectedUserInbound.Load()
}

// UpdateInboundLimits 原地更新某入站下各用户的上下行限速与并发上限，不中断已有连接。
func (r *Router) UpdateInboundLimits(inboundTag string, users []core.User) {
	if r.limits != nil {
		r.limits.ApplyInbound(inboundTag, users)
	}
}

// RemoveInboundLimits 清理已删除入站的限速与并发配额表。
func (r *Router) RemoveInboundLimits(inboundTag string) {
	if r.limits != nil {
		r.limits.RemoveInbound(inboundTag)
	}
}

func (r *Router) getLimitEntry(userID int64, inboundTag string) *limitEntry {
	if r.limits == nil || userID <= 0 || inboundTag == "" {
		return nil
	}
	return r.limits.getOrCreate(LimitKey{UserID: userID, InboundTag: inboundTag})
}

func (r *Router) tryAcquireSlot(isUDP bool, userID int64) (func(), bool) {
	rel, ok, _ := r.tryAcquireSlotForInbound(isUDP, userID, "", 0)
	return rel, ok
}

func (r *Router) tryAcquireSlotForInbound(isUDP bool, userID int64, inboundTag string, maxUserInbound int) (func(), bool, string) {
	r.connMu.Lock()
	maxG := r.maxGlobalConns
	maxU := r.maxPerUserConns
	var total *int
	var byUser map[int64]int
	if isUDP {
		total = &r.udpTotal
		byUser = r.udpByUser
	} else {
		total = &r.tcpTotal
		byUser = r.tcpByUser
	}
	if *total >= maxG || (userID > 0 && byUser[userID] >= maxU) {
		r.connMu.Unlock()
		if isUDP {
			r.rejectedUDP.Add(1)
		} else {
			r.rejectedTCP.Add(1)
		}
		return nil, false, "global_or_user"
	}
	hasUI := userID > 0 && inboundTag != ""
	uiKey := LimitKey{UserID: userID, InboundTag: inboundTag}
	if hasUI && maxUserInbound > 0 && r.byUserInbound[uiKey] >= maxUserInbound {
		r.connMu.Unlock()
		r.rejectedUserInbound.Add(1)
		if isUDP {
			r.rejectedUDP.Add(1)
		} else {
			r.rejectedTCP.Add(1)
		}
		return nil, false, "user_inbound"
	}
	*total++
	if userID > 0 {
		byUser[userID]++
	}
	if hasUI {
		r.byUserInbound[uiKey]++
	}
	r.connMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.connMu.Lock()
			*total--
			if userID > 0 {
				byUser[userID]--
				if byUser[userID] <= 0 {
					delete(byUser, userID)
				}
			}
			if hasUI {
				r.byUserInbound[uiKey]--
				if r.byUserInbound[uiKey] <= 0 {
					delete(r.byUserInbound, uiKey)
				}
			}
			r.connMu.Unlock()
		})
	}, true, ""
}

func (r *Router) SetOutboundResolver(om OutboundResolver) {
	r.outMgr = om
}

func (r *Router) SetCompiledRouter(cr *CompiledRouter) {
	r.compiled.Store(cr)
}

func (r *Router) acquireOutbound(tag string) (core.Outbound, func(), bool) {
	if r.outMgr != nil {
		return r.outMgr.Acquire(tag)
	}
	if tag == "" || tag == wire.OutboundTagDirect {
		return r.outbound, func() {}, true
	}
	return nil, nil, false
}

func (r *Router) acquireOutboundCounter(tag string) (*outboundCounter, func()) {
	if tag == "" {
		return nil, func() {}
	}
	r.statsMu.Lock()
	c := r.outTraffic[tag]
	if c == nil {
		c = &outboundCounter{}
		r.outTraffic[tag] = c
	}
	c.active.Add(1)
	r.statsMu.Unlock()
	var once sync.Once
	return c, func() {
		once.Do(func() { c.active.Add(-1) })
	}
}

func (r *Router) recordRuleHit(ruleID int64) {
	r.statsMu.Lock()
	r.ruleHits[ruleID]++
	r.statsMu.Unlock()
}

// SnapshotRoutingStats 原子取出并清零自上次采样以来的出站流量增量和规则命中增量。
func (r *Router) SnapshotRoutingStats() ([]wire.OutboundTraffic, []wire.RuleHit) {
	r.statsMu.Lock()
	defer r.statsMu.Unlock()

	var outTraff []wire.OutboundTraffic
	for tag, c := range r.outTraffic {
		up := c.up.Swap(0)
		down := c.down.Swap(0)
		if up > 0 || down > 0 {
			outTraff = append(outTraff, wire.OutboundTraffic{
				Tag:  tag,
				Up:   up,
				Down: down,
			})
		} else if c.active.Load() == 0 {
			delete(r.outTraffic, tag)
		}
	}
	sort.Slice(outTraff, func(i, j int) bool { return outTraff[i].Tag < outTraff[j].Tag })

	var hits []wire.RuleHit
	for rid, cnt := range r.ruleHits {
		if cnt > 0 {
			hits = append(hits, wire.RuleHit{
				RuleID: rid,
				Count:  cnt,
			})
		}
	}
	clear(r.ruleHits)
	sort.Slice(hits, func(i, j int) bool { return hits[i].RuleID < hits[j].RuleID })
	return outTraff, hits
}

func destIP(dst core.Destination) (string, bool) {
	if !dst.IsDomain() && dst.Addr.IsValid() {
		return dst.Addr.Unmap().String(), true
	}
	return parseAddrIP(dst.Host)
}

func parseAddrIP(host string) (string, bool) {
	if host == "" {
		return "", false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}
