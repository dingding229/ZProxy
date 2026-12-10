// Package router 实现 core.Handler：负责分流匹配、首包嗅探、多出站拨号、连接跟踪、流量与命中统计及双向转发。
package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

const (
	defaultTCPIdleTimeout  = 5 * time.Minute
	defaultUDPIdleTimeout  = 60 * time.Second
	copyBufSize            = 32 * 1024
	udpBufSize             = 64 * 1024
	udpDNSCacheTTL         = 60 * time.Second
	udpDNSCacheMaxEntries  = 2048
	DefaultMaxGlobalConns  = 16384
	DefaultMaxPerUserConns = 4096
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, copyBufSize)
		return &b
	},
}

// AddrResolver 可选接口，由 direct.Outbound 实现，用于 UDP 目标域名解析与内网拦截。
type AddrResolver interface {
	ResolveAddr(ctx context.Context, dst core.Destination) (netip.Addr, error)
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

type Router struct {
	outbound   core.Outbound
	outMgr     OutboundResolver
	compiled   atomic.Pointer[CompiledRouter]
	tracker    *tracker.Tracker
	stats      *stats.Stats
	log        *slog.Logger
	tcpTimeout time.Duration
	udpTimeout time.Duration

	statsMu    sync.Mutex
	outTraffic map[string]*outboundCounter
	ruleHits   map[int64]*atomic.Uint64

	udpDNSMu    sync.Mutex
	udpDNSCache map[string]udpDNSEntry

	limits *LimitTable

	accessLogTags    atomic.Pointer[map[string]bool]
	accessRules      atomic.Pointer[CompiledAccessRules]
	onAccessRuleHit  atomic.Pointer[func(wire.AccessRuleHit)]
	onBlockedLog     atomic.Pointer[func(tracker.Info)]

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
	return &Router{
		outbound:        out,
		tracker:         tr,
		stats:           st,
		log:             log,
		tcpTimeout:      defaultTCPIdleTimeout,
		udpTimeout:      defaultUDPIdleTimeout,
		outTraffic:      make(map[string]*outboundCounter),
		ruleHits:        make(map[int64]*atomic.Uint64),
		udpDNSCache:     make(map[string]udpDNSEntry),
		limits:          newLimitTable(),
		maxGlobalConns:  DefaultMaxGlobalConns,
		maxPerUserConns: DefaultMaxPerUserConns,
		tcpByUser:       make(map[int64]int),
		udpByUser:       make(map[int64]int),
		byUserInbound:   make(map[LimitKey]int),
	}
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

// SetAccessRules 热替换 V9C 访问控制规则表（优先于用户分流规则）。
func (r *Router) SetAccessRules(apply wire.AccessRulesApply) {
	r.accessRules.Store(CompileAccessRules(apply))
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

func (r *Router) resolveUDPDomain(ctx context.Context, host string) (netip.Addr, error) {
	now := time.Now()
	r.udpDNSMu.Lock()
	if ent, ok := r.udpDNSCache[host]; ok && now.Before(ent.expiresAt) {
		addr := ent.addr
		r.udpDNSMu.Unlock()
		return addr, nil
	}
	r.udpDNSMu.Unlock()

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("router: no IP resolved")
		}
		return netip.Addr{}, err
	}
	addr := ips[0].Unmap()

	r.udpDNSMu.Lock()
	if len(r.udpDNSCache) >= udpDNSCacheMaxEntries {
		for k, v := range r.udpDNSCache {
			if !now.Before(v.expiresAt) {
				delete(r.udpDNSCache, k)
			}
		}
		if len(r.udpDNSCache) >= udpDNSCacheMaxEntries {
			for k := range r.udpDNSCache {
				delete(r.udpDNSCache, k)
				if len(r.udpDNSCache) < udpDNSCacheMaxEntries {
					break
				}
			}
		}
	}
	r.udpDNSCache[host] = udpDNSEntry{
		addr:      addr,
		expiresAt: now.Add(udpDNSCacheTTL),
	}
	r.udpDNSMu.Unlock()
	return addr, nil
}

func (r *Router) recordRuleHit(ruleID int64) {
	r.statsMu.Lock()
	c := r.ruleHits[ruleID]
	if c == nil {
		c = &atomic.Uint64{}
		r.ruleHits[ruleID] = c
	}
	r.statsMu.Unlock()
	c.Add(1)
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
	for rid, c := range r.ruleHits {
		cnt := c.Swap(0)
		if cnt > 0 {
			hits = append(hits, wire.RuleHit{
				RuleID: rid,
				Count:  cnt,
			})
		} else {
			delete(r.ruleHits, rid)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].RuleID < hits[j].RuleID })
	return outTraff, hits
}

func (r *Router) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	defer conn.Close()

	// V9B 在线 IP/设备数限制：仅拒绝新连接，已建立连接不断开；主控不可达时 fail-open。
	if meta.UserID > 0 && meta.Source.IsValid() && r.tracker != nil {
		srcIP := meta.Source.Addr().Unmap().String()
		if !r.tracker.AllowSourceIP(meta.UserID, srcIP) {
			r.log.Debug("router tcp rejected by online IP limit",
				"inbound", meta.Inbound, "user_id", meta.UserID, "src_ip", srcIP)
			return
		}
	}

	lim := r.getLimitEntry(meta.UserID, meta.Inbound)
	var maxUI int
	var upBucket, downBucket *Bucket
	if lim != nil {
		maxUI = int(lim.maxConns.Load())
		upBucket = &lim.up
		downBucket = &lim.down
	}

	releaseSlot, ok, reason := r.tryAcquireSlotForInbound(false, meta.UserID, meta.Inbound, maxUI)
	if !ok {
		if reason == "user_inbound" {
			r.log.Debug("router tcp user inbound conn limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID, "max_conns", maxUI, "dst", meta.Destination.String())
		} else {
			r.log.Warn("router tcp connection limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID, "dst", meta.Destination.String())
		}
		return
	}
	defer releaseSlot()

	cr := r.compiled.Load()
	origHostIP, origIsIP := destIP(meta.Destination)
	var (
		prefix        []byte
		sniffedProto  string
		sniffedDomain string
	)
	ar := r.accessRules.Load()
	needSniff := cr != nil && cr.NeedsSniff(meta.Destination)
	auditSniff := !needSniff && ((origIsIP && r.isAccessLogEnabled(meta.Inbound)) || (ar != nil && ar.NeedsSniffForDest(origIsIP)))
	if needSniff || auditSniff {
		timeout := 150 * time.Millisecond
		if needSniff && cr.Sniffing().TimeoutMs > 0 {
			timeout = time.Duration(cr.Sniffing().TimeoutMs) * time.Millisecond
		}
		var sniffErr error
		prefix, sniffedProto, sniffedDomain, sniffErr = PeekAndSniffTCPWithErr(conn, timeout)
		if sniffErr != nil {
			return
		}
		if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
			meta.Destination = core.Destination{
				Host: sniffedDomain,
				Port: meta.Destination.Port,
			}
		}
	}

	// V9C 访问控制规则（优先于用户分流规则）
	var matchedRuleID int64
	var matchedRuleAction string
	if ar != nil {
		matchDom := meta.Destination.Host
		if origIsIP && sniffedDomain != "" {
			matchDom = sniffedDomain
		}
		if rule, hit := ar.Match(meta.UserID, matchDom, origHostIP, meta.Destination.Port, sniffedProto); hit {
			matchedRuleID = rule.ID
			matchedRuleAction = rule.Action
			dstStr := meta.Destination.String()
			if origIsIP && sniffedDomain != "" {
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
			}
			r.emitAccessRuleHit(wire.AccessRuleHit{
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				UserID:      meta.UserID,
				Inbound:     meta.Inbound,
				Destination: dstStr,
				DestIP:      origHostIP,
				Action:      rule.Action,
				Time:        time.Now().Unix(),
			})
			if rule.Action == wire.AccessRuleActionBlock {
				srcStr := ""
				if meta.Source.IsValid() {
					srcStr = meta.Source.String()
				}
				r.logBlockedAccess(tracker.Info{
					UserID:      meta.UserID,
					InboundTag:  meta.Inbound,
					Network:     "tcp",
					Source:      srcStr,
					Destination: dstStr,
					DestIP:      origHostIP,
					Start:       time.Now().Unix(),
					RuleID:      rule.ID,
					Action:      rule.Action,
				})
				r.log.Debug("route tcp blocked by access rule",
					"inbound", meta.Inbound, "user_id", meta.UserID, "rule_id", rule.ID, "dst", dstStr)
				return
			}
		}
	}

	outTag := wire.OutboundTagDirect
	var ruleID int64
	if cr != nil {
		outTag, ruleID = cr.Match(ctx, MatchInput{
			Inbound:       meta.Inbound,
			UserID:        meta.UserID,
			Network:       "tcp",
			Destination:   meta.Destination,
			SniffedProto:  sniffedProto,
			SniffedDomain: sniffedDomain,
		})
		r.recordRuleHit(ruleID)
	}

	if outTag == wire.OutboundTagBlock {
		r.log.Debug("route tcp blocked",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"dst", meta.Destination.String(),
			"rule_id", ruleID,
			"proto", sniffedProto,
		)
		return
	}

	ob, release, ok := r.acquireOutbound(outTag)
	if !ok || ob == nil {
		r.log.Warn("route tcp outbound missing (no fallback)",
			"outbound", outTag,
			"dst", meta.Destination.String(),
		)
		return
	}
	defer release()

	remote, err := ob.DialTCP(ctx, meta.Destination)
	if err != nil {
		r.log.Debug("route tcp dial failed",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"outbound", outTag,
			"dst", meta.Destination.String(),
			"err", err,
		)
		return
	}
	defer remote.Close()

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	closeBoth := func() error {
		cancelConn()
		_ = conn.Close()
		_ = remote.Close()
		return nil
	}
	entry := r.tracker.Register(meta, closeBoth)
	resolvedDestIP := origHostIP
	if resolvedDestIP == "" && remote != nil {
		if ta, ok := remote.RemoteAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil {
			if a, ok := netip.AddrFromSlice(ta.IP); ok {
				resolvedDestIP = a.Unmap().String()
			}
		}
	}
	var updatedDest string
	if origIsIP && sniffedDomain != "" {
		updatedDest = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
	}
	r.tracker.UpdateMeta(entry.ID, resolvedDestIP, matchedRuleID, matchedRuleAction, updatedDest)
	defer r.tracker.Unregister(entry.ID)

	outCounter, relOutCounter := r.acquireOutboundCounter(outTag)
	defer relOutCounter()

	// 先回放嗅探阶段读取的首包，再把原始 conn 直接交给双向转发（保留 Linux splice）
	if len(prefix) > 0 {
		if upBucket != nil && upBucket.Rate() > 0 {
			if err := upBucket.WaitN(connCtx, len(prefix)); err != nil {
				return
			}
		}
		if r.tcpTimeout > 0 {
			_ = remote.SetWriteDeadline(time.Now().Add(r.tcpTimeout))
		}
		nw, werr := writeFull(remote, prefix)
		if nw > 0 {
			r.stats.AddUp(meta.UserID, meta.Inbound, uint64(nw))
			entry.AddUp(uint64(nw))
			if outCounter != nil {
				outCounter.up.Add(uint64(nw))
			}
		}
		if werr != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// 上行：client -> remote
	go func() {
		defer wg.Done()
		err := r.copyDirection(connCtx, remote, conn, upBucket, func(n uint64) {
			r.stats.AddUp(meta.UserID, meta.Inbound, n)
			entry.AddUp(n)
			if outCounter != nil {
				outCounter.up.Add(n)
			}
		})
		if err != nil || !closeWrite(remote) {
			_ = closeBoth()
		}
	}()

	// 下行：remote -> client
	go func() {
		defer wg.Done()
		err := r.copyDirection(connCtx, conn, remote, downBucket, func(n uint64) {
			r.stats.AddDown(meta.UserID, meta.Inbound, n)
			entry.AddDown(n)
			if outCounter != nil {
				outCounter.down.Add(n)
			}
		})
		if err != nil || !closeWrite(conn) {
			_ = closeBoth()
		}
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-connCtx.Done():
		_ = closeBoth()
		<-done
	}
}

func (r *Router) copyDirection(ctx context.Context, dst, src net.Conn, b *Bucket, onBytes func(uint64)) error {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp

	for {
		if r.tcpTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(r.tcpTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if b != nil && b.Rate() > 0 {
				if err := b.WaitN(ctx, nr); err != nil {
					return err
				}
			}
			if r.tcpTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(r.tcpTimeout))
			}
			nw, werr := writeFull(dst, buf[:nr])
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func closeWrite(c net.Conn) bool {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		return hc.CloseWrite() == nil
	}
	return false
}

type udpOutSession struct {
	tag            string
	ob             core.Outbound
	resolver       AddrResolver
	pc             net.PacketConn
	release        func()
	outCounter     *outboundCounter
	releaseCounter func()
}

func (r *Router) HandlePacket(ctx context.Context, meta core.Metadata, pc core.PacketConn) {
	defer pc.Close()

	if meta.UserID > 0 && meta.Source.IsValid() && r.tracker != nil {
		srcIP := meta.Source.Addr().Unmap().String()
		if !r.tracker.AllowSourceIP(meta.UserID, srcIP) {
			r.log.Debug("router udp rejected by online IP limit",
				"inbound", meta.Inbound, "user_id", meta.UserID, "src_ip", srcIP)
			return
		}
	}

	lim := r.getLimitEntry(meta.UserID, meta.Inbound)
	var maxUI int
	var upBucket, downBucket *Bucket
	if lim != nil {
		maxUI = int(lim.maxConns.Load())
		upBucket = &lim.up
		downBucket = &lim.down
	}

	releaseSlot, ok, reason := r.tryAcquireSlotForInbound(true, meta.UserID, meta.Inbound, maxUI)
	if !ok {
		if reason == "user_inbound" {
			r.log.Debug("router udp user inbound conn limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID, "max_conns", maxUI)
		} else {
			r.log.Warn("router udp session limit reached, rejecting",
				"inbound", meta.Inbound, "user_id", meta.UserID)
		}
		return
	}
	defer releaseSlot()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu       sync.Mutex
		sessions = make(map[string]*udpOutSession)
		closed   bool
	)

	closeAll := func() error {
		cancel()
		mu.Lock()
		if closed {
			mu.Unlock()
			return nil
		}
		closed = true
		list := make([]*udpOutSession, 0, len(sessions))
		for k, s := range sessions {
			list = append(list, s)
			delete(sessions, k)
		}
		mu.Unlock()
		_ = pc.Close()
		for _, s := range list {
			_ = s.pc.Close()
		}
		return nil
	}

	entry := r.tracker.Register(meta, closeAll)
	if ip, ok := destIP(meta.Destination); ok {
		r.tracker.UpdateMeta(entry.ID, ip, 0, "", "")
	}
	defer r.tracker.Unregister(entry.ID)

	idleTimer := time.NewTimer(r.udpTimeout)
	defer idleTimer.Stop()

	resetIdle := make(chan struct{}, 1)
	touch := func() {
		select {
		case resetIdle <- struct{}{}:
		default:
		}
	}

	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-resetIdle:
				if !idleTimer.Stop() {
					select {
					case <-idleTimer.C:
					default:
					}
				}
				idleTimer.Reset(r.udpTimeout)
			case <-idleTimer.C:
				_ = closeAll()
				return
			}
		}
	}()

	var wg sync.WaitGroup
	var readDone sync.WaitGroup

	getOrCreateSession := func(outTag string) (*udpOutSession, bool) {
		mu.Lock()
		if closed {
			mu.Unlock()
			return nil, false
		}
		if s, ok := sessions[outTag]; ok {
			mu.Unlock()
			return s, true
		}
		mu.Unlock()

		ob, release, ok := r.acquireOutbound(outTag)
		if !ok || ob == nil {
			r.log.Warn("route udp outbound missing (no fallback)", "outbound", outTag)
			return nil, false
		}
		udpConn, err := ob.ListenPacket(sessCtx)
		if err != nil {
			release()
			r.log.Debug("route udp listen failed",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"outbound", outTag,
				"err", err,
			)
			return nil, false
		}
		res, _ := ob.(AddrResolver)
		outCounter, relCounter := r.acquireOutboundCounter(outTag)
		sess := &udpOutSession{
			tag:            outTag,
			ob:             ob,
			resolver:       res,
			pc:             udpConn,
			release:        release,
			outCounter:     outCounter,
			releaseCounter: relCounter,
		}

		mu.Lock()
		if closed {
			mu.Unlock()
			_ = udpConn.Close()
			relCounter()
			release()
			return nil, false
		}
		if existing, ok := sessions[outTag]; ok {
			mu.Unlock()
			_ = udpConn.Close()
			relCounter()
			release()
			return existing, true
		}
		sessions[outTag] = sess
		readDone.Add(1)
		mu.Unlock()

		// 下行读协程：该出站回包 -> client
		go func(s *udpOutSession) {
			defer readDone.Done()
			defer s.releaseCounter()
			defer s.release()
			buf := make([]byte, udpBufSize)
			for {
				n, from, err := s.pc.ReadFrom(buf)
				if err != nil {
					return
				}
				touch()
				uaddr, ok := from.(*net.UDPAddr)
				if !ok {
					continue
				}
				ip, ok := netip.AddrFromSlice(uaddr.IP)
				if !ok {
					continue
				}
				srcDst := core.Destination{
					Addr: ip.Unmap(),
					Port: uint16(uaddr.Port),
				}
				if downBucket != nil && downBucket.Rate() > 0 {
					if err := downBucket.WaitN(sessCtx, n); err != nil {
						return
					}
				}
				nw, werr := pc.WritePacket(buf[:n], srcDst)
				if nw > 0 {
					r.stats.AddDown(meta.UserID, meta.Inbound, uint64(nw))
					entry.AddDown(uint64(nw))
					if s.outCounter != nil {
						s.outCounter.down.Add(uint64(nw))
					}
				}
				if werr != nil {
					_ = closeAll()
					return
				}
			}
		}(sess)

		return sess, true
	}

	// 上行：client -> 按目标动态分流到对应出站
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = closeAll() }()
		buf := make([]byte, udpBufSize)
		seenHit := make(map[int64]bool)
		type accessHitKey struct {
			ruleID int64
			dst    string
		}
		seenAccessHit := make(map[accessHitKey]bool)

		for {
			n, dst, err := pc.ReadPacket(buf)
			if err != nil {
				return
			}
			touch()

			cr := r.compiled.Load()
			ar := r.accessRules.Load()
			dstIPStr, dstIsIP := destIP(dst)
			var (
				sniffedProto  string
				sniffedDomain string
			)
			needSniff := cr != nil && cr.NeedsSniff(dst)
			arSniff := !needSniff && ar != nil && ar.NeedsSniffForDest(dstIsIP)
			if needSniff || arSniff {
				sniffedProto, sniffedDomain = SniffUDPPayload(buf[:n])
				if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
					dst = core.Destination{Host: sniffedDomain, Port: dst.Port}
				}
			}

			// V9C 访问控制规则（UDP 同样生效，优先于用户分流规则）
			if ar != nil {
				matchDom := dst.Host
				if dstIsIP && sniffedDomain != "" {
					matchDom = sniffedDomain
				}
				if rule, hit := ar.Match(meta.UserID, matchDom, dstIPStr, dst.Port, sniffedProto); hit {
					dstStr := dst.String()
					if dstIsIP && sniffedDomain != "" {
						dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(dst.Port)))
					}
					hk := accessHitKey{ruleID: rule.ID, dst: dstStr}
					if !seenAccessHit[hk] {
						seenAccessHit[hk] = true
						r.emitAccessRuleHit(wire.AccessRuleHit{
							RuleID:      rule.ID,
							RuleName:    rule.Name,
							UserID:      meta.UserID,
							Inbound:     meta.Inbound,
							Destination: dstStr,
							DestIP:      dstIPStr,
							Action:      rule.Action,
							Time:        time.Now().Unix(),
						})
						if rule.Action == wire.AccessRuleActionBlock {
							srcStr := ""
							if meta.Source.IsValid() {
								srcStr = meta.Source.String()
							}
							r.logBlockedAccess(tracker.Info{
								UserID:      meta.UserID,
								InboundTag:  meta.Inbound,
								Network:     "udp",
								Source:      srcStr,
								Destination: dstStr,
								DestIP:      dstIPStr,
								Start:       time.Now().Unix(),
								RuleID:      rule.ID,
								Action:      rule.Action,
							})
							r.log.Debug("route udp blocked by access rule",
								"inbound", meta.Inbound, "user_id", meta.UserID, "rule_id", rule.ID, "dst", dstStr)
						} else {
							r.tracker.UpdateMeta(entry.ID, dstIPStr, rule.ID, rule.Action, "")
						}
					}
					if rule.Action == wire.AccessRuleActionBlock {
						continue // UDP 命中 block 直接丢包
					}
				}
			}

			outTag := wire.OutboundTagDirect
			if cr != nil {
				var ruleID int64
				outTag, ruleID = cr.Match(sessCtx, MatchInput{
					Inbound:       meta.Inbound,
					UserID:        meta.UserID,
					Network:       "udp",
					Destination:   dst,
					SniffedProto:  sniffedProto,
					SniffedDomain: sniffedDomain,
				})
				if !seenHit[ruleID] {
					seenHit[ruleID] = true
					r.recordRuleHit(ruleID)
				}
			}
			if outTag == wire.OutboundTagBlock {
				continue // UDP 命中 block 直接丢包
			}

			sess, ok := getOrCreateSession(outTag)
			if !ok {
				continue
			}

			var targetIP netip.Addr
			if sess.resolver != nil {
				ip, rerr := sess.resolver.ResolveAddr(sessCtx, dst)
				if rerr != nil {
					r.log.Debug("route udp resolve blocked/failed",
						"inbound", meta.Inbound,
						"user_id", meta.UserID,
						"outbound", outTag,
						"dst", dst.String(),
						"err", rerr,
					)
					continue
				}
				targetIP = ip
			} else if !dst.IsDomain() {
				targetIP = dst.Addr.Unmap()
			} else {
				// 代理出站收到域名目标时解析为 IP（带 TTL 缓存）供 net.PacketConn.WriteTo 使用
				ip, rerr := r.resolveUDPDomain(sessCtx, dst.Host)
				if rerr != nil {
					continue
				}
				targetIP = ip
			}

			if upBucket != nil && upBucket.Rate() > 0 {
				if err := upBucket.WaitN(sessCtx, n); err != nil {
					return
				}
			}
			raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetIP, dst.Port))
			nw, werr := sess.pc.WriteTo(buf[:n], raddr)
			if nw > 0 {
				r.stats.AddUp(meta.UserID, meta.Inbound, uint64(nw))
				entry.AddUp(uint64(nw))
				if sess.outCounter != nil {
					sess.outCounter.up.Add(uint64(nw))
				}
			}
			if werr != nil {
				if sessCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
					return
				}
				r.log.Debug("route udp write failed",
					"inbound", meta.Inbound,
					"user_id", meta.UserID,
					"outbound", outTag,
					"dst", dst.String(),
					"err", werr,
				)
				continue
			}
		}
	}()

	wg.Wait()
	readDone.Wait()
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
