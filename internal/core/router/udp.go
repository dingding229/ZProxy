package router

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

const (
	udpSeenAccessHitMax = 1024
)

var udpOutFailCooldown = 3 * time.Second

type udpOutSession struct {
	tag            string
	ob             core.Outbound
	resolver       AddrResolver
	pc             net.PacketConn
	udpConn        *net.UDPConn // 非 nil 时走 ReadFromUDPAddrPort/WriteToUDPAddrPort 零 *net.UDPAddr 分配路径（FA-C-05）
	release        func()
	outCounter     *outboundCounter
	releaseCounter func()
}

type udpAccessHitKey struct {
	ruleID int64
	dst    string
}

type udpRelayState struct {
	r          *Router
	meta       core.Metadata
	pc         core.PacketConn
	entry      *tracker.Entry
	counter    *stats.Counter
	upBucket   *Bucket
	downBucket *Bucket
	sessCtx    context.Context
	cancel     context.CancelFunc
	lastActive atomic.Int64

	mu        sync.Mutex
	sessions  map[string]*udpOutSession
	failUntil map[string]time.Time
	closed    bool
	readDone  sync.WaitGroup
}

func (r *Router) HandlePacket(ctx context.Context, meta core.Metadata, pc core.PacketConn) {
	defer pc.Close()

	if !r.checkSourceIPBlock(meta) {
		return
	}
	if !r.allowOnlineIP(meta, "udp") {
		return
	}

	maxUI, upBucket, downBucket := r.loadUserLimits(meta.UserID, meta.Inbound)
	releaseSlot, ok, reason := r.tryAcquireSlotForInbound(true, meta.UserID, meta.Inbound, maxUI)
	if !ok {
		if reason == "user_inbound" {
			if r.log.Enabled(ctx, slog.LevelDebug) {
				r.log.Debug("router udp user inbound conn limit reached, rejecting",
					"inbound", meta.Inbound, "user_id", meta.UserID, "max_conns", maxUI)
			}
		} else if r.log.Enabled(ctx, slog.LevelWarn) {
			if allowed, sup := r.warnRL.Allow("udp_limit:" + reason); allowed {
				if sup > 0 {
					r.log.Warn("router udp session limit reached, rejecting",
						"inbound", meta.Inbound, "user_id", meta.UserID, "reason", reason, "suppressed", sup)
				} else {
					r.log.Warn("router udp session limit reached, rejecting",
						"inbound", meta.Inbound, "user_id", meta.UserID, "reason", reason)
				}
			}
		}
		return
	}
	defer releaseSlot()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	st := &udpRelayState{
		r:          r,
		meta:       meta,
		pc:         pc,
		counter:    r.stats.GetCounter(meta.UserID, meta.Inbound),
		upBucket:   upBucket,
		downBucket: downBucket,
		sessCtx:    sessCtx,
		cancel:     cancel,
		sessions:   make(map[string]*udpOutSession),
		failUntil:  make(map[string]time.Time),
	}
	st.lastActive.Store(monoNowNano())

	entry := r.tracker.Register(meta, st.closeAll)
	st.entry = entry
	if ip, ok := destIP(meta.Destination); ok {
		r.tracker.UpdateMeta(entry.ID, ip, 0, "", "")
	}
	defer r.tracker.Unregister(entry.ID)

	stopWatchdog := st.startIdleWatchdog()
	defer stopWatchdog()

	stopCancel := context.AfterFunc(sessCtx, func() {
		_ = st.closeAll()
	})
	defer stopCancel()

	st.runUplink()
	st.readDone.Wait()
}

func (st *udpRelayState) touch() {
	st.lastActive.Store(monoNowNano())
}

func (st *udpRelayState) closeAll() error {
	st.cancel()
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil
	}
	st.closed = true
	list := make([]*udpOutSession, 0, len(st.sessions))
	for k, s := range st.sessions {
		list = append(list, s)
		delete(st.sessions, k)
	}
	st.mu.Unlock()
	_ = st.pc.Close()
	for _, s := range list {
		_ = s.pc.Close()
	}
	return nil
}

func (st *udpRelayState) startIdleWatchdog() func() {
	timeout := st.r.udpTimeout
	if timeout <= 0 {
		return func() {}
	}
	var stopped atomic.Bool
	var timerMu sync.Mutex
	var timer *time.Timer
	var check func()
	check = func() {
		if stopped.Load() {
			return
		}
		elapsed := time.Duration(monoNowNano() - st.lastActive.Load())
		if elapsed >= timeout {
			if !stopped.Load() {
				_ = st.closeAll()
			}
			return
		}
		rem := timeout - elapsed
		if rem < time.Millisecond {
			rem = time.Millisecond
		}
		timerMu.Lock()
		if !stopped.Load() && timer != nil {
			timer.Reset(rem)
		}
		timerMu.Unlock()
	}

	timerMu.Lock()
	timer = time.AfterFunc(timeout, check)
	timerMu.Unlock()
	return func() {
		stopped.Store(true)
		timerMu.Lock()
		if timer != nil {
			timer.Stop()
		}
		timerMu.Unlock()
	}
}

func (st *udpRelayState) getOrCreateSession(outTag string) (*udpOutSession, bool) {
	now := time.Now()
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return nil, false
	}
	if s, ok := st.sessions[outTag]; ok {
		st.mu.Unlock()
		return s, true
	}
	if until, ok := st.failUntil[outTag]; ok && now.Before(until) {
		st.mu.Unlock()
		return nil, false
	}
	st.mu.Unlock()

	ob, release, ok := st.r.acquireOutbound(outTag)
	if !ok || ob == nil {
		st.mu.Lock()
		st.failUntil[outTag] = time.Now().Add(udpOutFailCooldown)
		st.mu.Unlock()
		if st.r.log.Enabled(st.sessCtx, slog.LevelWarn) {
			if allowed, sup := st.r.warnRL.Allow("udp_missing_out:" + outTag); allowed {
				if sup > 0 {
					st.r.log.Warn("route udp outbound missing (no fallback)", "inbound", st.meta.Inbound, "user_id", st.meta.UserID, "outbound", outTag, "suppressed", sup)
				} else {
					st.r.log.Warn("route udp outbound missing (no fallback)", "inbound", st.meta.Inbound, "user_id", st.meta.UserID, "outbound", outTag)
				}
			}
		}
		return nil, false
	}
	udpConn, err := ob.ListenPacket(st.sessCtx)
	if err != nil {
		release()
		st.mu.Lock()
		st.failUntil[outTag] = time.Now().Add(udpOutFailCooldown)
		st.mu.Unlock()
		st.r.log.Debug("route udp listen failed",
			"inbound", st.meta.Inbound,
			"user_id", st.meta.UserID,
			"outbound", outTag,
			"err", err,
		)
		return nil, false
	}
	res, _ := ob.(AddrResolver)
	uc, _ := udpConn.(*net.UDPConn)
	outCounter, relCounter := st.r.acquireOutboundCounter(outTag)
	sess := &udpOutSession{
		tag:            outTag,
		ob:             ob,
		resolver:       res,
		pc:             udpConn,
		udpConn:        uc,
		release:        release,
		outCounter:     outCounter,
		releaseCounter: relCounter,
	}

	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		_ = udpConn.Close()
		relCounter()
		release()
		return nil, false
	}
	if existing, ok := st.sessions[outTag]; ok {
		st.mu.Unlock()
		_ = udpConn.Close()
		relCounter()
		release()
		return existing, true
	}
	delete(st.failUntil, outTag)
	st.sessions[outTag] = sess
	st.readDone.Add(1)
	st.mu.Unlock()

	go st.runDownlink(sess)
	return sess, true
}

func (st *udpRelayState) runDownlink(s *udpOutSession) {
	defer st.readDone.Done()
	defer func() {
		st.mu.Lock()
		if cur, ok := st.sessions[s.tag]; ok && cur == s {
			delete(st.sessions, s.tag)
		}
		st.mu.Unlock()
		_ = s.pc.Close()
		s.releaseCounter()
		s.release()
	}()

	var raw syscall.RawConn
	if hasUnixSyscallWait {
		if sc, ok := s.pc.(syscall.Conn); ok {
			if rc, err := sc.SyscallConn(); err == nil {
				raw = rc
			}
		}
	}

	for {
		if raw != nil {
			if err := waitReadablePacket(raw); err != nil {
				return
			}
		}
		bp := udpBufPool.Get().(*[]byte)
		buf := *bp
		var (
			n      int
			srcDst core.Destination
			err    error
		)
		if s.udpConn != nil {
			var fromAP netip.AddrPort
			n, fromAP, err = s.udpConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				udpBufPool.Put(bp)
				return
			}
			st.touch()
			if !fromAP.IsValid() {
				udpBufPool.Put(bp)
				continue
			}
			srcDst = core.Destination{
				Addr: fromAP.Addr().Unmap(),
				Port: fromAP.Port(),
			}
		} else {
			var from net.Addr
			n, from, err = s.pc.ReadFrom(buf)
			if err != nil {
				udpBufPool.Put(bp)
				return
			}
			st.touch()
			uaddr, ok := from.(*net.UDPAddr)
			if !ok {
				udpBufPool.Put(bp)
				continue
			}
			ip, ok := netip.AddrFromSlice(uaddr.IP)
			if !ok {
				udpBufPool.Put(bp)
				continue
			}
			srcDst = core.Destination{
				Addr: ip.Unmap(),
				Port: uint16(uaddr.Port),
			}
		}
		if st.downBucket != nil && st.downBucket.Rate() > 0 {
			if err := st.downBucket.WaitN(st.sessCtx, n); err != nil {
				udpBufPool.Put(bp)
				return
			}
		}
		nw, werr := st.pc.WritePacket(buf[:n], srcDst)
		udpBufPool.Put(bp)
		if nw > 0 {
			st.counter.AddDown(uint64(nw))
			st.entry.AddDown(uint64(nw))
			if s.outCounter != nil {
				s.outCounter.down.Add(uint64(nw))
			}
		}
		if werr != nil {
			_ = st.closeAll()
			return
		}
	}
}

func (st *udpRelayState) runUplink() {
	defer func() { _ = st.closeAll() }()
	seenHit := make(map[int64]bool)
	seenAccessHit := make(map[udpAccessHitKey]bool)

	var raw syscall.RawConn
	if hasUnixSyscallWait {
		if sc, ok := st.pc.(syscall.Conn); ok {
			if rc, err := sc.SyscallConn(); err == nil {
				raw = rc
			}
		}
	}
	var waiter interface{ WaitReadable() error }
	if raw == nil {
		if w, ok := st.pc.(interface{ WaitReadable() error }); ok {
			waiter = w
		}
	}

	for {
		if raw != nil {
			if err := waitReadablePacket(raw); err != nil {
				return
			}
		} else if waiter != nil {
			if err := waiter.WaitReadable(); err != nil {
				return
			}
		}
		bp := udpBufPool.Get().(*[]byte)
		buf := *bp
		n, dst, err := st.pc.ReadPacket(buf)
		if err != nil {
			udpBufPool.Put(bp)
			return
		}
		st.touch()

		cr := st.r.compiled.Load()
		ar := st.r.accessRules.Load()
		origDest := dst
		dialDest := dst
		dstIPStr, dstIsIP := destIP(origDest)
		var sniffedProto, sniffedDomain string
		needSniff := cr != nil && cr.NeedsSniff(origDest)
		arSniff := !needSniff && ar != nil && ar.NeedsSniffForDestMode(dstIsIP, st.r.AccessControlMode() == AccessControlStrict)
		if needSniff || arSniff {
			sniffedProto, sniffedDomain = SniffUDPPayload(buf[:n])
			if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
				// CORE-01：保持 origDest 不变，仅更新 dialDest，避免伪造 SNI 覆盖原始域名绕过封禁。
				dialDest = core.Destination{Host: sniffedDomain, Port: origDest.Port}
			}
		}

		if st.evalAccessRule(ar, origDest, dstIPStr, dstIsIP, sniffedProto, sniffedDomain, seenAccessHit) {
			udpBufPool.Put(bp)
			continue // UDP 命中 block 直接丢包
		}

		outTag := wire.OutboundTagDirect
		if cr != nil {
			var ruleID int64
			outTag, ruleID = cr.Match(st.sessCtx, MatchInput{
				Inbound:       st.meta.Inbound,
				UserID:        st.meta.UserID,
				Network:       "udp",
				Destination:   dialDest,
				SniffedProto:  sniffedProto,
				SniffedDomain: sniffedDomain,
			})
			if !seenHit[ruleID] {
				seenHit[ruleID] = true
				st.r.recordRuleHit(ruleID)
			}
		}
		if outTag == wire.OutboundTagBlock {
			udpBufPool.Put(bp)
			continue
		}

		sess, ok := st.getOrCreateSession(outTag)
		if !ok {
			udpBufPool.Put(bp)
			continue
		}
		targetIP, ok := st.resolveDestIP(sess, outTag, dialDest)
		if !ok {
			udpBufPool.Put(bp)
			continue
		}
		// M17 / CORE-02 / CORE-06：仅当该用户存在 ip_cidr 规则且拨号目标为域名时，按统一优先级表复查解析后的真实目标 IP。
		if dialDest.IsDomain() && ar.HasIPCIDRForUser(st.meta.UserID) {
			resolvedStr := targetIP.Unmap().String()
			if ipRule, ipHit := ar.Match(st.meta.UserID, dialDest.Host, resolvedStr, origDest.Port, sniffedProto); ipHit && ipRule.MatchType == wire.AccessRuleMatchIPCIDR {
				dstStr := origDest.String()
				if dstIsIP && sniffedDomain != "" {
					dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDest.Port)))
				}
				hk := udpAccessHitKey{ruleID: ipRule.ID, dst: dstStr}
				if !seenAccessHit[hk] {
					if len(seenAccessHit) >= udpSeenAccessHitMax {
						clear(seenAccessHit)
					}
					seenAccessHit[hk] = true
					st.r.recordAccessRuleHit(st.meta, "udp", ipRule, dstStr, resolvedStr)
				}
				if ipRule.Action == wire.AccessRuleActionBlock {
					udpBufPool.Put(bp)
					continue
				}
			}
		}

		if st.upBucket != nil && st.upBucket.Rate() > 0 {
			if err := st.upBucket.WaitN(st.sessCtx, n); err != nil {
				udpBufPool.Put(bp)
				return
			}
		}
		var (
			nw   int
			werr error
		)
		if sess.udpConn != nil {
			nw, werr = sess.udpConn.WriteToUDPAddrPort(buf[:n], netip.AddrPortFrom(targetIP, dialDest.Port))
		} else {
			raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetIP, dialDest.Port))
			nw, werr = sess.pc.WriteTo(buf[:n], raddr)
		}
		udpBufPool.Put(bp)
		if nw > 0 {
			st.counter.AddUp(uint64(nw))
			st.entry.AddUp(uint64(nw))
			if sess.outCounter != nil {
				sess.outCounter.up.Add(uint64(nw))
			}
		}
		if werr != nil {
			if st.sessCtx.Err() != nil {
				return
			}
			if errors.Is(werr, net.ErrClosed) {
				// 单个出站 socket 关闭时仅摘除失效会话，后续包按需重建，不拖死整条 runUplink（AGT-H05）。
				st.mu.Lock()
				if cur, ok := st.sessions[outTag]; ok && cur == sess {
					delete(st.sessions, outTag)
				}
				st.mu.Unlock()
				continue
			}
			st.r.log.Debug("route udp write failed",
				"inbound", st.meta.Inbound,
				"user_id", st.meta.UserID,
				"outbound", outTag,
				"dst", dst.String(),
				"err", werr,
			)
		}
	}
}

func (st *udpRelayState) evalAccessRule(
	ar *CompiledAccessRules,
	dst core.Destination,
	dstIPStr string,
	dstIsIP bool,
	sniffedProto, sniffedDomain string,
	seenAccessHit map[udpAccessHitKey]bool,
) (blocked bool) {
	if ar == nil {
		return false
	}
	matchDom := dst.Host
	if dstIsIP && sniffedDomain != "" {
		matchDom = sniffedDomain
	}
	rule, hit := ar.Match(st.meta.UserID, matchDom, dstIPStr, dst.Port, sniffedProto)
	dstStr := dst.String()
	if dstIsIP && sniffedDomain != "" {
		dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(dst.Port)))
	}
	if sniffedDomain != "" && !strings.EqualFold(sniffedDomain, matchDom) && (!hit || rule.Action != wire.AccessRuleActionBlock) {
		if sRule, sHit := ar.Match(st.meta.UserID, sniffedDomain, dstIPStr, dst.Port, sniffedProto); sHit {
			if !hit || sRule.Action == wire.AccessRuleActionBlock {
				rule = sRule
				hit = true
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(dst.Port)))
			}
		}
	}
	if !hit {
		return false
	}
	hk := udpAccessHitKey{ruleID: rule.ID, dst: dstStr}
	if !seenAccessHit[hk] {
		if len(seenAccessHit) >= udpSeenAccessHitMax {
			clear(seenAccessHit)
		}
		seenAccessHit[hk] = true
		st.r.recordAccessRuleHit(st.meta, "udp", rule, dstStr, dstIPStr)
		if rule.Action != wire.AccessRuleActionBlock {
			st.r.tracker.UpdateMeta(st.entry.ID, dstIPStr, rule.ID, rule.Action, "")
		}
	}
	return rule.Action == wire.AccessRuleActionBlock
}

func (st *udpRelayState) resolveDestIP(sess *udpOutSession, outTag string, dst core.Destination) (netip.Addr, bool) {
	if sess.resolver != nil {
		ip, rerr := sess.resolver.ResolveAddr(st.sessCtx, dst)
		if rerr != nil {
			st.r.log.Debug("route udp resolve blocked/failed",
				"inbound", st.meta.Inbound,
				"user_id", st.meta.UserID,
				"outbound", outTag,
				"dst", dst.String(),
				"err", rerr,
			)
			return netip.Addr{}, false
		}
		return ip, true
	}
	if !dst.IsDomain() {
		return dst.Addr.Unmap(), true
	}
	// 代理出站收到域名目标时解析为 IP（带 TTL 缓存）供 net.PacketConn.WriteTo 使用
	ip, rerr := st.r.resolveUDPDomain(st.sessCtx, dst.Host)
	if rerr != nil {
		st.r.log.Debug("route udp proxy resolve failed",
			"inbound", st.meta.Inbound,
			"user_id", st.meta.UserID,
			"outbound", outTag,
			"dst", dst.String(),
			"err", rerr,
		)
		return netip.Addr{}, false
	}
	return ip, true
}

func (r *Router) resolveUDPDomain(ctx context.Context, host string) (netip.Addr, error) {
	// M18：单次 DNS 查询加 5 秒子超时，并优先复用 direct.Outbound 配置的自定义 DNS 与 DisableIPv6。
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if pr, ok := r.outbound.(ProxyAddrResolver); ok && pr != nil {
		return pr.ResolveProxyAddr(dctx, host)
	}

	now := time.Now()
	r.udpDNSMu.Lock()
	if ent, ok := r.udpDNSCache[host]; ok && now.Before(ent.expiresAt) {
		addr := ent.addr
		r.udpDNSMu.Unlock()
		return addr, nil
	}
	r.udpDNSMu.Unlock()

	ips, err := net.DefaultResolver.LookupNetIP(dctx, "ip", host)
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
