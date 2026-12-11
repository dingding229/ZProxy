package router

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// monoEpoch 为进程启动时的单调时钟基准，空闲看门狗据此计算经过时间，免疫 NTP 墙钟跳变（R-12）。
var monoEpoch = time.Now()

func monoNowNano() int64 {
	return int64(time.Since(monoEpoch))
}

func (r *Router) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	defer conn.Close()

	if !r.checkSourceIPBlock(meta) {
		return
	}
	if !r.allowOnlineIP(meta, "tcp") {
		return
	}

	maxUI, upBucket, downBucket := r.loadUserLimits(meta.UserID, meta.Inbound)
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
	ar := r.accessRules.Load()
	origHostIP, origIsIP := destIP(meta.Destination)

	prefix, sniffedProto, sniffedDomain, sniffErr := r.sniffTCP(conn, cr, ar, &meta, origIsIP)
	if sniffErr != nil {
		return
	}

	matchedRuleID, matchedRuleAction, blocked := r.evalTCPAccessRules(ar, meta, origHostIP, origIsIP, sniffedProto, sniffedDomain)
	if blocked {
		return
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

	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()

	var remoteMu sync.Mutex
	var remote net.Conn
	closeBoth := func() error {
		cancelConn()
		_ = conn.Close()
		remoteMu.Lock()
		rem := remote
		remoteMu.Unlock()
		if rem != nil {
			_ = rem.Close()
		}
		return nil
	}

	// 拨号前先登记为 pending，确保拨号期间停用用户能取消拨号并关闭入站连接；
	// 失败或取消时注销，不进入访问日志，也不改变在线统计语义。
	entry := r.tracker.RegisterPending(meta, closeBoth)
	defer r.tracker.Unregister(entry.ID)

	// M17：若存在 ip_cidr 访问规则且原目标为域名，先借助 AddrResolver（如 direct.Outbound，复用 DNS 缓存）
	// 在真正发起 TCP 建连前复查解析后 IP，避免向被封禁网段发 SYN；无 ip_cidr 规则时零开销。
	preCheckedIP := false
	if origHostIP == "" && ar.HasIPCIDR() {
		if resolver, ok := ob.(AddrResolver); ok {
			if addr, rerr := resolver.ResolveAddr(connCtx, meta.Destination); rerr == nil && addr.IsValid() {
				preCheckedIP = true
				ipStr := addr.Unmap().String()
				if ipRule, ipHit := ar.MatchIPCIDR(meta.UserID, ipStr); ipHit {
					r.recordAccessRuleHit(meta, "tcp", ipRule, meta.Destination.String(), ipStr)
					if ipRule.Action == wire.AccessRuleActionBlock {
						return
					}
					if matchedRuleID == 0 {
						matchedRuleID = ipRule.ID
						matchedRuleAction = ipRule.Action
					}
				}
			}
		}
	}

	dialed, err := ob.DialTCP(connCtx, meta.Destination)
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
	remoteMu.Lock()
	remote = dialed
	remoteMu.Unlock()
	defer dialed.Close()

	if connCtx.Err() != nil {
		return
	}

	resolvedDestIP := origHostIP
	if resolvedDestIP == "" && dialed != nil {
		if ta, ok := dialed.RemoteAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil {
			if a, ok := netip.AddrFromSlice(ta.IP); ok {
				resolvedDestIP = a.Unmap().String()
			}
		}
	}
	// M17：若未能提前通过 AddrResolver 复查（例如非直连出站），在建连后对真实目标 IP 复查一次（无 ip_cidr 规则时零开销）。
	if !preCheckedIP && origHostIP == "" && resolvedDestIP != "" && ar.HasIPCIDR() {
		if ipRule, ipHit := ar.MatchIPCIDR(meta.UserID, resolvedDestIP); ipHit {
			dstStr := meta.Destination.String()
			if origIsIP && sniffedDomain != "" {
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
			}
			r.recordAccessRuleHit(meta, "tcp", ipRule, dstStr, resolvedDestIP)
			if ipRule.Action == wire.AccessRuleActionBlock {
				return
			}
			if matchedRuleID == 0 {
				matchedRuleID = ipRule.ID
				matchedRuleAction = ipRule.Action
			}
		}
	}
	var updatedDest string
	if origIsIP && sniffedDomain != "" {
		updatedDest = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
	}
	r.tracker.Activate(entry.ID, resolvedDestIP, matchedRuleID, matchedRuleAction, updatedDest)

	outCounter, relOutCounter := r.acquireOutboundCounter(outTag)
	defer relOutCounter()

	r.relayTCP(connCtx, conn, dialed, meta, entry, outCounter, upBucket, downBucket, prefix, closeBoth)
}

func (r *Router) sniffTCP(
	conn net.Conn,
	cr *CompiledRouter,
	ar *CompiledAccessRules,
	meta *core.Metadata,
	origIsIP bool,
) (prefix []byte, sniffedProto, sniffedDomain string, err error) {
	needSniff := cr != nil && cr.NeedsSniff(meta.Destination)
	auditSniff := !needSniff && ((origIsIP && r.isAccessLogEnabled(meta.Inbound)) || (ar != nil && ar.NeedsSniffForDest(origIsIP)))
	if !needSniff && !auditSniff {
		return nil, "", "", nil
	}
	timeout := 150 * time.Millisecond
	if needSniff && cr.Sniffing().TimeoutMs > 0 {
		timeout = time.Duration(cr.Sniffing().TimeoutMs) * time.Millisecond
	}
	prefix, sniffedProto, sniffedDomain, err = PeekAndSniffTCPWithErr(conn, timeout)
	if err != nil {
		return nil, "", "", err
	}
	if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
		meta.Destination = core.Destination{
			Host: sniffedDomain,
			Port: meta.Destination.Port,
		}
	}
	return prefix, sniffedProto, sniffedDomain, nil
}

func (r *Router) evalTCPAccessRules(
	ar *CompiledAccessRules,
	meta core.Metadata,
	origHostIP string,
	origIsIP bool,
	sniffedProto, sniffedDomain string,
) (ruleID int64, action string, blocked bool) {
	if ar == nil {
		return 0, "", false
	}
	matchDom := meta.Destination.Host
	if origIsIP && sniffedDomain != "" {
		matchDom = sniffedDomain
	}
	rule, hit := ar.Match(meta.UserID, matchDom, origHostIP, meta.Destination.Port, sniffedProto)
	dstStr := meta.Destination.String()
	if origIsIP && sniffedDomain != "" {
		dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
	}
	// M17：若嗅探域名与协议头域名不一致，同时对嗅探域名做访问规则检查（防止伪造协议头绕过）。
	if sniffedDomain != "" && !strings.EqualFold(sniffedDomain, matchDom) && (!hit || rule.Action != wire.AccessRuleActionBlock) {
		if sRule, sHit := ar.Match(meta.UserID, sniffedDomain, origHostIP, meta.Destination.Port, sniffedProto); sHit {
			if !hit || sRule.Action == wire.AccessRuleActionBlock {
				rule = sRule
				hit = true
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(meta.Destination.Port)))
			}
		}
	}
	if !hit {
		return 0, "", false
	}
	r.recordAccessRuleHit(meta, "tcp", rule, dstStr, origHostIP)
	return rule.ID, rule.Action, rule.Action == wire.AccessRuleActionBlock
}

func (r *Router) relayTCP(
	connCtx context.Context,
	conn, remote net.Conn,
	meta core.Metadata,
	entry *tracker.Entry,
	outCounter *outboundCounter,
	upBucket, downBucket *Bucket,
	prefix []byte,
	closeBoth func() error,
) {
	// 进入转发前清零双方 deadline（含嗅探阶段设置的读超时及 xray linkConn 的 readDeadline）。
	_ = conn.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})

	// 整条连接共用一个最近活动时间和看门狗，仅在双向都空闲 tcpTimeout 后才断开。
	var touch func()
	if r.tcpTimeout > 0 {
		timeout := r.tcpTimeout
		var lastActive atomic.Int64
		lastActive.Store(monoNowNano())
		touch = func() {
			lastActive.Store(monoNowNano())
		}

		var stopped atomic.Bool
		var timerMu sync.Mutex
		var timer *time.Timer
		var check func()
		check = func() {
			if stopped.Load() {
				return
			}
			elapsed := time.Duration(monoNowNano() - lastActive.Load())
			if elapsed >= timeout {
				if !stopped.Load() {
					_ = closeBoth()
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
		defer func() {
			stopped.Store(true)
			timerMu.Lock()
			if timer != nil {
				timer.Stop()
			}
			timerMu.Unlock()
		}()
	}

	// connCtx 取消时通过 AfterFunc 直接关闭双向连接（须在写 prefix 之前注册，避免写 prefix 阻塞时不响应取消，R-11）。
	stopCancel := context.AfterFunc(connCtx, func() {
		_ = closeBoth()
	})
	defer stopCancel()

	// 先回放嗅探阶段读取的首包，再把原始 conn 直接交给双向转发
	if len(prefix) > 0 {
		if upBucket != nil && upBucket.Rate() > 0 {
			if err := upBucket.WaitN(connCtx, len(prefix)); err != nil {
				return
			}
		}
		nw, werr := writeFull(remote, prefix, func(int) {
			if touch != nil {
				touch()
			}
		})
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

	// 下行：remote -> client（仅起 1 个子协程；上行直接在当前协程运行，每连接由 4 协程降至 2 协程）
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		err := r.copyDirection(connCtx, conn, remote, downBucket, func(n uint64) {
			r.stats.AddDown(meta.UserID, meta.Inbound, n)
			entry.AddDown(n)
			if outCounter != nil {
				outCounter.down.Add(n)
			}
		}, touch)
		if err != nil || !closeWrite(conn) {
			_ = closeBoth()
		}
	}()

	// 上行：client -> remote
	upErr := r.copyDirection(connCtx, remote, conn, upBucket, func(n uint64) {
		r.stats.AddUp(meta.UserID, meta.Inbound, n)
		entry.AddUp(n)
		if outCounter != nil {
			outCounter.up.Add(n)
		}
	}, touch)
	if upErr != nil || !closeWrite(remote) {
		_ = closeBoth()
	}

	<-downDone
}

const (
	adaptivePromoteFullReads  = 2 // 连续满读 4KB 次数达到阈值后升至 32KB
	adaptiveDemoteSmallReads  = 8 // 连续小包（<=4KB）次数达到阈值后降回 4KB
)

func (r *Router) copyDirection(ctx context.Context, dst, src net.Conn, b *Bucket, onBytes func(uint64), touch func()) error {
	if hasUnixSyscallWait {
		if tc, ok := src.(*net.TCPConn); ok {
			return r.copyFromTCPConn(ctx, dst, tc, b, onBytes, touch)
		}
	}
	return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
}

// copyAdaptive 针对非 *net.TCPConn（协议包装连接）：4KB 起步，连读满升 32KB，持续小包降回 4KB。
func (r *Router) copyAdaptive(ctx context.Context, dst, src net.Conn, b *Bucket, onBytes func(uint64), touch func()) error {
	bp := smallBufPool.Get().(*[]byte)
	isLarge := false
	defer func() {
		if isLarge {
			bufPool.Put(bp)
		} else {
			smallBufPool.Put(bp)
		}
	}()

	fullStreak := 0
	smallStreak := 0

	for {
		buf := *bp
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if touch != nil {
				touch()
			}
			if b != nil && b.Rate() > 0 {
				if err := b.WaitN(ctx, nr); err != nil {
					return err
				}
			}
			nw, werr := writeFull(dst, buf[:nr], func(int) {
				if touch != nil {
					touch()
				}
			})
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return werr
			}

			if !isLarge {
				if nr == len(buf) {
					fullStreak++
					if fullStreak >= adaptivePromoteFullReads {
						smallBufPool.Put(bp)
						bp = bufPool.Get().(*[]byte)
						isLarge = true
						fullStreak = 0
						smallStreak = 0
					}
				} else {
					fullStreak = 0
				}
			} else {
				if nr <= smallCopyBufSize {
					smallStreak++
					if smallStreak >= adaptiveDemoteSmallReads {
						bufPool.Put(bp)
						bp = smallBufPool.Get().(*[]byte)
						isLarge = false
						smallStreak = 0
						fullStreak = 0
					}
				} else {
					smallStreak = 0
				}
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

func writeFull(w io.Writer, b []byte, onWrite func(int)) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		if n > 0 {
			total += n
			if onWrite != nil {
				onWrite(n)
			}
		}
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
