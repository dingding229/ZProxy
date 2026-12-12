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

// ErrPolicyRejected 表示连接被策略（访问控制/路由黑洞/来源封禁/连接上限/CIDR 校验等）拒绝（M25）。
var ErrPolicyRejected = errors.New("router: connection rejected by policy")

// DialResultNotifier 是可选接口，供 SOCKS5 CONNECT 等需要在策略校验与目标拨号后再发送握手应答的入站连接实现（M25）。
//   - OnBeforeSniff：当需要读取客户端首包进行嗅探时调用，允许入站提前回发成功应答以免死锁；
//   - OnDialResult：在策略拒绝、拨号失败或建连成功时调用（幂等，若已通过 OnBeforeSniff 应答则忽略）。
type DialResultNotifier interface {
	OnBeforeSniff() error
	OnDialResult(err error) error
}

func notifyBeforeSniff(conn net.Conn) error {
	if n, ok := conn.(DialResultNotifier); ok {
		return n.OnBeforeSniff()
	}
	return nil
}

func notifyDialResult(conn net.Conn, err error) error {
	if n, ok := conn.(DialResultNotifier); ok {
		return n.OnDialResult(err)
	}
	return nil
}

// monoEpoch 为进程启动时的单调时钟基准，空闲看门狗据此计算经过时间，免疫 NTP 墙钟跳变（R-12）。
var monoEpoch = time.Now()

// halfCloseDrainTimeout 是对端不支持 CloseWrite 时，一侧正常 EOF 后允许另一侧继续排空的最大空闲时间（M24）。
var halfCloseDrainTimeout = 5 * time.Second

func monoNowNano() int64 {
	return int64(time.Since(monoEpoch))
}

func (r *Router) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	defer conn.Close()

	if !r.checkSourceIPBlock(meta) {
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}
	if !r.allowOnlineIP(meta, "tcp") {
		_ = notifyDialResult(conn, ErrPolicyRejected)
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
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}
	defer releaseSlot()

	cr := r.compiled.Load()
	ar := r.accessRules.Load()
	origDest := meta.Destination
	origHostIP, origIsIP := destIP(origDest)

	prefix, sniffedProto, sniffedDomain, dialDest, sniffErr := r.sniffTCP(conn, cr, ar, origDest, meta.Inbound, origIsIP)
	if sniffErr != nil {
		return
	}

	matchedRuleID, matchedRuleAction, blocked := r.evalTCPAccessRules(ar, meta, origDest, origHostIP, origIsIP, sniffedProto, sniffedDomain)
	if blocked {
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}

	outTag := wire.OutboundTagDirect
	var ruleID int64
	if cr != nil {
		outTag, ruleID = cr.Match(ctx, MatchInput{
			Inbound:       meta.Inbound,
			UserID:        meta.UserID,
			Network:       "tcp",
			Destination:   dialDest,
			SniffedProto:  sniffedProto,
			SniffedDomain: sniffedDomain,
		})
		r.recordRuleHit(ruleID)
	}

	if outTag == wire.OutboundTagBlock {
		r.log.Debug("route tcp blocked",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"dst", origDest.String(),
			"rule_id", ruleID,
			"proto", sniffedProto,
		)
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}

	ob, release, ok := r.acquireOutbound(outTag)
	if !ok || ob == nil {
		r.log.Warn("route tcp outbound missing (no fallback)",
			"outbound", outTag,
			"dst", origDest.String(),
		)
		_ = notifyDialResult(conn, errors.New("outbound missing"))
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

	// H11：严格区分直连出站与代理出站（下一跳 != 最终目的）：
	// 1. 仅直连出站（实现 AddrResolver）的 dialed.RemoteAddr() 代表最终目的 IP；
	// 2. 存在 ip_cidr 访问规则且拨号目标为域名时，直连出站用自身 ResolveAddr、代理出站用默认直连的 ResolveProxyAddr
	//    在建连前完成本地解析与 CIDR 校验，并将已校验的 IP 绑定为实际拨号目标；无法本地解析时严格拒绝（fail-closed），
	//    绝不拿代理服务器自身 IP（dialed.RemoteAddr）充当最终目的 IP 做 CIDR 校验或写入访问审计。
	directResolver, isDirectOutbound := ob.(AddrResolver)
	resolvedDestIP := origHostIP
	if dialDest.IsDomain() && ar.HasIPCIDR() {
		var (
			addr netip.Addr
			rerr error
		)
		if isDirectOutbound {
			addr, rerr = directResolver.ResolveAddr(connCtx, dialDest)
		} else if pr, ok := r.outbound.(ProxyAddrResolver); ok && pr != nil {
			addr, rerr = pr.ResolveProxyAddr(connCtx, dialDest.Host)
		} else {
			rerr = errors.New("no proxy address resolver available for ip_cidr verification")
		}
		if rerr != nil || !addr.IsValid() {
			r.log.Debug("route tcp ip_cidr pre-check resolve failed, rejecting",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"outbound", outTag,
				"dst", dialDest.String(),
				"err", rerr,
			)
			_ = notifyDialResult(conn, ErrPolicyRejected)
			return
		}
		uAddr := addr.Unmap()
		ipStr := uAddr.String()
		resolvedDestIP = ipStr
		if ipRule, ipHit := ar.MatchIPCIDR(meta.UserID, ipStr); ipHit {
			dstStr := origDest.String()
			if origIsIP && sniffedDomain != "" {
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDest.Port)))
			}
			r.recordAccessRuleHit(meta, "tcp", ipRule, dstStr, ipStr)
			if ipRule.Action == wire.AccessRuleActionBlock {
				_ = notifyDialResult(conn, ErrPolicyRejected)
				return
			}
			if matchedRuleID == 0 {
				matchedRuleID = ipRule.ID
				matchedRuleAction = ipRule.Action
			}
		}
		// 将已校验的最终目的 IP 绑定到实际拨号目标，防止下游代理或二次解析指向不同 IP。
		dialDest = core.Destination{Addr: uAddr, Port: dialDest.Port}
	} else if !dialDest.IsDomain() && resolvedDestIP == "" && dialDest.Addr.IsValid() {
		resolvedDestIP = dialDest.Addr.Unmap().String()
	}

	dialed, err := ob.DialTCP(connCtx, dialDest)
	if err != nil {
		r.log.Debug("route tcp dial failed",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"outbound", outTag,
			"dst", dialDest.String(),
			"err", err,
		)
		_ = notifyDialResult(conn, err)
		return
	}
	remoteMu.Lock()
	remote = dialed
	remoteMu.Unlock()
	defer dialed.Close()

	if connCtx.Err() != nil {
		return
	}
	if err := notifyDialResult(conn, nil); err != nil {
		return
	}

	// 仅直连出站才从 dialed.RemoteAddr() 补齐最终目的 IP，绝不把代理服务器 IP 写入访问审计（H11）。
	if resolvedDestIP == "" && isDirectOutbound && dialed != nil {
		if ta, ok := dialed.RemoteAddr().(*net.TCPAddr); ok && ta != nil && ta.IP != nil {
			if a, ok := netip.AddrFromSlice(ta.IP); ok {
				resolvedDestIP = a.Unmap().String()
			}
		}
	}

	var updatedDest string
	if origIsIP && sniffedDomain != "" {
		updatedDest = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDest.Port)))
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
	origDest core.Destination,
	inboundTag string,
	origIsIP bool,
) (prefix []byte, sniffedProto, sniffedDomain string, dialDest core.Destination, err error) {
	dialDest = origDest
	needSniff := cr != nil && cr.NeedsSniff(origDest)
	auditSniff := !needSniff && ((origIsIP && r.isAccessLogEnabled(inboundTag)) || (ar != nil && ar.NeedsSniffForDest(origIsIP)))
	if !needSniff && !auditSniff {
		return nil, "", "", dialDest, nil
	}
	// M25：嗅探需要读取客户端首包，对 SOCKS5 CONNECT 等延迟应答协议必须先回发成功应答，避免双向互等死锁。
	if err = notifyBeforeSniff(conn); err != nil {
		return nil, "", "", dialDest, err
	}
	timeout := 150 * time.Millisecond
	if needSniff && cr.Sniffing().TimeoutMs > 0 {
		timeout = time.Duration(cr.Sniffing().TimeoutMs) * time.Millisecond
	}
	prefix, sniffedProto, sniffedDomain, err = PeekAndSniffTCPWithErr(conn, timeout)
	if err != nil {
		return nil, "", "", dialDest, err
	}
	if needSniff && cr.Sniffing().Override && sniffedDomain != "" {
		dialDest = core.Destination{
			Host: sniffedDomain,
			Port: origDest.Port,
		}
	}
	return prefix, sniffedProto, sniffedDomain, dialDest, nil
}

func (r *Router) evalTCPAccessRules(
	ar *CompiledAccessRules,
	meta core.Metadata,
	origDest core.Destination,
	origHostIP string,
	origIsIP bool,
	sniffedProto, sniffedDomain string,
) (ruleID int64, action string, blocked bool) {
	if ar == nil {
		return 0, "", false
	}
	// M26：原始目的地与嗅探身份分开保留、独立检查；任一命中 block 均拦截。
	matchDom := origDest.Host
	if origIsIP && sniffedDomain != "" {
		matchDom = sniffedDomain
	}
	rule, hit := ar.Match(meta.UserID, matchDom, origHostIP, origDest.Port, sniffedProto)
	dstStr := origDest.String()
	if origIsIP && sniffedDomain != "" {
		dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDest.Port)))
	}
	if sniffedDomain != "" && !strings.EqualFold(sniffedDomain, matchDom) && (!hit || rule.Action != wire.AccessRuleActionBlock) {
		if sRule, sHit := ar.Match(meta.UserID, sniffedDomain, origHostIP, origDest.Port, sniffedProto); sHit {
			if !hit || sRule.Action == wire.AccessRuleActionBlock {
				rule = sRule
				hit = true
				dstStr = net.JoinHostPort(sniffedDomain, strconv.Itoa(int(origDest.Port)))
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

	// L03：建连时获取一次 (UserID, Inbound) 计数句柄，双向热路径直接累加，避免逐块查 sync.Map。
	statCounter := r.stats.GetCounter(meta.UserID, meta.Inbound)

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
			statCounter.AddUp(uint64(nw))
			entry.AddUp(uint64(nw))
			if outCounter != nil {
				outCounter.up.Add(uint64(nw))
			}
		}
		if werr != nil {
			return
		}
	}

	// M24：一侧正常 EOF 但对端包装连接不支持 CloseWrite 时，启动有界排空计时器而非立即 closeBoth 截断另一侧。
	var (
		drainMu     sync.Mutex
		drainTimer  *time.Timer
		drainClosed bool
	)
	startDrain := func() {
		d := halfCloseDrainTimeout
		if d <= 0 {
			_ = closeBoth()
			return
		}
		drainMu.Lock()
		if !drainClosed && drainTimer == nil {
			drainTimer = time.AfterFunc(d, func() {
				_ = closeBoth()
			})
		}
		drainMu.Unlock()
	}
	defer func() {
		drainMu.Lock()
		drainClosed = true
		if drainTimer != nil {
			drainTimer.Stop()
		}
		drainMu.Unlock()
	}()

	// 下行：remote -> client（仅起 1 个子协程；上行直接在当前协程运行，每连接由 4 协程降至 2 协程）
	downDone := make(chan struct{})
	go func() {
		defer close(downDone)
		err := r.copyDirection(connCtx, conn, remote, downBucket, func(n uint64) {
			statCounter.AddDown(n)
			entry.AddDown(n)
			if outCounter != nil {
				outCounter.down.Add(n)
			}
		}, touch)
		if err != nil {
			_ = closeBoth()
		} else if !closeWrite(conn) {
			startDrain()
		}
	}()

	// 上行：client -> remote
	upErr := r.copyDirection(connCtx, remote, conn, upBucket, func(n uint64) {
		statCounter.AddUp(n)
		entry.AddUp(n)
		if outCounter != nil {
			outCounter.up.Add(n)
		}
	}, touch)
	if upErr != nil {
		_ = closeBoth()
	} else if !closeWrite(remote) {
		startDrain()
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
