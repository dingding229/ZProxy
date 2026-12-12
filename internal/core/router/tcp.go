package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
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
			if r.log.Enabled(ctx, slog.LevelDebug) {
				r.log.Debug("router tcp user inbound conn limit reached, rejecting",
					"inbound", meta.Inbound, "user_id", meta.UserID, "max_conns", maxUI, "dst", meta.Destination.String())
			}
		} else if r.log.Enabled(ctx, slog.LevelWarn) {
			if allowed, sup := r.warnRL.Allow("tcp_limit:" + reason); allowed {
				if sup > 0 {
					r.log.Warn("router tcp connection limit reached, rejecting",
						"inbound", meta.Inbound, "user_id", meta.UserID, "reason", reason, "dst", meta.Destination.String(), "suppressed", sup)
				} else {
					r.log.Warn("router tcp connection limit reached, rejecting",
						"inbound", meta.Inbound, "user_id", meta.UserID, "reason", reason, "dst", meta.Destination.String())
				}
			}
		}
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}
	defer releaseSlot()

	cr := r.compiled.Load()
	ar := r.accessRules.Load()
	origDest := meta.Destination
	origHostIP, origIsIP := destIP(origDest)

	// C-02 / CORE-07：在嗅探（可能触发 SOCKS5 OnBeforeSniff 提前应答）之前，先对已知原始目的地做一次安全的前置阻断判定；
	// 仅当不存在更高优先级的 protocol=allow 规则且原始域名/IP/端口命中 block 时提前拒绝，无需嗅探。
	if ar != nil {
		if preRule, preHit := ar.MatchPreSniffBlock(meta.UserID, origDest.Host, origHostIP, origDest.Port); preHit {
			r.recordAccessRuleHit(meta, "tcp", preRule, origDest.String(), origHostIP)
			_ = notifyDialResult(conn, ErrPolicyRejected)
			return
		}
	}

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
		if r.log.Enabled(ctx, slog.LevelDebug) {
			r.log.Debug("route tcp blocked",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"dst", origDest.String(),
				"rule_id", ruleID,
				"proto", sniffedProto,
			)
		}
		_ = notifyDialResult(conn, ErrPolicyRejected)
		return
	}

	ob, release, ok := r.acquireOutbound(outTag)
	if !ok || ob == nil {
		if r.log.Enabled(ctx, slog.LevelWarn) {
			if allowed, sup := r.warnRL.Allow("tcp_missing_out:" + outTag); allowed {
				if sup > 0 {
					r.log.Warn("route tcp outbound missing (no fallback)",
						"inbound", meta.Inbound,
						"user_id", meta.UserID,
						"outbound", outTag,
						"dst", origDest.String(),
						"suppressed", sup,
					)
				} else {
					r.log.Warn("route tcp outbound missing (no fallback)",
						"inbound", meta.Inbound,
						"user_id", meta.UserID,
						"outbound", outTag,
						"dst", origDest.String(),
					)
				}
			}
		}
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

	// H11 / C-04：严格区分直连出站与代理出站（下一跳 != 最终目的）：
	// 1. 仅直连出站（实现 AddrResolver）的 dialed.RemoteAddr() 代表最终目的 IP；
	// 2. 存在 ip_cidr 访问规则且拨号目标为域名时：
	//    - 直连出站：经 ResolveAddr 本地解析校验并绑定最终 IP（防 DNS rebinding）；
	//    - 代理出站：经默认直连的 ResolveProxyAddr 做本地尽力解析，仅用于 ip_cidr 规则判定，
	//      拨号仍将原始域名交给上游代理（保留远端内网解析与 CDN 就近性）；本地解析失败按不匹配处理，
	//      绝不拿代理服务器自身 IP（dialed.RemoteAddr）做 CIDR 校验或写入访问审计。
	directResolver, isDirectOutbound := ob.(AddrResolver)
	strictAccess := r.AccessControlMode() == AccessControlStrict
	resolvedDestIP := origHostIP
	if dialDest.IsDomain() && ar.HasIPCIDRForUser(meta.UserID) {
		var (
			addr netip.Addr
			rerr error
		)
		if isDirectOutbound {
			addr, rerr = directResolver.ResolveAddr(connCtx, dialDest)
		} else if pr, ok := r.outbound.(ProxyAddrResolver); ok && pr != nil {
			addr, rerr = pr.ResolveProxyAddr(connCtx, dialDest.Host)
		} else {
			rerr = errors.New("no proxy address resolver available")
		}
		if rerr == nil && addr.IsValid() {
			uAddr := addr.Unmap()
			ipStr := uAddr.String()
			resolvedDestIP = ipStr
			// CORE-02：按统一规则优先级表（域名/端口/协议/IPCIDR）重新求值，防止低优先级 ip_cidr block 覆盖高优先级域名 allow。
			if ipRule, ipHit := ar.Match(meta.UserID, dialDest.Host, ipStr, origDest.Port, sniffedProto); ipHit && ipRule.MatchType == wire.AccessRuleMatchIPCIDR {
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
			// R2-11：直连出站或严格模式均将已校验 IP 绑定为实际拨号目标；远端 DNS 兼容模式下代理出站保留原始域名（C-04）。
			if isDirectOutbound || strictAccess {
				dialDest = core.Destination{Addr: uAddr, Port: dialDest.Port}
			}
		} else if isDirectOutbound {
			r.log.Debug("route tcp direct ip_cidr pre-check resolve failed",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"outbound", outTag,
				"dst", dialDest.String(),
				"err", rerr,
			)
			_ = notifyDialResult(conn, rerr)
			return
		} else if strictAccess {
			// R2-11 严格模式：代理出站存在 ip_cidr 规则但无法本地核验目的 IP，fail-closed 拒绝。
			r.log.Debug("route tcp strict proxy ip_cidr pre-check resolve failed, rejecting",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"outbound", outTag,
				"dst", dialDest.String(),
				"err", rerr,
			)
			_ = notifyDialResult(conn, ErrPolicyRejected)
			return
		} else {
			// 远端 DNS 兼容模式：代理出站本地尽力解析失败按不匹配处理，交由上游代理自行解析原始域名（C-04）。
			r.log.Debug("route tcp proxy ip_cidr best-effort resolve failed; treating as no-match",
				"inbound", meta.Inbound,
				"user_id", meta.UserID,
				"outbound", outTag,
				"dst", dialDest.String(),
				"err", rerr,
			)
		}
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

	// C-03：拨号应答已完成，解包到原始底层连接（如 *net.TCPConn），恢复 PERF2 空载零缓冲快路径。
	relayConn := conn
	if u, ok := conn.(interface{ UnwrapNetConn() net.Conn }); ok {
		if inner := u.UnwrapNetConn(); inner != nil {
			relayConn = inner
		}
	}

	r.relayTCP(connCtx, relayConn, dialed, meta, entry, outCounter, upBucket, downBucket, prefix, closeBoth)
}

// isServerFirstPort 判断目标端口是否属于典型「服务端先发 banner」协议（SSH/SMTP/FTP/POP3/IMAP/MySQL/PostgreSQL/Redis），
// 这类协议客户端在建连后不会先发字节，嗅探只会徒增 150ms 超时卡顿，应尽早放弃嗅探（C-02）。
func isServerFirstPort(port uint16) bool {
	switch port {
	case 21, 22, 25, 110, 143, 587, 3306, 5432, 6379:
		return true
	default:
		return false
	}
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
	strictAccess := r.AccessControlMode() == AccessControlStrict
	needSniff := cr != nil && cr.NeedsSniff(origDest)
	auditSniff := !needSniff && ((origIsIP && r.isAccessLogEnabled(inboundTag)) || (ar != nil && ar.NeedsSniffForDestMode(origIsIP, strictAccess)))
	if !needSniff && !auditSniff {
		return nil, "", "", dialDest, nil
	}
	// C-02 / R2-11 / N14：安全所需的嗅探（显式协议规则，或严格模式下访问规则需要应用层身份核验）
	// 优先于 server-first 端口启发式；仅在非安全必需的普通嗅探场景下才按端口跳过。
	securitySniffRequired := (ar != nil && ar.HasProtocolRules()) ||
		(cr != nil && cr.HasProtocolRules()) ||
		(strictAccess && ar != nil && ar.NeedsSniffForDestMode(origIsIP, true))
	if isServerFirstPort(origDest.Port) && !securitySniffRequired {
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

	// 整条连接共用一个最近活动时间（单调时钟），供空闲看门狗与半关闭有界排空（C-06）共同使用。
	var lastActive atomic.Int64
	lastActive.Store(monoNowNano())
	touch := func() {
		lastActive.Store(monoNowNano())
	}
	if timeout := r.getTCPTimeout(); timeout > 0 {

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

	// M24 / C-06：一侧正常 EOF 但对端包装连接不支持 CloseWrite 时，启动空闲续期排空计时器：
	// 只要活跃方向持续有数据流动（touch 更新 lastActive）就自动续期，仅在空闲满 halfCloseDrainTimeout 后强杀。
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
		lastActive.Store(monoNowNano())
		drainMu.Lock()
		if !drainClosed && drainTimer == nil {
			var checkDrain func()
			checkDrain = func() {
				drainMu.Lock()
				if drainClosed {
					drainMu.Unlock()
					return
				}
				elapsed := time.Duration(monoNowNano() - lastActive.Load())
				if elapsed >= d {
					drainClosed = true
					drainMu.Unlock()
					_ = closeBoth()
					return
				}
				rem := d - elapsed
				if rem < time.Millisecond {
					rem = time.Millisecond
				}
				if drainTimer != nil {
					drainTimer.Reset(rem)
				}
				drainMu.Unlock()
			}
			drainTimer = time.AfterFunc(d, checkDrain)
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
	adaptivePromoteBytes    = 8 * 1024        // 窗口内累计读满 8KB 升至 32KB
	adaptiveDemoteWindow    = 2 * time.Second // 持续低速 2 秒窗口
	adaptiveDemoteMaxBytes  = 32 * 1024       // 2 秒窗口内总读字节 < 32KB（<16KB/s）才降回 4KB
)

func (r *Router) copyDirection(ctx context.Context, dst, src net.Conn, b *Bucket, onBytes func(uint64), touch func()) error {
	if hasUnixSyscallWait {
		rawSrc := src
		if u, ok := src.(interface{ UnwrapNetConn() net.Conn }); ok {
			if inner := u.UnwrapNetConn(); inner != nil {
				rawSrc = inner
			}
		}
		if tc, ok := rawSrc.(*net.TCPConn); ok {
			return r.copyFromTCPConn(ctx, dst, tc, b, onBytes, touch)
		}
	}
	return r.copyAdaptive(ctx, dst, src, b, onBytes, touch)
}

// copyAdaptive 针对非 *net.TCPConn（协议包装连接）：4KB 起步，按字节数升至 32KB，按时间窗口低速才降回 4KB，
// 避免加密协议在流控小帧抖动期误降级。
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

	winStart := monoNowNano()
	var winBytes int64

	var onWrite func(int)
	if touch != nil {
		onWrite = func(int) { touch() }
	}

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
			nw, werr := writeFull(dst, buf[:nr], onWrite)
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return werr
			}

			now := monoNowNano()
			winBytes += int64(nr)
			if !isLarge {
				if winBytes >= adaptivePromoteBytes {
					smallBufPool.Put(bp)
					bp = bufPool.Get().(*[]byte)
					isLarge = true
					winStart = now
					winBytes = 0
				} else if time.Duration(now-winStart) >= adaptiveDemoteWindow {
					winStart = now
					winBytes = 0
				}
			} else if time.Duration(now-winStart) >= adaptiveDemoteWindow {
				if winBytes < adaptiveDemoteMaxBytes {
					bufPool.Put(bp)
					bp = smallBufPool.Get().(*[]byte)
					isLarge = false
				}
				winStart = now
				winBytes = 0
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
