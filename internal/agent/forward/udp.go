package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
	"zproxy/internal/core/tracker"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

var (
	fwdMonoEpoch = time.Now()

	udpFwdBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, udpSessionReadBufSize)
			return &b
		},
	}
)

func fwdMonoNowNano() int64 {
	return int64(time.Since(fwdMonoEpoch))
}

const (
	defaultMaxUDPSessions = 4096
	defaultUDPIdleSec     = 60
	udpReadBufSize        = 65535 // 最大 UDP 报文尺寸（单监听读循环）
	udpSessionReadBufSize = 65535 // 最大 UDP 报文尺寸（按需借还、静默零常驻，避免 >16 KiB 回包静默截断，FA-C-07）
	maxConcurrentUDPDials = 64
)

type udpSession struct {
	clientAddr netip.AddrPort
	upConn     *net.UDPConn
	target     string
	lastActive atomic.Int64 // unix nano
	entry      *tracker.Entry
	closeOnce  sync.Once
}

func (s *udpSession) close() {
	s.closeOnce.Do(func() {
		_ = s.upConn.Close()
	})
}

func (r *ruleRunner) startUDP(ctx context.Context, inherited *net.UDPConn) error {
	udpConn := inherited
	if udpConn == nil {
		network, addr := listenNetworkAddr("udp", r.listen, r.port)
		var lc net.ListenConfig
		pc, err := lc.ListenPacket(ctx, network, addr)
		if err != nil {
			return fmt.Errorf("listen %s %s: %w", network, addr, err)
		}
		var ok bool
		udpConn, ok = pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			return fmt.Errorf("unexpected packet conn type %T", pc)
		}
	}
	r.udpConn = udpConn
	r.udpSessions = make(map[netip.AddrPort]*udpSession)

	// reapUDPLoop 改为按需启动（仅 len(udpSessions) > 0 时运行），空载零唤醒。
	r.wg.Add(1)
	go r.readUDPLoop(ctx, udpConn)
	return nil
}

func (r *ruleRunner) readUDPLoop(ctx context.Context, conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, udpReadBufSize)
	dialSem := make(chan struct{}, maxConcurrentUDPDials)
	var errBackoff time.Duration
	for {
		n, clientAddr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			if errBackoff == 0 {
				errBackoff = 5 * time.Millisecond
			} else if errBackoff < time.Second {
				errBackoff *= 2
				if errBackoff > time.Second {
					errBackoff = time.Second
				}
			}
			timer := time.NewTimer(errBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		errBackoff = 0
		if n == 0 {
			continue
		}
		if r.ipBlocker != nil && r.ipBlocker.CheckAndHit(clientAddr.Addr()) {
			continue
		}
		sess, full := r.lookupUDPSession(clientAddr)
		if sess != nil {
			r.writeUDPSession(sess, buf[:n])
			continue
		}
		if full {
			r.droppedUDP.Add(1)
			continue
		}
		// 同一新客户端在首包拨号尚未完成前连发多包时，跳过重复拨号避免占满 dialSem 与重复 DialUDP。
		if !r.tryBeginUDPDial(clientAddr) {
			r.droppedUDP.Add(1)
			continue
		}
		// 新会话的 DNS 解析与拨号改为异步，避免慢 DNS 阻塞读包主循环影响已有 UDP 客户端。
		select {
		case dialSem <- struct{}{}:
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			r.wg.Add(1)
			go func(addr netip.AddrPort, payload []byte) {
				defer r.wg.Done()
				defer r.endUDPDial(addr)
				defer func() { <-dialSem }()
				defer safego.Recover(r.log, "forward.udp_dial", "forward_id", r.id, "tag", r.tag, "port", r.port)
				if sess := r.getOrCreateUDPSession(ctx, addr); sess != nil {
					r.writeUDPSession(sess, payload)
				}
			}(clientAddr, pkt)
		default:
			r.endUDPDial(clientAddr)
			r.droppedUDP.Add(1)
		}
	}
}

func (r *ruleRunner) lookupUDPSession(clientAddr netip.AddrPort) (*udpSession, bool) {
	r.udpMu.Lock()
	s := r.udpSessions[clientAddr]
	if s != nil {
		r.udpMu.Unlock()
		return s, false
	}
	maxSess := r.maxUDPSessions
	if maxSess <= 0 {
		maxSess = defaultMaxUDPSessions
	}
	full := len(r.udpSessions) >= maxSess
	r.udpMu.Unlock()
	return nil, full
}

func (r *ruleRunner) tryBeginUDPDial(clientAddr netip.AddrPort) bool {
	r.udpMu.Lock()
	defer r.udpMu.Unlock()
	if r.udpDialing == nil {
		r.udpDialing = make(map[netip.AddrPort]struct{})
	}
	if _, busy := r.udpDialing[clientAddr]; busy {
		return false
	}
	r.udpDialing[clientAddr] = struct{}{}
	return true
}

func (r *ruleRunner) endUDPDial(clientAddr netip.AddrPort) {
	r.udpMu.Lock()
	delete(r.udpDialing, clientAddr)
	r.udpMu.Unlock()
}

func (r *ruleRunner) writeUDPSession(sess *udpSession, payload []byte) {
	sess.lastActive.Store(fwdMonoNowNano())
	written, err := sess.upConn.Write(payload)
	if err == nil && written > 0 {
		r.up.Add(uint64(written))
		if sess.entry != nil {
			sess.entry.AddUp(uint64(written))
		}
	}
}

func (r *ruleRunner) getOrCreateUDPSession(ctx context.Context, clientAddr netip.AddrPort) *udpSession {
	r.udpMu.Lock()
	if s, ok := r.udpSessions[clientAddr]; ok {
		r.udpMu.Unlock()
		return s
	}
	maxSess := r.maxUDPSessions
	if maxSess <= 0 {
		maxSess = defaultMaxUDPSessions
	}
	if len(r.udpSessions) >= maxSess {
		r.udpMu.Unlock()
		r.droppedUDP.Add(1)
		return nil
	}
	r.udpMu.Unlock()

	srcIP := clientAddr.Addr().Unmap().String()
	cands := r.balancer.Candidates(srcIP, 1)
	if len(cands) == 0 {
		return nil
	}
	target := cands[0]

	resolveCtx, cancel := context.WithTimeout(ctx, tcpDialTimeout)
	aps, err := r.dns.ResolveAddrPorts(resolveCtx, target)
	cancel()
	if err != nil {
		return nil
	}
	var upConn *net.UDPConn
	if srcAddr, hasSrc := r.getSendThrough(); hasSrc {
		matched := filterAddrPortsByFamily(aps, srcAddr)
		if len(matched) == 0 {
			r.warnFamilyMismatch("udp", srcAddr, target)
			return nil
		}
		network := "udp4"
		if srcAddr.Is6() {
			network = "udp6"
		}
		laddr := &net.UDPAddr{IP: net.IP(srcAddr.AsSlice())}
		upConn, err = net.DialUDP(network, laddr, net.UDPAddrFromAddrPort(matched[0]))
		if err != nil {
			bindlog.WarnIfLocalBindError("forward udp dial bind failed", srcAddr.String(), err,
				"forward_id", r.id, "tag", r.tag, "target", target, "candidate", matched[0].String())
			return nil
		}
	} else {
		upConn, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(aps[0]))
		if err != nil {
			return nil
		}
	}

	sess := &udpSession{
		clientAddr: clientAddr,
		upConn:     upConn,
		target:     target,
	}
	sess.lastActive.Store(fwdMonoNowNano())

	// 双重检查：加锁插入，避免并发创建重复会话或超出上限
	r.udpMu.Lock()
	if existing, ok := r.udpSessions[clientAddr]; ok {
		r.udpMu.Unlock()
		_ = upConn.Close()
		return existing
	}
	if len(r.udpSessions) >= maxSess {
		r.udpMu.Unlock()
		_ = upConn.Close()
		r.droppedUDP.Add(1)
		return nil
	}
	if r.udpClosed {
		r.udpMu.Unlock()
		_ = upConn.Close()
		return nil
	}
	if r.tracker != nil {
		sess.entry = r.tracker.RegisterForward(core.Metadata{
			Inbound:     r.tag,
			Network:     "udp",
			UserID:      0,
			Source:      clientAddr,
			Destination: parseCoreDestination(target),
		}, liveSnapshot(upConn), func() error {
			sess.close()
			return nil
		})
	}
	r.udpSessions[clientAddr] = sess
	r.udpMu.Unlock()

	r.ensureUDPReaper(ctx)

	if r.connLog.Load() && r.onConnEvent != nil {
		r.onConnEvent(wire.ConnEvent{
			Time:      time.Now().Unix(),
			ForwardID: r.id,
			Network:   "udp",
			Source:    clientAddr.String(),
			Target:    target,
		})
	}

	r.wg.Add(1)
	go r.readUDPUpstream(sess)
	return sess
}

func (r *ruleRunner) readUDPUpstream(sess *udpSession) {
	defer r.wg.Done()
	defer func() {
		sess.close()
		r.udpMu.Lock()
		if cur, ok := r.udpSessions[sess.clientAddr]; ok && cur == sess {
			delete(r.udpSessions, sess.clientAddr)
		}
		r.udpMu.Unlock()
		if sess.entry != nil && r.tracker != nil {
			r.tracker.Unregister(sess.entry.ID)
		}
	}()

	var raw syscall.RawConn
	if hasUnixUDPWait {
		if rc, err := sess.upConn.SyscallConn(); err == nil {
			raw = rc
		}
	}

	var bp *[]byte
	defer func() {
		if bp != nil {
			udpFwdBufPool.Put(bp)
		}
	}()

	for {
		var (
			n   int
			err error
		)
		if raw != nil {
			n, err = readUDPOneWithZeroIdle(raw, &bp)
			if err != nil {
				return
			}
		} else {
			if bp == nil {
				bp = udpFwdBufPool.Get().(*[]byte)
			}
			n, err = sess.upConn.Read(*bp)
			if err != nil {
				return
			}
		}
		if n == 0 {
			continue
		}
		sess.lastActive.Store(fwdMonoNowNano())
		written, err := r.udpConn.WriteToUDPAddrPort((*bp)[:n], sess.clientAddr)
		if raw == nil {
			udpFwdBufPool.Put(bp)
			bp = nil
		}
		if err == nil && written > 0 {
			r.down.Add(uint64(written))
			if sess.entry != nil {
				sess.entry.AddDown(uint64(written))
			}
		}
	}
}

func (r *ruleRunner) ensureUDPReaper(ctx context.Context) {
	reapInterval := r.udpReapInterval
	if reapInterval <= 0 {
		reapInterval = 5 * time.Second
	}
	r.udpReaper.Start(ctx, reapInterval, r.reapIdleUDPSessions, func() bool {
		r.udpMu.Lock()
		keep := !r.udpClosed && len(r.udpSessions) > 0
		r.udpMu.Unlock()
		return keep
	})
}

func (r *ruleRunner) reapIdleUDPSessions() {
	idleDur := r.udpIdleDuration()
	cutoff := fwdMonoNowNano() - int64(idleDur)

	var expired []*udpSession
	r.udpMu.Lock()
	for addr, sess := range r.udpSessions {
		if sess.lastActive.Load() < cutoff {
			delete(r.udpSessions, addr)
			expired = append(expired, sess)
		}
	}
	r.udpMu.Unlock()

	for _, sess := range expired {
		sess.close()
	}
}

func (r *ruleRunner) udpIdleDuration() time.Duration {
	if r.udpIdleOverride > 0 {
		return r.udpIdleOverride
	}
	sec := r.udpIdleSec.Load()
	if sec <= 0 {
		sec = defaultUDPIdleSec
	}
	return time.Duration(sec) * time.Second
}

func (r *ruleRunner) closeAllUDPSessions() {
	r.udpMu.Lock()
	r.udpClosed = true
	all := make([]*udpSession, 0, len(r.udpSessions))
	for addr, sess := range r.udpSessions {
		all = append(all, sess)
		delete(r.udpSessions, addr)
	}
	r.udpMu.Unlock()

	for _, sess := range all {
		sess.close()
	}
}

func (r *ruleRunner) killUDPSessionsByIP(match func(netip.Addr) bool) {
	if match == nil {
		return
	}
	r.udpMu.Lock()
	var targets []*udpSession
	for addr, sess := range r.udpSessions {
		if match(addr.Addr().Unmap()) {
			targets = append(targets, sess)
			delete(r.udpSessions, addr)
		}
	}
	r.udpMu.Unlock()

	for _, sess := range targets {
		sess.close()
	}
}
