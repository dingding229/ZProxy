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
	"zproxy/internal/core/tracker"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

var udpFwdBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpSessionReadBufSize)
		return &b
	},
}

const (
	defaultMaxUDPSessions = 4096
	defaultUDPIdleSec     = 60
	udpReadBufSize        = 64 * 1024 // 64 KiB（单监听读循环）
	udpSessionReadBufSize = 16 * 1024 // 16 KiB（每会话读缓冲，覆盖常规 MTU 与巨帧且将峰值堆降至 1/4）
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
				defer safego.Recover(nil, "forward.udp_dial")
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
	sess.lastActive.Store(time.Now().UnixNano())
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
	ap, err := r.dns.ResolveAddrPort(resolveCtx, target)
	cancel()
	if err != nil {
		return nil
	}
	upConn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(ap))
	if err != nil {
		return nil
	}

	sess := &udpSession{
		clientAddr: clientAddr,
		upConn:     upConn,
		target:     target,
	}
	sess.lastActive.Store(time.Now().UnixNano())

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
		sess.entry = r.tracker.Register(core.Metadata{
			Inbound:     r.tag,
			Network:     "udp",
			UserID:      0,
			Source:      clientAddr,
			Destination: parseCoreDestination(target),
		}, func() error {
			sess.close()
			return nil
		})
	}
	r.udpSessions[clientAddr] = sess
	startReaper := !r.udpReapRunning
	if startReaper {
		r.udpReapRunning = true
		r.wg.Add(1)
	}
	r.udpMu.Unlock()

	if startReaper {
		go r.reapUDPLoop(ctx)
	}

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

	for {
		if raw != nil {
			if err := waitReadableUDP(raw); err != nil {
				return
			}
		}
		bp := udpFwdBufPool.Get().(*[]byte)
		buf := *bp
		n, err := sess.upConn.Read(buf)
		if err != nil {
			udpFwdBufPool.Put(bp)
			return
		}
		if n == 0 {
			udpFwdBufPool.Put(bp)
			continue
		}
		sess.lastActive.Store(time.Now().UnixNano())
		written, err := r.udpConn.WriteToUDPAddrPort(buf[:n], sess.clientAddr)
		udpFwdBufPool.Put(bp)
		if err == nil && written > 0 {
			r.down.Add(uint64(written))
			if sess.entry != nil {
				sess.entry.AddDown(uint64(written))
			}
		}
	}
}

func (r *ruleRunner) reapUDPLoop(ctx context.Context) {
	defer r.wg.Done()
	defer func() {
		r.udpMu.Lock()
		r.udpReapRunning = false
		r.udpMu.Unlock()
	}()
	reapInterval := r.udpReapInterval
	if reapInterval <= 0 {
		reapInterval = 5 * time.Second
	}
	ticker := time.NewTicker(reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.reapIdleUDPSessions()
			r.udpMu.Lock()
			empty := len(r.udpSessions) == 0
			if empty {
				r.udpReapRunning = false
			}
			r.udpMu.Unlock()
			if empty {
				return
			}
		}
	}
}

func (r *ruleRunner) reapIdleUDPSessions() {
	idleDur := r.udpIdleDuration()
	cutoff := time.Now().Add(-idleDur).UnixNano()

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
