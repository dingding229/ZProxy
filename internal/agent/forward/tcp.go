package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/bindlog"
	"zproxy/internal/core/tracker"
	"zproxy/internal/safego"
	"zproxy/internal/wire"
)

const (
	defaultMaxTCPConns = 8192
	tcpDialTimeout     = 5 * time.Second
	maxTCPDialAttempts = 3
	tcpCopyChunkSize   = 1 << 20 // 1 MiB 分块拷贝，保留 Linux splice(2) 零拷贝同时实时累加流量
)

func (r *ruleRunner) startTCP(ctx context.Context, inherited *net.TCPListener) error {
	tcpLn := inherited
	if tcpLn == nil {
		network, addr := listenNetworkAddr("tcp", r.listen, r.port)
		var lc net.ListenConfig
		ln, err := lc.Listen(ctx, network, addr)
		if err != nil {
			return fmt.Errorf("listen %s %s: %w", network, addr, err)
		}
		var ok bool
		tcpLn, ok = ln.(*net.TCPListener)
		if !ok {
			_ = ln.Close()
			return fmt.Errorf("unexpected listener type %T", ln)
		}
	}
	r.tcpLn = tcpLn
	r.wg.Add(1)
	go r.acceptTCPLoop(ctx, tcpLn)
	return nil
}

func (r *ruleRunner) acceptTCPLoop(ctx context.Context, ln *net.TCPListener) {
	defer r.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// 短暂退避避免 EMFILE 忙等
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}

		if r.ipBlocker != nil && r.ipBlocker.CheckAddr(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}

		maxConns := int64(r.maxTCPConns)
		if maxConns <= 0 {
			maxConns = defaultMaxTCPConns
		}
		if r.activeTCP.Add(1) > maxConns {
			r.activeTCP.Add(-1)
			r.droppedTCP.Add(1)
			_ = conn.Close()
			continue
		}

		r.wg.Add(1)
		go r.handleTCPConn(ctx, conn)
	}
}

func (r *ruleRunner) handleTCPConn(ctx context.Context, clientConn *net.TCPConn) {
	defer r.wg.Done()
	defer r.activeTCP.Add(-1)
	defer clientConn.Close()
	defer safego.Recover(r.log, "forward.tcp_conn", "forward_id", r.id, "tag", r.tag, "port", r.port)

	_ = clientConn.SetKeepAlive(true)
	_ = clientConn.SetKeepAlivePeriod(30 * time.Second)

	var srcAP netip.AddrPort
	var srcIP, srcStr string
	if ra := clientConn.RemoteAddr(); ra != nil {
		srcStr = ra.String()
		if ap, err := netip.ParseAddrPort(srcStr); err == nil {
			srcAP = ap
			srcIP = ap.Addr().Unmap().String()
		}
	}

	candidates := r.balancer.Candidates(srcIP, maxTCPDialAttempts)
	if len(candidates) == 0 {
		return
	}

	var upConn *net.TCPConn
	var selectedTarget string
	for _, cand := range candidates {
		c, err := r.dialTCPCandidate(ctx, cand)
		if err == nil {
			upConn = c
			selectedTarget = cand
			break
		}
	}
	if upConn == nil {
		return
	}
	defer upConn.Close()
	_ = upConn.SetKeepAlive(true)
	_ = upConn.SetKeepAlivePeriod(30 * time.Second)

	// 规则停止或 Agent 退出取消 ctx 时立即关闭双向连接，防止 ruleRunner.Stop() 阻塞等待。
	stopCancel := context.AfterFunc(ctx, func() {
		_ = clientConn.Close()
		_ = upConn.Close()
	})
	defer stopCancel()

	// 登记到 Tracker（InboundTag = Tag, UserID = 0）
	var entry *tracker.Entry
	if r.tracker != nil {
		dst := parseCoreDestination(selectedTarget)
		entry = r.tracker.RegisterForward(core.Metadata{
			Inbound:     r.tag,
			Network:     "tcp",
			UserID:      0,
			Source:      srcAP,
			Destination: dst,
		}, liveSnapshot(upConn), func() error {
			_ = clientConn.Close()
			_ = upConn.Close()
			return nil
		})
		defer r.tracker.Unregister(entry.ID)
	}

	if r.connLog.Load() && r.onConnEvent != nil {
		r.onConnEvent(wire.ConnEvent{
			Time:      time.Now().Unix(),
			ForwardID: r.id,
			Network:   "tcp",
			Source:    srcStr,
			Target:    selectedTarget,
		})
	}

	// 使用 1 MiB 的 io.LimitedReader 分块调用 (*net.TCPConn).ReadFrom：
	// Linux 上 net/splice_linux.go 会解包 *io.LimitedReader 继续走 splice(2) 零拷贝，
	// 同时每完成 1 MiB 块立刻累加规则流量与 Tracker 实时计数，避免长连接结束前流量为 0。
	var copyWG sync.WaitGroup
	copyWG.Add(1)
	go func() {
		defer copyWG.Done()
		copyTCPChunked(upConn, clientConn, func(n uint64) {
			r.up.Add(n)
			if entry != nil {
				entry.AddUp(n)
			}
		})
		_ = upConn.CloseWrite()
	}()

	copyTCPChunked(clientConn, upConn, func(n uint64) {
		r.down.Add(n)
		if entry != nil {
			entry.AddDown(n)
		}
	})
	_ = clientConn.CloseWrite()
	copyWG.Wait()
}

// copyTCPChunked 按 tcpCopyChunkSize 分块拷贝，保留 *net.TCPConn.ReadFrom 的 splice(2) 零拷贝路径，
// 每块返回后立刻回调 onBytes 累加流量。
func copyTCPChunked(dst, src *net.TCPConn, onBytes func(uint64)) {
	lr := io.LimitedReader{R: src, N: tcpCopyChunkSize}
	for {
		lr.N = tcpCopyChunkSize
		n, err := dst.ReadFrom(&lr)
		if n > 0 && onBytes != nil {
			onBytes(uint64(n))
		}
		// 若遇到错误、EOF（未填满本次限额即返回）或 0 字节返回，结束拷贝
		if err != nil || lr.N > 0 || n == 0 {
			return
		}
	}
}

func (r *ruleRunner) dialHealthTCP(ctx context.Context, target string) (net.Conn, error) {
	c, err := r.dialTCPCandidate(ctx, target)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (r *ruleRunner) dialTCPCandidate(ctx context.Context, target string) (*net.TCPConn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, tcpDialTimeout)
	defer cancel()

	aps, err := r.dns.ResolveAddrPorts(dialCtx, target)
	if err != nil {
		return nil, err
	}

	srcAddr, hasSrc := r.getSendThrough()
	if !hasSrc {
		var lastErr error
		for _, ap := range aps {
			var d net.Dialer
			conn, derr := d.DialContext(dialCtx, "tcp", ap.String())
			if derr == nil {
				tcpConn, ok := conn.(*net.TCPConn)
				if !ok {
					_ = conn.Close()
					return nil, fmt.Errorf("unexpected tcp conn type %T", conn)
				}
				return tcpConn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}

	matched := filterAddrPortsByFamily(aps, srcAddr)
	if len(matched) == 0 {
		r.warnFamilyMismatch("tcp", srcAddr, target)
		return nil, fmt.Errorf("%w: local %s vs target %s", ErrAddressFamilyMismatch, srcAddr.String(), target)
	}

	network := "tcp4"
	if srcAddr.Is6() {
		network = "tcp6"
	}
	localTCP := &net.TCPAddr{IP: net.IP(srcAddr.AsSlice())}
	var lastErr error
	for _, ap := range matched {
		d := net.Dialer{LocalAddr: localTCP}
		conn, derr := d.DialContext(dialCtx, network, ap.String())
		if derr == nil {
			tcpConn, ok := conn.(*net.TCPConn)
			if !ok {
				_ = conn.Close()
				return nil, fmt.Errorf("unexpected tcp conn type %T", conn)
			}
			return tcpConn, nil
		}
		bindlog.WarnIfLocalBindError("forward tcp dial bind failed", srcAddr.String(), derr,
			"forward_id", r.id, "tag", r.tag, "target", target, "candidate", ap.String())
		lastErr = fmt.Errorf("via local %s: %w", srcAddr.String(), derr)
		if bindlog.IsLocalBindError(derr) {
			break
		}
	}
	return nil, lastErr
}

func filterAddrPortsByFamily(aps []netip.AddrPort, src netip.Addr) []netip.AddrPort {
	want4 := src.Unmap().Is4()
	out := make([]netip.AddrPort, 0, len(aps))
	for _, ap := range aps {
		if ap.Addr().Unmap().Is4() == want4 {
			out = append(out, ap)
		}
	}
	return out
}

func (r *ruleRunner) warnFamilyMismatch(proto string, src netip.Addr, target string) {
	key := "forward-family:" + src.String()
	emit, total, suppressed := bindlog.Default.Allow(key)
	if !emit {
		return
	}
	if r.log != nil {
		attrs := []any{"proto", proto, "local_ip", src.String(), "target", target, "count", total}
		if suppressed > 0 {
			attrs = append(attrs, "suppressed", suppressed)
		}
		r.log.Warn("forward send_through address family mismatches target", attrs...)
	}
}

func listenNetworkAddr(proto, listen string, port int) (string, string) {
	if listen == "" {
		listen = "::"
	}
	addr := net.JoinHostPort(listen, strconv.Itoa(port))
	ip, err := netip.ParseAddr(listen)
	if err != nil {
		return proto, addr
	}
	if ip.Is4() {
		return proto + "4", addr
	}
	if ip.IsUnspecified() {
		// "::" 在 Linux 双栈上同时监听 IPv4 和 IPv6
		return proto, addr
	}
	return proto + "6", addr
}

func parseCoreDestination(hostPort string) core.Destination {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return core.Destination{Host: hostPort}
	}
	p, _ := strconv.ParseUint(portStr, 10, 16)
	if ip, err := netip.ParseAddr(host); err == nil {
		return core.Destination{Addr: ip.Unmap(), Port: uint16(p)}
	}
	return core.Destination{Host: host, Port: uint16(p)}
}
