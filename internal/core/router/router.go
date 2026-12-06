// Package router 实现 core.Handler：负责出站拨号、连接跟踪、流量计数与双向转发。
package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

const (
	defaultTCPIdleTimeout = 5 * time.Minute
	defaultUDPIdleTimeout = 60 * time.Second
	copyBufSize           = 32 * 1024
	udpBufSize            = 64 * 1024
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

type Router struct {
	outbound   core.Outbound
	tracker    *tracker.Tracker
	stats      *stats.Stats
	log        *slog.Logger
	tcpTimeout time.Duration
	udpTimeout time.Duration
}

func New(out core.Outbound, tr *tracker.Tracker, st *stats.Stats, log *slog.Logger) *Router {
	return &Router{
		outbound:   out,
		tracker:    tr,
		stats:      st,
		log:        log,
		tcpTimeout: defaultTCPIdleTimeout,
		udpTimeout: defaultUDPIdleTimeout,
	}
}

func (r *Router) HandleTCP(ctx context.Context, meta core.Metadata, conn net.Conn) {
	defer conn.Close()

	remote, err := r.outbound.DialTCP(ctx, meta.Destination)
	if err != nil {
		r.log.Debug("route tcp dial failed",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"dst", meta.Destination.String(),
			"err", err,
		)
		return
	}
	defer remote.Close()

	closeBoth := func() error {
		_ = conn.Close()
		_ = remote.Close()
		return nil
	}
	entry := r.tracker.Register(meta, closeBoth)
	defer r.tracker.Unregister(entry.ID)

	var wg sync.WaitGroup
	wg.Add(2)

	// 上行：client -> remote
	go func() {
		defer wg.Done()
		r.copyDirection(remote, conn, func(n uint64) {
			r.stats.AddUp(meta.UserID, meta.Inbound, n)
			entry.AddUp(n)
		})
		closeWrite(remote)
	}()

	// 下行：remote -> client
	go func() {
		defer wg.Done()
		r.copyDirection(conn, remote, func(n uint64) {
			r.stats.AddDown(meta.UserID, meta.Inbound, n)
			entry.AddDown(n)
		})
		closeWrite(conn)
	}()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		_ = closeBoth()
		<-done
	}
}

func (r *Router) copyDirection(dst, src net.Conn, onBytes func(uint64)) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	buf := *bp

	for {
		if r.tcpTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(r.tcpTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if r.tcpTimeout > 0 {
				_ = dst.SetWriteDeadline(time.Now().Add(r.tcpTimeout))
			}
			nw, werr := writeFull(dst, buf[:nr])
			if nw > 0 {
				onBytes(uint64(nw))
			}
			if werr != nil {
				return
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return
			}
			return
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

func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}

func (r *Router) HandlePacket(ctx context.Context, meta core.Metadata, pc core.PacketConn) {
	defer pc.Close()

	udpConn, err := r.outbound.ListenPacket(ctx)
	if err != nil {
		r.log.Debug("route udp listen failed",
			"inbound", meta.Inbound,
			"user_id", meta.UserID,
			"err", err,
		)
		return
	}
	defer udpConn.Close()

	closeBoth := func() error {
		_ = pc.Close()
		_ = udpConn.Close()
		return nil
	}
	entry := r.tracker.Register(meta, closeBoth)
	defer r.tracker.Unregister(entry.ID)

	resolver, _ := r.outbound.(AddrResolver)
	idleTimer := time.NewTimer(r.udpTimeout)
	defer idleTimer.Stop()

	resetIdle := make(chan struct{}, 1)
	touch := func() {
		select {
		case resetIdle <- struct{}{}:
		default:
		}
	}

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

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
				_ = closeBoth()
				return
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// 上行：client -> remote
	go func() {
		defer wg.Done()
		defer func() { _ = closeBoth() }()
		buf := make([]byte, udpBufSize)
		for {
			n, dst, err := pc.ReadPacket(buf)
			if err != nil {
				return
			}
			touch()
			var targetIP netip.Addr
			if resolver != nil {
				ip, rerr := resolver.ResolveAddr(sessCtx, dst)
				if rerr != nil {
					r.log.Debug("route udp resolve blocked/failed",
						"inbound", meta.Inbound,
						"user_id", meta.UserID,
						"dst", dst.String(),
						"err", rerr,
					)
					continue
				}
				targetIP = ip
			} else if !dst.IsDomain() {
				targetIP = dst.Addr.Unmap()
			} else {
				continue
			}

			raddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetIP, dst.Port))
			nw, werr := udpConn.WriteTo(buf[:n], raddr)
			if nw > 0 {
				r.stats.AddUp(meta.UserID, meta.Inbound, uint64(nw))
				entry.AddUp(uint64(nw))
			}
			if werr != nil {
				if sessCtx.Err() != nil || errors.Is(werr, net.ErrClosed) {
					return
				}
				r.log.Debug("route udp write failed",
					"inbound", meta.Inbound,
					"user_id", meta.UserID,
					"dst", dst.String(),
					"err", werr,
				)
				continue
			}
		}
	}()

	// 下行：remote -> client
	go func() {
		defer wg.Done()
		defer func() { _ = closeBoth() }()
		buf := make([]byte, udpBufSize)
		for {
			n, from, err := udpConn.ReadFrom(buf)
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
			nw, werr := pc.WritePacket(buf[:n], srcDst)
			if nw > 0 {
				r.stats.AddDown(meta.UserID, meta.Inbound, uint64(nw))
				entry.AddDown(uint64(nw))
			}
			if werr != nil {
				return
			}
		}
	}()

	wg.Wait()
}
