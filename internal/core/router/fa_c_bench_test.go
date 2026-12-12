package router

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

type benchUDPClientPC struct {
	txCh   chan []byte
	rxCh   chan []byte
	dst    core.Destination
	closed chan struct{}
}

func (p *benchUDPClientPC) WaitReadable() error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (p *benchUDPClientPC) ReadPacket(b []byte) (int, core.Destination, error) {
	select {
	case pkt := <-p.txCh:
		return copy(b, pkt), p.dst, nil
	case <-p.closed:
		return 0, core.Destination{}, net.ErrClosed
	}
}

func (p *benchUDPClientPC) WritePacket(b []byte, _ core.Destination) (int, error) {
	select {
	case p.rxCh <- b[:len(b)]:
		return len(b), nil
	case <-p.closed:
		return 0, net.ErrClosed
	}
}

func (p *benchUDPClientPC) Close() error {
	select {
	case <-p.closed:
	default:
		close(p.closed)
	}
	return nil
}

// BenchmarkFAC05_RouterUDPRelayLoopback 测量 router/udp.go 经直连 *net.UDPConn 上下行转发每包延迟与堆分配。
func BenchmarkFAC05_RouterUDPRelayLoopback(b *testing.B) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatalf("listen echo: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
	out := direct.New(direct.Config{BlockPrivateIP: false})
	r := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	pc := &benchUDPClientPC{
		txCh:   make(chan []byte, 1),
		rxCh:   make(chan []byte, 1),
		dst:    core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort},
		closed: make(chan struct{}),
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.HandlePacket(ctx, core.Metadata{
			Inbound:     "bench-udp",
			Protocol:    "socks5",
			UserID:      1,
			Network:     "udp",
			Source:      netip.MustParseAddrPort("127.0.0.1:40001"),
			Destination: pc.dst,
		}, pc)
	}()

	payload := make([]byte, 512)
	// Warmup one packet so outbound session is established before timing
	pc.txCh <- payload
	<-pc.rxCh

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pc.txCh <- payload
		<-pc.rxCh
	}
	b.StopTimer()
	cancel()
	_ = pc.Close()
	<-done
}
