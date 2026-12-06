package router_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

func TestRouterTCPAccountingAccuracy(t *testing.T) {
	// 启动本地 TCP echo 服务
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 允许访问回环以便连本地 echo 服务
	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

	clientConn, serverSide := net.Pipe()
	echoAP := netip.MustParseAddrPort(ln.Addr().String())
	meta := core.Metadata{
		Inbound:     "socks-test",
		Protocol:    "socks5",
		UserID:      7,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50000"),
		Destination: core.Destination{Addr: echoAP.Addr(), Port: echoAP.Port()},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), meta, serverSide)
	}()

	const payloadSize = 1 << 20 // 1 MiB
	payload := bytes.Repeat([]byte("A"), payloadSize)

	writeErr := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(payload)
		if hc, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = hc.CloseWrite()
		}
		writeErr <- err
	}()

	received := make([]byte, payloadSize)
	if _, err := io.ReadFull(clientConn, received); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	_ = clientConn.Close()
	if err := <-writeErr; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	<-done

	if !bytes.Equal(received, payload) {
		t.Fatalf("echoed payload mismatch")
	}

	snap := st.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 stats item, got %+v", snap)
	}
	if snap[0].UserID != 7 || snap[0].InboundTag != "socks-test" {
		t.Fatalf("unexpected stats key: %+v", snap[0])
	}
	if snap[0].Up != payloadSize || snap[0].Down != payloadSize {
		t.Fatalf("accounting mismatch: got (up=%d, down=%d), want (%d, %d)",
			snap[0].Up, snap[0].Down, payloadSize, payloadSize)
	}
}

type mockUDPPacket struct {
	data []byte
	dst  core.Destination
}

type mockCorePacketConn struct {
	inCh    chan mockUDPPacket
	outCh   chan mockUDPPacket
	closeCh chan struct{}
	once    sync.Once
}

func (m *mockCorePacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	select {
	case pkt, ok := <-m.inCh:
		if !ok {
			return 0, core.Destination{}, io.EOF
		}
		return copy(b, pkt.data), pkt.dst, nil
	case <-m.closeCh:
		return 0, core.Destination{}, net.ErrClosed
	}
}

func (m *mockCorePacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	cp := append([]byte(nil), b...)
	select {
	case m.outCh <- mockUDPPacket{data: cp, dst: src}:
		return len(b), nil
	case <-m.closeCh:
		return 0, net.ErrClosed
	}
}

func (m *mockCorePacketConn) Close() error {
	m.once.Do(func() { close(m.closeCh) })
	return nil
}

type flakyUDPConn struct {
	net.PacketConn
	failPort int
}

func (f *flakyUDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua.Port == f.failPort {
		return 0, errors.New("network is unreachable")
	}
	return f.PacketConn.WriteTo(p, addr)
}

type flakyOutbound struct {
	failPort int
}

func (f *flakyOutbound) DialTCP(context.Context, core.Destination) (net.Conn, error) {
	return nil, errors.New("not used")
}

func (f *flakyOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &flakyUDPConn{PacketConn: pc, failPort: f.failPort}, nil
}

func TestRouterUDPWriteErrorDoesNotKillSession(t *testing.T) {
	// 启动一个正常的本地 UDP echo 目标
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	echoAP := netip.MustParseAddrPort(echo.LocalAddr().String())

	const badPort = 59999
	tr := tracker.New()
	st := stats.New()
	rt := router.New(&flakyOutbound{failPort: badPort}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

	pc := &mockCorePacketConn{
		inCh:    make(chan mockUDPPacket, 4),
		outCh:   make(chan mockUDPPacket, 4),
		closeCh: make(chan struct{}),
	}
	meta := core.Metadata{
		Inbound:  "socks-udp",
		Protocol: "socks5",
		UserID:   9,
		Network:  "udp",
		Source:   netip.MustParseAddrPort("127.0.0.1:40000"),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandlePacket(context.Background(), meta, pc)
	}()

	// 先发一个会触发 WriteTo 失败的包（目标不可达）
	pc.inCh <- mockUDPPacket{
		data: []byte("drop-me"),
		dst:  core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: badPort},
	}
	// 再发一个发往正常目标的包，验证整个 UDP 会话没有被中断
	pc.inCh <- mockUDPPacket{
		data: []byte("still-alive"),
		dst:  core.Destination{Addr: echoAP.Addr(), Port: echoAP.Port()},
	}

	select {
	case reply := <-pc.outCh:
		if string(reply.data) != "still-alive" {
			t.Fatalf("unexpected reply: %q", reply.data)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("UDP session died after single target WriteTo error")
	}

	_ = pc.Close()
	<-done
}
