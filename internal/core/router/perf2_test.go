package router

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

func TestPERF2TCPRealConnAndHalfClose(t *testing.T) {
	// 启动真实 TCP 回显服务端（支持半关闭：读到 EOF 后回写确认并关闭写端）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()

	// 客户端 -> Router(HandleTCP) -> 回显服务端，两端都是真实 *net.TCPConn
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	tr := tracker.New()
	st := stats.New()
	rt := New(&directDialOutbound{}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetTCPTimeout(5 * time.Second)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	targetAddr := ln.Addr().(*net.TCPAddr)
	dst := core.Destination{
		Addr: netip.MustParseAddr(targetAddr.IP.String()),
		Port: uint16(targetAddr.Port),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		inConn, err := proxyLn.Accept()
		if err != nil {
			return
		}
		meta := core.Metadata{
			Inbound:     "perf2-tcp",
			UserID:      1,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("127.0.0.1:12345"),
			Destination: dst,
		}
		rt.HandleTCP(ctx, meta, inConn)
	}()

	cli, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 发送 256 KiB 随机数据 + 半关闭写端，确认完整回显且半关闭语义正常
	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, werr := cli.Write(payload)
		if tc, ok := cli.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		writeErr <- werr
	}()

	got, err := io.ReadAll(cli)
	if err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if werr := <-writeErr; werr != nil {
		t.Fatalf("write payload: %v", werr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("HandleTCP did not exit after half-close")
	}
}

type directDialOutbound struct{}

func (d *directDialOutbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", dst.String())
}

func (d *directDialOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
}

func TestPERF2AdaptiveCopyPromoteAndDemote(t *testing.T) {
	// net.Pipe 不是 *net.TCPConn，走 copyAdaptive 路径：大块触发升档 32KB，持续小包触发降回 4KB
	srcR, srcW := net.Pipe()
	dstR, dstW := net.Pipe()
	defer srcR.Close()
	defer srcW.Close()
	defer dstR.Close()
	defer dstW.Close()

	tr := tracker.New()
	st := stats.New()
	rt := New(&directDialOutbound{}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 128 KiB 大块 + 16 个 100B 小包
	large := make([]byte, 128*1024)
	_, _ = rand.Read(large)
	small := bytes.Repeat([]byte("a"), 100)
	var expected bytes.Buffer
	expected.Write(large)
	for i := 0; i < 16; i++ {
		expected.Write(small)
	}

	var totalCounted uint64
	copyDone := make(chan error, 1)
	go func() {
		copyDone <- rt.copyAdaptive(context.Background(), dstW, srcR, nil, func(n uint64) {
			totalCounted += n
		}, nil)
		_ = dstW.Close()
	}()

	go func() {
		_, _ = srcW.Write(large)
		for i := 0; i < 16; i++ {
			_, _ = srcW.Write(small)
		}
		_ = srcW.Close()
	}()

	got, err := io.ReadAll(dstR)
	if err != nil {
		t.Fatalf("read adaptive output: %v", err)
	}
	if err := <-copyDone; err != nil {
		t.Fatalf("copyAdaptive err: %v", err)
	}
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatalf("adaptive payload mismatch: got %d, want %d", len(got), expected.Len())
	}
	if totalCounted != uint64(expected.Len()) {
		t.Fatalf("counted bytes mismatch: got %d, want %d", totalCounted, expected.Len())
	}
}

func TestPERF2UDPLargeDatagramAndAfterFuncIdleTimeout(t *testing.T) {
	// 启动真实 UDP 回显服务端，验证 8192B 大包不被截断且 AfterFunc 空闲看门狗生效
	echoPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoPC.Close()

	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := echoPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoPC.WriteTo(buf[:n], addr)
		}
	}()

	tr := tracker.New()
	st := stats.New()
	rt := New(&directDialOutbound{}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.udpTimeout = 250 * time.Millisecond

	inPC := newMemPacketConn()
	echoAddr := echoPC.LocalAddr().(*net.UDPAddr)
	dst := core.Destination{
		Addr: netip.MustParseAddr(echoAddr.IP.String()),
		Port: uint16(echoAddr.Port),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandlePacket(context.Background(), core.Metadata{
			Inbound:     "perf2-udp",
			UserID:      2,
			Network:     "udp",
			Source:      netip.MustParseAddrPort("127.0.0.1:23456"),
			Destination: dst,
		}, inPC)
	}()

	// 发送 8192 字节大 UDP 报文（大于 4KB），确认完整回显不截断
	big := make([]byte, 8192)
	_, _ = rand.Read(big)
	inPC.inCh <- memPacket{data: big, dst: dst}

	select {
	case pkt := <-inPC.outCh:
		if !bytes.Equal(pkt.data, big) {
			t.Fatalf("UDP big datagram truncated/corrupted: got %d bytes, want %d", len(pkt.data), len(big))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for UDP echo")
	}

	// 不再发包，等待 AfterFunc 空闲看门狗在 250ms 后自动关闭会话
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP session did not close on idle timeout")
	}
}

func TestPERF2UDPCtxCancelAndSessionCleanupH05H06(t *testing.T) {
	// 验证 H06 一半：ctx 取消时 HandlePacket 立即通过 closeAll 关闭 pc 并退出，不永久阻塞
	tr := tracker.New()
	st := stats.New()
	rt := New(&directDialOutbound{}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.udpTimeout = 30 * time.Second

	inPC := newMemPacketConn()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandlePacket(ctx, core.Metadata{
			Inbound:     "perf2-udp-cancel",
			UserID:      3,
			Network:     "udp",
			Source:      netip.MustParseAddrPort("127.0.0.1:23457"),
			Destination: core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 53},
		}, inPC)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("HandlePacket did not exit promptly after ctx cancel")
	}
}

type memPacket struct {
	data []byte
	dst  core.Destination
}

type memPacketConn struct {
	inCh   chan memPacket
	outCh  chan memPacket
	closed chan struct{}
}

func newMemPacketConn() *memPacketConn {
	return &memPacketConn{
		inCh:   make(chan memPacket, 4),
		outCh:  make(chan memPacket, 4),
		closed: make(chan struct{}),
	}
}

func (m *memPacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	select {
	case p := <-m.inCh:
		n := copy(b, p.data)
		return n, p.dst, nil
	case <-m.closed:
		return 0, core.Destination{}, net.ErrClosed
	}
}

func (m *memPacketConn) WritePacket(b []byte, dst core.Destination) (int, error) {
	cp := append([]byte(nil), b...)
	select {
	case m.outCh <- memPacket{data: cp, dst: dst}:
		return len(b), nil
	case <-m.closed:
		return 0, net.ErrClosed
	}
}

func (m *memPacketConn) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return nil
}

func TestPERF2TCPConnHybridActiveAndIdle(t *testing.T) {
	// 验证 *net.TCPConn 双态切换：空载零缓冲 -> 活跃直读 -> 停顿 >100ms 退回空载 -> 再次活跃直读 -> 半关闭退出
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvCh <- c
		}
	}()

	srcClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srcClient.Close()
	srcServer := <-srvCh
	defer srcServer.Close()

	dstR, dstW := net.Pipe()
	defer dstR.Close()
	defer dstW.Close()

	tr := tracker.New()
	st := stats.New()
	rt := New(&directDialOutbound{}, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))

	part1 := make([]byte, 128*1024)
	_, _ = rand.Read(part1)
	part2 := make([]byte, 128*1024)
	_, _ = rand.Read(part2)
	expected := append(append([]byte(nil), part1...), part2...)

	var counted uint64
	copyDone := make(chan error, 1)
	go func() {
		copyDone <- rt.copyDirection(context.Background(), dstW, srcServer, nil, func(n uint64) {
			counted += n
		}, nil)
		_ = dstW.Close()
	}()

	go func() {
		_, _ = srcClient.Write(part1)
		time.Sleep(130 * time.Millisecond) // 触发 readWait >= 100ms 退回空载零缓冲态
		_, _ = srcClient.Write(part2)
		_ = srcClient.(*net.TCPConn).CloseWrite()
	}()

	got, err := io.ReadAll(dstR)
	if err != nil {
		t.Fatalf("read hybrid output: %v", err)
	}
	if err := <-copyDone; err != nil {
		t.Fatalf("copyDirection err: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("hybrid payload mismatch: got %d bytes, want %d bytes", len(got), len(expected))
	}
	if counted != uint64(len(expected)) {
		t.Fatalf("counted bytes mismatch: got %d, want %d", counted, len(expected))
	}
}
