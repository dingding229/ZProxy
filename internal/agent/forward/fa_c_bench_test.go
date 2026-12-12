package forward

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// TestFAC07_LargeUDPNoTruncation 验证 FA-C-07：上游返回 >16 KiB（例如 32 KiB）UDP 报文时不被静默截断。
func TestFAC07_LargeUDPNoTruncation(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := echoConn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	fwdPort := pickFreeUDPPort(t)
	mgr := NewManager(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	errs := mgr.Apply(context.Background(), []wire.ForwardSpec{{
		ID:       907,
		Tag:      "fwd-fac07",
		Network: wire.ForwardNetUDP,
		Listen:   "127.0.0.1",
		Port:     fwdPort,
		Targets:  []wire.ForwardTarget{{Addr: echoConn.LocalAddr().String(), Weight: 1}},
	}}, wire.OutboundSpec{})
	if len(errs) > 0 {
		t.Fatalf("Apply failed: %+v", errs)
	}

	cli, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fwdPort})
	if err != nil {
		t.Fatalf("dial fwd: %v", err)
	}
	defer cli.Close()

	// 发送 32 KiB 报文（> 原 16 KiB udpSessionReadBufSize，<= 65507 IPv4 UDP 最大载荷）
	want := bytes.Repeat([]byte("Z"), 32*1024)
	if _, err := cli.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 65535)
	n, err := cli.Read(got)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if n != len(want) {
		t.Fatalf("UDP response truncated: got %d bytes, want %d bytes", n, len(want))
	}
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("UDP response payload mismatch")
	}
}

// BenchmarkFAC07_ForwardUDPRelay 测量端口转发 UDP 单包往返延迟与堆分配。
func BenchmarkFAC07_ForwardUDPRelay(b *testing.B) {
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

	tmp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatalf("pick port: %v", err)
	}
	fwdPort := tmp.LocalAddr().(*net.UDPAddr).Port
	_ = tmp.Close()

	mgr := NewManager(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	if errs := mgr.Apply(context.Background(), []wire.ForwardSpec{{
		ID:       908,
		Tag:      "fwd-fac07-bench",
		Network: wire.ForwardNetUDP,
		Listen:   "127.0.0.1",
		Port:     fwdPort,
		Targets:  []wire.ForwardTarget{{Addr: echoConn.LocalAddr().String(), Weight: 1}},
	}}, wire.OutboundSpec{}); len(errs) > 0 {
		b.Fatalf("Apply: %+v", errs)
	}

	cli, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fwdPort})
	if err != nil {
		b.Fatalf("dial: %v", err)
	}
	defer cli.Close()

	payload := make([]byte, 512)
	rx := make([]byte, 2048)
	// Warmup
	_, _ = cli.Write(payload)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := cli.Read(rx); err != nil {
		b.Fatalf("warmup: %v", err)
	}
	_ = cli.SetReadDeadline(time.Time{})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := cli.Write(payload); err != nil {
			b.Fatalf("write: %v", err)
		}
		if _, err := cli.Read(rx); err != nil {
			b.Fatalf("read: %v", err)
		}
	}
	b.StopTimer()
}
