package socks5

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"zproxy/internal/core"
)

// startMockSocks5Server 启动支持 TCP CONNECT 与 UDP ASSOCIATE 的本地模拟 SOCKS5 服务端，
// 记录收到的 TCP 控制/数据来源 IP 与 UDP 数据包来源 IP。
func startMockSocks5Server(t *testing.T, tcpSourceCh, udpSourceCh chan string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5 tcp: %v", err)
	}
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen mock socks5 udp: %v", err)
	}
	udpPort := udpPC.LocalAddr().(*net.UDPAddr).Port

	// UDP relay echo loop
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			if ua, ok := raddr.(*net.UDPAddr); ok && udpSourceCh != nil {
				select {
				case udpSourceCh <- ua.IP.String():
				default:
				}
			}
			_, _ = udpPC.WriteTo(buf[:n], raddr)
		}
	}()

	// TCP accept loop
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpSourceCh != nil {
					select {
					case tcpSourceCh <- ta.IP.String():
					default:
					}
				}
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					_, _ = io.ReadFull(conn, make([]byte, 6))
				case 0x04:
					_, _ = io.ReadFull(conn, make([]byte, 18))
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					_, _ = io.ReadFull(conn, make([]byte, int(lb[0])+2))
				}

				switch req[1] {
				case 0x01: // CONNECT
					_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
					_, _ = conn.Write([]byte("pong"))
				case 0x03: // UDP ASSOCIATE
					rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
					binary.BigEndian.PutUint16(rep[8:10], uint16(udpPort))
					_, _ = conn.Write(rep)
					// 保持控制连接开启直到客户端关闭
					_, _ = io.Copy(io.Discard, conn)
				}
			}(c)
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	return port, func() {
		_ = ln.Close()
		_ = udpPC.Close()
	}
}

func TestSocks5DualChannelTCPAndUDPSourceBinding(t *testing.T) {
	tcpSrcCh := make(chan string, 4)
	udpSrcCh := make(chan string, 4)
	port, cleanup := startMockSocks5Server(t, tcpSrcCh, udpSrcCh)
	defer cleanup()

	ob, err := New(Config{
		Server:        "127.0.0.1",
		Port:          port,
		UDP:           true,
		SendThroughV4: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. TCP CONNECT 通道验证源 IP
	c, err := ob.DialTCP(ctx, core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 80})
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "pong" {
		_ = c.Close()
		t.Fatalf("unexpected TCP payload %q, err=%v", string(buf), err)
	}
	_ = c.Close()
	if got := <-tcpSrcCh; got != "127.0.0.1" {
		t.Fatalf("TCP source IP = %q, want 127.0.0.1", got)
	}

	// 2. UDP ASSOCIATE 通道验证控制连接与 UDP 数据连接均绑定 127.0.0.1
	pc, err := ob.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	if got := <-tcpSrcCh; got != "127.0.0.1" {
		t.Fatalf("UDP associate ctrl source IP = %q, want 127.0.0.1", got)
	}
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5353}
	if _, err := pc.WriteTo([]byte("hello-udp"), dst); err != nil {
		t.Fatalf("UDP WriteTo: %v", err)
	}
	if got := <-udpSrcCh; got != "127.0.0.1" {
		t.Fatalf("UDP relay data source IP = %q, want 127.0.0.1", got)
	}
	rbuf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(rbuf)
	if err != nil || string(rbuf[:n]) != "hello-udp" {
		t.Fatalf("UDP ReadFrom got %q, err=%v", string(rbuf[:n]), err)
	}
}

func TestSocks5UDPRelayBindFailureDoesNotFallback(t *testing.T) {
	// 启动一个仅在 UDP ASSOCIATE 返回不存在本机 V4 绑定目标的场景：
	// 控制连接走合法的 127.0.0.1，但在建立 UDP 数据连接前把 sendV4 改成不存在地址，验证显式报错不静默回退。
	port, cleanup := startMockSocks5Server(t, nil, nil)
	defer cleanup()

	ob, err := New(Config{
		Server: "127.0.0.1",
		Port:   port,
		UDP:    true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// 直接注入一个不存在的 sendV4 给 UDP 阶段：先用非法 sendV4 测 TCP 与 UDP 都不静默回退
	ob.sendV4 = netip.MustParseAddr("198.51.100.254")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := ob.ListenPacket(ctx); err == nil || !strings.Contains(err.Error(), "198.51.100.254") {
		t.Fatalf("expected bind error mentioning 198.51.100.254, got: %v", err)
	}
}

func TestSocks5MultiAddressFallbackWithSourceIP(t *testing.T) {
	port, cleanup := startMockSocks5Server(t, nil, nil)
	defer cleanup()

	// 找到一个关闭的端口或使用不可达候选 IP + 可用候选 127.0.0.1：
	// 这里第一候选使用未监听的 127.0.0.2（mock server 只监听 127.0.0.1:port，会立刻 ECONNREFUSED），第二候选为 127.0.0.1。
	ob, err := New(Config{
		Server:        "multi.socks.test",
		Port:          port,
		SendThroughV4: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ob.lookupFn = func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("127.0.0.2"),
			netip.MustParseAddr("127.0.0.1"),
		}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := ob.DialTCP(ctx, core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: 80})
	if err != nil {
		t.Fatalf("expected multi-address fallback to 127.0.0.1 to succeed, got: %v", err)
	}
	defer c.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("unexpected TCP payload %q, err=%v", string(buf), err)
	}
}
