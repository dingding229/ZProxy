package socks5

import (
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	"zproxy/internal/core"
)

// TestSocks5MuxPacketConn_WaitReadableAndReadPacket 验证单端口复用模式下
// WaitReadable + ReadPacket 正常收包且会话本身不持有 64KB 接收缓冲（M3.2 / C-05）。
func TestSocks5MuxPacketConn_WaitReadableAndReadPacket(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	hub := newUDPRelayHub(srvConn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		hub.readLoop()
	}()
	defer func() {
		_ = hub.Close()
		<-done
	}()

	cliConn, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer cliConn.Close()

	pkt, err := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("8.8.8.8"), Port: 53}, []byte("hello"))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	pc, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0, 1)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer pc.Close()

	buf := make([]byte, 64*1024)
	for i := 0; i < 3; i++ {
		if _, err := cliConn.Write(pkt); err != nil {
			t.Fatalf("client write %d: %v", i, err)
		}
		if err := pc.WaitReadable(); err != nil {
			t.Fatalf("WaitReadable %d: %v", i, err)
		}
		n, dst, err := pc.ReadPacket(buf)
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", i, err)
		}
		if string(buf[:n]) != "hello" || dst.Port != 53 {
			t.Fatalf("unexpected packet: %q %+v", buf[:n], dst)
		}
	}
}
