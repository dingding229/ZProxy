package socks5

import (
	"net"
	"net/netip"
	"testing"

	"zproxy/internal/core"
)

// TestSocks5PacketConn_ReusesReadBuf 验证 ReadPacket 复用会话级缓冲，不每包分配 64KB（M3.2）。
func TestSocks5PacketConn_ReusesReadBuf(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer srvConn.Close()

	cliConn, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer cliConn.Close()

	pkt, err := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("8.8.8.8"), Port: 53}, []byte("hello"))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	pc := &socks5PacketConn{
		conn:     srvConn,
		clientIP: netip.MustParseAddr("127.0.0.1"),
	}

	buf := make([]byte, 64*1024)
	var firstPtr *byte
	for i := 0; i < 3; i++ {
		if _, err := cliConn.Write(pkt); err != nil {
			t.Fatalf("client write %d: %v", i, err)
		}
		n, dst, err := pc.ReadPacket(buf)
		if err != nil {
			t.Fatalf("ReadPacket %d: %v", i, err)
		}
		if string(buf[:n]) != "hello" || dst.Port != 53 {
			t.Fatalf("unexpected packet: %q %+v", buf[:n], dst)
		}
		if i == 0 {
			if len(pc.readBuf) == 0 {
				t.Fatal("expected readBuf to be initialized")
			}
			firstPtr = &pc.readBuf[0]
		} else if &pc.readBuf[0] != firstPtr {
			t.Fatalf("readBuf was reallocated on packet %d", i)
		}
	}
}
