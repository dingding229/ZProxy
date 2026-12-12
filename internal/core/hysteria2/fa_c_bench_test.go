package hysteria2

import (
	"net/netip"
	"testing"

	"zproxy/internal/core"
)

// BenchmarkFAC16_UDPBridgeRoundtrip 测量 Hysteria2 UDP 桥接 WritePacket + ReadFrom 的吞吐与分配。
func BenchmarkFAC16_UDPBridgeRoundtrip(b *testing.B) {
	srvConn, routerConn := newUDPBridge()
	defer srvConn.Close()
	defer routerConn.Close()

	payload := make([]byte, 512)
	rx := make([]byte, 2048)
	src := core.Destination{Addr: netip.MustParseAddr("8.8.8.8"), Port: 53}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := routerConn.WritePacket(payload, src); err != nil {
			b.Fatalf("WritePacket: %v", err)
		}
		if _, _, err := srvConn.ReadFrom(rx); err != nil {
			b.Fatalf("ReadFrom: %v", err)
		}
	}
}

// TestFAC04_UDPRouterConnWaitReadable 验证 FA-C-04：udpRouterConn 实现 WaitReadable 且数据完整到达。
func TestFAC04_UDPRouterConnWaitReadable(t *testing.T) {
	srvConn, routerConn := newUDPBridge()
	defer srvConn.Close()
	defer routerConn.Close()

	var w interface{ WaitReadable() error } = routerConn
	if _, err := srvConn.WriteTo([]byte("hello"), "1.1.1.1:53"); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if err := w.WaitReadable(); err != nil {
		t.Fatalf("WaitReadable: %v", err)
	}
	buf := make([]byte, 64)
	n, dst, err := routerConn.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if string(buf[:n]) != "hello" || dst.Port != 53 {
		t.Fatalf("unexpected packet: %q dst=%v", string(buf[:n]), dst)
	}
}
