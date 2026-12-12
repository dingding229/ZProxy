package xray

import (
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/transport"

	"zproxy/internal/core"
)

// BenchmarkFAC16_LinkConnWrite 测量 Xray linkConn.Write 的吞吐与分配。
func BenchmarkFAC16_LinkConnWrite(b *testing.B) {
	c := newLinkConn(&transport.Link{Writer: discardMultiWriter{}}, nil, nil, nil)
	payload := make([]byte, 16*1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.Write(payload); err != nil {
			b.Fatalf("Write: %v", err)
		}
	}
}

// BenchmarkFAC16_LinkPacketConnWritePacket 测量 Xray linkPacketConn.WritePacket 的吞吐与分配。
func BenchmarkFAC16_LinkPacketConnWritePacket(b *testing.B) {
	c := newLinkPacketConn(&transport.Link{Writer: discardMultiWriter{}}, nil, core.Destination{})
	payload := make([]byte, 512)
	src := core.Destination{Addr: netip.MustParseAddr("1.1.1.1"), Port: 53}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.WritePacket(payload, src); err != nil {
			b.Fatalf("WritePacket: %v", err)
		}
	}
}
