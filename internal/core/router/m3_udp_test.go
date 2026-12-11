package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type m3PacketConn struct {
	pkts []struct {
		data []byte
		dst  core.Destination
	}
	idx int
}

func (m *m3PacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	if m.idx >= len(m.pkts) {
		return 0, core.Destination{}, io.EOF
	}
	p := m.pkts[m.idx]
	m.idx++
	n := copy(b, p.data)
	return n, p.dst, nil
}

func (m *m3PacketConn) WritePacket(b []byte, src core.Destination) (int, error) {
	return len(b), nil
}

func (m *m3PacketConn) Close() error { return nil }

// TestUDP_M3_OutboundFailCooldown 验证出站建立失败后在冷却期内不再重复拨号（M3.3）。
func TestUDP_M3_OutboundFailCooldown(t *testing.T) {
	orig := udpOutFailCooldown
	udpOutFailCooldown = 200 * time.Millisecond
	defer func() { udpOutFailCooldown = orig }()

	var listenCalls atomic.Int32
	out := &stubOutbound{
		listenPacket: func(ctx context.Context) (net.PacketConn, error) {
			listenCalls.Add(1)
			return nil, errors.New("outbound unavailable")
		},
	}
	r := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	pc := &m3PacketConn{}
	for i := 0; i < 10; i++ {
		pc.pkts = append(pc.pkts, struct {
			data []byte
			dst  core.Destination
		}{
			data: []byte("ping"),
			dst:  core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53},
		})
	}
	meta := core.Metadata{
		Inbound:  "udp-m3",
		Protocol: wire.ProtoSocks5,
		UserID:   1,
		Network:  "udp",
		Source:   netip.MustParseAddrPort("127.0.0.1:53000"),
	}
	r.HandlePacket(context.Background(), meta, pc)

	if got := listenCalls.Load(); got != 1 {
		t.Fatalf("ListenPacket called %d times within cooldown, want 1", got)
	}
}

// TestUDP_M3_SeenAccessHitCap 验证 seenAccessHit 达到 1024 上限后清空，不会无限增长（M3.1）。
func TestUDP_M3_SeenAccessHitCap(t *testing.T) {
	ar := CompileAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        7,
			Name:      "block-all-udp",
			MatchType: wire.AccessRuleMatchIPCIDR,
			Pattern:   "198.51.100.0/24",
			Action:    wire.AccessRuleActionBlock,
			AllUsers:  true,
		}},
	})
	tr := tracker.New()
	r := New(&stubOutbound{}, tr, stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	st := &udpRelayState{
		r: r,
		meta: core.Metadata{
			Inbound: "udp-m3",
			UserID:  1,
			Network: "udp",
		},
	}

	seen := make(map[udpAccessHitKey]bool)
	for i := 0; i < udpSeenAccessHitMax+50; i++ {
		dst := core.Destination{
			Addr: netip.MustParseAddr("198.51.100.1"),
			Port: uint16(1000 + i),
		}
		_ = st.evalAccessRule(ar, dst, "198.51.100.1", true, "", fmt.Sprintf("h%d.example.com", i), seen)
		if len(seen) > udpSeenAccessHitMax {
			t.Fatalf("seenAccessHit exceeded cap: %d > %d", len(seen), udpSeenAccessHitMax)
		}
	}
	if len(seen) != 50 {
		t.Fatalf("seenAccessHit len after wrap = %d, want 50", len(seen))
	}
}
