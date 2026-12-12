package manager

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/wire"
)

type captureDialOutbound struct {
	lastDst core.Destination
}

func (c *captureDialOutbound) DialTCP(_ context.Context, dst core.Destination) (net.Conn, error) {
	c.lastDst = dst
	s1, s2 := net.Pipe()
	_ = s2.Close()
	return s1, nil
}

func (c *captureDialOutbound) ListenPacket(_ context.Context) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

// TestFAG03_IPv6OnlyDirectHealthProbeTarget 验证 FA-G-03 与 FA-G-09：
// 1. ipv6_only（或 IPv6 send_through）直连出站的健康检查探测目标为 IPv6 2606:4700:4700::1111:443，
//    不再硬编码 IPv4 1.1.1.1:443 导致 ErrIPv4Disabled 永久误报；
// 2. 非法 send_through 在 Apply 时被显式拒绝而非静默忽略。
func TestFAG03_IPv6OnlyDirectHealthProbeTarget(t *testing.T) {
	mgr := New(direct.New(direct.Config{}), nil)
	defer mgr.Close()

	// 1. 非法 send_through 应报错（FA-G-09）
	badCfg, _ := json.Marshal(wire.DirectOutboundSettings{SendThrough: "not-an-ip"})
	errs := mgr.Apply([]wire.OutboundItem{{
		Tag:      "bad-direct",
		Type:     wire.OutboundTypeDirect,
		Settings: badCfg,
	}}, wire.OutboundSpec{})
	if len(errs) != 1 {
		t.Fatalf("FA-G-09: expected 1 error for invalid send_through, got %+v", errs)
	}

	// 2. ipv6_only 直连出站标记 probeIPv6=true
	v6Cfg, _ := json.Marshal(wire.DirectOutboundSettings{DomainStrategy: wire.DomainStrategyIPv6Only})
	errs = mgr.Apply([]wire.OutboundItem{{
		Tag:      "v6-direct",
		Type:     wire.OutboundTypeDirect,
		Settings: v6Cfg,
	}}, wire.OutboundSpec{})
	if len(errs) != 0 {
		t.Fatalf("apply v6-direct failed: %+v", errs)
	}

	mgr.mu.RLock()
	ent := mgr.entries["v6-direct"]
	mgr.mu.RUnlock()
	if ent == nil || !ent.probeIPv6 {
		t.Fatalf("FA-G-03: expected probeIPv6=true for ipv6_only direct outbound, ent=%+v", ent)
	}

	// 3. 验证 checkOneHealth 对 probeIPv6=true 使用 IPv6 探测目标，对 false 使用 IPv4
	capV6 := &captureDialOutbound{}
	stV6 := mgr.checkOneHealth(context.Background(), &managedOutbound{
		tag:       "v6-direct",
		typ:       wire.OutboundTypeDirect,
		probeIPv6: true,
		ob:        capV6,
	})
	if !stV6.OK {
		t.Fatalf("FA-G-03: expected v6 probe OK, got %+v", stV6)
	}
	if !capV6.lastDst.Addr.Is6() || capV6.lastDst.Addr != netip.MustParseAddr("2606:4700:4700::1111") {
		t.Fatalf("FA-G-03: expected IPv6 probe target 2606:4700:4700::1111, got %s", capV6.lastDst.String())
	}

	capV4 := &captureDialOutbound{}
	stV4 := mgr.checkOneHealth(context.Background(), &managedOutbound{
		tag:       "v4-direct",
		typ:       wire.OutboundTypeDirect,
		probeIPv6: false,
		ob:        capV4,
	})
	if !stV4.OK || capV4.lastDst.Addr != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("expected IPv4 probe target 1.1.1.1 OK, got st=%+v dst=%s", stV4, capV4.lastDst.String())
	}
}
