package router

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func TestDestIP_HandlesAddrField_AGT03(t *testing.T) {
	ip, ok := destIP(core.Destination{Addr: netip.MustParseAddr("1.2.3.4"), Port: 443})
	if !ok || ip != "1.2.3.4" {
		t.Fatalf("destIP(Addr=1.2.3.4) = (%q, %v), want (1.2.3.4, true)", ip, ok)
	}
	ip, ok = destIP(core.Destination{Host: "example.com", Port: 443})
	if ok || ip != "" {
		t.Fatalf("destIP(Host=example.com) = (%q, %v), want ('', false)", ip, ok)
	}
}

func TestHandleTCP_AccessRuleBlocksIPDestination_AGT03(t *testing.T) {
	tr := tracker.New()
	st := stats.New()
	dialed := atomic.Bool{}
	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			dialed.Store(true)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	r := New(out, tr, st, nil)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        101,
			Name:      "block-test-ip",
			MatchType: wire.AccessRuleMatchIPCIDR,
			Pattern:   "203.0.113.0/24",
			Action:    wire.AccessRuleActionBlock,
			AllUsers:  true,
		}},
	})

	var hitCount atomic.Int32
	r.SetAccessRuleCallbacks(func(hit wire.AccessRuleHit) {
		if hit.RuleID == 101 && hit.DestIP == "203.0.113.5" {
			hitCount.Add(1)
		}
	}, nil)

	c1, c2 := net.Pipe()
	defer c2.Close()

	meta := core.Metadata{
		Inbound:     "in-1",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50000"),
		Destination: core.Destination{Addr: netip.MustParseAddr("203.0.113.5"), Port: 443},
	}
	r.HandleTCP(context.Background(), meta, c1)

	if dialed.Load() {
		t.Fatalf("expected IP destination to be blocked before dialing")
	}
	if hitCount.Load() != 1 {
		t.Fatalf("expected 1 access rule hit, got %d", hitCount.Load())
	}
}

func TestHandlePacket_AccessRuleBlocksUDP_AGT04(t *testing.T) {
	tr := tracker.New()
	st := stats.New()
	udpOpened := atomic.Bool{}
	out := &stubOutbound{
		listenPacket: func(ctx context.Context) (net.PacketConn, error) {
			udpOpened.Store(true)
			return net.ListenPacket("udp", "127.0.0.1:0")
		},
	}
	r := New(out, tr, st, nil)
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{{
			ID:        202,
			Name:      "block-udp-ip",
			MatchType: wire.AccessRuleMatchIPCIDR,
			Pattern:   "198.51.100.0/24",
			Action:    wire.AccessRuleActionBlock,
			AllUsers:  true,
		}},
	})

	var hitCount, blockedCount atomic.Int32
	r.SetAccessRuleCallbacks(func(hit wire.AccessRuleHit) {
		if hit.RuleID == 202 {
			hitCount.Add(1)
		}
	}, func(info tracker.Info) {
		if info.RuleID == 202 && info.Network == "udp" {
			blockedCount.Add(1)
		}
	})

	pc := &slicePacketConn{
		pkts: []testPkt{
			{data: []byte("hello"), dst: core.Destination{Addr: netip.MustParseAddr("198.51.100.9"), Port: 443}},
			{data: []byte("hello2"), dst: core.Destination{Addr: netip.MustParseAddr("198.51.100.9"), Port: 443}},
		},
	}
	meta := core.Metadata{
		Inbound:     "in-1",
		UserID:      1,
		Network:     "udp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50001"),
		Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.9"), Port: 443},
	}
	r.HandlePacket(context.Background(), meta, pc)

	if udpOpened.Load() {
		t.Fatalf("expected UDP packet to be blocked by access rule before opening outbound")
	}
	if hitCount.Load() != 1 || blockedCount.Load() != 1 {
		t.Fatalf("expected deduplicated hit=1 blocked=1, got hit=%d blocked=%d", hitCount.Load(), blockedCount.Load())
	}
}

func TestAccessRules_NeedsSniffForDest_AGT29(t *testing.T) {
	ar := CompileAccessRules(wire.AccessRulesApply{
		Rules: []wire.AccessRuleSpec{{
			ID:        1,
			MatchType: wire.AccessRuleMatchDomainSuffix,
			Pattern:   "example.com",
			Action:    wire.AccessRuleActionBlock,
			AllUsers:  true,
		}},
	})
	// R2-11：默认严格模式下域名规则对域名与 IP 目标均需嗅探（M26）；远端 DNS 兼容模式下目标已是域名不嗅探（C-02）。
	if !ar.NeedsSniffForDest(false) {
		t.Fatalf("strict mode (default): domain-only rule SHOULD trigger sniff even for domain dest (M26)")
	}
	if ar.NeedsSniffForDestMode(false, false) {
		t.Fatalf("remote_dns_compat mode: domain-only rule should NOT trigger sniff when destination is already a domain (C-02)")
	}
	if !ar.NeedsSniffForDest(true) || !ar.NeedsSniffForDestMode(true, false) {
		t.Fatalf("domain-only rule SHOULD trigger sniff when destination is an IP")
	}
}

func TestPeekAndSniffTCPWithErr_AbortsOnEOF_AGT29(t *testing.T) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	defer c1.Close()

	_, _, _, err := PeekAndSniffTCPWithErr(c1, 50*time.Millisecond)
	if err == nil {
		t.Fatalf("expected EOF error from closed peer")
	}
}

func TestHandleTCP_TrackerListRace_AGT15(t *testing.T) {
	tr := tracker.New()
	st := stats.New()
	out := &stubOutbound{
		dialTCP: func(ctx context.Context, dst core.Destination) (net.Conn, error) {
			s1, s2 := net.Pipe()
			go func() {
				// CORE-11：读完客户端 4 字节请求后主动关闭对端，避免不支持 CloseWrite 的 net.Pipe 触发 30×5s 半关闭排空等待。
				_, _ = io.CopyN(io.Discard, s2, 4)
				_ = s2.Close()
			}()
			return s1, nil
		},
	}
	r := New(out, tr, st, nil)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 30; i++ {
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write([]byte("ping"))
				_ = c2.Close()
			}()
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound:     "in-1",
				UserID:      1,
				Network:     "tcp",
				Source:      netip.MustParseAddrPort("127.0.0.1:12345"),
				Destination: core.Destination{Addr: netip.MustParseAddr("1.1.1.1"), Port: 80},
			}, c1)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			_ = tr.List(0)
		}
	}()
	wg.Wait()
}

type stubOutbound struct {
	dialTCP      func(ctx context.Context, dst core.Destination) (net.Conn, error)
	listenPacket func(ctx context.Context) (net.PacketConn, error)
}

func (s *stubOutbound) DialTCP(ctx context.Context, dst core.Destination) (net.Conn, error) {
	return s.dialTCP(ctx, dst)
}
func (s *stubOutbound) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return s.listenPacket(ctx)
}

type testPkt struct {
	data []byte
	dst  core.Destination
}

type slicePacketConn struct {
	mu   sync.Mutex
	pkts []testPkt
	idx  int
}

func (s *slicePacketConn) ReadPacket(p []byte) (int, core.Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idx >= len(s.pkts) {
		return 0, core.Destination{}, io.EOF
	}
	pkt := s.pkts[s.idx]
	s.idx++
	n := copy(p, pkt.data)
	return n, pkt.dst, nil
}
func (s *slicePacketConn) WritePacket(p []byte, src core.Destination) (int, error) {
	return len(p), nil
}
func (s *slicePacketConn) Close() error { return nil }

func TestResolveUDPDomain_CachesResult(t *testing.T) {
	r := New(&stubOutbound{}, tracker.New(), stats.New(), nil)
	want := netip.MustParseAddr("198.51.100.42")
	r.udpDNSMu.Lock()
	r.udpDNSCache["cached.example.test"] = udpDNSEntry{
		addr:      want,
		expiresAt: time.Now().Add(time.Minute),
	}
	r.udpDNSMu.Unlock()

	got, err := r.resolveUDPDomain(context.Background(), "cached.example.test")
	if err != nil {
		t.Fatalf("resolveUDPDomain cached: %v", err)
	}
	if got != want {
		t.Fatalf("resolveUDPDomain = %v, want %v", got, want)
	}
}
