package router

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// TestH04_IPv4MappedIPv6CIDR 验证 ::ffff:0:0/96 形式的 IPv4-mapped IPv6 CIDR 不会负位移 panic 且能正确匹配 IPv4。
func TestH04_IPv4MappedIPv6CIDR(t *testing.T) {
	m := NewCIDRMatcher([]netip.Prefix{
		netip.MustParsePrefix("::ffff:10.0.0.0/104"),
		netip.MustParsePrefix("::ffff:192.168.1.5/128"),
	})
	if m == nil {
		t.Fatalf("expected non-nil CIDRMatcher")
	}
	if !m.Match(netip.MustParseAddr("10.1.2.3")) {
		t.Fatalf("expected ::ffff:10.0.0.0/104 to match 10.1.2.3")
	}
	if !m.Match(netip.MustParseAddr("::ffff:10.9.8.7")) {
		t.Fatalf("expected ::ffff:10.0.0.0/104 to match ::ffff:10.9.8.7")
	}
	if m.Match(netip.MustParseAddr("11.1.2.3")) {
		t.Fatalf("expected ::ffff:10.0.0.0/104 not to match 11.1.2.3")
	}
	if !m.Match(netip.MustParseAddr("192.168.1.5")) {
		t.Fatalf("expected ::ffff:192.168.1.5/128 to match 192.168.1.5")
	}
	if m.Match(netip.MustParseAddr("192.168.1.6")) {
		t.Fatalf("expected ::ffff:192.168.1.5/128 not to match 192.168.1.6")
	}
}

// TestM15_SnapshotRoutingStatsNoLostHits 验证并发 recordRuleHit 与 SnapshotRoutingStats 不丢失命中计数。
func TestM15_SnapshotRoutingStatsNoLostHits(t *testing.T) {
	out := direct.New(direct.Config{BlockPrivateIP: false})
	rt := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	const workers = 8
	const perWorker = 5000
	var totalSnapped atomic.Uint64
	stopSnap := make(chan struct{})
	var snapWG sync.WaitGroup
	snapWG.Add(1)
	go func() {
		defer snapWG.Done()
		for {
			select {
			case <-stopSnap:
				return
			default:
				_, hits := rt.SnapshotRoutingStats()
				for _, h := range hits {
					if h.RuleID == 7 {
						totalSnapped.Add(h.Count)
					}
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				rt.recordRuleHit(7)
			}
		}()
	}
	wg.Wait()
	close(stopSnap)
	snapWG.Wait()

	_, hits := rt.SnapshotRoutingStats()
	for _, h := range hits {
		if h.RuleID == 7 {
			totalSnapped.Add(h.Count)
		}
	}

	want := uint64(workers * perWorker)
	if got := totalSnapped.Load(); got != want {
		t.Fatalf("lost rule hits during concurrent snapshot: got=%d want=%d", got, want)
	}
}

// TestM16_LiteralIPHostWithSniffedDomain 验证 Destination.Host 为字面 IP 字符串时，仍回退使用 SniffedDomain 进行分流匹配。
func TestM16_LiteralIPHostWithSniffedDomain(t *testing.T) {
	cr, err := CompileRouting(&wire.RoutingSpec{
		Sniffing: wire.SniffingSpec{
			Enabled:  true,
			Override: false,
		},
		Rules: []wire.RoutingRule{
			{
				ID:          10,
				DomainFull:  []string{"blocked.example.com"},
				OutboundTag: "block",
			},
		},
	}, nil, nil)
	if err != nil {
		t.Fatalf("compile routing: %v", err)
	}

	outTag, ruleID := cr.Match(context.Background(), MatchInput{
		Network:       "tcp",
		Destination:   core.Destination{Host: "1.2.3.4", Port: 443},
		SniffedDomain: "blocked.example.com",
	})
	if ruleID != 10 || outTag != "block" {
		t.Fatalf("expected literal IP host with sniffed domain to match rule 10 / block, got tag=%q ruleID=%d", outTag, ruleID)
	}
}

type fakePacketConn struct {
	mu      sync.Mutex
	inCh    chan pktIn
	closed  bool
	closeCh chan struct{}
}

type pktIn struct {
	data []byte
	dst  core.Destination
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		inCh:    make(chan pktIn, 4),
		closeCh: make(chan struct{}),
	}
}

func (f *fakePacketConn) ReadPacket(b []byte) (int, core.Destination, error) {
	select {
	case <-f.closeCh:
		return 0, core.Destination{}, io.EOF
	case p := <-f.inCh:
		n := copy(b, p.data)
		return n, p.dst, nil
	}
}

func (f *fakePacketConn) WritePacket(b []byte, src core.Destination) (int, error) { return len(b), nil }

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.closeCh)
	}
	return nil
}

// TestM17_AccessRulesPostResolveIPCIDRAndBothDomains 验证：
// 1. 无 ip_cidr 规则时 HasIPCIDR()==false（零额外开销路径）。
// 2. TCP/UDP 域名解析到命中 ip_cidr 封禁规则的 IP 时，在解析后被拦截。
// 3. 伪造协议头域名 + 真实 TLS SNI 命中封禁规则且 SniffOverride=false 时，两者同时受检并拦截。
func TestM17_AccessRulesPostResolveIPCIDRAndBothDomains(t *testing.T) {
	noCIDR := CompileAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "dom", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchDomain, Pattern: "bad.test", AllUsers: true},
		},
	})
	if noCIDR.HasIPCIDR() {
		t.Fatalf("expected HasIPCIDR()==false when no ip_cidr rule exists")
	}

	t.Run("tcp_domain_resolves_to_blocked_ip_cidr", func(t *testing.T) {
		var hitCount atomic.Int32
		out := direct.New(direct.Config{BlockPrivateIP: false}, direct.WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			if host == "evil-alias.example.com" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
			}
			return nil, context.Canceled
		}))
		rt := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		rt.SetAccessRules(wire.AccessRulesApply{
			Revision: 2,
			Rules: []wire.AccessRuleSpec{
				{ID: 21, Name: "block-cidr", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchIPCIDR, Pattern: "198.51.100.0/24", AllUsers: true},
			},
		})
		rt.SetAccessRuleCallbacks(func(h wire.AccessRuleHit) {
			if h.RuleID == 21 {
				hitCount.Add(1)
			}
		}, nil)

		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.HandleTCP(context.Background(), core.Metadata{
				Inbound:  "test",
				Protocol: wire.ProtoSocks5,
				UserID:   1,
				Network:  "tcp",
				Destination: core.Destination{
					Host: "evil-alias.example.com",
					Port: 443,
				},
			}, c2)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("HandleTCP did not finish promptly")
		}
		if hitCount.Load() == 0 {
			t.Fatalf("expected post-resolve ip_cidr block rule 21 to fire for domain evil-alias.example.com")
		}
	})

	t.Run("udp_domain_resolves_to_blocked_ip_cidr", func(t *testing.T) {
		var hitCount atomic.Int32
		out := direct.New(direct.Config{BlockPrivateIP: false}, direct.WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			if host == "evil-udp.example.com" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.8")}, nil
			}
			return nil, context.Canceled
		}))
		rt := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		rt.SetAccessRules(wire.AccessRulesApply{
			Revision: 3,
			Rules: []wire.AccessRuleSpec{
				{ID: 22, Name: "block-udp-cidr", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchIPCIDR, Pattern: "198.51.100.0/24", AllUsers: true},
			},
		})
		rt.SetAccessRuleCallbacks(func(h wire.AccessRuleHit) {
			if h.RuleID == 22 {
				hitCount.Add(1)
			}
		}, nil)

		pc := newFakePacketConn()
		pc.inCh <- pktIn{
			data: []byte("hello"),
			dst:  core.Destination{Host: "evil-udp.example.com", Port: 5353},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.HandlePacket(ctx, core.Metadata{
				Inbound:  "test",
				Protocol: wire.ProtoSocks5,
				UserID:   1,
				Network:  "udp",
			}, pc)
		}()

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && hitCount.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		_ = pc.Close()
		<-done
		if hitCount.Load() == 0 {
			t.Fatalf("expected post-resolve UDP ip_cidr block rule 22 to fire")
		}
	})

	t.Run("tcp_fake_header_domain_and_blocked_sni_override_false", func(t *testing.T) {
		var hitCount atomic.Int32
		out := direct.New(direct.Config{BlockPrivateIP: false}, direct.WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}))
		rt := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		cr, err := CompileRouting(&wire.RoutingSpec{
			Sniffing: wire.SniffingSpec{
				Enabled:  true,
				Override: false,
			},
			Rules: []wire.RoutingRule{
				{ID: 1, Protocols: []string{"bittorrent"}, OutboundTag: wire.OutboundTagBlock},
			},
		}, nil, nil)
		if err != nil {
			t.Fatalf("CompileRouting: %v", err)
		}
		rt.SetCompiledRouter(cr)
		rt.SetAccessRules(wire.AccessRulesApply{
			Revision: 4,
			Rules: []wire.AccessRuleSpec{
				{ID: 23, Name: "block-sni", Action: wire.AccessRuleActionBlock, MatchType: wire.AccessRuleMatchDomain, Pattern: "secret-blocked.example.com", AllUsers: true},
			},
		})
		rt.SetAccessRuleCallbacks(func(h wire.AccessRuleHit) {
			if h.RuleID == 23 {
				hitCount.Add(1)
			}
		}, nil)

		hello := buildTLSClientHello("secret-blocked.example.com")
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		go func() {
			_, _ = c1.Write(hello)
		}()

		done := make(chan struct{})
		go func() {
			defer close(done)
			rt.HandleTCP(context.Background(), core.Metadata{
				Inbound:  "test",
				Protocol: wire.ProtoSocks5,
				UserID:   1,
				Network:  "tcp",
				Destination: core.Destination{
					Host: "innocent.example.com",
					Port: 443,
				},
			}, c2)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("HandleTCP did not finish promptly")
		}
		if hitCount.Load() == 0 {
			t.Fatalf("expected sniffed SNI block rule 23 to fire even when header domain differs and SniffOverride=false")
		}
	})
}

// TestM18_ResolveUDPDomainUsesProxyAddrResolverAndTimeout 验证 resolveUDPDomain 复用 direct.Outbound 的自定义 DNS/DisableIPv6 并受 ctx 控制。
func TestM18_ResolveUDPDomainUsesProxyAddrResolverAndTimeout(t *testing.T) {
	var lookupCalled atomic.Int32
	out := direct.New(direct.Config{
		DisableIPv6:    true,
		BlockPrivateIP: true, // 代理出站解析不应受直连 BlockPrivateIP 限制
	}, direct.WithLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		lookupCalled.Add(1)
		if host == "hang.example.test" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if network != "ip4" {
			t.Errorf("expected ip4 lookup when DisableIPv6=true, got %q", network)
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.9")}, nil
	}))
	rt := New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	addr, err := rt.resolveUDPDomain(context.Background(), "custom-dns.example.test")
	if err != nil {
		t.Fatalf("resolveUDPDomain failed: %v", err)
	}
	if addr != netip.MustParseAddr("10.0.0.9") {
		t.Fatalf("unexpected resolved addr: %v", addr)
	}
	if lookupCalled.Load() == 0 {
		t.Fatalf("expected direct.Outbound custom lookup to be called")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = rt.resolveUDPDomain(ctx, "hang.example.test")
	if err == nil {
		t.Fatalf("expected timeout error for hanging DNS lookup")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("resolveUDPDomain did not respect context timeout promptly: %v", time.Since(start))
	}
}

// TestL07_BucketSetRateLowerDoesNotWake 验证降低限速时不会无谓唤醒所有等待协程，提高或取消限速时才唤醒。
func TestL07_BucketSetRateLowerDoesNotWake(t *testing.T) {
	b := NewBucket(1000)
	ch1 := make(chan struct{})
	b.mu.Lock()
	b.notify = ch1
	b.mu.Unlock()

	b.SetRate(500) // 降速不应关闭 ch1
	select {
	case <-ch1:
		t.Fatalf("lowering rate should not wake waiters")
	default:
	}

	b.SetRate(2000) // 提速应关闭 ch1
	select {
	case <-ch1:
	default:
		t.Fatalf("raising rate should wake waiters")
	}

	ch2 := make(chan struct{})
	b.mu.Lock()
	b.notify = ch2
	b.mu.Unlock()

	b.SetRate(0) // 解除限速应关闭 ch2
	select {
	case <-ch2:
	default:
		t.Fatalf("disabling rate limit should wake waiters")
	}
}
