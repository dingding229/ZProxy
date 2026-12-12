package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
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

type stubProxyResolverOutbound struct {
	resolved map[string]netip.Addr
}

func (s *stubProxyResolverOutbound) DialTCP(context.Context, core.Destination) (net.Conn, error) {
	return nil, errors.New("not used")
}
func (s *stubProxyResolverOutbound) ListenPacket(context.Context) (net.PacketConn, error) {
	return nil, errors.New("not used")
}
func (s *stubProxyResolverOutbound) Close() error { return nil }
func (s *stubProxyResolverOutbound) ResolveProxyAddr(_ context.Context, host string) (netip.Addr, error) {
	if a, ok := s.resolved[host]; ok {
		return a, nil
	}
	return netip.Addr{}, errors.New("nxdomain")
}

type fakeNextHopOutbound struct {
	proxyIP   netip.Addr
	mu        sync.Mutex
	dialedDst []core.Destination
}

func (o *fakeNextHopOutbound) DialTCP(_ context.Context, dst core.Destination) (net.Conn, error) {
	o.mu.Lock()
	o.dialedDst = append(o.dialedDst, dst)
	o.mu.Unlock()
	c1, c2 := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, c2)
		_ = c2.Close()
	}()
	return &remoteAddrConn{Conn: c1, raddr: &net.TCPAddr{IP: o.proxyIP.AsSlice(), Port: 1080}}, nil
}
func (o *fakeNextHopOutbound) ListenPacket(context.Context) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (o *fakeNextHopOutbound) Close() error { return nil }

type remoteAddrConn struct {
	net.Conn
	raddr net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.raddr }

type staticOutboundProvider struct {
	ob core.Outbound
}

func (p *staticOutboundProvider) Acquire(tag string) (core.Outbound, func(), bool) {
	if tag == "proxy-1" {
		return p.ob, func() {}, true
	}
	return nil, nil, false
}

// TestH11_ProxyOutboundCIDRChecksFinalDestNotProxyIP 验证 H11：
// 1. 代理服务器自身 IP 在阻断 CIDR 内，但最终域名解析为放行 IP 时，连接放行且将已校验 IP 绑定给代理拨号，审计不写代理 IP；
// 2. 代理服务器自身 IP 不在阻断 CIDR 内，但最终域名解析为阻断 IP 时，建连前即被拒绝，绝不向代理发起拨号。
func TestH11_ProxyOutboundCIDRChecksFinalDestNotProxyIP(t *testing.T) {
	proxyOB := &fakeNextHopOutbound{proxyIP: netip.MustParseAddr("10.99.0.1")}
	directRes := &stubProxyResolverOutbound{
		resolved: map[string]netip.Addr{
			"ok.example":  netip.MustParseAddr("198.51.100.5"),
			"bad.example": netip.MustParseAddr("203.0.113.9"),
		},
	}

	tr := tracker.New()
	st := stats.New()
	r := New(directRes, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetOutboundResolver(&staticOutboundProvider{ob: proxyOB})

	// 路由把所有流量送往 proxy-1
	cr, err := CompileRouting(&wire.RoutingSpec{
		Rules: []wire.RoutingRule{
			{ID: 1, OutboundTag: "proxy-1", Network: "tcp"},
		},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.SetCompiledRouter(cr)

	// 访问规则：阻断代理自身网段 10.99.0.0/16 与目标黑名单 203.0.113.0/24
	r.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 10, MatchType: wire.AccessRuleMatchIPCIDR, Pattern: "10.99.0.0/16", Action: wire.AccessRuleActionBlock, AllUsers: true},
			{ID: 11, MatchType: wire.AccessRuleMatchIPCIDR, Pattern: "203.0.113.0/24", Action: wire.AccessRuleActionBlock, AllUsers: true},
		},
	})

	var auditedIPs []string
	var auditMu sync.Mutex
	tr.SetOnClose(func(ev tracker.Info) {
		auditMu.Lock()
		auditedIPs = append(auditedIPs, ev.DestIP)
		auditMu.Unlock()
	})

	// Case 1: ok.example -> 198.51.100.5（允许），不应被代理 IP 10.99.0.1 误杀
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "ok.example", Port: 443},
		}, c1)
	}()
	_, _ = c2.Write([]byte("ping"))
	_ = c2.Close()
	<-done

	proxyOB.mu.Lock()
	if len(proxyOB.dialedDst) != 1 {
		proxyOB.mu.Unlock()
		t.Fatalf("expected 1 proxy dial for ok.example, got %d (H11 false block on proxy IP?)", len(proxyOB.dialedDst))
	}
	gotDial := proxyOB.dialedDst[0]
	proxyOB.mu.Unlock()
	if gotDial.IsDomain() || gotDial.Addr != netip.MustParseAddr("198.51.100.5") {
		t.Fatalf("expected proxy to receive validated IP 198.51.100.5, got %v", gotDial)
	}
	auditMu.Lock()
	if len(auditedIPs) != 1 || auditedIPs[0] != "198.51.100.5" {
		auditMu.Unlock()
		t.Fatalf("expected audited DestIP=198.51.100.5, got %v", auditedIPs)
	}
	auditMu.Unlock()

	// Case 2: bad.example -> 203.0.113.9（阻断），必须建连前阻断且不拨号代理
	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "bad.example", Port: 443},
		}, c3)
	}()
	_ = c4.Close()
	<-done2

	proxyOB.mu.Lock()
	dialsAfterBad := len(proxyOB.dialedDst)
	proxyOB.mu.Unlock()
	if dialsAfterBad != 1 {
		t.Fatalf("expected bad.example blocked before proxy dial, got %d total dials", dialsAfterBad)
	}
}

// TestM26_SniffedAndOriginalDomainBothChecked 验证 M26：
// 1. 路由未开嗅探但有域名访问规则时，伪造协议头域名 + 真实 SNI 为封禁域名必须被嗅探并拦截；
// 2. 路由开启 Override 时，协议头原域名为封禁域名 + SNI 为另一允许域名仍必须被拦截（原始域名独立保留）。
func TestM26_SniffedAndOriginalDomainBothChecked(t *testing.T) {
	t.Run("spoofed_header_domain_blocked_by_sni_without_route_sniff", func(t *testing.T) {
		var dials atomic.Int32
		ob := &countingOutbound{dials: &dials}
		r := New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		// 不配置路由嗅探，仅配置域名访问规则
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{
				{ID: 1, MatchType: wire.AccessRuleMatchDomain, Pattern: "blocked.example", Action: wire.AccessRuleActionBlock, AllUsers: true},
			},
		})

		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound: "in-1", UserID: 1, Network: "tcp",
				Destination: core.Destination{Host: "allowed.example", Port: 443},
			}, c1)
		}()
		_, _ = c2.Write(buildTLSClientHello("blocked.example"))
		<-done
		_ = c2.Close()

		if dials.Load() != 0 {
			t.Fatalf("expected 0 dials when SNI matches blocked domain (M26), got %d", dials.Load())
		}
	})

	t.Run("override_does_not_erase_blocked_original_domain", func(t *testing.T) {
		var dials atomic.Int32
		ob := &countingOutbound{dials: &dials}
		r := New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		cr, err := CompileRouting(&wire.RoutingSpec{
			Sniffing: wire.SniffingSpec{Enabled: true, Override: true, TimeoutMs: 200},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.SetCompiledRouter(cr)
		r.SetAccessRules(wire.AccessRulesApply{
			Revision: 1,
			Rules: []wire.AccessRuleSpec{
				{ID: 2, MatchType: wire.AccessRuleMatchDomain, Pattern: "orig-blocked.example", Action: wire.AccessRuleActionBlock, AllUsers: true},
			},
		})

		c1, c2 := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound: "in-1", UserID: 1, Network: "tcp",
				Destination: core.Destination{Host: "orig-blocked.example", Port: 443},
			}, c1)
		}()
		_, _ = c2.Write(buildTLSClientHello("allowed-sni.example"))
		<-done
		_ = c2.Close()

		if dials.Load() != 0 {
			t.Fatalf("expected 0 dials when original domain is blocked despite sniff override (M26), got %d", dials.Load())
		}
	})
}

type countingOutbound struct {
	dials *atomic.Int32
}

func (o *countingOutbound) DialTCP(context.Context, core.Destination) (net.Conn, error) {
	o.dials.Add(1)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}
func (o *countingOutbound) ListenPacket(context.Context) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}
func (o *countingOutbound) Close() error { return nil }

// TestM29_BucketCancelRefundAndRateBumpRecalc 验证 M29：
// 1. 取消等待者退还其未消费配额，不拖累同桶后续正常连接；
// 2. 轻微提速只触发重新核算，绝不直接批准所有等待者造成突发击穿。
func TestM29_BucketCancelRefundAndRateBumpRecalc(t *testing.T) {
	t.Run("cancel_refunds_reservation", func(t *testing.T) {
		// 100 KB/s，burst = 25 KB
		b := NewBucket(100 * 1024)
		// 先耗尽初始 burst
		if err := b.WaitN(context.Background(), 25*1024); err != nil {
			t.Fatal(err)
		}

		// 等待者 A 预约 500 KB（需等 5 秒）后在 30ms 内取消
		ctxA, cancelA := context.WithCancel(context.Background())
		errA := make(chan error, 1)
		go func() {
			errA <- b.WaitN(ctxA, 500*1024)
		}()
		time.Sleep(25 * time.Millisecond)
		cancelA()
		if err := <-errA; !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter A err = %v, want context.Canceled", err)
		}

		// 正常连接 B 仅需 10 KB（应仅等 ~100ms，而非替 A 偿还 5 秒债务）
		start := time.Now()
		if err := b.WaitN(context.Background(), 10*1024); err != nil {
			t.Fatalf("waiter B err = %v", err)
		}
		if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
			t.Fatalf("waiter B waited %v (paid cancelled waiter's debt, M29)", elapsed)
		}
	})

	t.Run("rate_increase_recalculates_instead_of_approving_all", func(t *testing.T) {
		// 100 KB/s，burst = 25 KB
		b := NewBucket(100 * 1024)
		if err := b.WaitN(context.Background(), 25*1024); err != nil {
			t.Fatal(err)
		}

		// 4 个并发等待者各申请 40 KB（合计 160 KB；即使提速到 110 KB/s 也至少需要 ~1.4s 完成全部）
		var wg sync.WaitGroup
		start := time.Now()
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = b.WaitN(context.Background(), 40*1024)
			}()
		}

		time.Sleep(50 * time.Millisecond)
		b.SetRate(110 * 1024)
		wg.Wait()

		elapsed := time.Since(start)
		if elapsed < 800*time.Millisecond {
			t.Fatalf("all waiters finished in %v after tiny rate bump (approved without recalc, M29)", elapsed)
		}
	})
}
