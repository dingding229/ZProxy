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

	// 访问规则：阻断代理自身网段 10.99.0.0/16 与目标黑名单 203.0.113.0/24（显式开启远端 DNS 兼容模式验证 C-04）
	r.SetAccessRules(wire.AccessRulesApply{
		Revision:          1,
		AccessControlMode: wire.AccessControlModeRemoteDNSCompat,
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
	if !gotDial.IsDomain() || gotDial.Host != "ok.example" {
		t.Fatalf("expected proxy to receive original domain ok.example (C-04), got %v", gotDial)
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

	// Case 3 (C-04): 本地无法解析的远端域名 remote-only.internal 按不匹配处理，仍将原始域名交给代理拨号，且审计不写代理 IP
	c5, c6 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		r.HandleTCP(context.Background(), core.Metadata{
			Inbound: "in-1", UserID: 1, Network: "tcp",
			Destination: core.Destination{Host: "remote-only.internal", Port: 443},
		}, c5)
	}()
	_, _ = c6.Write([]byte("ping"))
	_ = c6.Close()
	<-done3

	proxyOB.mu.Lock()
	if len(proxyOB.dialedDst) != 2 || !proxyOB.dialedDst[1].IsDomain() || proxyOB.dialedDst[1].Host != "remote-only.internal" {
		proxyOB.mu.Unlock()
		t.Fatalf("expected proxy to dial original domain remote-only.internal on local resolve failure (C-04), got %v", proxyOB.dialedDst)
	}
	proxyOB.mu.Unlock()
	auditMu.Lock()
	if len(auditedIPs) != 2 || auditedIPs[1] != "" {
		auditMu.Unlock()
		t.Fatalf("expected empty DestIP (never proxy IP 10.99.0.1) for unresolved proxy domain, got %v", auditedIPs)
	}
	auditMu.Unlock()
}

// TestM26_SniffedAndOriginalDomainBothChecked 验证 M26 + C-02：
// 1. 目的地为 IP 且有域名访问规则时（即使路由未开嗅探）必须嗅探并拦截命中域名；
// 2. 目的地已是域名时直接匹配不触发嗅探，且服务端先发端口（如 SSH 22）即使开嗅探也不卡 150ms；
// 3. 路由开启 Override 时，协议头原域名为封禁域名 + SNI 为另一允许域名仍必须被拦截（原始域名独立保留）。
func TestM26_SniffedAndOriginalDomainBothChecked(t *testing.T) {
	t.Run("ip_dest_blocked_by_sni_without_route_sniff", func(t *testing.T) {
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
				Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.8"), Port: 443},
			}, c1)
		}()
		_, _ = c2.Write(buildTLSClientHello("blocked.example"))
		<-done
		_ = c2.Close()

		if dials.Load() != 0 {
			t.Fatalf("expected 0 dials when IP dest SNI matches blocked domain (M26), got %d", dials.Load())
		}
	})

	t.Run("server_first_port_skips_sniff_timeout", func(t *testing.T) {
		var dials atomic.Int32
		dialedCh := make(chan struct{}, 1)
		ob := &countingOutbound{dials: &dials, onDial: func() {
			select {
			case dialedCh <- struct{}{}:
			default:
			}
		}}
		r := New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
		cr, err := CompileRouting(&wire.RoutingSpec{
			Sniffing: wire.SniffingSpec{Enabled: true, TimeoutMs: 500},
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.SetCompiledRouter(cr)

		c1, c2 := net.Pipe()
		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.HandleTCP(context.Background(), core.Metadata{
				Inbound: "in-1", UserID: 1, Network: "tcp",
				Destination: core.Destination{Addr: netip.MustParseAddr("198.51.100.8"), Port: 22},
			}, c1)
		}()
		select {
		case <-dialedCh:
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for SSH port 22 dial")
		}
		elapsed := time.Since(start)
		_ = c2.Close()
		<-done

		if elapsed > 200*time.Millisecond {
			t.Fatalf("SSH port 22 stalled %v waiting for sniff timeout (C-02)", elapsed)
		}
		if dials.Load() != 1 {
			t.Fatalf("expected 1 dial for SSH port 22, got %d", dials.Load())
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
	dials  *atomic.Int32
	onDial func()
}

func (o *countingOutbound) DialTCP(context.Context, core.Destination) (net.Conn, error) {
	o.dials.Add(1)
	if o.onDial != nil {
		o.onDial()
	}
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

	// C-01：当单次 need > burst 时，同伴持续取消/唤醒不得重置已等待配额导致永久饥饿。
	t.Run("no_starvation_when_need_exceeds_burst_under_peer_cancels", func(t *testing.T) {
		// rate = 16 KB/s，burst = 4 KB；G1 申请 16 KB（need = 4 * burst，理论约 0.75s~1.0s）
		b := NewBucket(16 * 1024)
		if err := b.WaitN(context.Background(), 4*1024); err != nil {
			t.Fatal(err)
		}

		stopChurn := make(chan struct{})
		var churnWG sync.WaitGroup
		churnWG.Add(1)
		go func() {
			defer churnWG.Done()
			for {
				select {
				case <-stopChurn:
					return
				default:
				}
				cctx, ccancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
				_ = b.WaitN(cctx, 8*1024)
				ccancel()
				time.Sleep(20 * time.Millisecond)
			}
		}()

		g1Done := make(chan error, 1)
		start := time.Now()
		go func() {
			g1Done <- b.WaitN(context.Background(), 16*1024)
		}()

		select {
		case err := <-g1Done:
			close(stopChurn)
			churnWG.Wait()
			if err != nil {
				t.Fatalf("G1 failed: %v", err)
			}
			if elapsed := time.Since(start); elapsed > 3*time.Second {
				t.Fatalf("G1 took %v under peer cancels (starved, C-01)", elapsed)
			}
		case <-time.After(3500 * time.Millisecond):
			close(stopChurn)
			churnWG.Wait()
			t.Fatalf("G1 starved indefinitely when need > burst under concurrent peer cancels (C-01)")
		}
	})
}
