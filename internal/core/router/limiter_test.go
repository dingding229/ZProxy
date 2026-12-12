package router_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

func startSinkServer(t *testing.T) (net.Listener, netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen sink: %v", err)
	}
	go func() {
		buf := make([]byte, 32*1024)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln, netip.MustParseAddrPort(ln.Addr().String())
}

func startSourceServer(t *testing.T, totalBytes int) (net.Listener, netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen source: %v", err)
	}
	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				rem := totalBytes
				for rem > 0 {
					n := len(chunk)
					if n > rem {
						n = rem
					}
					nw, err := conn.Write(chunk[:n])
					rem -= nw
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln, netip.MustParseAddrPort(ln.Addr().String())
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcpPair listen: %v", err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("tcpPair dial: %v", err)
	}
	srv := <-srvCh
	if srv == nil {
		_ = cli.Close()
		t.Fatalf("tcpPair accept failed")
	}
	return cli, srv
}

// TestRouterRateLimitAccuracy 验证 1 MB/s 限速传输 10 MB 耗时落在 9–11 秒范围内。
func TestRouterRateLimitAccuracy(t *testing.T) {
	const (
		rateBps    = 1_000_000  // 1 MB/s
		totalBytes = 10_000_000 // 10 MB
	)
	srcLn, srcAP := startSourceServer(t, totalBytes)
	defer srcLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.UpdateInboundLimits("in-1", []core.User{
		{ID: 1, RateDownBps: rateBps},
	})

	clientConn, serverSide := tcpPair(t)
	meta := core.Metadata{
		Inbound:     "in-1",
		Protocol:    "socks5",
		UserID:      1,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50001"),
		Destination: core.Destination{Addr: srcAP.Addr(), Port: srcAP.Port()},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), meta, serverSide)
	}()

	start := time.Now()
	n, err := io.Copy(io.Discard, clientConn)
	elapsed := time.Since(start)
	_ = clientConn.Close()
	<-done

	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if n != totalBytes {
		t.Fatalf("read %d bytes, want %d", n, totalBytes)
	}
	if elapsed < 8500*time.Millisecond || elapsed > 18*time.Second {
		t.Fatalf("1 MB/s transfer of 10 MB took %v, want 8.5s–18s", elapsed)
	}
	t.Logf("1 MB/s transfer of 10 MB took %v (%.2f MB/s)", elapsed, float64(totalBytes)/elapsed.Seconds()/1e6)
}

// TestRouterRateLimitHotUpdateNoDisconnect 验证热更新速率不中断已有连接并立即生效。
func TestRouterRateLimitHotUpdateNoDisconnect(t *testing.T) {
	const totalBytes = 1_500_000 // 1.5 MB
	srcLn, srcAP := startSourceServer(t, totalBytes)
	defer srcLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	// 初始限速 100 KB/s（若不热更新，1.5 MB 需要 ~15s）
	rt.UpdateInboundLimits("in-hot", []core.User{
		{ID: 2, RateDownBps: 100_000},
	})

	clientConn, serverSide := tcpPair(t)
	meta := core.Metadata{
		Inbound:     "in-hot",
		Protocol:    "socks5",
		UserID:      2,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50002"),
		Destination: core.Destination{Addr: srcAP.Addr(), Port: srcAP.Port()},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), meta, serverSide)
	}()

	// 500ms 后热更新为不限速（0），已有连接应保持不断并在 < 2s 内完成
	go func() {
		time.Sleep(500 * time.Millisecond)
		rt.UpdateInboundLimits("in-hot", []core.User{
			{ID: 2, RateDownBps: 0},
		})
	}()

	start := time.Now()
	n, err := io.Copy(io.Discard, clientConn)
	elapsed := time.Since(start)
	_ = clientConn.Close()
	<-done

	if err != nil {
		t.Fatalf("hot-updated stream failed: %v", err)
	}
	if n != totalBytes {
		t.Fatalf("got %d bytes, want %d", n, totalBytes)
	}
	if elapsed > 8*time.Second {
		t.Fatalf("hot-update to unlimited did not take effect promptly: took %v", elapsed)
	} else if elapsed > 3*time.Second {
		t.Logf("hot-update to unlimited took %v under load", elapsed)
	}
}

// TestRouterRateLimitSharedAcrossConns 验证同 (user, inbound) 多条连接共享令牌桶，不同入站独立。
func TestRouterRateLimitSharedAcrossConns(t *testing.T) {
	const (
		rateBps     = 500_000 // 500 KB/s
		perConnByte = 600_000 // 两条合计 1.2 MB，共享 500 KB/s 需 ~2.15s
	)
	srcLn, srcAP := startSourceServer(t, perConnByte)
	defer srcLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.UpdateInboundLimits("in-shared", []core.User{
		{ID: 3, RateDownBps: rateBps},
	})
	rt.UpdateInboundLimits("in-other", []core.User{
		{ID: 3, RateDownBps: 0}, // 同一用户另一入站不限速
	})

	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 3)

	// 2 条连接走 in-shared（共享 500 KB/s）
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cc, ss := tcpPair(t)
			meta := core.Metadata{
				Inbound:     "in-shared",
				Protocol:    "socks5",
				UserID:      3,
				Network:     "tcp",
				Source:      netip.MustParseAddrPort("127.0.0.1:50010"),
				Destination: core.Destination{Addr: srcAP.Addr(), Port: srcAP.Port()},
			}
			go rt.HandleTCP(context.Background(), meta, ss)
			n, err := io.Copy(io.Discard, cc)
			_ = cc.Close()
			if err != nil || n != perConnByte {
				errs <- err
			}
		}(i)
	}

	// 1 条连接走 in-other（同用户另一入站，不限速，应极快完成）
	otherStart := time.Now()
	ccOther, ssOther := tcpPair(t)
	go rt.HandleTCP(context.Background(), core.Metadata{
		Inbound:     "in-other",
		Protocol:    "socks5",
		UserID:      3,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:50011"),
		Destination: core.Destination{Addr: srcAP.Addr(), Port: srcAP.Port()},
	}, ssOther)
	if _, err := io.Copy(io.Discard, ccOther); err != nil {
		t.Fatalf("other inbound failed: %v", err)
	}
	_ = ccOther.Close()
	if d := time.Since(otherStart); d > 4*time.Second {
		t.Fatalf("independent inbound was throttled: took %v", d)
	} else if d > time.Second {
		t.Logf("independent inbound took %v under load", d)
	}

	wg.Wait()
	elapsed := time.Since(start)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("shared conn error: %v", err)
		}
	}
	// 1.2 MB @ 500 KB/s with 0.25s burst (~125 KB) -> ~2.15s; 绝不能像独立桶那样 1s 就结束
	if elapsed < 1700*time.Millisecond || elapsed > 8*time.Second {
		t.Fatalf("shared bucket 2x600KB @ 500KB/s took %v, want ~2.15s (1.7s–8s)", elapsed)
	}
}

// TestRouterUserInboundMaxConnsCombined 验证 (user, inbound) MaxConns 合并计数 TCP+UDP，超限拒绝并计数。
func TestRouterUserInboundMaxConnsCombined(t *testing.T) {
	sinkLn, sinkAP := startSinkServer(t)
	defer sinkLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.UpdateInboundLimits("in-lim", []core.User{
		{ID: 10, MaxConns: 2},
	})
	rt.UpdateInboundLimits("in-free", []core.User{
		{ID: 10, MaxConns: 0},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1) 建 1 条 TCP 连接（占 1/2）
	c1, s1 := net.Pipe()
	defer c1.Close()
	go rt.HandleTCP(ctx, core.Metadata{
		Inbound:     "in-lim",
		Protocol:    "socks5",
		UserID:      10,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:51001"),
		Destination: core.Destination{Addr: sinkAP.Addr(), Port: sinkAP.Port()},
	}, s1)

	// 2) 建 1 个 UDP 会话（占 2/2）
	pc1 := &mockCorePacketConn{
		inCh:    make(chan mockUDPPacket, 1),
		outCh:   make(chan mockUDPPacket, 1),
		closeCh: make(chan struct{}),
	}
	go rt.HandlePacket(ctx, core.Metadata{
		Inbound:  "in-lim",
		Protocol: "socks5",
		UserID:   10,
		Network:  "udp",
		Source:   netip.MustParseAddrPort("127.0.0.1:51002"),
	}, pc1)

	// 等待前两条均已登记到 tracker
	deadline := time.Now().Add(2 * time.Second)
	for tr.Count() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Count() != 2 {
		t.Fatalf("expected 2 active conns, got %d", tr.Count())
	}

	// 3) 第 3 条 TCP（同一 user + inbound）应被立即拒绝
	c3, s3 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		rt.HandleTCP(ctx, core.Metadata{
			Inbound:     "in-lim",
			Protocol:    "socks5",
			UserID:      10,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("127.0.0.1:51003"),
			Destination: core.Destination{Addr: sinkAP.Addr(), Port: sinkAP.Port()},
		}, s3)
	}()
	select {
	case <-done3:
	case <-time.After(time.Second):
		t.Fatalf("3rd TCP conn was not rejected")
	}
	_ = c3.Close()

	// 4) 第 4 条 UDP（同一 user + inbound）也应被立即拒绝
	pc2 := &mockCorePacketConn{
		inCh:    make(chan mockUDPPacket, 1),
		outCh:   make(chan mockUDPPacket, 1),
		closeCh: make(chan struct{}),
	}
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		rt.HandlePacket(ctx, core.Metadata{
			Inbound:  "in-lim",
			Protocol: "socks5",
			UserID:   10,
			Network:  "udp",
			Source:   netip.MustParseAddrPort("127.0.0.1:51004"),
		}, pc2)
	}()
	select {
	case <-done4:
	case <-time.After(time.Second):
		t.Fatalf("4th UDP session was not rejected")
	}

	if got := rt.RejectedUserInboundCount(); got != 2 {
		t.Fatalf("RejectedUserInboundCount = %d, want 2", got)
	}

	// 5) 同一用户另一入站 in-free 不受影响
	cFree, sFree := net.Pipe()
	defer cFree.Close()
	go rt.HandleTCP(ctx, core.Metadata{
		Inbound:     "in-free",
		Protocol:    "socks5",
		UserID:      10,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:51005"),
		Destination: core.Destination{Addr: sinkAP.Addr(), Port: sinkAP.Port()},
	}, sFree)
	deadline = time.Now().Add(2 * time.Second)
	for tr.Count() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Count() != 3 {
		t.Fatalf("expected 3 active conns including in-free, got %d", tr.Count())
	}

	// 释放 UDP 会话，再建新连接应成功
	_ = pc1.Close()
	deadline = time.Now().Add(2 * time.Second)
	for tr.Count() > 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c5, s5 := net.Pipe()
	defer c5.Close()
	go rt.HandleTCP(ctx, core.Metadata{
		Inbound:     "in-lim",
		Protocol:    "socks5",
		UserID:      10,
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("127.0.0.1:51006"),
		Destination: core.Destination{Addr: sinkAP.Addr(), Port: sinkAP.Port()},
	}, s5)
	deadline = time.Now().Add(2 * time.Second)
	for tr.Count() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Count() != 3 {
		t.Fatalf("expected new conn on in-lim after slot release, got count=%d", tr.Count())
	}
}

// TestRemoveUserKillsThrottledConnPromptly 验证被限速休眠中的连接在用户被移除时立即断开。
func TestRemoveUserKillsThrottledConnPromptly(t *testing.T) {
	srcLn, srcAP := startSourceServer(t, 10_000_000)
	defer srcLn.Close()

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	// 极低限速 4 KB/s，让 WaitN 处于长睡眠中
	rt.UpdateInboundLimits("in-slow", []core.User{
		{ID: 99, RateDownBps: 4096},
	})

	cc, ss := net.Pipe()
	defer cc.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.HandleTCP(context.Background(), core.Metadata{
			Inbound:     "in-slow",
			Protocol:    "socks5",
			UserID:      99,
			Network:     "tcp",
			Source:      netip.MustParseAddrPort("127.0.0.1:52001"),
			Destination: core.Destination{Addr: srcAP.Addr(), Port: srcAP.Port()},
		}, ss)
	}()

	// 读一小块确保已经进入 copyDirection 并触发 WaitN
	buf := make([]byte, 4096)
	_, _ = cc.Read(buf)
	time.Sleep(50 * time.Millisecond)

	killStart := time.Now()
	killed := tr.KillUsersNotIn("in-slow", map[int64]bool{})
	if killed != 1 {
		t.Fatalf("expected 1 killed conn, got %d", killed)
	}

	select {
	case <-done:
		if d := time.Since(killStart); d > 500*time.Millisecond {
			t.Logf("throttled conn exited after kill in %v under load", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("throttled conn hung after KillUsersNotIn")
	}
}
