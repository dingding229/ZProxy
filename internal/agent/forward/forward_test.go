package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func TestBalancerRoundRobinWeights(t *testing.T) {
	b := NewBalancer(wire.BalanceRoundRobin, []wire.ForwardTarget{
		{Addr: "10.0.0.1:80", Weight: 3},
		{Addr: "10.0.0.2:80", Weight: 1},
	})
	counts := map[string]int{}
	const total = 1000
	for i := 0; i < total; i++ {
		c := b.Candidates("1.2.3.4", 1)
		if len(c) != 1 {
			t.Fatalf("expected 1 candidate, got %d", len(c))
		}
		counts[c[0]]++
	}
	ratio1 := float64(counts["10.0.0.1:80"]) / float64(total)
	ratio2 := float64(counts["10.0.0.2:80"]) / float64(total)
	if math.Abs(ratio1-0.75) > 0.05 || math.Abs(ratio2-0.25) > 0.05 {
		t.Fatalf("roundrobin weight ratio out of tolerance: got %.3f / %.3f, want 0.75 / 0.25", ratio1, ratio2)
	}
}

func TestBalancerIPHashDistributionAndStability(t *testing.T) {
	b := NewBalancer(wire.BalanceIPHash, []wire.ForwardTarget{
		{Addr: "10.0.0.1:80", Weight: 3},
		{Addr: "10.0.0.2:80", Weight: 1},
	})
	counts := map[string]int{}
	const total = 2000
	before := make(map[string]string, total)
	for i := 0; i < total; i++ {
		ip := fmt.Sprintf("192.0.%d.%d", i/250, i%250)
		c1 := b.Candidates(ip, 1)[0]
		c2 := b.Candidates(ip, 1)[0]
		if c1 != c2 {
			t.Fatalf("iphash not deterministic for %s: %s vs %s", ip, c1, c2)
		}
		counts[c1]++
		before[ip] = c1
	}
	ratio1 := float64(counts["10.0.0.1:80"]) / float64(total)
	ratio2 := float64(counts["10.0.0.2:80"]) / float64(total)
	if math.Abs(ratio1-0.75) > 0.05 || math.Abs(ratio2-0.25) > 0.05 {
		t.Fatalf("iphash weight ratio out of tolerance: got %.3f / %.3f, want 0.75 / 0.25", ratio1, ratio2)
	}

	// 新增一个权重 1 的目标（总权重 4 -> 5），理想迁移比例约 20%，应远低于 35%
	b.Update(wire.BalanceIPHash, []wire.ForwardTarget{
		{Addr: "10.0.0.1:80", Weight: 3},
		{Addr: "10.0.0.2:80", Weight: 1},
		{Addr: "10.0.0.3:80", Weight: 1},
	})
	migrated := 0
	for ip, oldTarget := range before {
		if b.Candidates(ip, 1)[0] != oldTarget {
			migrated++
		}
	}
	migRatio := float64(migrated) / float64(total)
	if migRatio > 0.30 {
		t.Fatalf("iphash migrated too many keys on target addition: %.3f (want <= 0.30)", migRatio)
	}
}

func TestBalancerFailoverSwitchAndSwitchBack(t *testing.T) {
	b := NewBalancer(wire.BalanceFailover, []wire.ForwardTarget{
		{Addr: "primary:80", Weight: 1},
		{Addr: "backup:80", Weight: 1},
	})
	if got := b.Candidates("1.1.1.1", 1)[0]; got != "primary:80" {
		t.Fatalf("initial pick = %s, want primary:80", got)
	}

	// 主目标不健康 -> 切到备目标
	b.SetHealthy("primary:80", false)
	if got := b.Candidates("1.1.1.1", 1)[0]; got != "backup:80" {
		t.Fatalf("after primary down pick = %s, want backup:80", got)
	}

	// 全部不健康 -> 退回使用全部目标（按顺序回到 primary）
	b.SetHealthy("backup:80", false)
	cands := b.Candidates("1.1.1.1", 2)
	if len(cands) != 2 || cands[0] != "primary:80" || cands[1] != "backup:80" {
		t.Fatalf("when all unhealthy want [primary:80 backup:80], got %v", cands)
	}

	// 备目标先恢复 -> 选备目标
	b.SetHealthy("backup:80", true)
	if got := b.Candidates("1.1.1.1", 1)[0]; got != "backup:80" {
		t.Fatalf("when only backup healthy pick = %s, want backup:80", got)
	}

	// 主目标恢复 -> 立即切回主目标
	b.SetHealthy("primary:80", true)
	if got := b.Candidates("1.1.1.1", 1)[0]; got != "primary:80" {
		t.Fatalf("after primary recovered pick = %s, want primary:80", got)
	}
}

func TestHealthCheckerStateMachine(t *testing.T) {
	var primaryErr atomic.Pointer[error]
	bal := NewBalancer(wire.BalanceFailover, []wire.ForwardTarget{
		{Addr: "t1:80"},
		{Addr: "t2:80"},
	})
	hc := NewHealthChecker(1, wire.ForwardNetTCP, nil, bal, WithHealthDial(func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == "t1:80" {
			if p := primaryErr.Load(); p != nil && *p != nil {
				return nil, *p
			}
		}
		return nil, nil
	}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hc.mu.Lock()
	hc.enabled = true
	hc.targets = []string{"t1:80", "t2:80"}
	hc.states = map[string]*targetProbeState{
		"t1:80": {addr: "t1:80"},
		"t2:80": {addr: "t2:80"},
	}
	hc.mu.Unlock()

	// 初始成功
	hc.ProbeOnce(ctx)
	if got := bal.Candidates("1.2.3.4", 1)[0]; got != "t1:80" {
		t.Fatalf("after ok probe pick = %s, want t1:80", got)
	}

	// 第 1 次失败：尚未达到连续 2 次失败，仍应保持健康
	refused := error(syscall.ECONNREFUSED)
	primaryErr.Store(&refused)
	hc.ProbeOnce(ctx)
	if got := bal.Candidates("1.2.3.4", 1)[0]; got != "t1:80" {
		t.Fatalf("after 1 failure pick = %s, want t1:80", got)
	}

	// 第 2 次失败：判为不健康，切到 t2
	hc.ProbeOnce(ctx)
	if got := bal.Candidates("1.2.3.4", 1)[0]; got != "t2:80" {
		t.Fatalf("after 2 failures pick = %s, want t2:80", got)
	}
	snap, ok := hc.Snapshot()
	if !ok || len(snap.Targets) != 2 || snap.Targets[0].OK || snap.Targets[0].Error != "refused" {
		t.Fatalf("unexpected health snapshot: ok=%v snap=%+v", ok, snap)
	}

	// 1 次成功即恢复，切回 t1
	var noErr error
	primaryErr.Store(&noErr)
	hc.ProbeOnce(ctx)
	if got := bal.Candidates("1.2.3.4", 1)[0]; got != "t1:80" {
		t.Fatalf("after 1 success pick = %s, want t1:80", got)
	}

	// 错误归类检查
	if classifyProbeError(context.DeadlineExceeded) != "timeout" {
		t.Fatalf("expected timeout")
	}
	if classifyProbeError(&net.DNSError{Err: "no such host"}) != "dns" {
		t.Fatalf("expected dns")
	}
	if classifyProbeError(syscall.EHOSTUNREACH) != "unreachable" {
		t.Fatalf("expected unreachable")
	}
	if classifyProbeError(errors.New("other")) != "connect" {
		t.Fatalf("expected connect")
	}
}

func TestDNSCacheTTLStaleAndDisableIPv6(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	var failLookup atomic.Bool

	cache := NewDNSCache(
		WithDNSNow(func() time.Time { return now }),
		WithDNSTTL(30*time.Second, 60*time.Second, 5*time.Minute),
		WithDNSLookup(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			calls.Add(1)
			if failLookup.Load() {
				return nil, &net.DNSError{Err: "temporary failure", Name: host}
			}
			if network == "ip4" {
				return []netip.Addr{netip.MustParseAddr("10.0.0.10")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("2001:db8::1")}, nil
		}),
	)

	// 首次解析（允许内网地址 10.0.0.10）
	ap1, err := cache.ResolveAddrPort(context.Background(), "svc.internal:8080")
	if err != nil || ap1.Addr() != netip.MustParseAddr("10.0.0.10") {
		t.Fatalf("first resolve failed: ap=%v err=%v", ap1, err)
	}
	// TTL 内命中缓存
	now = now.Add(30 * time.Second)
	ap2, err := cache.ResolveAddrPort(context.Background(), "svc.internal:8080")
	if err != nil || ap2 != ap1 || calls.Load() != 1 {
		t.Fatalf("expected cache hit: ap=%v calls=%d err=%v", ap2, calls.Load(), err)
	}

	// 超过 TTL 且解析失败 -> 沿用上一次缓存结果
	now = now.Add(40 * time.Second)
	failLookup.Store(true)
	ap3, err := cache.ResolveAddrPort(context.Background(), "svc.internal:8080")
	if err != nil || ap3 != ap1 || calls.Load() != 2 {
		t.Fatalf("expected stale fallback: ap=%v calls=%d err=%v", ap3, calls.Load(), err)
	}

	// 开启 DisableIPv6 后拒绝字面 IPv6
	cache.UpdateOutbound(wire.OutboundSpec{DisableIPv6: true})
	if _, err := cache.ResolveAddrPort(context.Background(), "[2001:db8::1]:443"); !errors.Is(err, ErrIPv6Disabled) {
		t.Fatalf("expected ErrIPv6Disabled, got %v", err)
	}
}

func TestTCPHalfCloseAndInPlaceUpdate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 启动目标 1：读取客户端直到 EOF（半关闭），然后返回 "resp-from-1:" + 数据
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target1: %v", err)
	}
	defer ln1.Close()
	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("t1:"), data...))
			}(c)
		}
	}()

	// 启动目标 2：返回 "t2:" + 数据
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target2: %v", err)
	}
	defer ln2.Close()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("t2:"), data...))
			}(c)
		}
	}()

	port := pickFreeTCPPort(t)
	tr := tracker.New()
	mgr := NewManager(tr, slog.Default())
	defer mgr.Close()

	errs := mgr.Apply(ctx, []wire.ForwardSpec{{
		ID:      1,
		Tag:     "fwd-1",
		Listen:  "127.0.0.1",
		Port:    port,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: ln1.Addr().String(), Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		ConnLog: true,
	}}, wire.OutboundSpec{})
	if len(errs) > 0 {
		t.Fatalf("Apply #1 errors: %+v", errs)
	}

	// 建立长连接 c1，先写入一半数据并等待代理已连上 target1（tracker.Count() == 1）
	c1, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	if _, err := c1.Write([]byte("hello-")); err != nil {
		t.Fatalf("write c1 part1: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && tr.Count() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if tr.Count() != 1 {
		t.Fatalf("expected c1 to be established before in-place update, tracker count=%d", tr.Count())
	}

	// 原地更新目标为 target2：c1 必须不断，新连接应走到 target2
	errs = mgr.Apply(ctx, []wire.ForwardSpec{{
		ID:      1,
		Tag:     "fwd-1",
		Listen:  "127.0.0.1",
		Port:    port,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: ln2.Addr().String(), Weight: 1}},
		Balance: wire.BalanceRoundRobin,
		ConnLog: true,
	}}, wire.OutboundSpec{})
	if len(errs) > 0 {
		t.Fatalf("Apply #2 errors: %+v", errs)
	}

	// 继续在 c1 上写入剩余数据并半关闭写端（测试半关闭传递）
	if _, err := c1.Write([]byte("world")); err != nil {
		t.Fatalf("write c1 part2: %v", err)
	}
	if err := c1.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("CloseWrite c1: %v", err)
	}
	resp1, err := io.ReadAll(c1)
	if err != nil {
		t.Fatalf("read c1: %v", err)
	}
	if string(resp1) != "t1:hello-world" {
		t.Fatalf("c1 got %q, want %q", string(resp1), "t1:hello-world")
	}

	// 新连接 c2 应路由到 target2
	c2, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte("new"))
	_ = c2.(*net.TCPConn).CloseWrite()
	resp2, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("read c2: %v", err)
	}
	if string(resp2) != "t2:new" {
		t.Fatalf("c2 got %q, want %q", string(resp2), "t2:new")
	}

	// 等待转发协程结束并验证流量与连接事件
	time.Sleep(50 * time.Millisecond)
	traffic := mgr.SnapshotTraffic()
	if len(traffic) != 1 || traffic[0].Up == 0 || traffic[0].Down == 0 {
		t.Fatalf("expected non-zero forward traffic, got %+v", traffic)
	}
	events, dropped := mgr.DrainConnEvents()
	if dropped != 0 || len(events) != 2 {
		t.Fatalf("expected 2 conn events and 0 dropped, got %d / %d", len(events), dropped)
	}
}

func TestTCPRealTimeTrafficBeforeClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 上游回显服务端：持续读取并原样回写，不主动关闭连接
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	port := pickFreeTCPPort(t)
	tr := tracker.New()
	mgr := NewManager(tr, slog.Default())
	defer mgr.Close()

	errs := mgr.Apply(ctx, []wire.ForwardSpec{{
		ID:      7,
		Tag:     "fwd-7",
		Listen:  "127.0.0.1",
		Port:    port,
		Network: wire.ForwardNetTCP,
		Targets: []wire.ForwardTarget{{Addr: ln.Addr().String(), Weight: 1}},
		Balance: wire.BalanceRoundRobin,
	}}, wire.OutboundSpec{})
	if len(errs) > 0 {
		t.Fatalf("Apply errors: %+v", errs)
	}

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("dial forward: %v", err)
	}
	defer conn.Close()

	// 在不关闭连接的前提下，双向收发 2.5 MiB（超过 1 MiB 分块阈值）
	const payloadSize = 2*tcpCopyChunkSize + 512*1024
	sendBuf := make([]byte, payloadSize)
	for i := range sendBuf {
		sendBuf[i] = byte(i)
	}
	recvDone := make(chan error, 1)
	go func() {
		recvBuf := make([]byte, payloadSize)
		_, rerr := io.ReadFull(conn, recvBuf)
		recvDone <- rerr
	}()
	if _, err := conn.Write(sendBuf); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := <-recvDone; err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}

	// 连接仍保持打开状态，此时 Tracker 与 Manager 流量计数器都应已实时增长（至少 2 MiB）
	conns := tr.List(0)
	if len(conns) != 1 {
		t.Fatalf("expected 1 active tracked conn, got %d", len(conns))
	}
	if conns[0].Up < 2*tcpCopyChunkSize || conns[0].Down < 2*tcpCopyChunkSize {
		t.Fatalf("expected live tracker up/down >= %d before close, got up=%d down=%d",
			2*tcpCopyChunkSize, conns[0].Up, conns[0].Down)
	}
	snap := mgr.SnapshotTraffic()
	if len(snap) != 1 || snap[0].Up < 2*tcpCopyChunkSize || snap[0].Down < 2*tcpCopyChunkSize {
		t.Fatalf("expected live rule traffic >= %d before close, got %+v", 2*tcpCopyChunkSize, snap)
	}

	// 关闭连接后，剩余 512 KiB 尾块也应被计入
	_ = conn.Close()
	deadline := time.Now().Add(2 * time.Second)
	var totalUp, totalDown uint64
	totalUp, totalDown = snap[0].Up, snap[0].Down
	for time.Now().Before(deadline) {
		for _, item := range mgr.SnapshotTraffic() {
			totalUp += item.Up
			totalDown += item.Down
		}
		if totalUp == payloadSize && totalDown == payloadSize {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if totalUp != payloadSize || totalDown != payloadSize {
		t.Fatalf("final traffic mismatch: got up=%d down=%d, want %d", totalUp, totalDown, payloadSize)
	}
}

func TestUDPSessionConcurrencyReapAndLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 启动 UDP 回显服务
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], addr)
		}
	}()

	port := pickFreeUDPPort(t)
	tr := tracker.New()
	dns := NewDNSCache()
	bal := NewBalancer(wire.BalanceRoundRobin, []wire.ForwardTarget{{Addr: echoConn.LocalAddr().String(), Weight: 1}})
	r := &ruleRunner{
		id:              10,
		tag:             "fwd-10",
		listen:          "127.0.0.1",
		port:            port,
		network:         wire.ForwardNetUDP,
		dns:             dns,
		tracker:         tr,
		balancer:        bal,
		health:          NewHealthChecker(10, wire.ForwardNetUDP, dns, bal),
		maxUDPSessions:  3,
		udpIdleOverride: 150 * time.Millisecond,
		udpReapInterval: 50 * time.Millisecond,
	}
	runCtx, runCancel := context.WithCancel(ctx)
	r.cancel = runCancel
	if err := r.startUDP(runCtx, nil); err != nil {
		t.Fatalf("startUDP: %v", err)
	}
	defer r.Stop()

	fwdAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}

	// 并发建立 3 个 UDP 会话，均应成功回显
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := net.DialUDP("udp4", nil, fwdAddr)
			if err != nil {
				t.Errorf("dial udp %d: %v", idx, err)
				return
			}
			defer c.Close()
			msg := fmt.Sprintf("ping-%d", idx)
			_, _ = c.Write([]byte(msg))
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			if err != nil || string(buf[:n]) != msg {
				t.Errorf("udp %d echo got %q err=%v, want %q", idx, string(buf[:n]), err, msg)
			}
		}(i)
	}
	wg.Wait()

	rows := tr.List(0)
	if len(rows) != 3 {
		t.Fatalf("UDP snapshot count: %d", len(rows))
	}
	for _, row := range rows {
		if addr, err := net.ResolveUDPAddr("udp", row.UpstreamLocal); err != nil || addr.Port == 0 || !addr.IP.IsLoopback() {
			t.Fatal("missing UDP upstream socket address")
		}
	}

	// 第 4 个新来源超出上限 3，应被丢弃并计数
	c4, err := net.DialUDP("udp4", nil, fwdAddr)
	if err != nil {
		t.Fatalf("dial udp4: %v", err)
	}
	defer c4.Close()
	_, _ = c4.Write([]byte("overflow"))
	_ = c4.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 64)
	if _, err := c4.Read(buf); err == nil {
		t.Fatalf("expected 4th UDP session to be dropped when cap=3")
	}
	if r.droppedUDP.Load() == 0 {
		t.Fatalf("expected droppedUDP > 0")
	}

	// 等待空闲回收后，会话表应清空
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		r.udpMu.Lock()
		n := len(r.udpSessions)
		r.udpMu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	r.udpMu.Lock()
	remaining := len(r.udpSessions)
	r.udpMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected idle UDP sessions to be reaped, remaining=%d", remaining)
	}
}

func pickFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pickFreeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func pickFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("pickFreeUDPPort: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}
