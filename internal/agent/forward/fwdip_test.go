package forward

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func canBindLoopbackIP(t *testing.T, ip string) bool {
	t.Helper()
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func TestForwardSendThroughTCPUDPHealthAndInPlaceUpdate(t *testing.T) {
	if !canBindLoopbackIP(t, "127.0.0.2") {
		t.Skip("127.0.0.2 not bindable on this host")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. 目标 TCP 服务器：回写其观测到的远端来源 IP
	tcpTarget, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp target: %v", err)
	}
	defer tcpTarget.Close()

	var (
		probeMu   sync.Mutex
		probeSrcs []string
	)
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			probeMu.Lock()
			probeSrcs = append(probeSrcs, host)
			probeMu.Unlock()
			_, _ = c.Write([]byte(host))
			_ = c.Close()
		}
	}()

	// 2. 目标 UDP 服务器：回写观测到的来源 IP
	udpTarget, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp target: %v", err)
	}
	defer udpTarget.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpTarget.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				host, _, _ := net.SplitHostPort(addr.String())
				_, _ = udpTarget.WriteTo([]byte(host), addr)
			}
		}
	}()

	// 分配空闲本地端口
	tcpFwdPort := freeLocalPort(t, "tcp4")
	udpFwdPort := freeLocalPort(t, "udp4")

	mgr := NewManager(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer mgr.Close()

	specTCP := wire.ForwardSpec{
		ID:          101,
		Tag:         "fwd-101",
		Listen:      "127.0.0.1",
		Port:        tcpFwdPort,
		Network:     wire.ForwardNetTCP,
		Targets:     []wire.ForwardTarget{{Addr: tcpTarget.Addr().String(), Weight: 1}},
		Balance:     wire.BalanceRoundRobin,
		HealthCheck: true,
		SendThrough: "127.0.0.2",
	}
	specUDP := wire.ForwardSpec{
		ID:          102,
		Tag:         "fwd-102",
		Listen:      "127.0.0.1",
		Port:        udpFwdPort,
		Network:     wire.ForwardNetUDP,
		Targets:     []wire.ForwardTarget{{Addr: udpTarget.LocalAddr().String(), Weight: 1}},
		Balance:     wire.BalanceRoundRobin,
		SendThrough: "127.0.0.2",
	}
	if errs := mgr.Apply(ctx, []wire.ForwardSpec{specTCP, specUDP}, wire.OutboundSpec{}); len(errs) != 0 {
		t.Fatalf("Apply: %+v", errs)
	}

	// 验证 TCP 转发绑定源 IP=127.0.0.2
	gotTCP := readTCPFromForward(t, net.JoinHostPort("127.0.0.1", itoa(tcpFwdPort)))
	if gotTCP != "127.0.0.2" {
		t.Fatalf("TCP target saw src=%q, want 127.0.0.2", gotTCP)
	}

	// 验证健康检查也使用了 send_through=127.0.0.2
	deadline := time.Now().Add(3 * time.Second)
	sawHealthFrom127002 := false
	for time.Now().Before(deadline) {
		probeMu.Lock()
		for _, s := range probeSrcs {
			if s == "127.0.0.2" {
				sawHealthFrom127002 = true
				break
			}
		}
		probeMu.Unlock()
		if sawHealthFrom127002 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !sawHealthFrom127002 {
		t.Fatalf("expected health check to dial from 127.0.0.2, saw %v", probeSrcs)
	}

	// 验证 UDP 转发绑定源 IP=127.0.0.2
	gotUDP := roundTripUDP(t, net.JoinHostPort("127.0.0.1", itoa(udpFwdPort)))
	if gotUDP != "127.0.0.2" {
		t.Fatalf("UDP target saw src=%q, want 127.0.0.2", gotUDP)
	}

	// 验证 UpdateInPlace 原地切换 send_through（不重建监听）
	origLn := mgr.rules["fwd-101"].tcpLn
	specTCP.SendThrough = "127.0.0.3"
	if canBindLoopbackIP(t, "127.0.0.3") {
		if errs := mgr.Apply(ctx, []wire.ForwardSpec{specTCP, specUDP}, wire.OutboundSpec{}); len(errs) != 0 {
			t.Fatalf("Apply update in place: %+v", errs)
		}
		if mgr.rules["fwd-101"].tcpLn != origLn {
			t.Fatalf("expected UpdateInPlace to keep existing tcpLn")
		}
		gotTCP2 := readTCPFromForward(t, net.JoinHostPort("127.0.0.1", itoa(tcpFwdPort)))
		if gotTCP2 != "127.0.0.3" {
			t.Fatalf("after UpdateInPlace TCP target saw src=%q, want 127.0.0.3", gotTCP2)
		}
	}
}

func TestForwardSendThroughFamilyMismatchAndNoFallbackOnBindError(t *testing.T) {
	ctx := context.Background()

	// 构造带自定义 DNS 的 ruleRunner：
	// - ipv6-only.test -> ::1
	// - dual.test -> ::1, 127.0.0.1
	dns := NewDNSCache(WithDNSLookup(func(_ context.Context, _ string, host string) ([]netip.Addr, error) {
		switch host {
		case "ipv6-only.test":
			return []netip.Addr{netip.MustParseAddr("::1")}, nil
		case "dual.test":
			return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
		default:
			return nil, errors.New("not found")
		}
	}))

	tcpTarget, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4 target: %v", err)
	}
	defer tcpTarget.Close()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			_, _ = c.Write([]byte(host))
			_ = c.Close()
		}
	}()
	_, targetPort, _ := net.SplitHostPort(tcpTarget.Addr().String())

	r := &ruleRunner{
		id:      201,
		tag:     "fwd-201",
		network: wire.ForwardNetTCP,
		dns:     dns,
		log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	// 1. IPv4 send_through 对纯 IPv6 目标 -> 返回 ErrAddressFamilyMismatch，不回退
	r.setSendThrough("127.0.0.1")
	if _, err := r.dialTCPCandidate(ctx, net.JoinHostPort("ipv6-only.test", targetPort)); !errors.Is(err, ErrAddressFamilyMismatch) {
		t.Fatalf("expected ErrAddressFamilyMismatch for IPv4 send_through vs IPv6-only target, got %v", err)
	}

	// 2. 双栈域名（先 IPv6 后 IPv4）配 IPv4 send_through -> 跳过 IPv6，成功连上 IPv4
	if canBindLoopbackIP(t, "127.0.0.2") {
		r.setSendThrough("127.0.0.2")
		c, err := r.dialTCPCandidate(ctx, net.JoinHostPort("dual.test", targetPort))
		if err != nil {
			t.Fatalf("dual stack with IPv4 send_through failed: %v", err)
		}
		b, _ := io.ReadAll(c)
		_ = c.Close()
		if string(b) != "127.0.0.2" {
			t.Fatalf("dual stack target saw src=%q, want 127.0.0.2", string(b))
		}
	}

	// 3. 不存在的本机 IP（198.51.100.254）：绑定失败不得回退到默认源地址
	r.setSendThrough("198.51.100.254")
	if c, err := r.dialTCPCandidate(ctx, tcpTarget.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatalf("expected bind failure for unassigned IP 198.51.100.254, but dial succeeded (silent fallback!)")
	} else if !strings.Contains(err.Error(), "198.51.100.254") {
		t.Fatalf("expected error to include local IP context, got: %v", err)
	}

	// 4. 健康检查同样遵守 send_through 绑定失败不回退
	hc := NewHealthChecker(201, wire.ForwardNetTCP, dns, nil,
		WithHealthDial(r.dialHealthTCP),
		WithHealthSendThrough(r.getSendThrough),
	)
	if err := hc.probeTarget(ctx, tcpTarget.Addr().String()); err == nil {
		t.Fatalf("expected health probe to fail for unassigned send_through IP")
	}

	// 5. 纯 UDP 健康检查检测到地址族不匹配时报错
	hcUDP := NewHealthChecker(202, wire.ForwardNetUDP, dns, nil,
		WithHealthSendThrough(func() (netip.Addr, bool) { return netip.MustParseAddr("127.0.0.1"), true }),
	)
	if err := hcUDP.probeTarget(ctx, "ipv6-only.test:53"); !errors.Is(err, ErrAddressFamilyMismatch) {
		t.Fatalf("expected ErrAddressFamilyMismatch for UDP health probe, got %v", err)
	}
}

func freeLocalPort(t *testing.T, network string) int {
	t.Helper()
	if strings.HasPrefix(network, "tcp") {
		ln, err := net.Listen(network, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("alloc free tcp port: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	pc, err := net.ListenPacket(network, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free udp port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func readTCPFromForward(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp forward %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read tcp forward: %v", err)
	}
	return string(b)
}

func roundTripUDP(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.DialTimeout("udp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp forward %s: %v", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write udp forward: %v", err)
	}
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read udp forward: %v", err)
	}
	return string(buf[:n])
}

func itoa(n int) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(n)).String()[len("127.0.0.1:"):]
}
