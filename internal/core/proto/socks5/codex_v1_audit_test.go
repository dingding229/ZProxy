package socks5

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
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
	"zproxy/internal/wire"
)

func socks5HandshakeAuth(t *testing.T, c net.Conn, user, pass string) {
	t.Helper()
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	var g [2]byte
	if _, err := io.ReadFull(c, g[:]); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	if g[0] != 0x05 || g[1] != 0x02 {
		t.Fatalf("unexpected method: %v", g)
	}
	req := append([]byte{0x01, byte(len(user))}, []byte(user)...)
	req = append(req, byte(len(pass)))
	req = append(req, []byte(pass)...)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	var a [2]byte
	if _, err := io.ReadFull(c, a[:]); err != nil {
		t.Fatalf("read auth: %v", err)
	}
	if a[1] != 0x00 {
		t.Fatalf("auth failed: %v", a)
	}
}

func readSocks5ReplyCode(t *testing.T, c net.Conn) (byte, uint16) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatalf("read reply hdr: %v", err)
	}
	var portBuf [2]byte
	switch hdr[3] {
	case atypIPv4:
		var ip [4]byte
		_, _ = io.ReadFull(c, ip[:])
	case atypIPv6:
		var ip [16]byte
		_, _ = io.ReadFull(c, ip[:])
	case atypDomain:
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		dom := make([]byte, int(l[0]))
		_, _ = io.ReadFull(c, dom)
	}
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		t.Fatalf("read reply port: %v", err)
	}
	return hdr[1], binary.BigEndian.Uint16(portBuf[:])
}

// TestM22_UDPAssociateUsesSingleSharedRelayPort 验证 M22 / C-05：
// UDP ASSOCIATE 默认复用与入站 TCP 端口相同的单个 UDP 中继端口，也支持通过 udp_port 指定单个独立端口。
func TestM22_UDPAssociateUsesSingleSharedRelayPort(t *testing.T) {
	rt := router.New(direct.New(direct.Config{}), tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})
	inb, err := New(core.InboundConfig{
		Tag:      "s5-m22-default",
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: rawCfg,
		Users:    []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb.Close()

	tcpPort := inb.(*Inbound).Addr().(*net.TCPAddr).Port
	c, err := net.Dial("tcp", inb.(*Inbound).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	socks5HandshakeAuth(t, c, "u1", "p1")
	_, _ = c.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep, port := readSocks5ReplyCode(t, c)
	if rep != repSuccess {
		t.Fatalf("udp associate reply = %d, want 0", rep)
	}
	if int(port) != tcpPort {
		t.Fatalf("default udp relay port = %d, want same as tcp port %d (M22/C-05)", port, tcpPort)
	}
}

// TestM23_UDPAssociateValidatesBeforeBindAndLocksEndpoint 验证 M23：
// 1. 畸形 UDP 报文不得锁定会话；
// 2. 首个合法报文锁定客户端来源端点；
// 3. 同 IP 不同端口及伪造/未锁定源的报文被丢弃且不得覆盖已锁定端点。
func TestM23_UDPAssociateValidatesBeforeBindAndLocksEndpoint(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	hub := newUDPRelayHub(srvConn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		hub.readLoop()
	}()
	defer func() {
		_ = hub.Close()
		<-done
	}()

	// 注册一个待锁定会话，客户端 IP = 127.0.0.1
	pc, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// 同时注册一个客户端 IP = 127.0.0.2 的会话，用来验证来自 127.0.0.1 的未关联/伪造包不会被错误投递到它
	pcOtherIP, err := hub.register(netip.MustParseAddr("127.0.0.2"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pcOtherIP.Close()

	cBad, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cBad.Close()
	cGood, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cGood.Close()
	cHijack, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer cHijack.Close()

	validPkt, err := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte("ok"))
	if err != nil {
		t.Fatal(err)
	}
	hijackPkt, _ := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte("hijack"))

	// 1. 发送畸形报文 + 随后由 cGood 发送首个合法报文
	_, _ = cBad.Write([]byte{0x01, 0x02}) // 非法 RSV/过短
	time.Sleep(15 * time.Millisecond)
	_, _ = cGood.Write(validPkt)

	buf := make([]byte, 128)
	n, _, err := pc.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("payload = %q, want ok", string(buf[:n]))
	}
	goodPort := uint16(cGood.LocalAddr().(*net.UDPAddr).Port)
	lockedAP, ok := pc.getRawClientAP()
	if !ok || lockedAP.Port() != goodPort {
		t.Fatalf("expected locked port %d, got %v ok=%v (M23)", goodPort, lockedAP, ok)
	}

	// 2. 同 IP 不同端口 cHijack 发合法报文（此时 127.0.0.1 已无待锁定会话），不得被 pc 或 pcOtherIP 接受，也不得覆盖已锁定端点
	_, _ = cHijack.Write(hijackPkt)
	time.Sleep(20 * time.Millisecond)
	_, _ = cGood.Write(validPkt)

	n, _, err = pc.ReadPacket(buf)
	if err != nil {
		t.Fatalf("second ReadPacket: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("received hijacked packet %q from different port (M23)", string(buf[:n]))
	}
	lockedAfter, _ := pc.getRawClientAP()
	if lockedAfter.Port() != goodPort {
		t.Fatalf("locked port overwritten to %d, want %d (M23)", lockedAfter.Port(), goodPort)
	}
	// pcOtherIP 仍不应收到任何包（伪造/不同源 IP 报文已被丢弃）
	select {
	case pkt := <-pcOtherIP.rxCh:
		t.Fatalf("unexpected packet delivered to different client IP session: %q", string(pkt.data))
	default:
	}
}

// TestM25_ConnectRepliesAfterPolicyAndDial 验证 M25：
// 策略拒绝返回 repNotAllowed (0x02)，目标拒绝连接返回 repConnRefused (0x05)，不再假成功。
func TestM25_ConnectRepliesAfterPolicyAndDial(t *testing.T) {
	ob := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, MatchType: wire.AccessRuleMatchPort, Pattern: "25", Action: wire.AccessRuleActionBlock, AllUsers: true},
		},
	})

	inb, err := New(core.InboundConfig{
		Tag:    "s5-m25",
		Listen: "127.0.0.1",
		Port:   0,
		Users:  []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb.Close()

	// 1. 策略阻止端口 25 -> 应回 repNotAllowed (0x02)
	c1, err := net.Dial("tcp", inb.(*Inbound).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	socks5HandshakeAuth(t, c1, "u1", "p1")
	_, _ = c1.Write([]byte{0x05, cmdConnect, 0x00, atypIPv4, 127, 0, 0, 1, 0, 25})
	rep1, _ := readSocks5ReplyCode(t, c1)
	if rep1 != repNotAllowed {
		t.Fatalf("blocked port reply = 0x%02x, want repNotAllowed (0x02) (M25)", rep1)
	}

	// 2. 连接到关闭的本地端口 -> 应回 repConnRefused (0x05)
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	c2, err := net.Dial("tcp", inb.(*Inbound).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	socks5HandshakeAuth(t, c2, "u1", "p1")
	_, _ = c2.Write([]byte{0x05, cmdConnect, 0x00, atypIPv4, 127, 0, 0, 1, byte(closedPort >> 8), byte(closedPort)})
	rep2, _ := readSocks5ReplyCode(t, c2)
	if rep2 != repConnRefused {
		t.Fatalf("refused port reply = 0x%02x, want repConnRefused (0x05) (M25)", rep2)
	}
}

// TestC02_M25StillReturnsErrorWhenDomainRuleExists 验证 C-02：
// 配置域名访问规则后，目的地为域名的 SOCKS5 CONNECT 不提前触发 OnBeforeSniff，策略拒绝仍返回 repNotAllowed (0x02)。
func TestC02_M25StillReturnsErrorWhenDomainRuleExists(t *testing.T) {
	ob := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, MatchType: wire.AccessRuleMatchDomain, Pattern: "blocked.example", Action: wire.AccessRuleActionBlock, AllUsers: true},
		},
	})

	inb, err := New(core.InboundConfig{
		Tag:    "s5-c02",
		Listen: "127.0.0.1",
		Port:   0,
		Users:  []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb.Close()

	c, err := net.Dial("tcp", inb.(*Inbound).Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	socks5HandshakeAuth(t, c, "u1", "p1")
	dom := "blocked.example"
	req := append([]byte{0x05, cmdConnect, 0x00, atypDomain, byte(len(dom))}, []byte(dom)...)
	req = append(req, 0x01, 0xbb) // port 443
	_, _ = c.Write(req)
	rep, _ := readSocks5ReplyCode(t, c)
	if rep != repNotAllowed {
		t.Fatalf("blocked domain reply = 0x%02x, want repNotAllowed (0x02) (C-02)", rep)
	}
}

// TestC03_C05_ConnectConnSyscallAndInvalidUDPPort 验证 C-03（SyscallConn/UnwrapNetConn）与 C-05（单端口配置校验）。
func TestC03_C05_ConnectConnSyscallAndInvalidUDPPort(t *testing.T) {
	// C-03: socks5ConnectConn 透传 SyscallConn 与 UnwrapNetConn
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sc := &socks5ConnectConn{Conn: srv}
	if _, err := sc.SyscallConn(); err != nil {
		t.Fatalf("socks5ConnectConn.SyscallConn failed (C-03): %v", err)
	}
	if _, ok := sc.UnwrapNetConn().(*net.TCPConn); !ok {
		t.Fatalf("socks5ConnectConn.UnwrapNetConn did not return *net.TCPConn (C-03)")
	}

	// C-05: 非法 udp_port 被拒绝，默认返回 TCP 端口
	p, err := ResolveUDPRelayPort(1080, json.RawMessage(`{"udp":true}`))
	if err != nil || p != 1080 {
		t.Fatalf("default ResolveUDPRelayPort = (%d, %v), want (1080, nil)", p, err)
	}
	if _, err := ResolveUDPRelayPort(1080, json.RawMessage(`{"udp":true,"udp_port":70000}`)); err == nil {
		t.Fatalf("expected error for invalid udp_port 70000 (C-05)")
	}
}

// TestC05_SinglePortMux500ConcurrentAssociationsNoCrossTalk 验证 C-05 单端口复用：
// 500 个并发 SOCKS5 UDP ASSOCIATE 共享同一个 UDP 中继端口，双向收发各自载荷互不串包。
func TestC05_SinglePortMux500ConcurrentAssociationsNoCrossTalk(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	_ = echoConn.SetReadBuffer(4 << 20)
	_ = echoConn.SetWriteBuffer(4 << 20)
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], from)
		}
	}()

	ob := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})
	inb, err := New(core.InboundConfig{
		Tag:      "s5-mux-500",
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: rawCfg,
		Users:    []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb.Close()

	s5Addr := inb.(*Inbound).Addr().String()
	wantRelayPort := uint16(inb.(*Inbound).UDPRelayPort())
	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: uint16(echoAddr.Port)}

	const N = 500
	errCh := make(chan error, N)
	var wg sync.WaitGroup
	// 控制并发建立速率，避免测试环境瞬间打满 listen backlog，但全部 500 个关联同时保持活跃并并发收发
	type clientPair struct {
		id  int
		tcp net.Conn
		udp *net.UDPConn
	}
	clients := make([]clientPair, N)
	for i := 0; i < N; i++ {
		c, err := net.Dial("tcp", s5Addr)
		if err != nil {
			t.Fatalf("dial tcp %d: %v", i, err)
		}
		socks5HandshakeAuth(t, c, "u1", "p1")
		_, _ = c.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		rep, rport := readSocks5ReplyCode(t, c)
		if rep != repSuccess || rport != wantRelayPort {
			_ = c.Close()
			t.Fatalf("assoc %d reply=(%d, %d), want (0, %d)", i, rep, rport, wantRelayPort)
		}
		u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(rport)})
		if err != nil {
			_ = c.Close()
			t.Fatalf("dial udp %d: %v", i, err)
		}
		clients[i] = clientPair{id: i, tcp: c, udp: u}
	}
	defer func() {
		for _, cl := range clients {
			if cl.udp != nil {
				_ = cl.udp.Close()
			}
			if cl.tcp != nil {
				_ = cl.tcp.Close()
			}
		}
	}()

	// 500 个关联同时通过同一个中继端口收发两轮不同载荷，校验严格不串包
	for _, cl := range clients {
		wg.Add(1)
		go func(cp clientPair) {
			defer wg.Done()
			buf := make([]byte, 512)
			for round := 0; round < 2; round++ {
				want := fmt.Sprintf("assoc-%03d-round-%d", cp.id, round)
				pkt, err := encodeUDPPacket(dst, []byte(want))
				if err != nil {
					errCh <- err
					return
				}
				var n int
				var rerr error
				for attempt := 0; attempt < 5; attempt++ {
					if _, err := cp.udp.Write(pkt); err != nil {
						errCh <- fmt.Errorf("assoc %d write: %w", cp.id, err)
						return
					}
					_ = cp.udp.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					n, rerr = cp.udp.Read(buf)
					if rerr == nil {
						break
					}
				}
				if rerr != nil {
					errCh <- fmt.Errorf("assoc %d round %d read: %w", cp.id, round, rerr)
					return
				}
				_, payload, err := decodeUDPPacket(buf[:n])
				if err != nil {
					errCh <- fmt.Errorf("assoc %d decode: %w", cp.id, err)
					return
				}
				if string(payload) != want {
					errCh <- fmt.Errorf("assoc %d cross-talk: got %q, want %q", cp.id, string(payload), want)
					return
				}
			}
		}(cl)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestC05_TwoSocks5InboundsDoNotConflict 验证 C-05：两个启用 UDP 的 SOCKS5 入站各自使用自己的端口，互不冲突。
func TestC05_TwoSocks5InboundsDoNotConflict(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	_ = echoConn.SetReadBuffer(4 << 20)
	_ = echoConn.SetWriteBuffer(4 << 20)
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := echoConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], from)
		}
	}()

	ob := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})

	inb1, err := New(core.InboundConfig{
		Tag: "s5-inb-1", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	inb2, err := New(core.InboundConfig{
		Tag: "s5-inb-2", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb1.Start(ctx); err != nil {
		t.Fatalf("start inb1: %v", err)
	}
	defer inb1.Close()
	if err := inb2.Start(ctx); err != nil {
		t.Fatalf("start inb2: %v", err)
	}
	defer inb2.Close()

	p1 := inb1.(*Inbound).UDPRelayPort()
	p2 := inb2.(*Inbound).UDPRelayPort()
	if p1 == 0 || p2 == 0 || p1 == p2 {
		t.Fatalf("expected distinct non-zero UDP ports, got p1=%d p2=%d", p1, p2)
	}

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: uint16(echoAddr.Port)}
	for idx, inb := range []*Inbound{inb1.(*Inbound), inb2.(*Inbound)} {
		c, err := net.Dial("tcp", inb.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		socks5HandshakeAuth(t, c, "u1", "p1")
		_, _ = c.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		rep, rport := readSocks5ReplyCode(t, c)
		if rep != repSuccess || int(rport) != inb.UDPRelayPort() {
			t.Fatalf("inb %d reply=(%d,%d), want (0,%d)", idx, rep, rport, inb.UDPRelayPort())
		}
		u, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(rport)})
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		want := fmt.Sprintf("inb-%d-ok", idx)
		pkt, _ := encodeUDPPacket(dst, []byte(want))
		if _, err := u.Write(pkt); err != nil {
			t.Fatal(err)
		}
		_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 256)
		n, err := u.Read(buf)
		if err != nil {
			t.Fatalf("inb %d read: %v", idx, err)
		}
		_, payload, err := decodeUDPPacket(buf[:n])
		if err != nil || string(payload) != want {
			t.Fatalf("inb %d got (%q, %v), want %q", idx, string(payload), err, want)
		}
	}
}
