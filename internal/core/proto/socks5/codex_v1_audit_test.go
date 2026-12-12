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
	pc, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	// 同时注册一个客户端 IP = 127.0.0.2 的会话，用来验证来自 127.0.0.1 的未关联/伪造包不会被错误投递到它
	pcOtherIP, err := hub.register(netip.MustParseAddr("127.0.0.2"), 0, 2)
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
		Listen:   "0.0.0.0",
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
	s5Addr := fmt.Sprintf("127.0.0.1:%d", tcpPort)
	wantRelayPort := uint16(inb.(*Inbound).UDPRelayPort())
	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: uint16(echoAddr.Port)}

	const N = 500
	errCh := make(chan error, N)
	var wg sync.WaitGroup
	// 使用 500 个不同客户端回环 IP（127.0.1.1..127.0.2.244），验证 N11 约束下
	// 500 个不同 IP 并发关联全部复用同一个共享 UDP 中继端口且互不串包。
	type clientPair struct {
		id  int
		tcp net.Conn
		udp *net.UDPConn
	}
	clients := make([]clientPair, N)
	for i := 0; i < N; i++ {
		cliIP := net.IPv4(127, 0, byte(1+i/250), byte(1+i%250))
		u, err := net.DialUDP("udp4", &net.UDPAddr{IP: cliIP, Port: 0}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(wantRelayPort)})
		if err != nil {
			t.Fatalf("dial udp %d (%s): %v", i, cliIP, err)
		}
		localUDPPort := uint16(u.LocalAddr().(*net.UDPAddr).Port)
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: cliIP, Port: 0}}
		c, err := dialer.Dial("tcp", s5Addr)
		if err != nil {
			_ = u.Close()
			t.Fatalf("dial tcp %d (%s): %v", i, cliIP, err)
		}
		socks5HandshakeAuth(t, c, "u1", "p1")
		_, _ = c.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, byte(localUDPPort >> 8), byte(localUDPPort)})
		rep, rport := readSocks5ReplyCode(t, c)
		if rep != repSuccess || rport != wantRelayPort {
			_ = c.Close()
			_ = u.Close()
			t.Fatalf("assoc %d reply=(%d, %d), want (0, %d)", i, rep, rport, wantRelayPort)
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
				prevWant := fmt.Sprintf("assoc-%03d-round-%d", cp.id, round-1)
				pkt, err := encodeUDPPacket(dst, []byte(want))
				if err != nil {
					errCh <- err
					return
				}
				var got string
				var rerr error
				for attempt := 0; attempt < 5; attempt++ {
					if _, err := cp.udp.Write(pkt); err != nil {
						errCh <- fmt.Errorf("assoc %d write: %w", cp.id, err)
						return
					}
					_ = cp.udp.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					for {
						n, err := cp.udp.Read(buf)
						if err != nil {
							rerr = err
							break
						}
						_, payload, derr := decodeUDPPacket(buf[:n])
						if derr != nil {
							errCh <- fmt.Errorf("assoc %d decode: %w", cp.id, derr)
							return
						}
						got = string(payload)
						if round > 0 && got == prevWant {
							// 忽略本会话上一轮超时重发导致的迟到重复包，但仍严格禁止任何其他会话的串包
							continue
						}
						rerr = nil
						break
					}
					if rerr == nil {
						break
					}
				}
				if rerr != nil {
					errCh <- fmt.Errorf("assoc %d round %d read: %w", cp.id, round, rerr)
					return
				}
				if got != want {
					errCh <- fmt.Errorf("assoc %d cross-talk: got %q, want %q", cp.id, got, want)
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

// TestADV01_AmbiguousPendingUsesDedicatedPortAndEnforcesPolicyAndLimits 验证 ADV-01：
// 1. 同 IP 两个并发未锁定关联（DST.PORT=0）不会猜测/串用户：第二个自动分配独立临时 UDP 端口（支持可选受控范围）；
// 2. User1 被规则阻断、User2 放行时，User2 即使先发包也不受 User1 规则影响，User1 无法绕过规则；
// 3. pending 超时未锁定自动关闭，且超过每 IP pending 上限时拒绝新关联。
func TestADV01_AmbiguousPendingUsesDedicatedPortAndEnforcesPolicyAndLimits(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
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
	st := stats.New()
	rt := router.New(ob, tracker.New(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rt.SetAccessRules(wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, MatchType: wire.AccessRuleMatchPort, Pattern: fmt.Sprintf("%d", echoPort), Action: wire.AccessRuleActionBlock, UserIDs: []int64{1}},
		},
	})
	rawCfg, _ := json.Marshal(map[string]any{
		"udp":                     true,
		"udp_fallback_port_start": 44100,
		"udp_fallback_port_end":   44110,
	})
	inbIface, err := New(core.InboundConfig{
		Tag: "s5-adv01", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{
			{ID: 1, Username: "u1", Password: "p1"},
			{ID: 2, Username: "u2", Password: "p2"},
		},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inbIface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inbIface.Close()
	inb := inbIface.(*Inbound)

	// User 1 先建立未锁定关联 -> 使用主单端口
	c1, err := net.Dial("tcp", inb.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	socks5HandshakeAuth(t, c1, "u1", "p1")
	_, _ = c1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1, p1 := readSocks5ReplyCode(t, c1)
	if rep1 != repSuccess || int(p1) != inb.UDPRelayPort() {
		t.Fatalf("u1 reply=(%d,%d), want (0,%d)", rep1, p1, inb.UDPRelayPort())
	}

	// User 2 在 User 1 仍未锁定时建立第二个未锁定关联 -> 歧义回退到受控临时端口范围 [44100, 44110]
	c2, err := net.Dial("tcp", inb.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	socks5HandshakeAuth(t, c2, "u2", "p2")
	_, _ = c2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2, p2 := readSocks5ReplyCode(t, c2)
	if rep2 != repSuccess || p2 < 44100 || p2 > 44110 {
		t.Fatalf("u2 ambiguous fallback reply=(%d,%d), want (0, [44100..44110])", rep2, p2)
	}

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}
	u2, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p2)})
	defer u2.Close()
	pkt2, _ := encodeUDPPacket(dst, []byte("u2-allowed"))
	_, _ = u2.Write(pkt2)
	_ = u2.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n2, err := u2.Read(buf)
	if err != nil {
		t.Fatalf("u2 (allowed) should succeed on dedicated fallback port, got err=%v", err)
	}
	_, pay2, _ := decodeUDPPacket(buf[:n2])
	if string(pay2) != "u2-allowed" {
		t.Fatalf("u2 payload=%q, want u2-allowed", string(pay2))
	}

	// User 1（被阻断）发包到主端口，仍被自己规则阻断，无法借用 User 2 关联
	u1, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p1)})
	defer u1.Close()
	pkt1, _ := encodeUDPPacket(dst, []byte("u1-blocked"))
	_, _ = u1.Write(pkt1)
	_ = u1.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := u1.Read(buf); err == nil {
		t.Fatalf("u1 (blocked) unexpectedly bypassed access rule")
	}

	// 验证 pending 超时与每 IP pending 上限
	inb.udpHub.mu.Lock()
	inb.udpHub.pendingTimeout = 80 * time.Millisecond
	inb.udpHub.maxPendingPerIP = 2
	inb.udpHub.mu.Unlock()

	pA, err := inb.udpHub.register(netip.MustParseAddr("198.51.100.10"), 0, 1)
	if err != nil {
		t.Fatalf("register pending 1: %v", err)
	}
	if !inb.udpHub.reserveDedicatedPending(netip.MustParseAddr("198.51.100.10")) {
		t.Fatalf("reserve pending 2 should succeed")
	}
	if inb.udpHub.reserveDedicatedPending(netip.MustParseAddr("198.51.100.10")) {
		t.Fatalf("reserve pending 3 should fail (exceeds maxPendingPerIP=2)")
	}
	inb.udpHub.releaseDedicated(netip.MustParseAddr("198.51.100.10"), true)
	select {
	case <-pA.closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("pending session did not auto-close after pendingTimeout")
	}
}

// TestADV02_ClosedEndpointCooldownBlocksLateDatagramHijack 验证 ADV-02：
// 旧关联关闭后，其端点进入冷却表，迟到数据报不得劫持同 IP 新建的 pending 关联。
func TestADV02_ClosedEndpointCooldownBlocksLateDatagramHijack(t *testing.T) {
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

	// User 1 注册并绑定
	s1, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	u1, _ := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	defer u1.Close()
	pkt1, _ := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte("u1"))
	_, _ = u1.Write(pkt1)
	buf := make([]byte, 128)
	if _, _, err := s1.ReadPacket(buf); err != nil {
		t.Fatal(err)
	}
	// 关闭 s1 -> u1 端口进入冷却表（归属 userID=1）
	_ = s1.Close()

	// 不同用户（userID=2）在同 IP 冷却期内 register 应直接要求独占回退（errAmbiguousPending）
	if _, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0, 2); err != errAmbiguousPending {
		t.Fatalf("different user register during cooldown = %v, want errAmbiguousPending", err)
	}

	// 验证 readLoop 层面对跨用户冷却端点的兜底拦截：手动放入一个 userID=2 的 pending 会话，u1 迟到包必须被丢弃
	s2 := &socks5MuxPacketConn{
		hub:      hub,
		clientIP: netip.MustParseAddr("127.0.0.1"),
		userID:   2,
		rxCh:     make(chan muxUDPPacket, udpMuxSessionQueueCap),
		closed:   make(chan struct{}),
	}
	hub.mu.Lock()
	hub.pending[s2.clientIP] = s2
	hub.pendingCount[s2.clientIP]++
	hub.mu.Unlock()
	defer s2.Close()

	// u1 发送迟到包 -> 必须被跨用户冷却表丢弃，不得锁定 s2
	latePkt, _ := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte("late-u1"))
	_, _ = u1.Write(latePkt)
	time.Sleep(25 * time.Millisecond)

	// u2 真实首包抵达 -> 正常锁定 s2 并收到 u2 载荷
	u2, _ := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	defer u2.Close()
	pkt2, _ := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte("real-u2"))
	_, _ = u2.Write(pkt2)

	n, _, err := s2.ReadPacket(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "real-u2" {
		t.Fatalf("s2 got %q, want real-u2 (late u1 packet must not hijack s2)", string(buf[:n]))
	}
}

// TestADV03_NATRebindOnlyWhenUnambiguous 验证 ADV-03：
// 1. 同 IP 仅存在唯一已锁定关联且静默超过阈值时，允许 NAT 重绑定迁移到新端口；
// 2. 同 IP 存在多个关联（有歧义）时，未知新端口数据报被丢弃，不迁移任何关联。
func TestADV03_NATRebindOnlyWhenUnambiguous(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	hub := newUDPRelayHub(srvConn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	hub.rebindIdleThreshold = 40 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		hub.readLoop()
	}()
	defer func() {
		_ = hub.Close()
		<-done
	}()

	s1, err := hub.register(netip.MustParseAddr("127.0.0.1"), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	uP1, _ := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	defer uP1.Close()
	uP2, _ := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	defer uP2.Close()

	pkt := func(s string) []byte {
		b, _ := encodeUDPPacket(core.Destination{Addr: netip.MustParseAddr("198.51.100.1"), Port: 53}, []byte(s))
		return b
	}
	buf := make([]byte, 128)

	// 1. 绑定到 uP1
	_, _ = uP1.Write(pkt("p1"))
	if _, _, err := s1.ReadPacket(buf); err != nil {
		t.Fatal(err)
	}
	// 等待超过 rebindIdleThreshold -> 无歧义单关联允许迁移到 uP2
	time.Sleep(55 * time.Millisecond)
	_, _ = uP2.Write(pkt("p2-rebound"))
	n, _, err := s1.ReadPacket(buf)
	if err != nil || string(buf[:n]) != "p2-rebound" {
		t.Fatalf("unambiguous NAT rebind failed: got (%q, %v), want p2-rebound", string(buf[:n]), err)
	}
	ap, ok := s1.getRawClientAP()
	if !ok || ap.Port() != uint16(uP2.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatalf("expected migrated port %d, got %v", uP2.LocalAddr().(*net.UDPAddr).Port, ap)
	}

	// 2. 同 IP 再增加第二个关联（N11：同 IP 已有其他关联时走独占回退，dedicatedByIP > 0）
	// 此时同 IP 有 2 个关联，新未知端口 uP3 不得触发重绑定。
	if !hub.reserveDedicatedPending(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("reserveDedicatedPending failed")
	}
	defer hub.releaseDedicated(netip.MustParseAddr("127.0.0.1"), true)

	time.Sleep(55 * time.Millisecond)
	uP3, _ := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	defer uP3.Close()
	_, _ = uP3.Write(pkt("p3-ambiguous"))
	time.Sleep(25 * time.Millisecond)
	select {
	case got := <-s1.rxCh:
		t.Fatalf("ambiguous port p3 unexpectedly migrated s1: %q", string(got.data))
	default:
	}
}

// TestADV01_PortGuardRequiresFallbackRangeOrRejectsAmbiguous 验证 PortGuard 开启时的回退策略：
// 1. 未配置 udp_fallback_port 范围且 PortGuard 开启时，第二个同 IP 歧义未锁定关联直接返回 RFC 1928 repGeneralFailure (0x01)；
// 2. 配置了 udp_fallback_port 范围且 PortGuard 开启时，第二个歧义关联在受控范围内成功建立。
func TestADV01_PortGuardRequiresFallbackRangeOrRejectsAmbiguous(t *testing.T) {
	ob := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(ob, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	// 1. 未配置回退范围 + PortGuard 开启 -> 歧义关联应返回 0x01
	rawNoFB, _ := json.Marshal(map[string]any{"udp": true})
	inb1Iface, err := New(core.InboundConfig{
		Tag: "s5-pg-nofb", Listen: "127.0.0.1", Port: 0, Settings: rawNoFB,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb1Iface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb1Iface.Close()
	inb1 := inb1Iface.(*Inbound)
	inb1.SetRequireAllowedFallbackRange(true)

	c1, err := net.Dial("tcp", inb1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	socks5HandshakeAuth(t, c1, "u1", "p1")
	_, _ = c1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1, p1 := readSocks5ReplyCode(t, c1)
	if rep1 != repSuccess || int(p1) != inb1.UDPRelayPort() {
		t.Fatalf("first assoc reply=(%d,%d), want (0,%d)", rep1, p1, inb1.UDPRelayPort())
	}

	c2, err := net.Dial("tcp", inb1.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	socks5HandshakeAuth(t, c2, "u1", "p1")
	_, _ = c2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2, _ := readSocks5ReplyCode(t, c2)
	if rep2 != repGeneralFailure {
		t.Fatalf("second ambiguous assoc under PortGuard without fallback range got rep=0x%02x, want repGeneralFailure (0x01)", rep2)
	}

	// 2. 配置受控回退范围 + PortGuard 开启 -> 歧义关联在受控范围内成功建立
	rawWithFB, _ := json.Marshal(map[string]any{
		"udp":                     true,
		"udp_fallback_port_start": 44220,
		"udp_fallback_port_end":   44225,
	})
	inb2Iface, err := New(core.InboundConfig{
		Tag: "s5-pg-withfb", Listen: "127.0.0.1", Port: 0, Settings: rawWithFB,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := inb2Iface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inb2Iface.Close()
	inb2 := inb2Iface.(*Inbound)
	inb2.SetRequireAllowedFallbackRange(true)

	c3, _ := net.Dial("tcp", inb2.Addr().String())
	defer c3.Close()
	socks5HandshakeAuth(t, c3, "u1", "p1")
	_, _ = c3.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep3, _ := readSocks5ReplyCode(t, c3)
	if rep3 != repSuccess {
		t.Fatalf("inb2 first assoc rep=%d, want 0", rep3)
	}

	c4, _ := net.Dial("tcp", inb2.Addr().String())
	defer c4.Close()
	socks5HandshakeAuth(t, c4, "u1", "p1")
	_, _ = c4.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep4, p4 := readSocks5ReplyCode(t, c4)
	if rep4 != repSuccess || p4 < 44220 || p4 > 44225 {
		t.Fatalf("inb2 second ambiguous assoc under PortGuard with fallback range got (%d,%d), want (0, [44220..44225])", rep4, p4)
	}
}

// TestN11_SameIPAlwaysDedicatedAndRebindCannotHijackWaitingUser 验证 N11 核心验收场景：
// 1. 同 NAT IP 下 User1 已绑定在共享端口，User2 建立新关联（等待首包）必须走独占端口（共享端口上 1 IP 仅 1 关联）；
// 2. User1 换源端口发包时不得迁移也不得劫持 User2；
// 3. User2 与 User1 各自的上行用户、回包接收者、计费用户三者全部严格正确；
// 4. 显式端口注册不得清除该端点的冷却记录。
func TestN11_SameIPAlwaysDedicatedAndRebindCannotHijackWaitingUser(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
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
	st := stats.New()
	rt := router.New(ob, tracker.New(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})
	inbIface, err := New(core.InboundConfig{
		Tag: "s5-n11", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{
			{ID: 1, Username: "u1", Password: "p1"},
			{ID: 2, Username: "u2", Password: "p2"},
		},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inbIface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inbIface.Close()
	inb := inbIface.(*Inbound)
	inb.udpHub.rebindIdleThreshold = 30 * time.Millisecond

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}
	buf := make([]byte, 2048)

	// 1. User 1 建立关联并锁定到共享端口 p1
	c1, err := net.Dial("tcp", inb.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	socks5HandshakeAuth(t, c1, "u1", "p1")
	_, _ = c1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1, p1 := readSocks5ReplyCode(t, c1)
	if rep1 != repSuccess || int(p1) != inb.UDPRelayPort() {
		t.Fatalf("u1 reply=(%d,%d), want (0,%d)", rep1, p1, inb.UDPRelayPort())
	}
	u1P1, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p1)})
	defer u1P1.Close()
	p1Init, _ := encodeUDPPacket(dst, make([]byte, 300))
	_, _ = u1P1.Write(p1Init)
	_ = u1P1.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := u1P1.Read(buf); err != nil || n != len(p1Init) {
		t.Fatalf("u1 initial echo failed: n=%d err=%v", n, err)
	}

	// 2. 同 NAT IP 下 User 2 建立新关联（等待首包）-> 因同 IP 已有 pinned 关联，必须分配独占端口 p2 != p1
	c2, err := net.Dial("tcp", inb.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	socks5HandshakeAuth(t, c2, "u2", "p2")
	_, _ = c2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2, p2 := readSocks5ReplyCode(t, c2)
	if rep2 != repSuccess || p2 == p1 {
		t.Fatalf("u2 expected dedicated port != %d, got rep=%d port=%d (N11)", p1, rep2, p2)
	}

	// 3. User 1 静默超过 rebindIdleThreshold 后换源端口 u1P2 发包到共享端口 p1 -> 必须被丢弃（不得迁移或劫持 User 2）
	time.Sleep(50 * time.Millisecond)
	u1P2, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p1)})
	defer u1P2.Close()
	rebindPkt, _ := encodeUDPPacket(dst, make([]byte, 400))
	_, _ = u1P2.Write(rebindPkt)
	_ = u1P2.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := u1P2.Read(buf); err == nil {
		t.Fatalf("u1 rebound port unexpectedly succeeded while u2 is active (N11)")
	}

	// 4. User 2 发送首包（500B）到独占端口 p2 -> 正确收到自己的回包
	u2, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(p2)})
	defer u2.Close()
	u2Payload := append([]byte("user2-tag:"), make([]byte, 490)...)
	u2Pkt, _ := encodeUDPPacket(dst, u2Payload)
	_, _ = u2.Write(u2Pkt)
	_ = u2.SetReadDeadline(time.Now().Add(time.Second))
	n2, err := u2.Read(buf)
	if err != nil {
		t.Fatalf("u2 echo failed: %v", err)
	}
	_, got2, err := decodeUDPPacket(buf[:n2])
	if err != nil || string(got2[:10]) != "user2-tag:" || len(got2) != 500 {
		t.Fatalf("u2 got unexpected reply: len=%d err=%v", len(got2), err)
	}

	// 5. User 1 继续用原端点 u1P1 发送 200B -> 正确收到自己的回包
	u1Payload := append([]byte("user1-tag:"), make([]byte, 190)...)
	u1Pkt, _ := encodeUDPPacket(dst, u1Payload)
	_, _ = u1P1.Write(u1Pkt)
	_ = u1P1.SetReadDeadline(time.Now().Add(time.Second))
	n1, err := u1P1.Read(buf)
	if err != nil {
		t.Fatalf("u1 second echo failed: %v", err)
	}
	_, got1, err := decodeUDPPacket(buf[:n1])
	if err != nil || string(got1[:10]) != "user1-tag:" || len(got1) != 200 {
		t.Fatalf("u1 got unexpected reply: len=%d err=%v", len(got1), err)
	}

	// 6. 校验计费归属：User 1 严格为 300+200=500B，User 2 严格为 500B
	time.Sleep(30 * time.Millisecond)
	byUser := map[int64]stats.Item{}
	for _, it := range st.Snapshot() {
		byUser[it.UserID] = it
	}
	if byUser[1].Up != 500 || byUser[1].Down != 500 {
		t.Fatalf("user 1 billing mismatch: got up=%d down=%d, want 500/500 (N11)", byUser[1].Up, byUser[1].Down)
	}
	if byUser[2].Up != 500 || byUser[2].Down != 500 {
		t.Fatalf("user 2 billing mismatch: got up=%d down=%d, want 500/500 (N11)", byUser[2].Up, byUser[2].Down)
	}

	// 7. 验证显式端口注册不得清除冷却记录（不同用户在冷却期内注册该显式端口应走独占且不清除冷却记录）
	_ = c1.Close()
	_ = c2.Close()
	time.Sleep(50 * time.Millisecond)
	u1Port := uint16(u1P1.LocalAddr().(*net.UDPAddr).Port)
	if _, err := inb.udpHub.register(netip.MustParseAddr("127.0.0.1"), u1Port, 2); err != errAmbiguousPending {
		t.Fatalf("different user explicit port register during cooldown should return errAmbiguousPending without clearing cooldown, got %v (N11)", err)
	}
	inb.udpHub.mu.RLock()
	_, stillCooling := inb.udpHub.recentlyClosed[netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), u1Port)]
	inb.udpHub.mu.RUnlock()
	if !stillCooling {
		t.Fatalf("explicit port register must not clear cooldown record (N11)")
	}
}

// TestN25_StopAcceptingHandsOffSharedUDPAndDrainsDedicated 验证 N25：
// 平滑升级交接时，父进程 StopAccepting 立刻停止读取共享 UDP socket 并结束共享端口上的关联（关闭对应 TCP 控制连接），
// 子进程成为共享 UDP socket 的唯一分发者；独占回退端口上的关联留在父进程继续排空。
func TestN25_StopAcceptingHandsOffSharedUDPAndDrainsDedicated(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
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
	parentIface, err := New(core.InboundConfig{
		Tag: "s5-n25", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := parentIface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer parentIface.Close()
	parent := parentIface.(*Inbound)

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}
	buf := make([]byte, 512)

	// 1. Assoc #1 在共享端口上建立并锁定
	cShared, err := net.Dial("tcp", parent.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cShared.Close()
	socks5HandshakeAuth(t, cShared, "u1", "p1")
	_, _ = cShared.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1, pShared := readSocks5ReplyCode(t, cShared)
	if rep1 != repSuccess || int(pShared) != parent.UDPRelayPort() {
		t.Fatalf("shared assoc reply=(%d,%d)", rep1, pShared)
	}
	uShared, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uShared.Close()
	pkt1, _ := encodeUDPPacket(dst, []byte("before-handoff"))
	_, _ = uShared.Write(pkt1)
	_ = uShared.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uShared.Read(buf); err != nil {
		t.Fatalf("shared echo before handoff: %v", err)
	}

	// 2. Assoc #2 同 IP 自动落到独占回退端口 pDed 并锁定
	cDed, err := net.Dial("tcp", parent.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cDed.Close()
	socks5HandshakeAuth(t, cDed, "u1", "p1")
	_, _ = cDed.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2, pDed := readSocks5ReplyCode(t, cDed)
	if rep2 != repSuccess || pDed == pShared {
		t.Fatalf("dedicated assoc reply=(%d,%d)", rep2, pDed)
	}
	uDed, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pDed)})
	defer uDed.Close()
	pktDed1, _ := encodeUDPPacket(dst, []byte("ded-before"))
	_, _ = uDed.Write(pktDed1)
	_ = uDed.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uDed.Read(buf); err != nil {
		t.Fatalf("ded echo before handoff: %v", err)
	}

	// 3. 模拟平滑升级交接：导出共享 UDP FD 给子进程 hub，父进程调用 StopAccepting()
	exported, err := parent.ExportListeners()
	if err != nil {
		t.Fatalf("ExportListeners: %v", err)
	}
	var childUDP *net.UDPConn
	for _, fd := range exported {
		if fd.Network == "udp" {
			pc, ferr := net.FilePacketConn(fd.File)
			_ = fd.File.Close()
			if ferr != nil {
				t.Fatalf("FilePacketConn: %v", ferr)
			}
			childUDP = pc.(*net.UDPConn)
		} else {
			_ = fd.File.Close()
		}
	}
	if childUDP == nil {
		t.Fatal("ExportListeners did not export udp fd")
	}
	childHub := newUDPRelayHub(childUDP, slog.New(slog.NewTextHandler(io.Discard, nil)))
	childDone := make(chan struct{})
	go func() {
		defer close(childDone)
		childHub.readLoop()
	}()
	defer func() {
		_ = childHub.Close()
		<-childDone
	}()

	if err := parent.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting: %v", err)
	}

	// 4. 共享端口上的 Assoc #1 对应的 TCP 控制连接应立即收到 EOF（促客户端重建到子进程）
	_ = cShared.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := cShared.Read(one[:]); err == nil {
		t.Fatalf("expected shared assoc TCP control conn to close on StopAccepting (N25)")
	}

	// 5. 子进程成为共享 UDP socket 唯一分发者：新包连续 10 次全部由 childHub 收到（父进程不再抢读）
	childSess, err := childHub.register(netip.MustParseAddr("127.0.0.1"), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer childSess.Close()
	uChild, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uChild.Close()
	for i := 0; i < 10; i++ {
		msg := fmt.Sprintf("child-%d", i)
		p, _ := encodeUDPPacket(dst, []byte(msg))
		_, _ = uChild.Write(p)
		n, _, rerr := childSess.ReadPacket(buf)
		if rerr != nil || string(buf[:n]) != msg {
			t.Fatalf("child hub missed packet %d: got (%q, %v) (N25)", i, string(buf[:n]), rerr)
		}
	}

	// 6. 独占回退端口上的 Assoc #2 留在父进程正常排空，继续收发 UDP 成功
	pktDed2, _ := encodeUDPPacket(dst, []byte("ded-during-drain"))
	_, _ = uDed.Write(pktDed2)
	_ = uDed.SetReadDeadline(time.Now().Add(time.Second))
	nd, err := uDed.Read(buf)
	if err != nil {
		t.Fatalf("dedicated assoc should keep draining after StopAccepting: %v (N25)", err)
	}
	_, gotDed, err := decodeUDPPacket(buf[:nd])
	if err != nil || string(gotDed) != "ded-during-drain" {
		t.Fatalf("dedicated drain payload mismatch: (%q, %v)", string(gotDed), err)
	}
}

// TestF2_SameUserPortReuseAllowedDuringCooldownAndCrossUserIsolated 验证 f2 冷却表按用户隔离：
// 1. 同一用户关闭关联后 30s 内复用同一本地源端口建立新 pending 关联，首包正常认领不被冷却表误伤；
// 2. 不同用户在同 IP 冷却期内建立新关联，在 register 阶段直接走独占回退（PortGuard 无回退范围时回 0x01）。
func TestF2_SameUserPortReuseAllowedDuringCooldownAndCrossUserIsolated(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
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
	inbIface, err := New(core.InboundConfig{
		Tag: "s5-f2-cooldown", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{
			{ID: 1, Username: "u1", Password: "p1"},
			{ID: 2, Username: "u2", Password: "p2"},
		},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inbIface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer inbIface.Close()
	inb := inbIface.(*Inbound)

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}
	buf := make([]byte, 512)

	// 1. User 1 用固定本地 UDP 端口建立关联并收发一次后关闭 -> 该端点进入 30s 冷却表（userID=1）
	c1, _ := net.Dial("tcp", inb.Addr().String())
	socks5HandshakeAuth(t, c1, "u1", "p1")
	_, _ = c1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1, pShared := readSocks5ReplyCode(t, c1)
	if rep1 != repSuccess {
		t.Fatalf("u1 first assoc rep=%d", rep1)
	}
	uReuse, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uReuse.Close()
	pktA, _ := encodeUDPPacket(dst, []byte("u1-first"))
	_, _ = uReuse.Write(pktA)
	_ = uReuse.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uReuse.Read(buf); err != nil {
		t.Fatalf("u1 first echo: %v", err)
	}
	_ = c1.Close()
	time.Sleep(30 * time.Millisecond)

	// 2. 同一 User 1 立即重新建立 DST.PORT=0 关联并用同一个本地端口 uReuse 发包 -> 必须成功不被冷却表误伤
	c1b, _ := net.Dial("tcp", inb.Addr().String())
	socks5HandshakeAuth(t, c1b, "u1", "p1")
	_, _ = c1b.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep1b, p1b := readSocks5ReplyCode(t, c1b)
	if rep1b != repSuccess || p1b != pShared {
		t.Fatalf("same user re-assoc reply=(%d,%d), want (0,%d)", rep1b, p1b, pShared)
	}
	pktB, _ := encodeUDPPacket(dst, []byte("u1-reused-port"))
	_, _ = uReuse.Write(pktB)
	_ = uReuse.SetReadDeadline(time.Now().Add(time.Second))
	nb, err := uReuse.Read(buf)
	if err != nil {
		t.Fatalf("same user reused port dropped by cooldown: %v", err)
	}
	_, gotB, _ := decodeUDPPacket(buf[:nb])
	if string(gotB) != "u1-reused-port" {
		t.Fatalf("same user reused port payload=%q, want u1-reused-port", string(gotB))
	}
	_ = c1b.Close()
	time.Sleep(30 * time.Millisecond)

	// 3. 不同 User 2 在 User 1 冷却期内同 IP 建立新关联 -> 必须走独占回退端口（p2 != pShared）
	c2, _ := net.Dial("tcp", inb.Addr().String())
	defer c2.Close()
	socks5HandshakeAuth(t, c2, "u2", "p2")
	_, _ = c2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2, p2 := readSocks5ReplyCode(t, c2)
	if rep2 != repSuccess || p2 == pShared {
		t.Fatalf("different user during u1 cooldown got (%d,%d), want dedicated port != %d", rep2, p2, pShared)
	}

	// 4. PortGuard 开启且无回退范围时，不同用户在冷却期内应直接回 0x01
	inb.SetRequireAllowedFallbackRange(true)
	c2pg, _ := net.Dial("tcp", inb.Addr().String())
	defer c2pg.Close()
	socks5HandshakeAuth(t, c2pg, "u2", "p2")
	_, _ = c2pg.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep2pg, _ := readSocks5ReplyCode(t, c2pg)
	if rep2pg != repGeneralFailure {
		t.Fatalf("different user during cooldown under PortGuard without fallback range got 0x%02x, want 0x01", rep2pg)
	}
}

// TestN25_PrepareAndRecoverSwitchoverZeroDualReadAndFallbackRecovery 验证 N25 残余双读消除与失败回退恢复：
// 1. PrepareSwitchover（ExportListeners 之前）即暂停父进程共享 UDP 读循环并关闭共享关联，零双读窗口；
// 2. 暂停期间 ExportListeners 仍可正常导出共享 UDP FD，且独占回退端口上的关联留在父进程排空；
// 3. 子进程启动失败调用 RecoverSwitchover（ResumeSharedUDPAfterSwitchover）后，父进程共享 UDP 端口恢复正常服务。
func TestN25_PrepareAndRecoverSwitchoverZeroDualReadAndFallbackRecovery(t *testing.T) {
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echoConn.Close()
	echoPort := uint16(echoConn.LocalAddr().(*net.UDPAddr).Port)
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
	parentIface, err := New(core.InboundConfig{
		Tag: "s5-n25-rec", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
		Users: []core.User{{ID: 1, Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := parentIface.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer parentIface.Close()
	parent := parentIface.(*Inbound)

	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}
	buf := make([]byte, 512)

	// 1. 建立共享关联与独占回退关联
	cShared, _ := net.Dial("tcp", parent.Addr().String())
	defer cShared.Close()
	socks5HandshakeAuth(t, cShared, "u1", "p1")
	_, _ = cShared.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	_, pShared := readSocks5ReplyCode(t, cShared)
	uShared, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uShared.Close()
	p0, _ := encodeUDPPacket(dst, []byte("pre-pause"))
	_, _ = uShared.Write(p0)
	_ = uShared.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uShared.Read(buf); err != nil {
		t.Fatalf("pre-pause shared echo: %v", err)
	}

	cDed, _ := net.Dial("tcp", parent.Addr().String())
	defer cDed.Close()
	socks5HandshakeAuth(t, cDed, "u1", "p1")
	_, _ = cDed.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	_, pDed := readSocks5ReplyCode(t, cDed)
	uDed, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pDed)})
	defer uDed.Close()
	pd0, _ := encodeUDPPacket(dst, []byte("ded-ok"))
	_, _ = uDed.Write(pd0)
	_ = uDed.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uDed.Read(buf); err != nil {
		t.Fatalf("pre-pause ded echo: %v", err)
	}

	// 2. PrepareSwitchover 阶段（ExportListeners 之前）暂停共享 UDP 读取
	parent.PauseSharedUDPForSwitchover()

	// 共享关联对应的 TCP 控制连接应立即关闭
	_ = cShared.SetReadDeadline(time.Now().Add(time.Second))
	var one [1]byte
	if _, err := cShared.Read(one[:]); err == nil {
		t.Fatalf("expected shared TCP control conn closed on PauseSharedUDPForSwitchover")
	}
	// 暂停期间 ExportListeners 仍可正常导出共享 UDP FD
	exported, err := parent.ExportListeners()
	if err != nil {
		t.Fatalf("ExportListeners while paused: %v", err)
	}
	hasUDP := false
	for _, fd := range exported {
		if fd.Network == "udp" {
			hasUDP = true
		}
		_ = fd.File.Close()
	}
	if !hasUDP {
		t.Fatalf("expected ExportListeners to export UDP fd while paused")
	}
	// 独占回退关联仍在父进程正常工作
	pd1, _ := encodeUDPPacket(dst, []byte("ded-while-paused"))
	_, _ = uDed.Write(pd1)
	_ = uDed.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uDed.Read(buf); err != nil {
		t.Fatalf("ded assoc broken while shared UDP paused: %v", err)
	}
	_ = cDed.Close()
	time.Sleep(30 * time.Millisecond)

	// 3. 模拟子进程启动失败，RecoverSwitchover 调用 ResumeSharedUDPAfterSwitchover 恢复读取
	parent.ResumeSharedUDPAfterSwitchover()

	cRec, _ := net.Dial("tcp", parent.Addr().String())
	defer cRec.Close()
	socks5HandshakeAuth(t, cRec, "u1", "p1")
	_, _ = cRec.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	repRec, pRec := readSocks5ReplyCode(t, cRec)
	if repRec != repSuccess || pRec != pShared {
		t.Fatalf("recovered assoc reply=(%d,%d), want (0,%d)", repRec, pRec, pShared)
	}
	uRec, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pRec)})
	defer uRec.Close()
	pRecPkt, _ := encodeUDPPacket(dst, []byte("recovered-ok"))
	_, _ = uRec.Write(pRecPkt)
	_ = uRec.SetReadDeadline(time.Now().Add(time.Second))
	nr, err := uRec.Read(buf)
	if err != nil {
		t.Fatalf("recovered shared UDP echo failed: %v", err)
	}
	_, gotRec, _ := decodeUDPPacket(buf[:nr])
	if string(gotRec) != "recovered-ok" {
		t.Fatalf("recovered payload=%q, want recovered-ok", string(gotRec))
	}
	_ = cRec.Close()

	// 4. 关键回归：ExportListeners（会清除共享文件描述的 O_NONBLOCK）+ Resume 后，
	//    再次执行 PauseSharedUDPForSwitchover 必须能立刻唤醒并退出 readLoop（不卡死）。
	pauseDone := make(chan struct{})
	go func() {
		defer close(pauseDone)
		parent.PauseSharedUDPForSwitchover()
	}()
	select {
	case <-pauseDone:
	case <-time.After(2 * time.Second):
		t.Fatal("second PauseSharedUDPForSwitchover hung after ExportListeners + Resume (O_NONBLOCK not restored)")
	}
	parent.ResumeSharedUDPAfterSwitchover()
}
