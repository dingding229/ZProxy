package socks5

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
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

// TestM22_UDPAssociateUsesControlledRelayPortPool 验证 M22：UDP ASSOCIATE 仅在受控端口池内分配中继端口。
func TestM22_UDPAssociateUsesControlledRelayPortPool(t *testing.T) {
	rt := router.New(direct.New(direct.Config{}), tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{
		"udp":                  true,
		"udp_relay_port_start": 41100,
		"udp_relay_port_end":   41120,
	})
	inb, err := New(core.InboundConfig{
		Tag:      "s5-m22",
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
	if port < 41100 || port > 41120 {
		t.Fatalf("udp relay port %d outside controlled pool [41100, 41120] (M22)", port)
	}
}

// TestM23_UDPAssociateValidatesBeforeBindAndLocksEndpoint 验证 M23：
// 1. 畸形 UDP 报文不得绑定 clientAddr；
// 2. 首个合法报文锁定客户端来源端口；
// 3. 同 IP 不同端口的后续报文被丢弃且不得覆盖已锁定的 clientAddr。
func TestM23_UDPAssociateValidatesBeforeBindAndLocksEndpoint(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()

	pc := &socks5PacketConn{
		conn:     srvConn,
		clientIP: netip.MustParseAddr("127.0.0.1"),
	}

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
	goodPort := cGood.LocalAddr().(*net.UDPAddr).Port
	pc.mu.RLock()
	locked := pc.clientAddr
	pc.mu.RUnlock()
	if locked == nil || locked.Port != goodPort {
		t.Fatalf("expected locked port %d, got %v (M23)", goodPort, locked)
	}

	// 2. 同 IP 不同端口 cHijack 发合法报文，不得被接受也不得覆盖 locked
	_, _ = cHijack.Write(hijackPkt)
	time.Sleep(15 * time.Millisecond)
	_, _ = cGood.Write(validPkt)

	n, _, err = pc.ReadPacket(buf)
	if err != nil {
		t.Fatalf("second ReadPacket: %v", err)
	}
	if string(buf[:n]) != "ok" {
		t.Fatalf("received hijacked packet %q from different port (M23)", string(buf[:n]))
	}
	pc.mu.RLock()
	lockedAfter := pc.clientAddr
	pc.mu.RUnlock()
	if lockedAfter.Port != goodPort {
		t.Fatalf("locked port overwritten to %d, want %d (M23)", lockedAfter.Port, goodPort)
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

// TestC03_C05_ConnectConnSyscallAndUDPPoolBounds 验证 C-03（SyscallConn/UnwrapNetConn）与 C-05（默认 16 端口与 1024 跨度上限）。
func TestC03_C05_ConnectConnSyscallAndUDPPoolBounds(t *testing.T) {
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

	// C-05: 默认池为 16 个端口，且拒绝跨度 > 1024 的配置
	s, e := DefaultUDPRelayPortRange()
	if e-s+1 != 16 {
		t.Fatalf("default UDP relay pool span = %d, want 16 (C-05)", e-s+1)
	}
	badCfg, _ := json.Marshal(map[string]any{
		"udp":                  true,
		"udp_relay_port_start": 1024,
		"udp_relay_port_end":   65535,
	})
	if _, _, err := ResolveUDPRelayPortRange(badCfg); err == nil {
		t.Fatalf("expected error for UDP relay pool span > %d (C-05)", MaxUDPRelayPortSpan)
	}
}
