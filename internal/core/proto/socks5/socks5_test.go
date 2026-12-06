package socks5_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/socks5"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func startSocks5TestEnv(t *testing.T, users []core.User, udp bool) (*socks5.Inbound, string, *stats.Stats) {
	t.Helper()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settings := `{"udp":false}`
	if udp {
		settings = `{"udp":true}`
	}
	rawInb, err := socks5.New(core.InboundConfig{
		Tag:      "socks-test",
		Protocol: wire.ProtoSocks5,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: []byte(settings),
		Users:    users,
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new socks5: %v", err)
	}
	inb := rawInb.(*socks5.Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start socks5: %v", err)
	}
	t.Cleanup(func() { _ = inb.Close() })
	return inb, inb.Addr().String(), st
}

func socks5Auth(t *testing.T, conn net.Conn, user, pass string) byte {
	t.Helper()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("write methods: %v", err)
	}
	var mresp [2]byte
	if _, err := io.ReadFull(conn, mresp[:]); err != nil {
		t.Fatalf("read method resp: %v", err)
	}
	if mresp != [2]byte{0x05, 0x02} {
		t.Fatalf("unexpected method resp: %v", mresp)
	}
	req := make([]byte, 0, 3+len(user)+len(pass))
	req = append(req, 0x01, byte(len(user)))
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	var aresp [2]byte
	if _, err := io.ReadFull(conn, aresp[:]); err != nil {
		t.Fatalf("read auth resp: %v", err)
	}
	return aresp[1]
}

func TestSocks5AuthConnectUDPAndUpdateUsers(t *testing.T) {
	inb, addr, _ := startSocks5TestEnv(t, []core.User{
		{ID: 1, Name: "alice", Username: "u1", Password: "p1"},
	}, true)

	// 1. 拒绝无认证方式 (0x00)
	c0, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = c0.Write([]byte{0x05, 0x01, 0x00})
	var resp0 [2]byte
	if _, err := io.ReadFull(c0, resp0[:]); err != nil || resp0 != [2]byte{0x05, 0xFF} {
		t.Fatalf("expected 0x05 0xFF for no-auth, got %v err=%v", resp0, err)
	}
	_ = c0.Close()

	// 2. 错误密码认证失败
	cBad, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if status := socks5Auth(t, cBad, "u1", "wrong"); status == 0x00 {
		t.Fatalf("expected auth failure for wrong password")
	}
	_ = cBad.Close()

	// 3. CONNECT 到本地 TCP echo 服务
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAP := netip.MustParseAddrPort(echoLn.Addr().String())

	cTCP, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer cTCP.Close()
	if status := socks5Auth(t, cTCP, "u1", "p1"); status != 0x00 {
		t.Fatalf("expected auth success, got %d", status)
	}
	a4 := echoAP.Addr().As4()
	req := []byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], 0, 0}
	binary.BigEndian.PutUint16(req[8:10], echoAP.Port())
	if _, err := cTCP.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(cTCP, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("connect reply failed: %v err=%v", rep, err)
	}
	msg := []byte("hello-socks5-tcp")
	if _, err := cTCP.Write(msg); err != nil {
		t.Fatalf("write msg: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cTCP, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo mismatch: got=%q err=%v", got, err)
	}
	_ = cTCP.Close()

	// 4. UDP ASSOCIATE 往返测试
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], from)
		}
	}()
	udpEchoAP := netip.MustParseAddrPort(udpEcho.LocalAddr().String())

	cCtrl, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial ctrl: %v", err)
	}
	defer cCtrl.Close()
	if status := socks5Auth(t, cCtrl, "u1", "p1"); status != 0x00 {
		t.Fatalf("udp auth failed: %d", status)
	}
	// CMD=0x03 UDP ASSOCIATE
	if _, err := cCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("write udp assoc: %v", err)
	}
	var urep [10]byte
	if _, err := io.ReadFull(cCtrl, urep[:]); err != nil || urep[1] != 0x00 {
		t.Fatalf("udp assoc reply failed: %v err=%v", urep, err)
	}
	relayPort := binary.BigEndian.Uint16(urep[8:10])
	relayAddr := &net.UDPAddr{IP: net.IP(urep[4:8]), Port: int(relayPort)}

	uCli, err := net.DialUDP("udp4", nil, relayAddr)
	if err != nil {
		t.Fatalf("dial udp relay: %v", err)
	}
	defer uCli.Close()
	_ = uCli.SetDeadline(time.Now().Add(3 * time.Second))

	ua4 := udpEchoAP.Addr().As4()
	udpPayload := []byte("hello-socks5-udp")
	pkt := make([]byte, 0, 10+len(udpPayload))
	pkt = append(pkt, 0, 0, 0, 0x01, ua4[0], ua4[1], ua4[2], ua4[3], 0, 0)
	binary.BigEndian.PutUint16(pkt[8:10], udpEchoAP.Port())
	pkt = append(pkt, udpPayload...)
	if _, err := uCli.Write(pkt); err != nil {
		t.Fatalf("write udp pkt: %v", err)
	}
	rbuf := make([]byte, 2048)
	rn, err := uCli.Read(rbuf)
	if err != nil {
		t.Fatalf("read udp reply: %v", err)
	}
	if rn < 10 || !bytes.Equal(rbuf[10:rn], udpPayload) {
		t.Fatalf("udp echo mismatch: %q", rbuf[:rn])
	}
	_ = cCtrl.Close()

	// 5. UpdateUsers 后旧用户无法登录，新用户可以登录
	if err := inb.UpdateUsers([]core.User{{ID: 2, Name: "bob", Username: "u2", Password: "p2"}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	cOld, _ := net.Dial("tcp", addr)
	if status := socks5Auth(t, cOld, "u1", "p1"); status == 0x00 {
		t.Fatalf("old user u1 should be rejected after UpdateUsers")
	}
	_ = cOld.Close()

	cNew, _ := net.Dial("tcp", addr)
	if status := socks5Auth(t, cNew, "u2", "p2"); status != 0x00 {
		t.Fatalf("new user u2 should succeed after UpdateUsers")
	}
	_ = cNew.Close()
}
