package ss2022

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"testing"

	shadowsocks "github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

type fakeRemoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeRemoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func testRandKey(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func unreachableLocalPort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	_ = ln.Close()
	return port
}

func newTestBlockerWithAutoWatch(t *testing.T) *ipblock.Blocker {
	t.Helper()
	b := ipblock.New("")
	if _, err := b.Apply(wire.IPBlockApply{
		Revision:  1,
		AutoWatch: true,
	}); err != nil {
		t.Fatalf("apply blocker: %v", err)
	}
	return b
}

func TestSS2022AuthSuccessRelayFailDoesNotRecordAuthFail(t *testing.T) {
	closedPort := unreachableLocalPort(t)
	publicRemote := &net.TCPAddr{IP: net.ParseIP("203.0.113.88"), Port: 45678}

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	rt := router.New(out, tr, st, slog.Default())

	t.Run("aes-128-gcm multi-user", func(t *testing.T) {
		blocker := newTestBlockerWithAutoWatch(t)
		rt.SetIPBlocker(blocker)

		serverKey := testRandKey(t, 16)
		userKey := testRandKey(t, 16)
		settings, _ := json.Marshal(wire.SS2022Settings{
			Method:    "2022-blake3-aes-128-gcm",
			ServerKey: serverKey,
		})
		rawInb, err := New(core.InboundConfig{
			Tag:      "ss-aes",
			Protocol: wire.ProtoSS2022,
			Listen:   "127.0.0.1",
			Port:     18388,
			Settings: settings,
			Users:    []core.User{{ID: 1, Key: userKey}},
		}, core.Env{Handler: rt, Logger: slog.Default()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		inb := rawInb.(*Inbound)
		inb.ipBlocker.Store(blocker)

		// 1. 认证成功但目标端口不可达：不得计入认证失败。
		srvConn, cliConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.handleTCPConn(context.Background(), &fakeRemoteAddrConn{Conn: srvConn, remote: publicRemote})
		}()

		cli, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", serverKey+":"+userKey, nil)
		if err != nil {
			t.Fatalf("client init: %v", err)
		}
		dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), closedPort)
		sc := cli.DialEarlyConn(cliConn, dst)
		_, _ = sc.Write([]byte("hello-unreachable"))
		_ = cliConn.Close()
		<-done

		if rep, ok := blocker.DrainReport(); ok && len(rep.Failures) > 0 {
			t.Fatalf("expected 0 auth fails after successful auth with unreachable target, got %+v", rep.Failures)
		}

		// 2. 认证失败（错误密文/乱码）：必须计入 1 次认证失败。
		srvConn2, cliConn2 := net.Pipe()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			inb.handleTCPConn(context.Background(), &fakeRemoteAddrConn{Conn: srvConn2, remote: publicRemote})
		}()
		_, _ = cliConn2.Write([]byte("not-a-valid-ss2022-handshake-payload-0123456789abcdef"))
		_ = cliConn2.Close()
		<-done2

		rep, ok := blocker.DrainReport()
		if !ok || len(rep.Failures) != 1 || rep.Failures[0].IP != "203.0.113.88" || rep.Failures[0].Count != 1 {
			t.Fatalf("expected 1 auth fail for 203.0.113.88, got ok=%v rep=%+v", ok, rep)
		}
	})

	t.Run("chacha20 per-user", func(t *testing.T) {
		blocker := newTestBlockerWithAutoWatch(t)
		rt.SetIPBlocker(blocker)

		userKey := testRandKey(t, 32)
		settings, _ := json.Marshal(wire.SS2022Settings{
			Method: methodChacha20,
		})
		rawInb, err := New(core.InboundConfig{
			Tag:      "ss-chacha",
			Protocol: wire.ProtoSS2022,
			Listen:   "127.0.0.1",
			Port:     0,
			Settings: settings,
			Users:    []core.User{{ID: 2, Key: userKey, Port: 18389}},
		}, core.Env{Handler: rt, Logger: slog.Default()})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		inb := rawInb.(*Inbound)
		inb.ipBlocker.Store(blocker)

		svc, err := shadowaead_2022.NewServiceWithPassword(
			methodChacha20,
			userKey,
			udpTimeoutSec,
			&singleUserHandler{inb: inb, userID: 2},
			nil,
		)
		if err != nil {
			t.Fatalf("init chacha20 svc: %v", err)
		}
		ul := &userListener{
			inb:    inb,
			userID: 2,
			port:   18389,
			key:    userKey,
			svc:    svc,
		}

		// 1. 认证成功但目标不可达：不得计入认证失败。
		srvConn, cliConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			ul.handleTCPConn(context.Background(), &fakeRemoteAddrConn{Conn: srvConn, remote: publicRemote})
		}()

		cli, err := shadowaead_2022.NewWithPassword(methodChacha20, userKey, nil)
		if err != nil {
			t.Fatalf("client init: %v", err)
		}
		dst := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), closedPort)
		sc := cli.DialEarlyConn(cliConn, dst)
		_, _ = sc.Write([]byte("hello-chacha-unreachable"))
		_ = cliConn.Close()
		<-done

		if rep, ok := blocker.DrainReport(); ok && len(rep.Failures) > 0 {
			t.Fatalf("expected 0 auth fails for chacha20 post-auth dial error, got %+v", rep.Failures)
		}

		// 2. 认证成功后即使 svc.NewConnection 返回非 nil 错误，也不得计入认证失败。
		ulErrAfterAuth := &userListener{
			inb:    inb,
			userID: 2,
			port:   18389,
			key:    userKey,
			svc:    &postAuthErrService{Service: svc, handler: &singleUserHandler{inb: inb, userID: 2}},
		}
		srvConnErr, cliConnErr := net.Pipe()
		doneErr := make(chan struct{})
		go func() {
			defer close(doneErr)
			ulErrAfterAuth.handleTCPConn(context.Background(), &fakeRemoteAddrConn{Conn: srvConnErr, remote: publicRemote})
		}()
		_, _ = cliConnErr.Write([]byte("trigger-read-then-auth-then-relay-err"))
		_ = cliConnErr.Close()
		<-doneErr
		if rep, ok := blocker.DrainReport(); ok && len(rep.Failures) > 0 {
			t.Fatalf("expected 0 auth fails when error occurs after handler auth, got %+v", rep.Failures)
		}

		// 3. 认证失败（错误密文/乱码）：必须计入 1 次认证失败。
		srvConn2, cliConn2 := net.Pipe()
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			ul.handleTCPConn(context.Background(), &fakeRemoteAddrConn{Conn: srvConn2, remote: publicRemote})
		}()
		_, _ = cliConn2.Write([]byte("invalid-chacha20-header-payload-0123456789abcdef0123456789"))
		_ = cliConn2.Close()
		<-done2

		rep, ok := blocker.DrainReport()
		if !ok || len(rep.Failures) != 1 || rep.Failures[0].IP != "203.0.113.88" || rep.Failures[0].Count != 1 {
			t.Fatalf("expected 1 chacha20 auth fail for 203.0.113.88, got ok=%v rep=%+v", ok, rep)
		}
	})
}

type postAuthErrService struct {
	shadowsocks.Service
	handler shadowsocks.Handler
}

func (s *postAuthErrService) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	buf := make([]byte, 8)
	_, _ = conn.Read(buf)
	// 先调用 handler（标记已认证），再模拟转发阶段返回错误
	_ = s.handler.NewConnection(ctx, conn, metadata)
	return errors.New("simulated post-auth relay error")
}
