package ss2022_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/ss2022"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func randKey(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func startTCPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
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
	return netip.MustParseAddrPort(ln.Addr().String())
}

func startUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(b[:n], from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

func tcpRoundTrip(t *testing.T, method, serverAddr, serverKey, userKey string, echoAP netip.AddrPort, msg []byte) error {
	t.Helper()
	cli, err := shadowaead_2022.NewWithPassword(method, serverKey+":"+userKey, nil)
	if err != nil {
		return err
	}
	raw, err := net.DialTimeout("tcp", serverAddr, 3*time.Second)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

	dst := M.SocksaddrFrom(echoAP.Addr(), echoAP.Port())
	sc := cli.DialEarlyConn(raw, dst)
	if _, err := sc.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("tcp echo mismatch: got %q, want %q", got, msg)
	}
	return nil
}

func udpRoundTrip(t *testing.T, method, serverAddr, serverKey, userKey string, echoAP netip.AddrPort, msg []byte) error {
	t.Helper()
	cli, err := shadowaead_2022.NewWithPassword(method, serverKey+":"+userKey, nil)
	if err != nil {
		return err
	}
	uaddr, err := net.ResolveUDPAddr("udp4", serverAddr)
	if err != nil {
		return err
	}
	raw, err := net.DialUDP("udp4", nil, uaddr)
	if err != nil {
		return err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

	pc := cli.DialPacketConn(raw)
	defer pc.Close()

	dst := M.SocksaddrFrom(echoAP.Addr(), echoAP.Port())
	wb := buf.NewSize(1024 + len(msg) + 1024)
	wb.Resize(1024, 0)
	_, _ = wb.Write(msg)
	if err := pc.WritePacket(wb, dst); err != nil {
		wb.Release()
		return err
	}

	rb := buf.NewPacket()
	defer rb.Release()
	if _, err := pc.ReadPacket(rb); err != nil {
		return err
	}
	if !bytes.Equal(rb.Bytes(), msg) {
		t.Fatalf("udp echo mismatch: got %q, want %q", rb.Bytes(), msg)
	}
	return nil
}

func waitStats(t *testing.T, st *stats.Stats, want map[int64][2]uint64) {
	t.Helper()
	got := make(map[int64]stats.Item, len(want))
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, it := range st.Snapshot() {
			cur := got[it.UserID]
			cur.UserID = it.UserID
			cur.InboundTag = it.InboundTag
			cur.Up += it.Up
			cur.Down += it.Down
			got[it.UserID] = cur
		}
		allReady := true
		for uid, exp := range want {
			if got[uid].Up < exp[0] || got[uid].Down < exp[1] {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for uid, exp := range want {
		if got[uid].Up != exp[0] || got[uid].Down != exp[1] {
			t.Fatalf("user %d stats mismatch: got %+v, want Up=%d Down=%d", uid, got[uid], exp[0], exp[1])
		}
	}
}

func TestSS2022MultiUserTCPUDPAndUpdateUsers(t *testing.T) {
	methods := []struct {
		name   string
		keyLen int
	}{
		{"2022-blake3-aes-128-gcm", 16},
		{"2022-blake3-aes-256-gcm", 32},
	}

	tcpEcho := startTCPEcho(t)
	udpEcho := startUDPEcho(t)

	for _, mc := range methods {
		t.Run(mc.name, func(t *testing.T) {
			serverKey := randKey(t, mc.keyLen)
			u1Key := randKey(t, mc.keyLen)
			u2Key := randKey(t, mc.keyLen)
			badKey := randKey(t, mc.keyLen)

			out := direct.New(direct.Config{BlockPrivateIP: false})
			tr := tracker.New()
			st := stats.New()
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			rt := router.New(out, tr, st, log)

			settingsJSON, _ := json.Marshal(wire.SS2022Settings{
				Method:    mc.name,
				ServerKey: serverKey,
				UDP:       true,
			})
			rawInb, err := ss2022.New(core.InboundConfig{
				Tag:      "ss-test",
				Protocol: wire.ProtoSS2022,
				Listen:   "127.0.0.1",
				Port:     0,
				Settings: settingsJSON,
				Users: []core.User{
					{ID: 101, Name: "u1", Key: u1Key},
					{ID: 202, Name: "u2", Key: u2Key},
				},
			}, core.Env{Handler: rt, Logger: log})
			if err != nil {
				t.Fatalf("new ss2022: %v", err)
			}
			inb := rawInb.(*ss2022.Inbound)
			if err := inb.Start(context.Background()); err != nil {
				t.Fatalf("start ss2022: %v", err)
			}
			defer inb.Close()

			addr := inb.Addr().String()
			if inb.UDPAddr() == nil {
				t.Fatalf("expected UDP listener when udp=true")
			}

			// 1. 两个用户各自 TCP 往返正确，计数归属正确
			msg1 := bytes.Repeat([]byte("1"), 1234)
			msg2 := bytes.Repeat([]byte("2"), 2345)
			if err := tcpRoundTrip(t, mc.name, addr, serverKey, u1Key, tcpEcho, msg1); err != nil {
				t.Fatalf("u1 tcp failed: %v", err)
			}
			if err := tcpRoundTrip(t, mc.name, addr, serverKey, u2Key, tcpEcho, msg2); err != nil {
				t.Fatalf("u2 tcp failed: %v", err)
			}
			waitStats(t, st, map[int64][2]uint64{
				101: {1234, 1234},
				202: {2345, 2345},
			})

			// 2. 错误密钥被拒绝
			if err := tcpRoundTrip(t, mc.name, addr, serverKey, badKey, tcpEcho, []byte("nope")); err == nil {
				t.Fatalf("expected bad key to be rejected")
			}

			// 3. UDP 往返正确且统计归属正确
			umsg1 := []byte("udp-user-1-payload")
			umsg2 := []byte("udp-user-2-longer-payload")
			if err := udpRoundTrip(t, mc.name, addr, serverKey, u1Key, udpEcho, umsg1); err != nil {
				t.Fatalf("u1 udp failed: %v", err)
			}
			if err := udpRoundTrip(t, mc.name, addr, serverKey, u2Key, udpEcho, umsg2); err != nil {
				t.Fatalf("u2 udp failed: %v", err)
			}
			waitStats(t, st, map[int64][2]uint64{
				101: {uint64(len(umsg1)), uint64(len(umsg1))},
				202: {uint64(len(umsg2)), uint64(len(umsg2))},
			})

			// 4. UpdateUsers 移除 u1 后，u1 新连接被拒，u2 不受影响
			if err := inb.UpdateUsers([]core.User{{ID: 202, Name: "u2", Key: u2Key}}); err != nil {
				t.Fatalf("UpdateUsers: %v", err)
			}
			if err := tcpRoundTrip(t, mc.name, addr, serverKey, u1Key, tcpEcho, []byte("removed")); err == nil {
				t.Fatalf("expected removed user u1 to be rejected")
			}
			if err := tcpRoundTrip(t, mc.name, addr, serverKey, u2Key, tcpEcho, []byte("still-ok")); err != nil {
				t.Fatalf("expected remaining user u2 to work: %v", err)
			}
		})
	}
}

func TestSS2022UDPDisabledHasNoUDPListener(t *testing.T) {
	serverKey := randKey(t, 16)
	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		UDP:       false,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-no-udp",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new ss2022: %v", err)
	}
	inb := rawInb.(*ss2022.Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start ss2022: %v", err)
	}
	defer inb.Close()

	if inb.UDPAddr() != nil {
		t.Fatalf("expected nil UDPAddr when udp=false, got %v", inb.UDPAddr())
	}
}

type delayedUDPEchoHandler struct {
	gotPkt chan struct{}
	unblock chan struct{}
}

func (h *delayedUDPEchoHandler) HandleTCP(_ context.Context, _ core.Metadata, conn net.Conn) {
	_ = conn.Close()
}

func (h *delayedUDPEchoHandler) HandlePacket(_ context.Context, _ core.Metadata, pc core.PacketConn) {
	defer pc.Close()
	b := make([]byte, 2048)
	n, dst, err := pc.ReadPacket(b)
	if err != nil {
		return
	}
	close(h.gotPkt)
	<-h.unblock
	_, _ = pc.WritePacket(b[:n], dst)
}

func TestStopAcceptingPreservesInFlightUDPReply(t *testing.T) {
	serverKey := randKey(t, 16)
	userKey := randKey(t, 16)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	h := &delayedUDPEchoHandler{
		gotPkt:  make(chan struct{}),
		unblock: make(chan struct{}),
	}
	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		UDP:       true,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-udp-drain",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
		Users:    []core.User{{ID: 1, Key: userKey}},
	}, core.Env{Handler: h, Logger: log})
	if err != nil {
		t.Fatalf("new ss2022: %v", err)
	}
	inb := rawInb.(*ss2022.Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start ss2022: %v", err)
	}
	defer inb.Close()

	// 在客户端发送 1 个 UDP 探测包，待服务端读入但尚未回包时调用 StopAccepting()
	errCh := make(chan error, 1)
	go func() {
		errCh <- udpRoundTrip(t, "2022-blake3-aes-128-gcm", inb.UDPAddr().String(), serverKey, userKey, netip.MustParseAddrPort("127.0.0.1:8081"), []byte("PING"))
	}()

	select {
	case <-h.gotPkt:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for server to receive UDP packet")
	}

	if err := inb.StopAccepting(); err != nil {
		t.Fatalf("StopAccepting: %v", err)
	}
	// 放行在途回包，应能经 udpConn 正常写回客户端
	close(h.unblock)

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("in-flight UDP reply was lost after StopAccepting: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for in-flight UDP reply")
	}
}
