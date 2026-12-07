package ss2022_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"zproxy/internal/core"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/ss2022"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func gen32BKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func freeTCPUDPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func TestSS2022Chacha20PerUserPorts(t *testing.T) {
	// 启动 TCP echo
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	echoAddr := M.SocksaddrFromNet(tcpLn.Addr())

	st := stats.New()
	tr := tracker.New()
	out := direct.New(direct.Config{BlockPrivateIP: false})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	p1 := freeTCPUDPPort(t)
	p2 := freeTCPUDPPort(t)
	k1 := gen32BKey(t)
	k2 := gen32BKey(t)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:         "2022-blake3-chacha20-poly1305",
		UDP:            true,
		PortRangeStart: 20000,
		PortRangeEnd:   20010,
	})

	inbIface, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-chacha-test",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
		Users: []core.User{
			{ID: 10, Name: "u1", Key: k1, Port: p1},
			{ID: 20, Name: "u2", Key: k2, Port: p2},
		},
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new chacha20 inbound: %v", err)
	}
	inb := inbIface.(*ss2022.Inbound)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := inb.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer inb.Close()

	dialAndEcho := func(port int, key, msg string) error {
		method, err := shadowaead_2022.NewWithPassword("2022-blake3-chacha20-poly1305", key, nil)
		if err != nil {
			return err
		}
		raw, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}).String(), 2*time.Second)
		if err != nil {
			return err
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
		c, err := method.DialConn(raw, echoAddr)
		if err != nil {
			return err
		}
		if _, err := c.Write([]byte(msg)); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != msg {
			return io.ErrUnexpectedEOF
		}
		return nil
	}

	// 1. 两个用户各自在独立端口上用各自 32B 密钥互通
	if err := dialAndEcho(p1, k1, "hello-chacha-user-1"); err != nil {
		t.Fatalf("user 1 tcp echo failed: %v", err)
	}
	if err := dialAndEcho(p2, k2, "hello-chacha-user-2"); err != nil {
		t.Fatalf("user 2 tcp echo failed: %v", err)
	}
	// 错密钥失败
	if err := dialAndEcho(p1, k2, "wrong-key"); err == nil {
		t.Fatal("expected wrong key on port 1 to fail")
	}

	time.Sleep(50 * time.Millisecond)
	snap := st.Snapshot()
	byUser := map[int64]uint64{}
	for _, it := range snap {
		byUser[it.UserID] += it.Up + it.Down
	}
	if byUser[10] == 0 || byUser[20] == 0 {
		t.Fatalf("expected non-zero stats for both users, got %+v", byUser)
	}

	// 2. 增量 UpdateUsers：移除 u1（p1 停止监听），u2 保持可用且更换新密钥生效
	k2New := gen32BKey(t)
	if err := inb.UpdateUsers([]core.User{{ID: 20, Name: "u2", Key: k2New, Port: p2}}); err != nil {
		t.Fatalf("UpdateUsers: %v", err)
	}
	if inb.UserAddr(10) != nil {
		t.Fatal("expected user 10 listener closed")
	}
	if err := dialAndEcho(p2, k2, "old-key"); err == nil {
		t.Fatal("expected old key for u2 to fail")
	}
	if err := dialAndEcho(p2, k2New, "new-key-ok"); err != nil {
		t.Fatalf("expected new key for u2 to succeed: %v", err)
	}
}
