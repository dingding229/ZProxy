package socks5_test

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/proto/socks5"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

// TestH07_UDPAssociateUnblocksOnInboundClose 验证 SOCKS5 Inbound.Close() 取消 ctx 时，
// 即使客户端故意保持 TCP 控制连接不关闭，handleUDPAssociate 也能立即退出而非永久阻塞。
func TestH07_UDPAssociateUnblocksOnInboundClose(t *testing.T) {
	inb, addr, _ := startSocks5TestEnv(t, []core.User{
		{ID: 1, Name: "alice", Username: "u1", Password: "p1"},
	}, true)

	ctrl, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer ctrl.Close()

	if status := socks5Auth(t, ctrl, "u1", "p1"); status != 0x00 {
		t.Fatalf("auth failed: %d", status)
	}
	// 发送 UDP ASSOCIATE (0x03) 0.0.0.0:0
	if _, err := ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("write udp associate: %v", err)
	}
	var resp [10]byte
	if _, err := io.ReadFull(ctrl, resp[:]); err != nil {
		t.Fatalf("read udp associate resp: %v", err)
	}
	if resp[1] != 0x00 {
		t.Fatalf("udp associate rejected: rep=%d", resp[1])
	}

	// 客户端刻意不关闭 ctrl；调用 inb.Close() 必须在 2 秒内完成（旧代码会永久卡在 inb.wg.Wait()）。
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- inb.Close()
	}()

	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Inbound.Close() hung while UDP ASSOCIATE TCP control conn stayed open (H07)")
	}
}

// TestL10_EmptyDomainRejected 验证 ATYP=0x03 且 dlen=0 的空域名请求被拒绝。
func TestL10_EmptyDomainRejected(t *testing.T) {
	out := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	blocker := ipblock.New("")
	_, _ = blocker.Apply(wire.IPBlockApply{Revision: 1, AutoWatch: true})

	rawInb, err := socks5.New(core.InboundConfig{
		Tag:      "socks-l10",
		Protocol: wire.ProtoSocks5,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: []byte(`{"udp":false}`),
		Users:    []core.User{{ID: 1, Name: "alice", Username: "u1", Password: "p1"}},
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("new socks5: %v", err)
	}
	inb := rawInb.(*socks5.Inbound)
	ctx := ipblock.WithBlocker(context.Background(), blocker)
	if err := inb.Start(ctx); err != nil {
		t.Fatalf("start socks5: %v", err)
	}
	defer inb.Close()
	addr := inb.Addr().String()

	// 成功认证 + 发送空域名 CONNECT 请求（ATYP=0x03, dlen=0, port=80）
	cOK, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial ok: %v", err)
	}
	defer cOK.Close()
	if st := socks5Auth(t, cOK, "u1", "p1"); st != 0x00 {
		t.Fatalf("expected auth ok, got %d", st)
	}
	_, _ = cOK.Write([]byte{0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50})
	var rep [10]byte
	_ = cOK.SetReadDeadline(time.Now().Add(time.Second))
	n, _ := io.ReadFull(cOK, rep[:])
	if n >= 2 && rep[1] == 0x00 {
		t.Fatalf("expected empty domain CONNECT to be rejected, got rep=0x00")
	}
}
