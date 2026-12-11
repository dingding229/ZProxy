package ss2022

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/ipblock"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
	"zproxy/internal/wire"
)

func buildProxyV2Header(srcIP [4]byte, srcPort uint16, dstIP [4]byte, dstPort uint16) []byte {
	hdr := make([]byte, 28)
	copy(hdr[0:12], []byte{'\r', '\n', '\r', '\n', 0x00, '\r', '\n', 'Q', 'U', 'I', 'T', '\n'})
	hdr[12] = 0x21 // v2 + PROXY
	hdr[13] = 0x11 // AF_INET + STREAM
	hdr[14] = 0x00
	hdr[15] = 0x0c // 12 bytes
	copy(hdr[16:20], srcIP[:])
	copy(hdr[20:24], dstIP[:])
	hdr[24] = byte(srcPort >> 8)
	hdr[25] = byte(srcPort)
	hdr[26] = byte(dstPort >> 8)
	hdr[27] = byte(dstPort)
	return hdr
}

type loopbackAddrConn struct {
	net.Conn
	mu           sync.Mutex
	lastReadDL   time.Time
	readDLSetCnt int
}

func (c *loopbackAddrConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 50000}
}

func (c *loopbackAddrConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.lastReadDL = t
	c.readDLSetCnt++
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *loopbackAddrConn) lastReadDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastReadDL
}

func makeRandKey(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// TestH08_M20_ProxyProtocolRealIPBlockedAndDeadlineKept 验证：
// 1. M20：经 PROXY v2 传入的真实客户端 IP 被 ipBlocker 封禁时，handleTCPConn 在读完 PROXY 头后立即拒绝。
// 2. H08：读取 PROXY v2 头后，SS2022 握手阶段的读超时仍然有效（未被 go-proxyproto 清零），且 ctx 取消可立即退出。
func TestH08_M20_ProxyProtocolRealIPBlockedAndDeadlineKept(t *testing.T) {
	serverKey := makeRandKey(t, 16)
	settings, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		ShadowTLS: &wire.ShadowTLSSettings{
			Enabled: true,
		},
	})
	out := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw, err := New(core.InboundConfig{
		Tag:      "ss2022-h08-m20",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settings,
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	inb := raw.(*Inbound)

	// 预封禁真实客户端 IP 203.0.113.99
	blocker := ipblock.New("")
	_, _ = blocker.Apply(wire.IPBlockApply{
		Revision: 1,
		Entries: []wire.IPBlockEntry{
			{ID: 1, Prefix: "203.0.113.99/32"},
		},
	})
	inb.ipBlocker.Store(blocker)

	t.Run("M20_proxy_proto_real_ip_blocked", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		lc := &loopbackAddrConn{Conn: c2}

		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.handleTCPConn(context.Background(), lc)
		}()

		// 发送 PROXY v2 头，真实源 IP 为被封禁的 203.0.113.99，但不发任何 SS2022 数据。
		// 若 M20 生效，handleTCPConn 读完 PROXY 头后立即拒绝并关闭连接。
		hdr := buildProxyV2Header([4]byte{203, 0, 113, 99}, 54321, [4]byte{127, 0, 0, 1}, 8388)
		if _, err := c1.Write(hdr); err != nil {
			t.Fatalf("write proxy v2 header: %v", err)
		}

		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatalf("blocked real client IP behind PROXY v2 was not rejected immediately (M20)")
		}
	})

	t.Run("H08_proxy_proto_keeps_handshake_read_deadline_and_ctx_cancel", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		lc := &loopbackAddrConn{Conn: c2}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			inb.handleTCPConn(ctx, lc)
		}()

		// 发送未被封禁的 198.51.100.10 的 PROXY v2 头，之后保持静默。
		hdr := buildProxyV2Header([4]byte{198, 51, 100, 10}, 54322, [4]byte{127, 0, 0, 1}, 8388)
		if _, err := c1.Write(hdr); err != nil {
			t.Fatalf("write proxy v2 header: %v", err)
		}

		// 等待 handleTCPConn 解析完 PROXY 头并进入 SS2022 握手读取。
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if !lc.lastReadDeadline().IsZero() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if dl := lc.lastReadDeadline(); dl.IsZero() {
			cancel()
			<-done
			t.Fatalf("expected non-zero handshake ReadDeadline after PROXY v2 header, got zero (H08)")
		}

		cancel()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatalf("silent client after PROXY v2 header did not exit promptly on ctx cancel (H08)")
		}
	})
}

// TestM21_Chacha20UpdateAfterStopAcceptingDoesNotLeakListener 验证 StopAccepting 后
// updateChacha20Users 不会挂载新的用户监听端口。
func TestM21_Chacha20UpdateAfterStopAcceptingDoesNotLeakListener(t *testing.T) {
	settings, _ := json.Marshal(wire.SS2022Settings{
		Method: methodChacha20,
	})
	out := direct.New(direct.Config{BlockPrivateIP: false})
	rt := router.New(out, tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	raw, err := New(core.InboundConfig{
		Tag:      "ss2022-m21",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settings,
	}, core.Env{Handler: rt, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	inb := raw.(*Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer inb.Close()

	// 先触发 StopAccepting（模拟优雅热升级/关闭前排空阶段）
	inb.StopAccepting()

	// 之后再调 UpdateUsers 添加新用户，不应新增活跃 userListener
	_ = inb.UpdateUsers([]core.User{
		{ID: 101, Name: "u101", Key: makeRandKey(t, 32), Port: 0},
	})

	inb.mu.Lock()
	n := len(inb.userListeners)
	inb.mu.Unlock()
	if n != 0 {
		t.Fatalf("expected 0 userListeners after StopAccepting, got %d (M21)", n)
	}
}

// TestM24_MultiServiceUDPSessionsBounded 验证 multiService.udpSessions 有容量上限，不会无界增长。
func TestM24_MultiServiceUDPSessionsBounded(t *testing.T) {
	svc, err := newMultiService("2022-blake3-aes-128-gcm", makeRandKey(t, 16), 60, &serviceHandler{}, nil)
	if err != nil {
		t.Fatalf("newMultiService: %v", err)
	}
	total := maxMultiUDPSessions + 256
	for i := 0; i < total; i++ {
		svc.udpSessions.Store(uint64(i+1), &udpSession{})
	}
	if _, ok := svc.udpSessions.Load(1); ok {
		t.Fatalf("expected oldest udpSession (key=1) to be evicted once cap %d exceeded (M24)", maxMultiUDPSessions)
	}
	if _, ok := svc.udpSessions.Load(uint64(total)); !ok {
		t.Fatalf("expected newest udpSession (key=%d) to remain cached", total)
	}
}
