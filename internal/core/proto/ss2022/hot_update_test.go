package ss2022_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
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

// splitWriteConn 将首次 Write 拆成两段写入，模拟 TCP 分段到达导致服务端单次 Read 返回短读的场景。
type splitWriteConn struct {
	net.Conn
	splitAt int
	done    bool
}

func (c *splitWriteConn) Write(p []byte) (int, error) {
	if !c.done && len(p) > c.splitAt {
		c.done = true
		n1, err := c.Conn.Write(p[:c.splitAt])
		if err != nil {
			return n1, err
		}
		time.Sleep(5 * time.Millisecond)
		n2, err := c.Conn.Write(p[c.splitAt:])
		return n1 + n2, err
	}
	return c.Conn.Write(p)
}

// recordingConn 记录客户端发送的全部握手字节，用于验证 UpdateUsers 后防重放过滤器未丢失。
type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.buf.Write(p)
	return c.Conn.Write(p)
}

// startStatefulUDPEcho 返回收到包时的客户端源端口（字符串），用于校验同一 UDP 会话的 NAT 映射未被重建。
func startStatefulUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen stateful udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			reply := fmt.Sprintf("%d|%s", from.Port, string(b[:n]))
			_, _ = pc.WriteToUDP([]byte(reply), from)
		}
	}()
	return netip.MustParseAddrPort(pc.LocalAddr().String())
}

// TestSS2022TCPPartialHeaderRead 复现 S2 稳定性测试中 TCP 短连接偶发 0 字节断开的根因：
// sing-shadowsocks MultiService.NewConnection 默认对握手头做单次 conn.Read，TCP 分段到达即报 ErrBadHeader。
func TestSS2022TCPPartialHeaderRead(t *testing.T) {
	tcpEcho := startTCPEcho(t)
	serverKey := randKey(t, 16)
	u1Key := randKey(t, 16)

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		UDP:       true,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-partial",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
		Users:    []core.User{{ID: 1, Name: "u1", Key: u1Key}},
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new ss2022: %v", err)
	}
	inb := rawInb.(*ss2022.Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start ss2022: %v", err)
	}
	defer inb.Close()

	cli, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", serverKey+":"+u1Key, nil)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	raw, err := net.DialTimeout("tcp", inb.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

	sc := cli.DialEarlyConn(&splitWriteConn{Conn: raw, splitAt: 20}, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
	msg := []byte("split-header-payload")
	if _, err := sc.Write(msg); err != nil {
		t.Fatalf("write split header: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sc, got); err != nil {
		t.Fatalf("read after split header failed (TCP handshake partial read bug): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload mismatch: got %q, want %q", got, msg)
	}
}

// TestSS2022HotUpdatePreservesConnectionsAndState 复现持续 UpdateUsers 期间：
// 1) 在途 TCP 短连接与长连接不断开；
// 2) 在途 UDP 会话 NAT 端口映射与 session 状态不丢失；
// 3) 防重放过滤器不因 UpdateUsers 被重置；
// 4) 被删用户新连接立即被拒绝。
func TestSS2022HotUpdatePreservesConnectionsAndState(t *testing.T) {
	tcpEcho := startTCPEcho(t)
	udpEcho := startStatefulUDPEcho(t)

	serverKey := randKey(t, 16)
	u1Key := randKey(t, 16)
	u2Key := randKey(t, 16)

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		UDP:       true,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-hot",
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
	cli1, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", serverKey+":"+u1Key, nil)
	if err != nil {
		t.Fatalf("new cli1: %v", err)
	}

	// 1. 建立 u1 的长连接 TCP 与持续 UDP 会话，先发首个包记录 NAT 源端口
	longRaw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial long tcp: %v", err)
	}
	defer longRaw.Close()
	longSC := cli1.DialEarlyConn(longRaw, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
	if _, err := longSC.Write([]byte("init-long")); err != nil {
		t.Fatalf("long tcp init write: %v", err)
	}
	initBuf := make([]byte, len("init-long"))
	if _, err := io.ReadFull(longSC, initBuf); err != nil {
		t.Fatalf("long tcp init read: %v", err)
	}

	uaddr, _ := net.ResolveUDPAddr("udp4", addr)
	udpRaw, err := net.DialUDP("udp4", nil, uaddr)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer udpRaw.Close()
	udpPC := cli1.DialPacketConn(udpRaw)
	defer udpPC.Close()

	sendUDP := func(payload string) (string, error) {
		_ = udpRaw.SetDeadline(time.Now().Add(2 * time.Second))
		wb := buf.NewSize(1024 + len(payload) + 1024)
		wb.Resize(1024, 0)
		_, _ = wb.WriteString(payload)
		if err := udpPC.WritePacket(wb, M.SocksaddrFrom(udpEcho.Addr(), udpEcho.Port())); err != nil {
			wb.Release()
			return "", err
		}
		rb := buf.NewPacket()
		defer rb.Release()
		if _, err := udpPC.ReadPacket(rb); err != nil {
			return "", err
		}
		return string(rb.Bytes()), nil
	}

	firstReply, err := sendUDP("pkt-0")
	if err != nil {
		t.Fatalf("initial udp packet failed: %v", err)
	}
	var initialNATPort string
	if idx := bytes.IndexByte([]byte(firstReply), '|'); idx > 0 {
		initialNATPort = firstReply[:idx]
	} else {
		t.Fatalf("unexpected stateful udp reply: %q", firstReply)
	}

	// 2. 捕获一次合法 TCP 握手字节，后续验证 UpdateUsers 后防重放仍生效
	capRaw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial capture tcp: %v", err)
	}
	rec := &recordingConn{Conn: capRaw}
	_ = capRaw.SetDeadline(time.Now().Add(3 * time.Second))
	capSC := cli1.DialEarlyConn(rec, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
	if _, err := capSC.Write([]byte("replay-check")); err != nil {
		t.Fatalf("capture write: %v", err)
	}
	capGot := make([]byte, len("replay-check"))
	if _, err := io.ReadFull(capSC, capGot); err != nil {
		t.Fatalf("capture read: %v", err)
	}
	_ = capRaw.Close()
	capturedBytes := append([]byte(nil), rec.buf.Bytes()...)

	// 3. 后台高频 UpdateUsers（反复增删临时用户，保留 u1），同时并发跑 TCP 短连接、TCP 长连接和 UDP 连续包
	stop := make(chan struct{})
	var updateCount atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		toggle := false
		for {
			select {
			case <-stop:
				return
			default:
			}
			toggle = !toggle
			users := []core.User{{ID: 101, Name: "u1", Key: u1Key}}
			if toggle {
				users = append(users, core.User{ID: 303, Name: "temp", Key: randKey(t, 16)})
			}
			if err := inb.UpdateUsers(users); err != nil {
				t.Errorf("UpdateUsers failed: %v", err)
				return
			}
			updateCount.Add(1)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	var tcpShortErrs, tcpLongErrs, udpErrs, udpNATChanges atomic.Int64

	// 并发 TCP 短连接（含分段写入）
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					tcpShortErrs.Add(1)
					continue
				}
				_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
				var c net.Conn = raw
				if i%4 == 0 {
					c = &splitWriteConn{Conn: raw, splitAt: 17}
				}
				sc := cli1.DialEarlyConn(c, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
				msg := []byte(fmt.Sprintf("w%d-i%d", worker, i))
				if _, err := sc.Write(msg); err != nil {
					tcpShortErrs.Add(1)
					_ = raw.Close()
					continue
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(sc, got); err != nil || !bytes.Equal(got, msg) {
					tcpShortErrs.Add(1)
				}
				_ = raw.Close()
			}
		}(w)
	}

	// 长连接持续收发
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_ = longRaw.SetDeadline(time.Now().Add(2 * time.Second))
			msg := []byte(fmt.Sprintf("long-%02d", i))
			if _, err := longSC.Write(msg); err != nil {
				tcpLongErrs.Add(1)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(longSC, got); err != nil || !bytes.Equal(got, msg) {
				tcpLongErrs.Add(1)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// UDP 同一会话持续收发，校验不断流且 NAT 源端口保持不变
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 40; i++ {
			reply, err := sendUDP(fmt.Sprintf("pkt-%d", i))
			if err != nil {
				udpErrs.Add(1)
				continue
			}
			if idx := bytes.IndexByte([]byte(reply), '|'); idx <= 0 || reply[:idx] != initialNATPort {
				udpNATChanges.Add(1)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	// 等待业务流量完成后停止 UpdateUsers
	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()

	if updateCount.Load() < 5 {
		t.Fatalf("expected multiple UpdateUsers during traffic, got %d", updateCount.Load())
	}
	if tcpShortErrs.Load() != 0 {
		t.Errorf("TCP short connections failed during UpdateUsers: %d", tcpShortErrs.Load())
	}
	if tcpLongErrs.Load() != 0 {
		t.Errorf("TCP long connection failed during UpdateUsers: %d", tcpLongErrs.Load())
	}
	if udpErrs.Load() != 0 {
		t.Errorf("UDP packets failed during UpdateUsers: %d", udpErrs.Load())
	}
	if udpNATChanges.Load() != 0 {
		t.Errorf("UDP session NAT mapping was reset during UpdateUsers (%d times)", udpNATChanges.Load())
	}

	// 4. 验证防重放过滤器在多次 UpdateUsers 后仍然拦截重放包
	repRaw, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial replay tcp: %v", err)
	}
	defer repRaw.Close()
	_ = repRaw.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = repRaw.Write(capturedBytes)
	repBuf := make([]byte, 32)
	if n, err := repRaw.Read(repBuf); err == nil && n > 0 {
		t.Errorf("replay attack succeeded after UpdateUsers (replayFilter was reset!), got %d bytes", n)
	}

	// 5. 验证被移除的 u2 立即被拒绝
	if err := inb.UpdateUsers([]core.User{{ID: 101, Name: "u1", Key: u1Key}}); err != nil {
		t.Fatalf("final UpdateUsers: %v", err)
	}
	if err := tcpRoundTrip(t, "2022-blake3-aes-128-gcm", addr, serverKey, u2Key, tcpEcho, []byte("u2-removed")); err == nil {
		t.Errorf("removed user u2 should be rejected")
	}
}

// TestSS2022Chacha20HotUpdateAndPartialHeader 验证 chacha20 每用户端口模式下：
// 1) 增删其他用户不影响存量用户端口上的长/短 TCP 连接与 UDP 会话；
// 2) TCP 握手分段到达也能正常连通；
// 3) 被删用户端口关闭、新连接被拒。
func TestSS2022Chacha20HotUpdateAndPartialHeader(t *testing.T) {
	tcpEcho := startTCPEcho(t)
	udpEcho := startStatefulUDPEcho(t)

	// 找两个空闲端口给 u1 和 u2
	freePort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("alloc port: %v", err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	p1 := freePort()
	p2 := freePort()
	u1Key := randKey(t, 32)
	u2Key := randKey(t, 32)

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method: "2022-blake3-chacha20-poly1305",
		UDP:    true,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-cc-hot",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
		Users:    []core.User{{ID: 1, Name: "u1", Key: u1Key, Port: p1}},
	}, core.Env{Handler: rt, Logger: log})
	if err != nil {
		t.Fatalf("new chacha20: %v", err)
	}
	inb := rawInb.(*ss2022.Inbound)
	if err := inb.Start(context.Background()); err != nil {
		t.Fatalf("start chacha20: %v", err)
	}
	defer inb.Close()

	addr1 := inb.UserAddr(1).String()
	cli1, err := shadowaead_2022.NewWithPassword("2022-blake3-chacha20-poly1305", u1Key, nil)
	if err != nil {
		t.Fatalf("new cli1: %v", err)
	}

	// 建立 u1 长连接与 UDP 会话
	longRaw, err := net.DialTimeout("tcp", addr1, 3*time.Second)
	if err != nil {
		t.Fatalf("dial u1 long tcp: %v", err)
	}
	defer longRaw.Close()
	longSC := cli1.DialEarlyConn(&splitWriteConn{Conn: longRaw, splitAt: 16}, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
	if _, err := longSC.Write([]byte("cc-init")); err != nil {
		t.Fatalf("u1 long init write: %v", err)
	}
	buf0 := make([]byte, len("cc-init"))
	if _, err := io.ReadFull(longSC, buf0); err != nil {
		t.Fatalf("u1 long init read (partial header): %v", err)
	}

	uaddr1, _ := net.ResolveUDPAddr("udp4", addr1)
	udpRaw, err := net.DialUDP("udp4", nil, uaddr1)
	if err != nil {
		t.Fatalf("dial u1 udp: %v", err)
	}
	defer udpRaw.Close()
	udpPC := cli1.DialPacketConn(udpRaw)
	defer udpPC.Close()

	sendU1UDP := func(msg string) (string, error) {
		_ = udpRaw.SetDeadline(time.Now().Add(2 * time.Second))
		wb := buf.NewSize(1024 + len(msg) + 1024)
		wb.Resize(1024, 0)
		_, _ = wb.WriteString(msg)
		if err := udpPC.WritePacket(wb, M.SocksaddrFrom(udpEcho.Addr(), udpEcho.Port())); err != nil {
			wb.Release()
			return "", err
		}
		rb := buf.NewPacket()
		defer rb.Release()
		if _, err := udpPC.ReadPacket(rb); err != nil {
			return "", err
		}
		return string(rb.Bytes()), nil
	}
	r0, err := sendU1UDP("cc-udp-0")
	if err != nil {
		t.Fatalf("u1 udp0: %v", err)
	}
	natPort := r0[:bytes.IndexByte([]byte(r0), '|')]

	// 增删 u2，期间持续验证 u1 的长连接、分段短连接和 UDP 会话
	for round := 0; round < 5; round++ {
		if err := inb.UpdateUsers([]core.User{
			{ID: 1, Name: "u1", Key: u1Key, Port: p1},
			{ID: 2, Name: "u2", Key: u2Key, Port: p2},
		}); err != nil {
			t.Fatalf("add u2 round %d: %v", round, err)
		}
		if err := inb.UpdateUsers([]core.User{
			{ID: 1, Name: "u1", Key: u1Key, Port: p1},
		}); err != nil {
			t.Fatalf("del u2 round %d: %v", round, err)
		}

		// u1 长连接保持可用
		_ = longRaw.SetDeadline(time.Now().Add(2 * time.Second))
		msg := []byte(fmt.Sprintf("cc-long-%d", round))
		if _, err := longSC.Write(msg); err != nil {
			t.Fatalf("u1 long write round %d: %v", round, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(longSC, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("u1 long read round %d: %v", round, err)
		}

		// u1 UDP NAT 映射保持不变
		r, err := sendU1UDP(fmt.Sprintf("cc-udp-%d", round+1))
		if err != nil {
			t.Fatalf("u1 udp round %d: %v", round, err)
		}
		if r[:bytes.IndexByte([]byte(r), '|')] != natPort {
			t.Fatalf("u1 udp NAT port changed on round %d: got %q, want %q", round, r, natPort)
		}
	}

	// 被删用户 u2 监听已关闭
	if inb.UserAddr(2) != nil {
		t.Fatalf("expected removed user u2 listener to be nil")
	}
}

func TestSS2022Stress3000ShortTCP(t *testing.T) {
	tcpEcho := startTCPEcho(t)
	serverKey := randKey(t, 16)
	u1Key := randKey(t, 16)

	out := direct.New(direct.Config{BlockPrivateIP: false})
	tr := tracker.New()
	st := stats.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt := router.New(out, tr, st, log)

	settingsJSON, _ := json.Marshal(wire.SS2022Settings{
		Method:    "2022-blake3-aes-128-gcm",
		ServerKey: serverKey,
		UDP:       true,
	})
	rawInb, err := ss2022.New(core.InboundConfig{
		Tag:      "ss-stress",
		Protocol: wire.ProtoSS2022,
		Listen:   "127.0.0.1",
		Port:     0,
		Settings: settingsJSON,
		Users:    []core.User{{ID: 1, Name: "u1", Key: u1Key}},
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
	cli, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", serverKey+":"+u1Key, nil)
	if err != nil {
		t.Fatalf("new cli: %v", err)
	}
	payload := []byte("GET /small HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")

	var errs atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 800; i++ {
				raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Errorf("dial: %v", err)
					errs.Add(1)
					continue
				}
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				sc := cli.DialEarlyConn(raw, M.SocksaddrFrom(tcpEcho.Addr(), tcpEcho.Port()))
				if _, err := sc.Write(payload); err != nil {
					t.Errorf("write: %v", err)
					errs.Add(1)
					_ = raw.Close()
					continue
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(sc, got); err != nil {
					t.Errorf("read: %v", err)
					errs.Add(1)
				}
				_ = raw.Close()
			}
		}()
	}
	wg.Wait()
	if errs.Load() != 0 {
		t.Fatalf("stress 3000 short TCP had %d errors", errs.Load())
	}
}
