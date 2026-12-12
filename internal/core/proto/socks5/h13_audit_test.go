package socks5

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"zproxy/internal/core"
	"zproxy/internal/core/fdpass"
	"zproxy/internal/core/outbound/direct"
	"zproxy/internal/core/router"
	"zproxy/internal/core/stats"
	"zproxy/internal/core/tracker"
)

func startEchoUDP(t *testing.T) (*net.UDPConn, uint16) {
	t.Helper()
	ec, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	t.Cleanup(func() { _ = ec.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := ec.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = ec.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return ec, uint16(ec.LocalAddr().(*net.UDPAddr).Port)
}

func pickFreeFallbackRange(t *testing.T, count int) (int, int) {
	t.Helper()
	// 从高位临时段找连续 count 个可绑定 UDP 端口
	for base := 45000; base < 55000; base += count + 3 {
		var conns []*net.UDPConn
		ok := true
		for i := 0; i < count; i++ {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base + i})
			if err != nil {
				ok = false
				break
			}
			conns = append(conns, c)
		}
		for _, c := range conns {
			_ = c.Close()
		}
		if ok {
			return base, base + count - 1
		}
	}
	t.Fatalf("could not find %d consecutive free udp ports", count)
	return 0, 0
}

type staticFDProvider struct {
	tcp map[string]*net.TCPListener
	udp map[string]*net.UDPConn
}

func (p *staticFDProvider) TakeTCP(tag, _ string, _ int) (*net.TCPListener, bool) {
	ln, ok := p.tcp[tag]
	if ok {
		delete(p.tcp, tag)
	}
	return ln, ok
}

func (p *staticFDProvider) TakeUDP(tag, _ string, _ int) (*net.UDPConn, bool) {
	c, ok := p.udp[tag]
	if ok {
		delete(p.udp, tag)
	}
	return c, ok
}

// TestH13_FallbackPortRecycleCrossUserQuarantine 验证 R4 H13 场景 1：
// 1. 单端口回退范围 [P,P]：用户 A 关闭独占回退关联后，同 NAT IP 的用户 B（DST.PORT=0）在冷却期内不得复用 P，必须拒绝（0x01）；
// 2. 双端口回退范围 [P,P+1]：用户 A 关闭 P 后，用户 B 自动跳过隔离中的 P 而分配 P+1；
//    发往 P 的用户 A 迟到包绝不交付给用户 B，用户 B 自身收发与计费完全正确。
func TestH13_FallbackPortRecycleCrossUserQuarantine(t *testing.T) {
	_, echoPort := startEchoUDP(t)
	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}

	t.Run("single_port_range_refuses_unsafe_cross_user_reuse", func(t *testing.T) {
		fbStart, fbEnd := pickFreeFallbackRange(t, 1)
		st := stats.New()
		rt := router.New(direct.New(direct.Config{BlockPrivateIP: false}), tracker.New(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		rawCfg, _ := json.Marshal(map[string]any{
			"udp":                     true,
			"udp_fallback_port_start": fbStart,
			"udp_fallback_port_end":   fbEnd,
		})
		inbIface, err := New(core.InboundConfig{
			Tag: "s5-h13-1p", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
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

		// 用户 A 占住共享端口
		cA1, _ := net.Dial("tcp", inb.Addr().String())
		defer cA1.Close()
		socks5HandshakeAuth(t, cA1, "u1", "p1")
		_, _ = cA1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		repA1, _ := readSocks5ReplyCode(t, cA1)
		if repA1 != repSuccess {
			t.Fatalf("u1 shared assoc rep=%d", repA1)
		}

		// 用户 A 开第二条关联，拿到回退端口 fbStart，发一包锁定后关闭
		cA2, _ := net.Dial("tcp", inb.Addr().String())
		socks5HandshakeAuth(t, cA2, "u1", "p1")
		_, _ = cA2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		repA2, pA2 := readSocks5ReplyCode(t, cA2)
		if repA2 != repSuccess || int(pA2) != fbStart {
			t.Fatalf("u1 fallback assoc rep=(%d,%d), want (0,%d)", repA2, pA2, fbStart)
		}
		uA2, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pA2)})
		pktA, _ := encodeUDPPacket(dst, []byte("from-u1-ded"))
		_, _ = uA2.Write(pktA)
		buf := make([]byte, 512)
		_ = uA2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := uA2.Read(buf); err != nil {
			t.Fatalf("u1 ded echo: %v", err)
		}
		_ = cA2.Close()
		_ = uA2.Close()
		time.Sleep(40 * time.Millisecond)

		// 立即由用户 B（同 NAT IP、DST.PORT=0）申请关联：唯一回退端口 fbStart 仍在跨用户隔离期，必须拒绝（0x01）
		cB, _ := net.Dial("tcp", inb.Addr().String())
		defer cB.Close()
		socks5HandshakeAuth(t, cB, "u2", "p2")
		_, _ = cB.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		repB, pB := readSocks5ReplyCode(t, cB)
		if repB != repGeneralFailure {
			t.Fatalf("H13: expected repGeneralFailure (0x01) when only fallback port %d is quarantined for cross-user reuse, got rep=%d port=%d", fbStart, repB, pB)
		}
	})

	t.Run("two_port_range_skips_quarantined_port_and_isolates_late_packet", func(t *testing.T) {
		fbStart, fbEnd := pickFreeFallbackRange(t, 2)
		st := stats.New()
		rt := router.New(direct.New(direct.Config{BlockPrivateIP: false}), tracker.New(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		rawCfg, _ := json.Marshal(map[string]any{
			"udp":                     true,
			"udp_fallback_port_start": fbStart,
			"udp_fallback_port_end":   fbEnd,
		})
		inbIface, err := New(core.InboundConfig{
			Tag: "s5-h13-2p", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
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

		// 用户 A 占住共享端口
		cA1, _ := net.Dial("tcp", inb.Addr().String())
		defer cA1.Close()
		socks5HandshakeAuth(t, cA1, "u1", "p1")
		_, _ = cA1.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		readSocks5ReplyCode(t, cA1)

		// 用户 A 申请回退端口 pA2，发包后关闭
		cA2, _ := net.Dial("tcp", inb.Addr().String())
		socks5HandshakeAuth(t, cA2, "u1", "p1")
		_, _ = cA2.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		repA2, pA2 := readSocks5ReplyCode(t, cA2)
		if repA2 != repSuccess {
			t.Fatalf("u1 fallback rep=%d", repA2)
		}
		uA2, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pA2)})
		defer uA2.Close()
		pktA, _ := encodeUDPPacket(dst, []byte("u1-ded-payload"))
		_, _ = uA2.Write(pktA)
		buf := make([]byte, 512)
		_ = uA2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := uA2.Read(buf); err != nil {
			t.Fatalf("u1 ded echo: %v", err)
		}
		_ = cA2.Close()
		time.Sleep(40 * time.Millisecond)

		// 强制游标回绕指向 pA2，确保必须靠隔离表跳过而不是靠轮询巧合
		inb.udpFallbackCur.Store(0)

		// 用户 B 申请回退端口：必须跳过 pA2 拿到另一个端口
		cB, _ := net.Dial("tcp", inb.Addr().String())
		defer cB.Close()
		socks5HandshakeAuth(t, cB, "u2", "p2")
		_, _ = cB.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		repB, pB := readSocks5ReplyCode(t, cB)
		if repB != repSuccess {
			t.Fatalf("u2 fallback rep=%d, want 0", repB)
		}
		if pB == pA2 {
			t.Fatalf("H13: user B reused quarantined fallback port %d immediately after user A closed", pA2)
		}

		// 用户 A 的迟到包发往 pA2，绝不能触发用户 B 的回包或计费
		latePkt, _ := encodeUDPPacket(dst, []byte("u1-late-packet"))
		_, _ = uA2.Write(latePkt)
		_ = uA2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := uA2.Read(buf); err == nil {
			t.Fatalf("H13: late packet from user A unexpectedly got reply (%d bytes)", n)
		}

		// 用户 B 自己发包到 pB 正常回包且计入用户 B
		uB, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pB)})
		defer uB.Close()
		pktB, _ := encodeUDPPacket(dst, []byte("u2-real-payload"))
		_, _ = uB.Write(pktB)
		_ = uB.SetReadDeadline(time.Now().Add(time.Second))
		nb, err := uB.Read(buf)
		if err != nil {
			t.Fatalf("u2 echo on %d failed: %v", pB, err)
		}
		_, gotB, err := decodeUDPPacket(buf[:nb])
		if err != nil || string(gotB) != "u2-real-payload" {
			t.Fatalf("u2 payload=%q err=%v", string(gotB), err)
		}

		snap := st.Snapshot()
		var u2Up, u2Down uint64
		for _, item := range snap {
			if item.UserID == 2 {
				u2Up += item.Up
				u2Down += item.Down
			}
		}
		if u2Up != uint64(len("u2-real-payload")) || u2Down != uint64(len("u2-real-payload")) {
			t.Fatalf("H13: unexpected u2 accounting up=%d down=%d, want %d", u2Up, u2Down, len("u2-real-payload"))
		}
	})
}

// TestH13_SwitchoverFailedPauseResumePreservesCrossUserCooldown 验证 R4 H13 场景 2（切换失败回退）：
// PauseSharedUDPForSwitchover 必须保留暂停前已绑定端点的跨用户冷却；
// ResumeSharedUDPAfterSwitchover 恢复后，同 NAT IP 的不同用户 B 不得立即复用到共享端口并接收用户 A 的迟到包。
func TestH13_SwitchoverFailedPauseResumePreservesCrossUserCooldown(t *testing.T) {
	_, echoPort := startEchoUDP(t)
	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}

	st := stats.New()
	rt := router.New(direct.New(direct.Config{BlockPrivateIP: false}), tracker.New(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})
	inbIface, err := New(core.InboundConfig{
		Tag: "s5-h13-rec", Listen: "127.0.0.1", Port: 0, Settings: rawCfg,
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

	// 用户 A 在共享端口建连并发送首包锁定端点
	cA, _ := net.Dial("tcp", inb.Addr().String())
	defer cA.Close()
	socks5HandshakeAuth(t, cA, "u1", "p1")
	_, _ = cA.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	_, pShared := readSocks5ReplyCode(t, cA)
	uA, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uA.Close()
	pktA, _ := encodeUDPPacket(dst, []byte("u1-before-pause"))
	_, _ = uA.Write(pktA)
	buf := make([]byte, 512)
	_ = uA.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uA.Read(buf); err != nil {
		t.Fatalf("u1 pre-pause echo: %v", err)
	}

	// 模拟平滑升级准备失败后恢复
	inb.PauseSharedUDPForSwitchover()
	inb.ResumeSharedUDPAfterSwitchover()

	// 恢复后不同用户 B（同 NAT IP、DST.PORT=0）建连：不得复用共享端口 pShared
	cB, _ := net.Dial("tcp", inb.Addr().String())
	defer cB.Close()
	socks5HandshakeAuth(t, cB, "u2", "p2")
	_, _ = cB.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	repB, pB := readSocks5ReplyCode(t, cB)
	if repB != repSuccess {
		t.Fatalf("u2 after resume rep=%d", repB)
	}
	if pB == pShared {
		t.Fatalf("H13: user B got shared port %d immediately after pause/resume despite user A cooldown", pShared)
	}

	// 用户 A 向共享端口发迟到包：不得被交付或回包
	lateA, _ := encodeUDPPacket(dst, []byte("u1-late-after-resume"))
	_, _ = uA.Write(lateA)
	_ = uA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := uA.Read(buf); err == nil {
		t.Fatalf("H13: user A late packet after resume unexpectedly got reply (%d bytes)", n)
	}

	// 用户 B 在隔离端口上正常通信且账单归属正确
	uB, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pB)})
	defer uB.Close()
	pktB, _ := encodeUDPPacket(dst, []byte("u2-after-resume"))
	_, _ = uB.Write(pktB)
	_ = uB.SetReadDeadline(time.Now().Add(time.Second))
	nb, err := uB.Read(buf)
	if err != nil {
		t.Fatalf("u2 echo after resume: %v", err)
	}
	_, gotB, err := decodeUDPPacket(buf[:nb])
	if err != nil || string(gotB) != "u2-after-resume" {
		t.Fatalf("u2 payload=%q err=%v", string(gotB), err)
	}
}

// TestH13_SwitchoverSuccessChildInheritsIsolationAndDrainsStaleQueue 验证 R4 H13 场景 3（切换成功跨代）：
// 父进程暂停并导出共享 UDP FD 后，旧用户 A 的迟到包滞留在内核接收队列；
// 子进程继承该共享 UDP FD 启动时，必须排空旧队列并在跨代隔离期内不把继承的共享端口直接交给未确认身份的新关联，
// 确保旧数据不交付给用户 B，且用户 B 自身上下行与计费正确。
func TestH13_SwitchoverSuccessChildInheritsIsolationAndDrainsStaleQueue(t *testing.T) {
	_, echoPort := startEchoUDP(t)
	dst := core.Destination{Addr: netip.MustParseAddr("127.0.0.1"), Port: echoPort}

	parentRT := router.New(direct.New(direct.Config{BlockPrivateIP: false}), tracker.New(), stats.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	rawCfg, _ := json.Marshal(map[string]any{"udp": true})
	users := []core.User{
		{ID: 1, Username: "u1", Password: "p1"},
		{ID: 2, Username: "u2", Password: "p2"},
	}
	parentIface, err := New(core.InboundConfig{
		Tag: "s5-h13-child", Listen: "127.0.0.1", Port: 0, Settings: rawCfg, Users: users,
	}, core.Env{Handler: parentRT, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()
	if err := parentIface.Start(parentCtx); err != nil {
		t.Fatal(err)
	}
	defer parentIface.Close()
	parent := parentIface.(*Inbound)
	tcpPort := parent.Addr().(*net.TCPAddr).Port

	// 1. 父进程上用户 A 使用共享 UDP 端口
	cA, _ := net.Dial("tcp", parent.Addr().String())
	defer cA.Close()
	socks5HandshakeAuth(t, cA, "u1", "p1")
	_, _ = cA.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	_, pShared := readSocks5ReplyCode(t, cA)
	uA, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pShared)})
	defer uA.Close()
	pktA, _ := encodeUDPPacket(dst, []byte("u1-parent"))
	_, _ = uA.Write(pktA)
	buf := make([]byte, 512)
	_ = uA.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := uA.Read(buf); err != nil {
		t.Fatalf("u1 parent echo: %v", err)
	}

	// 2. 父进程暂停共享 UDP 并导出监听 FD
	parent.PauseSharedUDPForSwitchover()
	exported, err := parent.ExportListeners()
	if err != nil {
		t.Fatalf("ExportListeners: %v", err)
	}
	prov := &staticFDProvider{
		tcp: make(map[string]*net.TCPListener),
		udp: make(map[string]*net.UDPConn),
	}
	for _, fd := range exported {
		if fd.Network == "tcp" {
			ln, lerr := net.FileListener(fd.File)
			_ = fd.File.Close()
			if lerr != nil {
				t.Fatalf("FileListener: %v", lerr)
			}
			prov.tcp[fd.Tag] = ln.(*net.TCPListener)
		} else {
			pc, perr := net.FilePacketConn(fd.File)
			_ = fd.File.Close()
			if perr != nil {
				t.Fatalf("FilePacketConn: %v", perr)
			}
			prov.udp[fd.Tag] = pc.(*net.UDPConn)
		}
	}

	// 3. 在子进程启动前，用户 A 发送迟到报文进入共享 UDP socket 的内核接收队列
	stalePkt, _ := encodeUDPPacket(dst, []byte("u1-stale-cross-gen"))
	_, _ = uA.Write(stalePkt)
	time.Sleep(20 * time.Millisecond)

	// 4. 子进程继承 FD 启动，父进程 StopAccepting
	childStats := stats.New()
	childRT := router.New(direct.New(direct.Config{BlockPrivateIP: false}), tracker.New(), childStats, slog.New(slog.NewTextHandler(io.Discard, nil)))
	childIface, err := New(core.InboundConfig{
		Tag: "s5-h13-child", Listen: "127.0.0.1", Port: tcpPort, Settings: rawCfg, Users: users,
	}, core.Env{Handler: childRT, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	childCtx, childCancel := context.WithCancel(fdpass.WithProvider(context.Background(), prov))
	defer childCancel()
	if err := childIface.Start(childCtx); err != nil {
		t.Fatalf("child Start: %v", err)
	}
	defer childIface.Close()
	_ = parent.StopAccepting()

	// 5. 用户 B（同 NAT IP、DST.PORT=0）连到子进程建立 UDP ASSOCIATE
	cB, _ := net.Dial("tcp", childIface.(*Inbound).Addr().String())
	defer cB.Close()
	socks5HandshakeAuth(t, cB, "u2", "p2")
	_, _ = cB.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	repB, pB := readSocks5ReplyCode(t, cB)
	if repB != repSuccess {
		t.Fatalf("child u2 assoc rep=%d", repB)
	}
	if pB == pShared {
		t.Fatalf("H13: child gave inherited shared port %d to unpinned user B during cross-gen quarantine", pShared)
	}

	// 6. 滞留的旧包 + 新发的旧用户迟到包都不得交付给用户 B 或产生回包
	lateA2, _ := encodeUDPPacket(dst, []byte("u1-late-after-child-start"))
	_, _ = uA.Write(lateA2)
	_ = uA.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := uA.Read(buf); err == nil {
		t.Fatalf("H13: user A stale/late packet across generation unexpectedly got reply (%d bytes)", n)
	}

	// 7. 用户 B 正常收发并精确计入用户 B
	uB, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(pB)})
	defer uB.Close()
	pktB, _ := encodeUDPPacket(dst, []byte("u2-child-ok"))
	_, _ = uB.Write(pktB)
	_ = uB.SetReadDeadline(time.Now().Add(time.Second))
	nb, err := uB.Read(buf)
	if err != nil {
		t.Fatalf("child u2 echo failed: %v", err)
	}
	_, gotB, err := decodeUDPPacket(buf[:nb])
	if err != nil || string(gotB) != "u2-child-ok" {
		t.Fatalf("child u2 payload=%q err=%v", string(gotB), err)
	}

	snap := childStats.Snapshot()
	var u1Total, u2Up, u2Down uint64
	for _, item := range snap {
		if item.UserID == 1 {
			u1Total += item.Up + item.Down
		}
		if item.UserID == 2 {
			u2Up += item.Up
			u2Down += item.Down
		}
	}
	if u1Total != 0 {
		t.Fatalf("H13: child billed stale user A traffic (%d bytes)", u1Total)
	}
	if u2Up != uint64(len("u2-child-ok")) || u2Down != uint64(len("u2-child-ok")) {
		t.Fatalf("H13: child u2 accounting up=%d down=%d, want %d", u2Up, u2Down, len("u2-child-ok"))
	}
}
