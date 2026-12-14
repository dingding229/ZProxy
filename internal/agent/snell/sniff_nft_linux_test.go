//go:build linux

package snell

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestBuildAuditNFTScriptWithSniffRedirectAndTProxy(t *testing.T) {
	script := buildAuditNFTScript([]auditNFTRule{
		{
			UID:          3000000001,
			CTMark:       AuditMarkPrefix | 1,
			DNSIP:        "127.18.0.1",
			FallbackPort: 53001,
			SniffTCP:     true,
			SniffUDP:     true,
		},
		{
			UID:      3000000002,
			CTMark:   AuditMarkPrefix | 2,
			DNSIP:    "127.18.0.2",
			SniffTCP: false,
			SniffUDP: false,
		},
	}, auditNFTSniffConfig{
		TCPV4Port: 41001,
		TCPV6Port: 41004,
		UDPV4Port: 41002,
		UDPV6Port: 41003,
	})

	for _, want := range []string{
		"meta mark 0x5a500001 return",
		"fib daddr type local return",
		"ip daddr 127.0.0.0/8 return",
		"ip6 daddr ::1/128 return",
		"meta skuid 3000000001 ip protocol tcp redirect to :41001",
		"meta skuid 3000000001 ip6 nexthdr tcp redirect to :41004",
		"chain mangle_output {",
		"meta skuid 3000000001 ip daddr 127.0.0.1 udp dport 53001 return",
		"meta skuid 3000000001 ip daddr 127.18.0.1 udp dport 53 return",
		"meta skuid 3000000001 ip protocol udp meta mark set 0x5a500002",
		"meta skuid 3000000001 ip6 nexthdr udp meta mark set 0x5a500002",
		"chain tproxy_prerouting {",
		"meta mark 0x5a500002 ip protocol udp tproxy ip to 127.0.0.1:41002 accept",
		"meta mark 0x5a500002 ip6 nexthdr udp tproxy ip6 to [::1]:41003 accept",
		"meta skuid 3000000002 ct state new ct mark set",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("nft script missing %q:\n%s", want, script)
		}
	}

	// 用户 3000000002 未开启协议嗅探，不得被重定向或 tproxy
	for _, forbid := range []string{
		"meta skuid 3000000002 ip protocol tcp redirect",
		"meta skuid 3000000002 ip6 nexthdr tcp redirect",
		"meta skuid 3000000002 ip protocol udp meta mark set",
	} {
		if strings.Contains(script, forbid) {
			t.Errorf("nft script should not redirect non-sniffing user: %q\n%s", forbid, script)
		}
	}

	// N03：仅 IPv4 UDP 就绪时，不得给 IPv6 UDP 打 TPROXY 标记
	v4Only := buildAuditNFTScript([]auditNFTRule{
		{UID: 3000000001, CTMark: AuditMarkPrefix | 1, SniffTCP: true, SniffUDP: true},
	}, auditNFTSniffConfig{
		TCPV4Port: 41001,
		UDPV4Port: 41002,
	})
	if strings.Contains(v4Only, "ip6 nexthdr udp meta mark set") {
		t.Errorf("v4-only config must NOT mark ipv6 udp for tproxy:\n%s", v4Only)
	}
	if !strings.Contains(v4Only, "ip6 nexthdr udp ct state new ct mark set") {
		t.Errorf("v4-only config must preserve ipv6 udp conntrack mark:\n%s", v4Only)
	}
}

// NS01 + N03：验证路由创建部分失败时回滚 rule、冲突时拒绝覆写、清理只用精确 del 绝不 flush。
func TestEnsureAndCleanupFamilyTProxyRouteOwnership(t *testing.T) {
	orig := runIPCmdFn
	t.Cleanup(func() { runIPCmdFn = orig })

	// 场景 1：rule add 成功但 route add 失败 -> 必须回滚刚刚添加的 rule（N03）
	var calls []string
	runIPCmdFn = func(_ context.Context, args ...string) ([]byte, error) {
		cmd := strings.Join(args, " ")
		calls = append(calls, cmd)
		switch {
		case cmd == "-4 rule show":
			return []byte("0:\tfrom all lookup local\n"), nil
		case cmd == "-4 route show table 158":
			return []byte(""), nil
		case strings.HasPrefix(cmd, "-4 rule add"):
			return nil, nil
		case strings.HasPrefix(cmd, "-4 route add"):
			return []byte("RTNETLINK answers: Operation not permitted"), errors.New("exit 2")
		case strings.HasPrefix(cmd, "-4 rule del"):
			return nil, nil
		default:
			return nil, nil
		}
	}
	if _, err := ensureFamilyTProxyRoute(context.Background(), false); err == nil {
		t.Fatalf("expected error when route add fails")
	}
	rolledBack := false
	for _, c := range calls {
		if strings.Contains(c, "-4 rule del pref 15850 fwmark 0x5a500002 lookup 158") {
			rolledBack = true
		}
		if strings.Contains(c, "flush") {
			t.Fatalf("must NEVER call route flush, got %q", c)
		}
	}
	if !rolledBack {
		t.Fatalf("expected rule del rollback after route add failure, calls=%v", calls)
	}

	// 场景 2：cleanupFamilyTProxyRoute 仅执行精确 route del / rule del，绝不 flush（NS01）
	calls = nil
	cleanupFamilyTProxyRoute(context.Background(), false, tproxyFamilyOwnership{RuleOwned: true, RouteOwned: true})
	if len(calls) != 2 ||
		!strings.Contains(calls[0], "-4 route del local 0.0.0.0/0 dev lo table 158") ||
		!strings.Contains(calls[1], "-4 rule del pref 15850 fwmark 0x5a500002 lookup 158") {
		t.Fatalf("unexpected cleanup calls: %v", calls)
	}

	// 场景 3：从未启用过识别的 AuditController.Close() 不得执行任何 ip 命令（NS01）
	calls = nil
	ctrl := NewAuditController(t.TempDir(), nil, nil)
	ctrl.Close()
	if len(calls) != 0 {
		t.Fatalf("never-enabled AuditController.Close() must not run ip commands, got: %v", calls)
	}
}

// N02：验证启用方向 nft 失败时回滚新建 sniffer；停用方向 nft 失败时保留旧 sniffer 避免黑洞。
func TestAuditControllerSetAccessRulesRollbackOnNFTFailure(t *testing.T) {
	origSync := syncAuditNFTFn
	origCleanup := cleanupAuditNFTFn
	t.Cleanup(func() {
		syncAuditNFTFn = origSync
		cleanupAuditNFTFn = origCleanup
	})

	ctrl := NewAuditController(t.TempDir(), nil, nil)
	defer func() {
		cleanupAuditNFTFn = func(context.Context) error { return nil }
		ctrl.Close()
	}()

	ctrl.mu.Lock()
	ctrl.sniffProbed = true
	ctrl.sniffCapOK = true
	ctrl.sniffUDPOK = false // 纯 TCP 单测无需 root 策略路由
	ctrl.bindings[1] = auditUserBinding{
		Tag:    "snell-test",
		UserID: 10,
		Slot:   AuditSlot{Slot: 1, UID: AuditBaseUID + 1, CTMark: AuditMarkPrefix | 1, DNSIP: "127.18.0.1"},
		Gen:    1,
	}
	ctrl.mu.Unlock()

	btApply := wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "BT", MatchType: wire.AccessRuleMatchProtocol, Pattern: wire.SniffBitTorrent, Action: wire.AccessRuleActionBlock, AllUsers: true},
		},
	}

	// 1. 启用时 nft 提交失败 -> 必须回滚新建的 sniffer，c.sniffer 仍为 nil，last_error 记录失败
	syncAuditNFTFn = func(context.Context, []auditNFTRule, auditNFTSniffConfig) error {
		return errors.New("injected nft failure on enable")
	}
	if err := ctrl.SetAccessRules(context.Background(), btApply); err == nil {
		t.Fatalf("expected SetAccessRules error on injected nft failure")
	}
	if st := ctrl.SniffStatus(); st.ActiveTCP || !strings.Contains(st.LastError, "injected nft failure") {
		t.Fatalf("expected ActiveTCP=false and LastError populated after failed enable, got %+v", st)
	}

	// 2. 启用时 nft 提交成功 -> ActiveTCP=true
	syncAuditNFTFn = func(context.Context, []auditNFTRule, auditNFTSniffConfig) error { return nil }
	if err := ctrl.SetAccessRules(context.Background(), btApply); err != nil {
		t.Fatalf("expected SetAccessRules success, got %v", err)
	}
	if st := ctrl.SniffStatus(); !st.ActiveTCP || st.LastError != "" {
		t.Fatalf("expected ActiveTCP=true and empty LastError, got %+v", st)
	}

	// 3. 停用时 nft 提交失败 -> 必须保留旧 sniffer 运行，不得先关监听造成黑洞
	syncAuditNFTFn = func(context.Context, []auditNFTRule, auditNFTSniffConfig) error {
		return errors.New("injected nft failure on disable")
	}
	emptyApply := wire.AccessRulesApply{Revision: 2}
	if err := ctrl.SetAccessRules(context.Background(), emptyApply); err == nil {
		t.Fatalf("expected SetAccessRules error on injected nft failure during disable")
	}
	if st := ctrl.SniffStatus(); !st.ActiveTCP {
		t.Fatalf("old sniffer MUST stay active when disable nft sync fails, got %+v", st)
	}

	// 4. 停用时 nft 提交成功 -> 旧 sniffer 被关闭
	syncAuditNFTFn = func(context.Context, []auditNFTRule, auditNFTSniffConfig) error { return nil }
	if err := ctrl.SetAccessRules(context.Background(), emptyApply); err != nil {
		t.Fatalf("expected disable success, got %v", err)
	}
	if st := ctrl.SniffStatus(); st.ActiveTCP {
		t.Fatalf("expected ActiveTCP=false after successful disable, got %+v", st)
	}
}

// N04 + NT05：真实 UDP socket 并发流量下关闭 snellSniffer，验证有限时间内完成且无死锁/竞态。
func TestSnellUDPSnifferRealSocketCloseConcurrency(t *testing.T) {
	// 搭建本地回环 UDP echo 服务作为上游
	echoConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := echoConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = echoConn.WriteToUDP(buf[:n], addr)
		}
	}()

	var completed atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	sn := &snellSniffer{
		ctx:         ctx,
		cancel:      cancel,
		activeTCP:   make(map[*trackedTCPPair]struct{}),
		udpSessions: newSnellUDPSessionTable(64, time.Minute, func(_ *snellUDPSession) { completed.Add(1) }),
	}

	// 并发创建真实 UDP socket 会话并持续发包，同时在另一个协程触发 Close
	var prodWG sync.WaitGroup
	for i := range 4 {
		prodWG.Add(1)
		go func(id int) {
			defer prodWG.Done()
			for j := range 20 {
				up, derr := net.DialUDP("udp4", nil, echoConn.LocalAddr().(*net.UDPAddr))
				if derr != nil {
					continue
				}
				rep, rerr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if rerr != nil {
					_ = up.Close()
					continue
				}
				k := snellUDPKey{
					Src: netip.MustParseAddrPort("127.0.0.1:40000"),
					Dst: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(30000+id*100+j)),
				}
				sess := &snellUDPSession{
					key:       k,
					startTime: time.Now(),
					upstream:  up,
					replyConn: rep,
				}
				if _, inserted := sn.udpSessions.Put(k, sess, time.Now()); !inserted {
					sess.Close()
					return
				}
				_, _ = up.Write([]byte("ping"))
				sn.replyWG.Add(1)
				go sn.pumpUDPReply(sess)
			}
		}(i)
	}

	time.Sleep(15 * time.Millisecond)
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer closeCancel()
	start := time.Now()
	sn.Close(closeCtx, false)
	elapsed := time.Since(start)
	prodWG.Wait()

	if elapsed > 2500*time.Millisecond {
		t.Fatalf("snellSniffer.Close took too long (%v), possible hang", elapsed)
	}
	if sn.udpSessions.Len() != 0 {
		t.Fatalf("expected 0 sessions after Close, got %d", sn.udpSessions.Len())
	}
	if completed.Load() == 0 {
		t.Fatalf("expected onEvict callback invoked on CloseAll (NT05)")
	}
}
