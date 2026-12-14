package snell

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/core/router"
	"zproxy/internal/wire"
)

func TestParseOriginalDstV4AndV6(t *testing.T) {
	// IPv4: 203.0.113.42:6881
	var v4 [16]byte
	binary.LittleEndian.PutUint16(v4[0:2], 2) // AF_INET
	binary.BigEndian.PutUint16(v4[2:4], 6881)
	v4[4], v4[5], v4[6], v4[7] = 203, 0, 113, 42
	got4, err := parseOriginalDstV4(v4[:])
	if err != nil {
		t.Fatalf("parseOriginalDstV4: %v", err)
	}
	if got4.String() != "203.0.113.42:6881" {
		t.Fatalf("got %s, want 203.0.113.42:6881", got4)
	}
	if _, err := parseOriginalDstV4(v4[:4]); err == nil {
		t.Fatalf("expected error on short v4 buffer")
	}

	// IPv6: [2001:db8::9]:443
	var v6 [28]byte
	binary.LittleEndian.PutUint16(v6[0:2], 10) // AF_INET6
	binary.BigEndian.PutUint16(v6[2:4], 443)
	ip6 := netip.MustParseAddr("2001:db8::9").As16()
	copy(v6[8:24], ip6[:])
	got6, err := parseOriginalDstV6(v6[:])
	if err != nil {
		t.Fatalf("parseOriginalDstV6: %v", err)
	}
	if got6.String() != "[2001:db8::9]:443" {
		t.Fatalf("got %s, want [2001:db8::9]:443", got6)
	}
	if _, err := parseOriginalDstV6(v6[:10]); err == nil {
		t.Fatalf("expected error on short v6 buffer")
	}
}

func TestSnellAntiLoopAndLocalOriginAndServerFirst(t *testing.T) {
	localAddrs := map[netip.Addr]struct{}{
		netip.MustParseAddr("10.0.0.5"):       {},
		netip.MustParseAddr("2001:db8::abcd"): {},
	}
	loopCases := []struct {
		dst  netip.AddrPort
		drop bool
	}{
		{netip.MustParseAddrPort("127.0.0.1:443"), true},
		{netip.MustParseAddrPort("127.18.0.1:53"), true},
		{netip.MustParseAddrPort("[::1]:443"), true},
		{netip.MustParseAddrPort("0.0.0.0:443"), true},
		{netip.MustParseAddrPort("224.0.0.251:5353"), true},
		{netip.MustParseAddrPort("198.51.100.10:0"), true},
		// NS03：命中本机非回环接口地址必须拒绝防环路
		{netip.MustParseAddrPort("10.0.0.5:443"), true},
		{netip.MustParseAddrPort("[2001:db8::abcd]:443"), true},
		// 正常远端地址放行
		{netip.MustParseAddrPort("198.51.100.10:443"), false},
		{netip.MustParseAddrPort("[2001:db8::1]:6881"), false},
	}
	for _, tc := range loopCases {
		if got := isSnellAntiLoopDest(tc.dst, localAddrs, 41001); got != tc.drop {
			t.Errorf("isSnellAntiLoopDest(%s) = %v, want %v", tc.dst, got, tc.drop)
		}
	}

	// NS03：来源地址必须是本机回环或本机网卡地址
	if !isLocalOriginAddr(netip.MustParseAddr("127.0.0.1"), localAddrs) {
		t.Errorf("127.0.0.1 must be accepted as local origin")
	}
	if !isLocalOriginAddr(netip.MustParseAddr("10.0.0.5"), localAddrs) {
		t.Errorf("host NIC address must be accepted as local origin")
	}
	if isLocalOriginAddr(netip.MustParseAddr("203.0.113.99"), localAddrs) {
		t.Errorf("external address must be rejected as non-local origin")
	}

	for _, p := range []uint16{21, 22, 25, 110, 143, 587, 3306, 5432, 6379} {
		if !isSnellServerFirstPort(p) {
			t.Errorf("expected server-first port %d", p)
		}
	}
	for _, p := range []uint16{80, 443, 6881, 8080} {
		if isSnellServerFirstPort(p) {
			t.Errorf("port %d should not be server-first", p)
		}
	}
}

func TestSnellSniffScopeAndDualUserDualStackRuleEval(t *testing.T) {
	apply := wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "U10 BT Block", MatchType: wire.AccessRuleMatchProtocol, Pattern: wire.SniffBitTorrent, Action: wire.AccessRuleActionBlock, Priority: 10, AllUsers: false, UserIDs: []int64{10}},
			{ID: 2, Name: "U20 HTTP Log", MatchType: wire.AccessRuleMatchProtocol, Pattern: wire.SniffHTTP, Action: wire.AccessRuleActionLog, Priority: 15, AllUsers: false, UserIDs: []int64{20}},
			{ID: 3, Name: "Global Domain Log", MatchType: wire.AccessRuleMatchDomain, Pattern: "example.com", Action: wire.AccessRuleActionLog, Priority: 20, AllUsers: true},
		},
	}

	// 仅命中启用中 protocol 规则的用户 10 / 20 需要重定向，用户 30 不需要
	if !userNeedsProtocolSniff(apply, 10) || !userNeedsProtocolSniff(apply, 20) {
		t.Fatalf("users 10 and 20 should need protocol sniff")
	}
	if userNeedsProtocolSniff(apply, 30) {
		t.Fatalf("user 30 without protocol rule should NOT need protocol sniff")
	}

	// 停用/移除 protocol 规则后，用户 10 不再需要重定向
	applyNoProto := wire.AccessRulesApply{
		Revision: 2,
		Rules: []wire.AccessRuleSpec{
			{ID: 3, Name: "Global Domain Log", MatchType: wire.AccessRuleMatchDomain, Pattern: "example.com", Action: wire.AccessRuleActionLog, Priority: 20, AllUsers: true},
		},
	}
	if userNeedsProtocolSniff(applyNoProto, 10) {
		t.Fatalf("user 10 should NOT need protocol sniff when no protocol rule is active")
	}

	compiled := router.CompileAccessRules(apply)
	dstV4 := netip.MustParseAddrPort("198.51.100.7:6881")
	dstV6 := netip.MustParseAddrPort("[2001:db8::7]:6881")

	// 双用户 × 双协议族隔离（NS02）
	for _, dst := range []netip.AddrPort{dstV4, dstV6} {
		dec10 := evalSnellSniffRules(compiled, 10, dst, "", wire.SniffBitTorrent, "")
		if !dec10.Blocked || !dec10.Hit || dec10.Rule.ID != 1 || dec10.Protocol != wire.SniffBitTorrent {
			t.Fatalf("expected BT block for user 10 on %s, got %+v", dst, dec10)
		}
		dec20 := evalSnellSniffRules(compiled, 20, dst, "", wire.SniffBitTorrent, "")
		if dec20.Blocked {
			t.Fatalf("user 20 must NOT be blocked by user 10 BT rule on %s, got %+v", dst, dec20)
		}
		dec20HTTP := evalSnellSniffRules(compiled, 20, dst, "", wire.SniffHTTP, "plain.test")
		if dec20HTTP.Blocked || !dec20HTTP.Hit || dec20HTTP.Rule.ID != 2 {
			t.Fatalf("expected HTTP log hit for user 20 on %s, got %+v", dst, dec20HTTP)
		}
	}
}

func TestTProxyOwnershipConflictParsers(t *testing.T) {
	// 1. 干净表 + 本项目精确规则
	cleanRules := "0:\tfrom all lookup local\n15850:\tfrom all fwmark 0x5a500002 lookup 158\n32766:\tfrom all lookup main\n"
	own, conflict := inspectTProxyRulesOutput(cleanRules)
	if !own || conflict != "" {
		t.Fatalf("expected own=true conflict='', got own=%v conflict=%q", own, conflict)
	}

	// 2. 外部规则占用了 table 158（不同 priority） -> 冲突（NS01）
	foreignTable := "0:\tfrom all lookup local\n1000:\tfrom all fwmark 0x1 lookup 158\n"
	_, conflict = inspectTProxyRulesOutput(foreignTable)
	if conflict == "" {
		t.Fatalf("expected conflict for foreign rule using table 158")
	}

	// 3. 外部规则占用了 fwmark 0x5a500002（不同 table） -> 冲突（NS01）
	foreignMark := "0:\tfrom all lookup local\n15850:\tfrom all fwmark 0x5a500002 lookup 200\n"
	_, conflict = inspectTProxyRulesOutput(foreignMark)
	if conflict == "" {
		t.Fatalf("expected conflict for foreign rule using fwmark 0x5a500002")
	}

	// 4. 路由表内仅有本项目精确路由
	ownRoute, rConflict := inspectTProxyRoutesOutput("local default dev lo scope host \n", false)
	if !ownRoute || rConflict != "" {
		t.Fatalf("expected ownRoute=true rConflict='', got %v %q", ownRoute, rConflict)
	}

	// 5. 路由表内存在外部路由 -> 冲突（NS01）
	_, rConflict = inspectTProxyRoutesOutput("10.99.0.0/24 via 10.0.0.1 dev eth0\n", false)
	if rConflict == "" {
		t.Fatalf("expected conflict for foreign route in table 158")
	}
}

func TestComputeSnellUDPMaxSessionsMemoryTiers(t *testing.T) {
	const mib = 1024 * 1024
	if got := computeSnellUDPMaxSessions(128 * mib); got != 128 {
		t.Fatalf("128MiB: got %d, want 128", got)
	}
	if got := computeSnellUDPMaxSessions(256 * mib); got != 256 {
		t.Fatalf("256MiB: got %d, want 256", got)
	}
	if got := computeSnellUDPMaxSessions(512 * mib); got != 512 {
		t.Fatalf("512MiB: got %d, want 512", got)
	}
	if got := computeSnellUDPMaxSessions(1024 * mib); got != 1024 {
		t.Fatalf("1024MiB: got %d, want 1024", got)
	}
	if got := computeSnellUDPMaxSessions(4096 * mib); got != snellSniffUDPMaxSessions {
		t.Fatalf("4096MiB: got %d, want %d", got, snellSniffUDPMaxSessions)
	}
}

// NT04：验证 evalSnellSniffRules 与自研内核 core/router/tcp.go (evalTCPAccessRules / M26) 语义一致：
// DNS 缓存域名与嗅探域名独立检查，任一命中 block 均拦截（即使另一身份先命中了 log 规则）。
func TestEvalSnellSniffRulesNT04DualIdentityParity(t *testing.T) {
	apply := wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "Log DNS", MatchType: wire.AccessRuleMatchDomain, Pattern: "cdn.example.com", Action: wire.AccessRuleActionLog, Priority: 10, AllUsers: true},
			{ID: 2, Name: "Block SNI", MatchType: wire.AccessRuleMatchDomain, Pattern: "blocked.example.com", Action: wire.AccessRuleActionBlock, Priority: 20, AllUsers: true},
		},
	}
	compiled := router.CompileAccessRules(apply)
	dst := netip.MustParseAddrPort("198.51.100.8:443")

	// 场景 1：cachedDomain 命中 log，sniffedDomain 命中 block -> 必须拦截（与 core/router/tcp.go 一致）
	dec1 := evalSnellSniffRules(compiled, 10, dst, "cdn.example.com", wire.SniffTLS, "blocked.example.com")
	if !dec1.Blocked || dec1.Rule.ID != 2 || dec1.DestText != "blocked.example.com:443" {
		t.Fatalf("expected block when cached=log and sniffed=block, got %+v", dec1)
	}

	// 场景 2：cachedDomain 命中 block，sniffedDomain 命中 log -> 必须拦截
	dec2 := evalSnellSniffRules(compiled, 10, dst, "blocked.example.com", wire.SniffTLS, "cdn.example.com")
	if !dec2.Blocked || dec2.Rule.ID != 2 {
		t.Fatalf("expected block when cached=block and sniffed=log, got %+v", dec2)
	}

	// 场景 3：cachedDomain 为空，仅 sniffedDomain 命中 block -> 必须拦截
	dec3 := evalSnellSniffRules(compiled, 10, dst, "", wire.SniffTLS, "blocked.example.com")
	if !dec3.Blocked || dec3.Rule.ID != 2 {
		t.Fatalf("expected block when cached empty and sniffed=block, got %+v", dec3)
	}
}

func TestSnellUDPSessionTableConcurrencyAndLifecycle(t *testing.T) {
	var evicted atomic.Int64
	tbl := newSnellUDPSessionTable(64, 50*time.Millisecond, func(_ *snellUDPSession) {
		evicted.Add(1)
	})

	base := time.Now()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				k := snellUDPKey{
					Src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, 2}), uint16(20000+id)),
					Dst: netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte((id*17 + i) % 200)}), uint16(10000+i)),
				}
				sess := &snellUDPSession{key: k, startTime: base, attributed: true, binding: auditUserBinding{UserID: int64(id + 1)}}
				tbl.Put(k, sess, base.Add(time.Duration(i)*time.Millisecond))
				tbl.Get(k, base.Add(time.Duration(i+1)*time.Millisecond))
				if i%10 == 0 {
					tbl.ReapExpired(base.Add(time.Duration(i)*time.Millisecond + 30*time.Millisecond))
				}
			}
		}(g)
	}
	wg.Wait()

	// 推进超过空闲超时，全部会话必须被回收
	tbl.ReapExpired(base.Add(5 * time.Second))
	if got := tbl.Len(); got != 0 {
		t.Fatalf("expected 0 sessions after idle reap, got %d", got)
	}
	if evicted.Load() == 0 {
		t.Fatalf("expected onEvict callback to be invoked")
	}

	// NS04：CloseUserSessions 只关闭目标用户会话
	k1 := snellUDPKey{Src: netip.MustParseAddrPort("127.0.0.1:30001"), Dst: netip.MustParseAddrPort("198.51.100.1:5000")}
	k2 := snellUDPKey{Src: netip.MustParseAddrPort("127.0.0.1:30002"), Dst: netip.MustParseAddrPort("198.51.100.2:5000")}
	s1 := &snellUDPSession{key: k1, startTime: base, attributed: true, binding: auditUserBinding{UserID: 101}}
	s2 := &snellUDPSession{key: k2, startTime: base, attributed: true, binding: auditUserBinding{UserID: 202}}
	tbl.Put(k1, s1, base)
	tbl.Put(k2, s2, base)
	if n := tbl.CloseUserSessions(101); n != 1 {
		t.Fatalf("CloseUserSessions(101) = %d, want 1", n)
	}
	if tbl.Len() != 1 {
		t.Fatalf("expected user 202 session preserved, len=%d", tbl.Len())
	}

	// N06：DeleteIf 仅在实例匹配时删除，不误删新重建的会话
	s2New := &snellUDPSession{key: k2, startTime: base, attributed: true, binding: auditUserBinding{UserID: 202}}
	tbl.Delete(k2)
	tbl.Put(k2, s2New, base)
	if tbl.DeleteIf(k2, s2) {
		t.Fatalf("DeleteIf must NOT delete replaced session")
	}
	if tbl.Len() != 1 {
		t.Fatalf("replaced session should still exist")
	}

	// NT05 + N04：CloseAll 对未完成会话调用 onEvict 并拒绝后续 Put
	beforeClose := evicted.Load()
	tbl.CloseAll()
	if evicted.Load() != beforeClose+1 {
		t.Fatalf("CloseAll must invoke onEvict for active session (before=%d after=%d)", beforeClose, evicted.Load())
	}
	if got, ok := tbl.Put(k1, s1, base); ok || got != nil {
		t.Fatalf("Put after CloseAll must be rejected, got (%v, %v)", got, ok)
	}
}
