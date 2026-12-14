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

func TestSnellAntiLoopAndServerFirst(t *testing.T) {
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
		{netip.MustParseAddrPort("198.51.100.10:443"), false},
		{netip.MustParseAddrPort("[2001:db8::1]:6881"), false},
	}
	for _, tc := range loopCases {
		if got := isSnellAntiLoopDest(tc.dst); got != tc.drop {
			t.Errorf("isSnellAntiLoopDest(%s) = %v, want %v", tc.dst, got, tc.drop)
		}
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

func TestSnellSniffScopeAndRuleEval(t *testing.T) {
	disabled := false
	enabled := true

	apply := wire.AccessRulesApply{
		Revision: 1,
		Rules: []wire.AccessRuleSpec{
			{ID: 1, Name: "BT Block", MatchType: wire.AccessRuleMatchProtocol, Pattern: wire.SniffBitTorrent, Action: wire.AccessRuleActionBlock, Priority: 10, AllUsers: false, UserIDs: []int64{10}},
			{ID: 2, Name: "HTTP Log", MatchType: wire.AccessRuleMatchDomain, Pattern: "example.com", Action: wire.AccessRuleActionLog, Priority: 20, AllUsers: true},
		},
	}

	// 默认 nil 视为开启；仅命中 protocol 规则的用户 10 需要重定向，用户 20 不需要
	if !userNeedsProtocolSniff(apply, 10) {
		t.Fatalf("user 10 should need protocol sniff")
	}
	if userNeedsProtocolSniff(apply, 20) {
		t.Fatalf("user 20 without protocol rule should NOT need protocol sniff")
	}

	// 全局关闭开关 -> 全部用户都不再重定向
	apply.SnellSniffEnabled = &disabled
	if userNeedsProtocolSniff(apply, 10) {
		t.Fatalf("user 10 should NOT need protocol sniff when globally disabled")
	}
	apply.SnellSniffEnabled = &enabled

	compiled := router.CompileAccessRules(apply)
	dst := netip.MustParseAddrPort("198.51.100.7:6881")

	// BitTorrent 命中阻断
	dec := evalSnellSniffRules(compiled, 10, dst, "", wire.SniffBitTorrent, "")
	if !dec.Blocked || !dec.Hit || dec.Rule.ID != 1 || dec.Protocol != wire.SniffBitTorrent {
		t.Fatalf("expected BT block for user 10, got %+v", dec)
	}
	// 普通 HTTPS 放行
	decOK := evalSnellSniffRules(compiled, 10, netip.MustParseAddrPort("198.51.100.7:443"), "clean.test", wire.SniffTLS, "clean.test")
	if decOK.Blocked || decOK.Hit {
		t.Fatalf("expected clean TLS allowed, got %+v", decOK)
	}
	// 用户 20 不命中用户 10 的 BT 规则
	decOther := evalSnellSniffRules(compiled, 20, dst, "", wire.SniffBitTorrent, "")
	if decOther.Blocked {
		t.Fatalf("user 20 should not be blocked by user 10 rule, got %+v", decOther)
	}
}

func TestSnellUDPSessionTableConcurrency(t *testing.T) {
	var evicted atomic.Int64
	tbl := newSnellUDPSessionTable(64, 50*time.Millisecond, func(_ *snellUDPSession) {
		evicted.Add(1)
	})
	defer tbl.CloseAll()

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
				sess := &snellUDPSession{key: k, startTime: base}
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
}
