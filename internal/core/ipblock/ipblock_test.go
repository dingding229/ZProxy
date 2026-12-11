package ipblock

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestParsePrefixNormalizationAndValidation(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"203.0.113.5", "203.0.113.5/32"},
		{"::ffff:203.0.113.5", "203.0.113.5/32"},
		{"203.0.113.99/24", "203.0.113.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8:1:2::5/32", "2001:db8::/32"},
		{"10.0.0.0/8", "10.0.0.0/8"},
		{"2001::/16", "2001::/16"},
	}
	for _, tc := range valid {
		p, err := ParsePrefix(tc.in)
		if err != nil {
			t.Fatalf("ParsePrefix(%q) unexpected err: %v", tc.in, err)
		}
		if p.String() != tc.want {
			t.Fatalf("ParsePrefix(%q) = %q, want %q", tc.in, p.String(), tc.want)
		}
	}

	invalid := []string{
		"",
		"0.0.0.0/0",
		"::/0",
		"10.0.0.0/7",
		"2001::/15",
		"not-an-ip",
	}
	for _, in := range invalid {
		if p, err := ParsePrefix(in); err == nil {
			t.Fatalf("ParsePrefix(%q) unexpectedly succeeded as %s", in, p)
		}
	}
}

func TestBlockerMatchExpiryProtectionPersistenceAndRevision(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "ip-blocks.json")
	now := time.Unix(1_700_000_000, 0)
	b := NewWithNow(storePath, func() time.Time { return now })
	b.SetMasterPeerIP(netip.MustParseAddr("198.51.100.10"))

	applied, err := b.Apply(wire.IPBlockApply{
		Revision: 5,
		Entries: []wire.IPBlockEntry{
			{ID: 1, Prefix: "203.0.113.0/24", ExpiresAt: 0},
			{ID: 2, Prefix: "198.51.100.0/24", ExpiresAt: now.Add(60 * time.Second).Unix()},
			{ID: 3, Prefix: "2001:db8::/32", ExpiresAt: 0},
			// 过宽前缀会被 Agent 兜底忽略
			{ID: 4, Prefix: "0.0.0.0/0", ExpiresAt: 0},
		},
		Allow:     []string{"203.0.113.42", "2001:db8::99"},
		AutoWatch: true,
	})
	if err != nil || !applied {
		t.Fatalf("Apply rev 5: applied=%v err=%v", applied, err)
	}

	// 验证落盘权限为 0600
	fi, err := os.Stat(storePath)
	if err != nil {
		t.Fatalf("stat %s: %v", storePath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", fi.Mode().Perm())
	}

	// 落后 revision 不得覆盖当前名单
	if ok, err := b.Apply(wire.IPBlockApply{Revision: 4, Entries: nil}); err != nil || ok {
		t.Fatalf("expected stale rev 4 ignored, got applied=%v err=%v", ok, err)
	}

	// 屏蔽命中
	if !b.CheckAndHit(netip.MustParseAddr("203.0.113.7")) {
		t.Fatalf("expected 203.0.113.7 blocked")
	}
	if !b.CheckAndHit(netip.MustParseAddr("::ffff:203.0.113.8")) {
		t.Fatalf("expected ipv4-mapped 203.0.113.8 blocked")
	}
	if !b.CheckAndHit(netip.MustParseAddr("2001:db8::1")) {
		t.Fatalf("expected 2001:db8::1 blocked")
	}
	// 白名单、回环、主控对端 IP 永不拦截
	if b.CheckAndHit(netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("allowlisted IP must not be blocked")
	}
	if b.CheckAndHit(netip.MustParseAddr("2001:db8::99")) {
		t.Fatalf("allowlisted IPv6 must not be blocked")
	}
	if b.CheckAndHit(netip.MustParseAddr("127.0.0.1")) || b.CheckAndHit(netip.MustParseAddr("::1")) {
		t.Fatalf("loopback must not be blocked")
	}
	if b.CheckAndHit(netip.MustParseAddr("198.51.100.10")) {
		t.Fatalf("master peer IP must not be blocked even when covered by /24")
	}
	// 同网段非主控 IP 在到期前应被拦截，到期后自动放行
	if !b.CheckAndHit(netip.MustParseAddr("198.51.100.20")) {
		t.Fatalf("expected 198.51.100.20 blocked before expiry")
	}
	now = now.Add(61 * time.Second)
	if b.CheckAndHit(netip.MustParseAddr("198.51.100.20")) {
		t.Fatalf("expected 198.51.100.20 allowed after expiry")
	}

	// 上报命中增量
	rep, ok := b.DrainReport()
	if !ok || len(rep.Hits) != 3 {
		t.Fatalf("unexpected report: ok=%v rep=%+v", ok, rep)
	}
	if rep.Hits[0].EntryID != 1 || rep.Hits[0].Count != 2 {
		t.Fatalf("unexpected entry 1 hits: %+v", rep.Hits[0])
	}
	// 再次 Drain 无数据应返回 false
	if _, ok := b.DrainReport(); ok {
		t.Fatalf("expected empty second drain")
	}

	// 重启从磁盘加载继续生效
	b2 := NewWithNow(storePath, func() time.Time { return now })
	if err := b2.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !b2.IsBlocked(netip.MustParseAddr("203.0.113.9")) {
		t.Fatalf("expected persisted block still active after Load")
	}
}

func TestAuthFailTrackerFiltersAndLRU(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := NewWithNow("", func() time.Time { return now })
	_, _ = b.Apply(wire.IPBlockApply{
		Revision:  1,
		Entries:   []wire.IPBlockEntry{{ID: 1, Prefix: "203.0.113.50/32"}},
		Allow:     []string{"198.51.100.5"},
		AutoWatch: true,
	})

	// 私网、回环、白名单、已屏蔽 IP 均不计入认证失败
	b.RecordAuthFail(netip.MustParseAddr("10.0.0.1"), 443)
	b.RecordAuthFail(netip.MustParseAddr("127.0.0.1"), 443)
	b.RecordAuthFail(netip.MustParseAddr("198.51.100.5"), 443)
	b.RecordAuthFail(netip.MustParseAddr("203.0.113.50"), 443)

	// 公网 IP 记录成功认证 + 多次失败 + 多端口去重
	pubIP := netip.MustParseAddr("8.8.8.8")
	b.RecordAuthOK(pubIP)
	for p := 1000; p < 1040; p++ {
		b.RecordAuthFail(pubIP, p)
	}
	rep, ok := b.DrainReport()
	if !ok || len(rep.Failures) != 1 {
		t.Fatalf("expected 1 failure record, got ok=%v rep=%+v", ok, rep)
	}
	f := rep.Failures[0]
	if f.IP != "8.8.8.8" || f.Count != 40 || len(f.Ports) != maxPortsPerAuthIP || f.LastOK != now.Unix() {
		t.Fatalf("unexpected failure summary: %+v", f)
	}
}

func TestBlockerConcurrentRace(t *testing.T) {
	b := New("")
	_, _ = b.Apply(wire.IPBlockApply{
		Revision:  1,
		Entries:   []wire.IPBlockEntry{{ID: 1, Prefix: "203.0.113.0/24"}},
		AutoWatch: true,
	})

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 250)})
				_ = b.CheckAndHit(ip)
				b.RecordAuthFail(netip.AddrFrom4([4]byte{1, 2, byte(id), byte(i)}), 443)
				b.RecordAuthOK(netip.AddrFrom4([4]byte{1, 2, byte(id), byte(i)}))
				if i%50 == 0 {
					_, _ = b.Apply(wire.IPBlockApply{
						Revision:  int64(i + 2),
						Entries:   []wire.IPBlockEntry{{ID: 1, Prefix: fmt.Sprintf("203.0.%d.0/24", i%250)}},
						AutoWatch: true,
					})
					_, _ = b.DrainReport()
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestBlockerPacketsAndConnCountAggregation(t *testing.T) {
	b := New("")
	if _, err := b.Apply(wire.IPBlockApply{
		Revision: 1,
		Entries: []wire.IPBlockEntry{
			{ID: 10, Prefix: "203.0.113.10/32"},
			{ID: 11, Prefix: "203.0.113.11/32"},
		},
	}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// 用户态拒绝 2 次（只增加 Count）
	if !b.CheckAndHit(netip.MustParseAddr("203.0.113.10")) || !b.CheckAndHit(netip.MustParseAddr("203.0.113.10")) {
		t.Fatalf("expected user-space hit")
	}
	// 防火墙上报：entry 10 拦到 3 次 SYN + 15 个包；entry 11 只有 4 个存量包（Count=0, Packets=4）
	b.AddExternalHits([]wire.IPBlockHit{
		{EntryID: 10, Count: 3, Packets: 15, LastSeen: 1000},
		{EntryID: 11, Count: 0, Packets: 4, LastSeen: 1001},
	})
	rep, ok := b.DrainReport()
	if !ok || len(rep.Hits) != 2 {
		t.Fatalf("expected 2 hits, got ok=%v rep=%+v", ok, rep)
	}
	if rep.Hits[0].EntryID != 10 || rep.Hits[0].Count != 5 || rep.Hits[0].Packets != 15 {
		t.Fatalf("unexpected hit[0]: %+v", rep.Hits[0])
	}
	if rep.Hits[1].EntryID != 11 || rep.Hits[1].Count != 0 || rep.Hits[1].Packets != 4 {
		t.Fatalf("unexpected hit[1]: %+v", rep.Hits[1])
	}
}
