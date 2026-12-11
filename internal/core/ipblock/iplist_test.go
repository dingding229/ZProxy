package ipblock

import (
	"net/netip"
	"sync"
	"testing"

	"zproxy/internal/wire"
)

func TestIPListMatchingPriorityAllowAndObserve(t *testing.T) {
	b := New("")
	_, _ = b.Apply(wire.IPBlockApply{
		Revision: 1,
		Allow:    []string{"203.0.113.10/32", "2001:db8::1/128"},
	})
	b.SetMasterPeerIP(netip.MustParseAddr("203.0.113.20"))

	b.SetIPLists([]IPListInput{
		{
			ID:      101,
			SHA256:  "aaaa",
			Observe: true,
			V4:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			V6:      []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
		},
		{
			ID:      102,
			SHA256:  "bbbb",
			Observe: false,
			V4:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/25")},
			V6:      []netip.Prefix{netip.MustParsePrefix("2001:db8::/48")},
		},
		{
			ID:      103,
			SHA256:  "cccc",
			Observe: false,
			V4:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		},
		{
			ID:      104,
			SHA256:  "dddd",
			Observe: true,
			V4:      []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")},
		},
	})

	// 1. Allow / MasterPeer / 私网 / 回环永远不拦也不计观察
	for _, s := range []string{"203.0.113.10", "203.0.113.20", "127.0.0.1", "10.0.0.1", "192.168.1.5", "2001:db8::1", "::1"} {
		ip := netip.MustParseAddr(s)
		if b.IsBlocked(ip) || b.CheckAndHit(ip) {
			t.Fatalf("expected protected/private IP %s not to be blocked", s)
		}
	}

	// 2. 同时命中 observe(101) + block(102) + block(103) -> 命中第一个 block(102)
	ipBoth := netip.MustParseAddr("203.0.113.50")
	if !b.IsBlocked(ipBoth) {
		t.Fatalf("expected %s IsBlocked=true", ipBoth)
	}
	if !b.CheckAndHit(ipBoth) {
		t.Fatalf("expected %s CheckAndHit=true", ipBoth)
	}

	// 3. 仅命中 observe(101) 和 observe(104)（无 block 命中，203.0.113.200 命中 103 block，所以换一个仅在 observe 里的）
	b.SetIPLists([]IPListInput{
		{ID: 101, Observe: true, V4: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
		{ID: 104, Observe: true, V4: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}},
	})
	// 前一次的 102 计数应被保留在 pending 中
	ipObs := netip.MustParseAddr("198.51.100.9")
	if b.IsBlocked(ipObs) {
		t.Fatalf("observe-only IP must not return IsBlocked=true")
	}
	// nft 未生效时，用户态计入第一个 observe 名单（101），返回 false（放行）
	b.SetIPListNFTActive(false)
	if b.CheckAndHit(ipObs) {
		t.Fatalf("observe-only IP must not be rejected by CheckAndHit")
	}
	// nft 生效时，用户态不再重复计数 observe 名单
	b.SetIPListNFTActive(true)
	if b.CheckAndHit(ipObs) {
		t.Fatalf("observe-only IP must not be rejected when nft active")
	}

	hits := b.DrainListHits()
	got := map[int64]wire.IPListHit{}
	for _, h := range hits {
		got[h.ListID] = h
	}
	if got[102].Count != 1 {
		t.Fatalf("expected block list 102 count=1, got %+v", got)
	}
	if got[101].Count != 1 {
		t.Fatalf("expected observe list 101 count=1 (no double count when nft active), got %+v", got)
	}
	if _, has104 := got[104]; has104 {
		t.Fatalf("expected second observe list 104 not to be counted, got %+v", got)
	}
}

func TestIPListConcurrentRace(t *testing.T) {
	b := New("")
	p1 := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	p2 := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	b.SetIPLists([]IPListInput{{ID: 1, V4: p1}})

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				_ = b.CheckAndHit(netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 250)}))
				_ = b.IsBlocked(netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 250)}))
				if i%100 == 0 {
					if (i/100+id)%2 == 0 {
						b.SetIPLists([]IPListInput{{ID: 1, V4: p1}})
					} else {
						b.SetIPLists([]IPListInput{{ID: 2, Observe: true, V4: p2}})
					}
					_ = b.DrainListHits()
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkIPListLookup100k(b *testing.B) {
	prefixes := make([]netip.Prefix, 0, 100000)
	for a := byte(1); a <= 10 && len(prefixes) < 100000; a++ {
		for bb := 0; bb < 256 && len(prefixes) < 100000; bb++ {
			for c := 0; c < 256 && len(prefixes) < 100000; c += 2 {
				addr := netip.AddrFrom4([4]byte{a, byte(bb), byte(c), 0})
				prefixes = append(prefixes, netip.PrefixFrom(addr, 24))
			}
		}
	}
	blk := New("")
	blk.SetIPLists([]IPListInput{{ID: 1, V4: prefixes}})
	hitIP := netip.AddrFrom4([4]byte{5, 128, 128, 42})
	missIP := netip.AddrFrom4([4]byte{203, 0, 113, 9})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i&1 == 0 {
			_ = blk.IsBlocked(hitIP)
		} else {
			_ = blk.IsBlocked(missIP)
		}
	}
}
