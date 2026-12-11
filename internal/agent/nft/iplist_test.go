package nft

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestIPListManagerFullPortsDiffLargeSwapLeaseAndCounters(t *testing.T) {
	r := &fakeRunner{}
	m := NewIPListManagerWithRunner(r, nil)
	m.SetLeaseDuration(15 * time.Minute)
	ctx := context.Background()

	allowV4 := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8")}
	list1 := IPListSyncItem{
		ID:      7,
		SHA256:  "a1b2c3d40000",
		Observe: false,
		V4:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
	list2 := IPListSyncItem{
		ID:      8,
		SHA256:  "deadbeef0000",
		Observe: true,
		V4:      []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}

	// 1. 首次全量建表：包含 lease 门控、allow 在前、block 在 observe 之前、observe 使用 return
	if _, err := m.Sync(ctx, []int{443}, []int{443}, []IPListSyncItem{list2, list1}, allowV4, nil); err != nil {
		t.Fatalf("full Sync: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("expected 1 nft call, got %d", len(r.calls))
	}
	s1 := r.calls[0].stdin
	for _, want := range []string{
		"add set inet zproxy_iplist lease { type inet_proto; flags timeout; }",
		"add element inet zproxy_iplist lease { tcp timeout 900s, udp timeout 900s }",
		"add rule inet zproxy_iplist input meta l4proto != @lease return",
		"add rule inet zproxy_iplist input ip saddr @allow_v4 return",
		"add set inet zproxy_iplist l_7_a1b2c3d4_v4 { type ipv4_addr; flags interval; }",
		"add set inet zproxy_iplist l_8_deadbeef_v4 { type ipv4_addr; flags interval; }",
		"counter name c_7_pkt drop",
		"counter name c_8_pkt return",
	} {
		if !strings.Contains(s1, want) {
			t.Fatalf("full script missing %q:\n%s", want, s1)
		}
	}
	// block(7) 规则必须排在 observe(8) 规则之前
	if strings.Index(s1, "c_7_pkt drop") > strings.Index(s1, "c_8_pkt return") {
		t.Fatalf("expected block list 7 rules before observe list 8 rules:\n%s", s1)
	}

	// 2. 仅端口变更：只更新 ports_tcp / ports_udp，不得重装任何名单集合也不刷新链
	before := len(r.calls)
	if _, err := m.Sync(ctx, []int{443, 8443}, []int{443}, []IPListSyncItem{list2, list1}, allowV4, nil); err != nil {
		t.Fatalf("ports-only Sync: %v", err)
	}
	if len(r.calls) != before+1 {
		t.Fatalf("expected 1 call for ports-only sync, got %d", len(r.calls)-before)
	}
	sPorts := r.calls[len(r.calls)-1].stdin
	if !strings.Contains(sPorts, "flush set inet zproxy_iplist ports_tcp") ||
		strings.Contains(sPorts, "l_7_") || strings.Contains(sPorts, "l_8_") || strings.Contains(sPorts, "flush chain") {
		t.Fatalf("ports-only sync should not touch list sets or chain:\n%s", sPorts)
	}

	// 3. 小差异（≤ 2000 条）原地增删元素，不重建集合、不刷新链
	list1SmallDiff := IPListSyncItem{
		ID:      7,
		SHA256:  "111122220000",
		Observe: false,
		V4: []netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"),
			netip.MustParsePrefix("203.0.114.0/24"),
		},
	}
	before = len(r.calls)
	if _, err := m.Sync(ctx, []int{443, 8443}, []int{443}, []IPListSyncItem{list2, list1SmallDiff}, allowV4, nil); err != nil {
		t.Fatalf("small-diff Sync: %v", err)
	}
	if len(r.calls) != before+1 {
		t.Fatalf("expected 1 call for small-diff sync, got %d", len(r.calls)-before)
	}
	sSmall := r.calls[len(r.calls)-1].stdin
	if !strings.Contains(sSmall, "add element inet zproxy_iplist l_7_a1b2c3d4_v4 { 203.0.114.0/24 }") ||
		strings.Contains(sSmall, "flush chain") || strings.Contains(sSmall, "l_8_") {
		t.Fatalf("small-diff should update l_7 in place without chain flush or touching l_8:\n%s", sSmall)
	}

	// 4. 大差异（> 2000 条）：先预装新集合，再单事务切换规则并删旧集合，未变化名单 l_8 不重装
	bigV4 := make([]netip.Prefix, 0, 2100)
	for b := 0; b < 10; b++ {
		for c := 0; c < 256 && len(bigV4) < 2100; c++ {
			bigV4 = append(bigV4, netip.PrefixFrom(netip.AddrFrom4([4]byte{1, byte(b), byte(c), 0}), 24))
		}
	}
	list1Big := IPListSyncItem{
		ID:      7,
		SHA256:  "9999aaaa0000",
		Observe: false,
		V4:      bigV4,
	}
	before = len(r.calls)
	if _, err := m.Sync(ctx, []int{443, 8443}, []int{443}, []IPListSyncItem{list2, list1Big}, allowV4, nil); err != nil {
		t.Fatalf("big-diff Sync: %v", err)
	}
	if len(r.calls) != before+2 {
		t.Fatalf("expected 2 calls (preload + atomic swap) for big-diff, got %d", len(r.calls)-before)
	}
	sPreload := r.calls[before].stdin
	sSwap := r.calls[before+1].stdin
	if !strings.Contains(sPreload, "add set inet zproxy_iplist l_7_9999aaaa_v4") {
		t.Fatalf("preload missing new set:\n%s", sPreload)
	}
	if !strings.Contains(sSwap, "flush chain inet zproxy_iplist input") ||
		!strings.Contains(sSwap, "@l_7_9999aaaa_v4") ||
		!strings.Contains(sSwap, "delete set inet zproxy_iplist l_7_a1b2c3d4_v4") ||
		strings.Contains(sSwap, "add set inet zproxy_iplist l_8_") {
		t.Fatalf("swap script invalid:\n%s", sSwap)
	}

	// 5. RenewLease：仅单事务刷新 lease 集合
	before = len(r.calls)
	if err := m.RenewLease(ctx); err != nil {
		t.Fatalf("RenewLease: %v", err)
	}
	if len(r.calls) != before+1 || !strings.Contains(r.calls[before].stdin, "flush set inet zproxy_iplist lease") {
		t.Fatalf("unexpected RenewLease script: %+v", r.calls[before:])
	}

	// 6. ReadHits 解析命名计数器增量
	r.stdout = []byte(`{"nftables":[{"counter":{"name":"c_7_conn","packets":4}},{"counter":{"name":"c_7_pkt","packets":22}},{"counter":{"name":"c_8_conn","packets":2}},{"counter":{"name":"c_8_pkt","packets":9}}]}`)
	hits := m.ReadHits(ctx)
	if len(hits) != 2 || hits[0].ListID != 7 || hits[0].Count != 4 || hits[0].Packets != 22 || hits[1].ListID != 8 || hits[1].Count != 2 || hits[1].Packets != 9 {
		t.Fatalf("unexpected hits: %+v", hits)
	}
	if hits2 := m.ReadHits(ctx); len(hits2) != 0 {
		t.Fatalf("expected 0 delta hits on second read, got %+v", hits2)
	}

	// 7. Detach 后 Close/RenewLease/Sync 不得触碰表；Reattach 后 ForceDelete 删表
	r.stdout = nil
	before = len(r.calls)
	m.Detach()
	_ = m.RenewLease(ctx)
	_ = m.Close(ctx)
	_, _ = m.Sync(ctx, []int{443}, nil, nil, allowV4, nil)
	if len(r.calls) != before {
		t.Fatalf("Detach must prevent any nft mutations, got %d calls", len(r.calls)-before)
	}
	m.Reattach()
	if err := m.ForceDelete(ctx); err != nil {
		t.Fatalf("ForceDelete: %v", err)
	}
	if !strings.Contains(r.calls[len(r.calls)-1].stdin, "delete table inet zproxy_iplist") {
		t.Fatalf("expected ForceDelete to delete table, got:\n%s", r.calls[len(r.calls)-1].stdin)
	}
}
