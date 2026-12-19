package store_test

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
)

func openSubLeakTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "subl1.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSubFetchIPsUpsertRiskAndCleanup(t *testing.T) {
	st := openSubLeakTestStore(t)
	ctx := context.Background()

	origNow := store.Now
	defer func() { store.Now = origNow }()
	baseTime := int64(1_800_000_000)
	store.Now = func() int64 { return baseTime }

	u1, err := st.CreateUser(ctx, store.User{
		Name: "alice", Enabled: true, SubToken: "tok-alice",
		UUID: "11111111-1111-1111-1111-111111111111", SSKey: "k1", AnyTLSPass: "p1", SocksUser: "u1", SocksPass: "sp1", SnellPSK: "psk1",
	})
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Name: "bob", Enabled: true, SubToken: "tok-bob",
		UUID: "22222222-2222-2222-2222-222222222222", SSKey: "k2", AnyTLSPass: "p2", SocksUser: "u2", SocksPass: "sp2", SnellPSK: "psk2",
	})
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}

	// 1. Upsert 计数递增且保留 first_seen
	if err := st.UpsertSubFetchIPForInstance(ctx, "", u1.ID, "1.1.1.1", "US", "Clash/1.0", false); err != nil {
		t.Fatalf("upsert 1: %v", err)
	}
	store.Now = func() int64 { return baseTime + 60 }
	if err := st.UpsertSubFetchIPForInstance(ctx, "", u1.ID, "1.1.1.1", "", "Clash/2.0", false); err != nil {
		t.Fatalf("upsert 1 again: %v", err)
	}
	rows, err := st.ListSubFetchIPs(ctx, u1.ID, baseTime-3600)
	if err != nil {
		t.Fatalf("ListSubFetchIPs: %v", err)
	}
	if len(rows) != 1 || rows[0].Count != 2 || rows[0].FirstSeen != baseTime || rows[0].LastSeen != baseTime+60 || rows[0].CountryCode != "US" || rows[0].LastUA != "Clash/2.0" {
		t.Fatalf("unexpected upserted row: %+v", rows)
	}

	// 2. 经节点出口 IP 不计入风险统计
	for _, ip := range []string{"2.2.2.1", "2.2.2.2", "2.2.2.3", "2.2.2.4", "2.2.2.5"} {
		if err := st.UpsertSubFetchIPForInstance(ctx, "", u1.ID, ip, "JP", "Surge/5", true); err != nil {
			t.Fatalf("upsert via_node %s: %v", ip, err)
		}
	}
	cfg := st.LoadSubLeakConfig(ctx)
	risk, err := st.ComputeUserSubRisk(ctx, u1.ID, cfg)
	if err != nil {
		t.Fatalf("ComputeUserSubRisk u1: %v", err)
	}
	if risk.Risk != store.SubRiskNone || risk.DistinctIPs != 1 || risk.ViaNodeCount != 5 {
		t.Fatalf("expected via_node excluded from risk, got %+v", risk)
	}

	// 3. 不同国家数达到 3 触发风险（u2 只有 3 个 IP 但来自 3 个国家）
	_ = st.UpsertSubFetchIPForInstance(ctx, "", u2.ID, "8.8.8.1", "US", "mihomo", false)
	_ = st.UpsertSubFetchIPForInstance(ctx, "", u2.ID, "8.8.8.2", "JP", "mihomo", false)
	_ = st.UpsertSubFetchIPForInstance(ctx, "", u2.ID, "8.8.8.3", "DE", "mihomo", false)

	riskMap, err := st.ComputeAllUsersSubRisk(ctx, cfg)
	if err != nil {
		t.Fatalf("ComputeAllUsersSubRisk: %v", err)
	}
	if riskMap[u1.ID] != "" || riskMap[u2.ID] != store.SubRiskWarn {
		t.Fatalf("unexpected batch risk map: %+v", riskMap)
	}

	// 4. 30 天过期清理
	deleted, err := st.CleanupOldSubFetchIPs(ctx, baseTime+100)
	if err != nil {
		t.Fatalf("CleanupOldSubFetchIPs: %v", err)
	}
	if deleted != 9 {
		t.Fatalf("expected 9 rows deleted, got %d", deleted)
	}
}

func TestSubFetchIPsIPv6Slash64Aggregation(t *testing.T) {
	st := openSubLeakTestStore(t)
	ctx := context.Background()

	u, err := st.CreateUser(ctx, store.User{
		Name: "v6user", Enabled: true, SubToken: "tok-v6",
		UUID: "33333333-3333-3333-3333-333333333333", SSKey: "k3", AnyTLSPass: "p3", SocksUser: "u3", SocksPass: "sp3", SnellPSK: "psk3",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// 同一 /64 下 6 个不同 IPv6 地址（隐私扩展）-> 表中保留 6 行，但风险统计只算 1 个来源
	for _, ip := range []string{
		"2001:db8:abcd:1::1",
		"2001:db8:abcd:1::2",
		"2001:db8:abcd:1::3",
		"2001:db8:abcd:1::4",
		"2001:db8:abcd:1::5",
		"2001:db8:abcd:1::6",
	} {
		if err := st.UpsertSubFetchIPForInstance(ctx, "", u.ID, ip, "US", "Clash/1.0", false); err != nil {
			t.Fatalf("upsert %s: %v", ip, err)
		}
	}

	cfg := st.LoadSubLeakConfig(ctx)
	rows, err := st.ListSubFetchIPs(ctx, u.ID, store.Now()-3600)
	if err != nil {
		t.Fatalf("ListSubFetchIPs: %v", err)
	}
	if len(rows) != 6 {
		t.Fatalf("expected 6 raw rows preserved, got %d", len(rows))
	}
	risk, err := st.ComputeUserSubRisk(ctx, u.ID, cfg)
	if err != nil {
		t.Fatalf("ComputeUserSubRisk: %v", err)
	}
	if risk.DistinctIPs != 1 || risk.Risk != store.SubRiskNone {
		t.Fatalf("expected 6 IPv6 addresses in same /64 to count as 1 source (none), got %+v", risk)
	}
	riskMap, err := st.ComputeAllUsersSubRisk(ctx, cfg)
	if err != nil {
		t.Fatalf("ComputeAllUsersSubRisk: %v", err)
	}
	if riskMap[u.ID] != "" {
		t.Fatalf("expected no batch risk for same /64 IPv6, got %+v", riskMap)
	}

	// 再增加 4 个不同 /64 前缀 -> 共 5 个来源，触发 warn
	for _, ip := range []string{
		"2001:db8:abcd:2::1",
		"2001:db8:abcd:3::1",
		"2001:db8:abcd:4::1",
		"2001:db8:abcd:5::1",
	} {
		if err := st.UpsertSubFetchIPForInstance(ctx, "", u.ID, ip, "US", "Clash/1.0", false); err != nil {
			t.Fatalf("upsert %s: %v", ip, err)
		}
	}
	risk, err = st.ComputeUserSubRisk(ctx, u.ID, cfg)
	if err != nil {
		t.Fatalf("ComputeUserSubRisk 5 /64s: %v", err)
	}
	if risk.DistinctIPs != 5 || risk.Risk != store.SubRiskWarn {
		t.Fatalf("expected 5 distinct /64 prefixes to trigger warn, got %+v", risk)
	}
	riskMap, err = st.ComputeAllUsersSubRisk(ctx, cfg)
	if err != nil {
		t.Fatalf("ComputeAllUsersSubRisk 5 /64s: %v", err)
	}
	if riskMap[u.ID] != store.SubRiskWarn {
		t.Fatalf("expected batch risk warn for 5 /64 prefixes, got %+v", riskMap)
	}
}
