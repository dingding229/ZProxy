package configbuild

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestRL2RangeRelayExpansionAndLifecycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cb-rl2.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "jp", Address: "203.0.113.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("CreateNode landing: %v", err)
	}
	landing, _, _, err = st.UpdateNodeConfigTxWithRegion(ctx, landing.ID, landing.Name, landing.Address, "10.0.0.10", landing.EgressIPs, landing.CountryCode, true, landing.Sort, landing.RouteSetID, store.NodeQuotaConfig{}, nil)
	if err != nil {
		t.Fatalf("UpdateNode landing relay_address: %v", err)
	}
	relayNode, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hk", Address: "198.51.100.20", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("CreateNode relay: %v", err)
	}

	// 两个用户
	u1, err := st.CreateUser(ctx, store.User{
		Name: "u1", Enabled: true, SubToken: "t1", UUID: "uuid-1",
		SSKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", AnyTLSPass: "a1",
		SocksUser: "s1", SocksPass: "p1", SnellPSK: "psk-1",
	})
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, store.User{
		Name: "u2", Enabled: true, SubToken: "t2", UUID: "uuid-2",
		SSKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", AnyTLSPass: "a2",
		SocksUser: "s2", SocksPass: "p2", SnellPSK: "psk-2",
	})
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}

	// 落地：Snell [30000, 30009] + 单端口 Socks5 :1080
	snellInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "snell-1", Protocol: wire.ProtoSnell, Listen: "::", Port: 0,
		SettingsJSON: `{"version":6,"port_range_start":30000,"port_range_end":30009}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound snell: %v", err)
	}
	socksInb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "socks-1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 1080,
		SettingsJSON: `{"udp":false}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound socks: %v", err)
	}

	// 中转：Snell 起点 40000（span=10），Socks5 单端口 1080（span=1）
	snellRelays, _, err := st.CreateRelayForwards(ctx, snellInb.ID, []store.RelayCreateItem{{NodeID: relayNode.ID, Port: 40000}})
	if err != nil {
		t.Fatalf("CreateRelayForwards snell: %v", err)
	}
	socksRelays, _, err := st.CreateRelayForwards(ctx, socksInb.ID, []store.RelayCreateItem{{NodeID: relayNode.ID, Port: 1080}})
	if err != nil {
		t.Fatalf("CreateRelayForwards socks: %v", err)
	}
	snellFwdID := snellRelays[0].ID
	socksFwdID := socksRelays[0].ID

	// 通过套餐授权 u1 和 u2 使用 snell 和 socks
	allSNs, err := st.ListSubNodes(ctx, store.SubNodeFilter{})
	if err != nil {
		t.Fatalf("ListSubNodes: %v", err)
	}
	var allSNIDs []int64
	for _, sn := range allSNs {
		allSNIDs = append(allSNIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{Name: "p-rl2", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1, SubNodeIDs: allSNIDs})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u1.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("bind u1: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u2.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("bind u2: %v", err)
	}

	cfg, err := BuildForNode(ctx, st, relayNode.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	// 期望：2 条展开后的 Snell ForwardSpec（fwd-<id>-0 -> :40000 -> 10.0.0.10:30000, fwd-<id>-1 -> :40001 -> 10.0.0.10:30001）+ 1 条单端口 socks（fwd-<id>）
	if len(cfg.Forwards) != 3 {
		t.Fatalf("expected 3 forwards, got %d: %+v", len(cfg.Forwards), cfg.Forwards)
	}
	if cfg.Forwards[0].ID != snellFwdID || cfg.Forwards[0].Tag != "fwd-1-0" || cfg.Forwards[0].Port != 40000 || cfg.Forwards[0].Targets[0].Addr != "10.0.0.10:30000" {
		t.Fatalf("unexpected forward[0]: %+v", cfg.Forwards[0])
	}
	if cfg.Forwards[1].ID != snellFwdID || cfg.Forwards[1].Tag != "fwd-1-1" || cfg.Forwards[1].Port != 40001 || cfg.Forwards[1].Targets[0].Addr != "10.0.0.10:30001" {
		t.Fatalf("unexpected forward[1]: %+v", cfg.Forwards[1])
	}
	if cfg.Forwards[2].ID != socksFwdID || cfg.Forwards[2].Tag != "fwd-2" || cfg.Forwards[2].Port != 1080 {
		t.Fatalf("unexpected single-port forward[2]: %+v", cfg.Forwards[2])
	}

	// 停用 u1：展开结果应只剩 u2（port 40001 -> 30001）+ socks
	if _, err := st.UpdateUserWithSubEntries(ctx, u1.ID, u1.Name, u1.Note, false, ""); err != nil {
		t.Fatalf("disable u1: %v", err)
	}
	cfg2, err := BuildForNode(ctx, st, relayNode.ID)
	if err != nil {
		t.Fatalf("BuildForNode after disable u1: %v", err)
	}
	if len(cfg2.Forwards) != 2 {
		t.Fatalf("expected 2 forwards after disabling u1, got %d: %+v", len(cfg2.Forwards), cfg2.Forwards)
	}
	if cfg2.Forwards[0].Tag != "fwd-1-1" || cfg2.Forwards[0].Port != 40001 || cfg2.Forwards[0].Targets[0].Addr != "10.0.0.10:30001" {
		t.Fatalf("unexpected remaining snell forward: %+v", cfg2.Forwards[0])
	}

	// 新增 u3：应获得空出来的 30000 -> 中转 40000
	u3, err := st.CreateUser(ctx, store.User{
		Name: "u3", Enabled: true, SubToken: "t3", UUID: "uuid-3",
		SSKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=", AnyTLSPass: "a3",
		SocksUser: "s3", SocksPass: "p3", SnellPSK: "psk-3",
	})
	if err != nil {
		t.Fatalf("CreateUser u3: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u3.ID, PlanID: plan.ID}, nil); err != nil {
		t.Fatalf("bind u3: %v", err)
	}
	cfg3, err := BuildForNode(ctx, st, relayNode.ID)
	if err != nil {
		t.Fatalf("BuildForNode after add u3: %v", err)
	}
	if len(cfg3.Forwards) != 3 || cfg3.Forwards[0].Port != 40000 || cfg3.Forwards[1].Port != 40001 {
		t.Fatalf("expected ports 40000 and 40001 after adding u3, got %+v", cfg3.Forwards)
	}

	// 删除 u2 和 u3 后应只剩单端口 socks
	_ = st.DeleteUser(ctx, u2.ID)
	_ = st.DeleteUser(ctx, u3.ID)
	cfg4, err := BuildForNode(ctx, st, relayNode.ID)
	if err != nil {
		t.Fatalf("BuildForNode after deleting u2 & u3: %v", err)
	}
	if len(cfg4.Forwards) != 1 || cfg4.Forwards[0].ID != socksFwdID {
		t.Fatalf("expected only single-port socks forward left, got %+v", cfg4.Forwards)
	}
}
