package configbuild

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestBuildForNodeExcludesUnauthorizedStaleUserPorts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "staleports-cb.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hk", Address: "203.0.113.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relay, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "sh", Address: "198.51.100.20", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: landing.ID, Tag: "snell-hk", Name: "HK Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0,
		SettingsJSON: `{"version":5,"obfs":"off","port_range_start":30000,"port_range_end":30010}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	if _, _, err := st.CreateRelayForwards(ctx, inb.ID, []store.RelayCreateItem{
		{NodeID: relay.ID, Port: 31000, Name: "relay-snell"},
	}); err != nil {
		t.Fatalf("create relay forward: %v", err)
	}

	uAuth, err := st.CreateUser(ctx, store.User{Name: "auth-user", Enabled: true, SubToken: "t1", UUID: "u1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1"})
	if err != nil {
		t.Fatalf("create uAuth: %v", err)
	}
	uStale, err := st.CreateUser(ctx, store.User{Name: "stale-user", Enabled: true, SubToken: "t2", UUID: "u2", SocksUser: "su2", SocksPass: "sp2", SnellPSK: "psk2"})
	if err != nil {
		t.Fatalf("create uStale: %v", err)
	}

	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) == 0 {
		t.Fatalf("list sub_nodes: %v len=%d", err, len(sns))
	}
	var snIDs []int64
	for _, sn := range sns {
		snIDs = append(snIDs, sn.ID)
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "p1", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth, Multiplier: 1,
		SubNodeIDs: snIDs,
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: uAuth.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("bind plan to uAuth: %v", err)
	}

	// 手工向数据库注入无套餐用户 uStale 的残留 user_ports 记录
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO user_ports (inbound_id, node_id, user_id, port) VALUES (?, ?, ?, ?)`,
		inb.ID, landing.ID, uStale.ID, 30009,
	); err != nil {
		t.Fatalf("insert stale user_port: %v", err)
	}

	// 1. 落地节点下发配置：只含 uAuth，绝不含 uStale
	landingCfg, err := BuildForNode(ctx, st, landing.ID)
	if err != nil {
		t.Fatalf("BuildForNode landing: %v", err)
	}
	if len(landingCfg.Inbounds) != 1 || len(landingCfg.Inbounds[0].Users) != 1 || landingCfg.Inbounds[0].Users[0].ID != uAuth.ID {
		t.Fatalf("expected only uAuth(%d) in landing inbound users, got %+v", uAuth.ID, landingCfg.Inbounds)
	}

	// 2. 中转节点端口范围转发配置：只展开 uAuth 的端口（31000），绝不展开 uStale 的残留端口（31009）
	relayCfg, err := BuildForNode(ctx, st, relay.ID)
	if err != nil {
		t.Fatalf("BuildForNode relay: %v", err)
	}
	if len(relayCfg.Forwards) != 1 || relayCfg.Forwards[0].Port != 31000 {
		t.Fatalf("expected only 1 relay forward on port 31000 for uAuth, got %+v", relayCfg.Forwards)
	}
}
