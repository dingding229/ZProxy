package store

import (
	"context"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func TestReconcileAllRangeInboundUserPortsIdempotent(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "staleports.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "hk-landing", Address: "203.0.113.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relay, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "sh-relay", Address: "198.51.100.20", TokenHash: "h2"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landing.ID, Tag: "snell-hk", Name: "HK Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0,
		SettingsJSON: `{"version":5,"obfs":"off","port_range_start":30000,"port_range_end":30010}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create snell inbound: %v", err)
	}
	if _, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{
		{NodeID: relay.ID, Port: 31000, Name: "relay-snell"},
	}); err != nil {
		t.Fatalf("create relay forward: %v", err)
	}
	uNoPlan, err := st.CreateUser(ctx, User{
		Name: "dingding", Enabled: true, SubToken: "tok1", UUID: "u1", SnellPSK: "psk1",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 模拟 1.0.1 迁移前遗留的无套餐用户 user_ports 行
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO user_ports (inbound_id, node_id, user_id, port) VALUES (?, ?, ?, ?)`,
		inb.ID, landing.ID, uNoPlan.ID, 30000,
	); err != nil {
		t.Fatalf("insert stale user_port: %v", err)
	}

	// 对账前读接口也不应把无授权用户展示为已分配端口
	upsBefore, err := st.ListUserPortsByInbound(ctx, inb.ID)
	if err != nil {
		t.Fatalf("ListUserPortsByInbound: %v", err)
	}
	if len(upsBefore) != 0 {
		t.Fatalf("expected 0 authorized user_ports before reconcile, got %+v", upsBefore)
	}
	inbsBefore, err := st.ListInboundsByNode(ctx, landing.ID)
	if err != nil || len(inbsBefore) != 1 || len(inbsBefore[0].UserPorts) != 0 {
		t.Fatalf("expected hydrated inbound to hide stale user_ports, got err=%v inbs=%+v", err, inbsBefore)
	}

	landingBefore, _ := st.GetNode(ctx, landing.ID)
	relayBefore, _ := st.GetNode(ctx, relay.ID)

	// 首次启动对账：回收 1 条残留并递增落地节点与中转节点 revision
	res1, err := st.ReconcileAllRangeInboundUserPorts(ctx)
	if err != nil {
		t.Fatalf("ReconcileAllRangeInboundUserPorts #1: %v", err)
	}
	if res1.Reclaimed != 1 || res1.Allocated != 0 || len(res1.AffectedNodes) != 2 {
		t.Fatalf("unexpected reconcile #1 result: %+v", res1)
	}
	var rawCount int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ports`).Scan(&rawCount); err != nil {
		t.Fatalf("count user_ports: %v", err)
	}
	if rawCount != 0 {
		t.Fatalf("expected 0 rows in user_ports after reconcile, got %d", rawCount)
	}
	landingAfter1, _ := st.GetNode(ctx, landing.ID)
	relayAfter1, _ := st.GetNode(ctx, relay.ID)
	if landingAfter1.Revision <= landingBefore.Revision {
		t.Fatalf("expected landing revision bumped: before=%d after=%d", landingBefore.Revision, landingAfter1.Revision)
	}
	if relayAfter1.Revision <= relayBefore.Revision {
		t.Fatalf("expected relay revision bumped: before=%d after=%d", relayBefore.Revision, relayAfter1.Revision)
	}

	// 二次对账：幂等，无变化且不得再次递增 revision
	res2, err := st.ReconcileAllRangeInboundUserPorts(ctx)
	if err != nil {
		t.Fatalf("ReconcileAllRangeInboundUserPorts #2: %v", err)
	}
	if res2.Reclaimed != 0 || res2.Allocated != 0 || len(res2.AffectedNodes) != 0 {
		t.Fatalf("expected no-op on second reconcile, got %+v", res2)
	}
	landingAfter2, _ := st.GetNode(ctx, landing.ID)
	relayAfter2, _ := st.GetNode(ctx, relay.ID)
	if landingAfter2.Revision != landingAfter1.Revision || relayAfter2.Revision != relayAfter1.Revision {
		t.Fatalf("expected revisions unchanged on idempotent reconcile: landing %d->%d, relay %d->%d",
			landingAfter1.Revision, landingAfter2.Revision, relayAfter1.Revision, relayAfter2.Revision)
	}
}
