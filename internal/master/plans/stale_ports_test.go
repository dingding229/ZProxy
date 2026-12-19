package plans

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/configbuild"
	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestPlanExpiryReclaimsRangeUserPortsAndBumpsRevision(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).Unix()
	now := t0
	origNow := store.Now
	store.Now = func() int64 { return now }
	t.Cleanup(func() { store.Now = origNow })

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "plan-expiry-ports.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "hk", Address: "203.0.113.10", TokenHash: "h1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "snell-hk", Name: "HK Snell", Protocol: wire.ProtoSnell,
		Listen: "::", Port: 0,
		SettingsJSON: `{"version":5,"obfs":"off","port_range_start":30000,"port_range_end":30010}`,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}
	u, err := st.CreateUser(ctx, store.User{Name: "alice", Enabled: true, SubToken: "tok", UUID: "u1", SnellPSK: "psk1"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	sns, err := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	if err != nil || len(sns) == 0 {
		t.Fatalf("list sub_nodes: %v len=%d", err, len(sns))
	}
	plan, err := st.CreatePlan(ctx, store.Plan{
		Name: "1day", PeriodKind: store.PeriodNone, CountMode: store.CountModeBoth,
		Multiplier: 1, DurationDays: 1, SubNodeIDs: []int64{sns[0].ID},
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	if _, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: plan.ID}, time.UTC); err != nil {
		t.Fatalf("assign plan: %v", err)
	}

	// 到期前：已分配端口且下发配置含该用户
	ups, err := st.ListUserPortsByInbound(ctx, inb.ID)
	if err != nil || len(ups) != 1 || ups[0].UserID != u.ID {
		t.Fatalf("expected 1 user_port before expiry, got err=%v ups=%+v", err, ups)
	}
	nodeBefore, _ := st.GetNode(ctx, node.ID)

	// 推进时钟越过到期时间，触发定时评估 EvaluateAll
	now = t0 + 2*86400
	svc := NewService(st, nil)
	svc.EvaluateAll(ctx)

	// 到期后：user_ports 已回收、节点 revision 递增、configbuild 不再下发该用户
	var rawCount int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_ports WHERE inbound_id = ?`, inb.ID).Scan(&rawCount); err != nil {
		t.Fatalf("count user_ports: %v", err)
	}
	if rawCount != 0 {
		t.Fatalf("expected 0 user_ports after plan expiry, got %d", rawCount)
	}
	nodeAfter, _ := st.GetNode(ctx, node.ID)
	if nodeAfter.Revision <= nodeBefore.Revision {
		t.Fatalf("expected node revision bumped after plan expiry: before=%d after=%d", nodeBefore.Revision, nodeAfter.Revision)
	}
	cfg, err := configbuild.BuildForNode(ctx, st, node.ID)
	if err != nil {
		t.Fatalf("BuildForNode: %v", err)
	}
	if len(cfg.Inbounds) != 1 || len(cfg.Inbounds[0].Users) != 0 {
		t.Fatalf("expected 0 users in snell inbound after expiry, got %+v", cfg.Inbounds)
	}
}
