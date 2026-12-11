package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func openPerfTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "perf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// TestOnlineIPLimitsCacheAndInvalidation 验证 LoadEffectiveOnlineIPLimits 使用缓存并在用户/套餐变更后立即失效。
func TestOnlineIPLimitsCacheAndInvalidation(t *testing.T) {
	ctx := context.Background()
	st := openPerfTestStore(t)

	u1, err := st.CreateUser(ctx, User{Name: "u1", Enabled: true, SubToken: "tok-u1", UUID: "uuid-u1", SocksUser: "su1"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	lim1, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 1: %v", err)
	}
	if lim1[u1.ID].MaxOnlineIPs != 0 {
		t.Fatalf("expected initial max=0, got %d", lim1[u1.ID].MaxOnlineIPs)
	}

	// 更新用户覆盖限制后缓存必须失效并返回新值
	three := 3
	if err := st.UpdateUserOnlineIPLimit(ctx, u1.ID, &three, "reject"); err != nil {
		t.Fatalf("UpdateUserOnlineIPLimit: %v", err)
	}
	lim2, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 2: %v", err)
	}
	if lim2[u1.ID].MaxOnlineIPs != 3 || lim2[u1.ID].Action != "reject" {
		t.Fatalf("expected updated limit (3, reject), got %+v", lim2[u1.ID])
	}

	// 新增用户后缓存必须失效
	u2, err := st.CreateUser(ctx, User{Name: "u2", Enabled: true, SubToken: "tok-u2", UUID: "uuid-u2", SocksUser: "su2"})
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}
	lim3, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 3: %v", err)
	}
	if _, ok := lim3[u2.ID]; !ok {
		t.Fatalf("expected u2 present in limits after CreateUser")
	}
}

// TestChargeTrafficItemsTxBatchPriorityAndFallback 验证批量 chargeTrafficItemsTx 按 priority ASC 选中 active 套餐，
// 且在无 active 套餐时回退到最近失活套餐。
func TestChargeTrafficItemsTxBatchPriorityAndFallback(t *testing.T) {
	ctx := context.Background()
	st := openPerfTestStore(t)

	node, err := st.CreateNode(ctx, "n1", "1.2.3.4", "tokhash-n1")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inb, err := st.CreateInbound(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "socks-1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{"udp":true}`,
		AllUsers:     true,
		Enabled:      true,
	}, nil)
	if err != nil {
		t.Fatalf("CreateInbound: %v", err)
	}
	u1, err := st.CreateUser(ctx, User{Name: "u1", Enabled: true, SubToken: "tok-u1", UUID: "uuid-u1", SocksUser: "su1"})
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, User{Name: "u2", Enabled: true, SubToken: "tok-u2", UUID: "uuid-u2", SocksUser: "su2"})
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}

	p1, err := st.CreatePlan(ctx, Plan{
		Name: "p-hi", QuotaBytes: 1 << 30, PeriodKind: "monthly", ResetDay: 1,
		CountMode: "both", Multiplier: 1, InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan p1: %v", err)
	}
	p2, err := st.CreatePlan(ctx, Plan{
		Name: "p-lo", QuotaBytes: 1 << 30, PeriodKind: "monthly", ResetDay: 1,
		CountMode: "both", Multiplier: 1, InboundIDs: []int64{inb.ID},
	})
	if err != nil {
		t.Fatalf("CreatePlan p2: %v", err)
	}

	now := Now()
	upHi, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: p1.ID, Priority: 1}, time.UTC)
	if err != nil {
		t.Fatalf("CreateUserPlan hi: %v", err)
	}
	upLo, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u1.ID, PlanID: p2.ID, Priority: 5}, time.UTC)
	if err != nil {
		t.Fatalf("CreateUserPlan lo: %v", err)
	}
	upInactive, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u2.ID, PlanID: p1.ID, Priority: 1}, time.UTC)
	if err != nil {
		t.Fatalf("CreateUserPlan u2: %v", err)
	}
	if _, _, _, err := st.SetUserPlanDisabled(ctx, upInactive.ID, true, now, time.UTC); err != nil {
		t.Fatalf("SetUserPlanDisabled: %v", err)
	}

	// 批量扣费：u1 应计入优先级更高的 upHi（不计入 upLo），u2 尾流量应回退计入 upInactive
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	err = st.chargeTrafficItemsTx(ctx, tx, now, map[string]int64{"socks-1": inb.ID}, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: "socks-1", Up: 1000, Down: 2000},
		{UserID: u2.ID, InboundTag: "socks-1", Up: 500, Down: 500},
	}, time.UTC)
	if err != nil {
		_ = tx.Rollback()
		t.Fatalf("chargeTrafficItemsTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	gotHi, err := st.GetUserPlan(ctx, upHi.ID, now, time.UTC)
	if err != nil || gotHi.UsedBytes != 3000 {
		t.Fatalf("expected upHi UsedBytes=3000, got %d err=%v", gotHi.UsedBytes, err)
	}
	gotLo, err := st.GetUserPlan(ctx, upLo.ID, now, time.UTC)
	if err != nil || gotLo.UsedBytes != 0 {
		t.Fatalf("expected upLo UsedBytes=0, got %d err=%v", gotLo.UsedBytes, err)
	}
	gotInact, err := st.GetUserPlan(ctx, upInactive.ID, now, time.UTC)
	if err != nil || gotInact.UsedBytes != 1000 {
		t.Fatalf("expected upInactive UsedBytes=1000 (fallback), got %d err=%v", gotInact.UsedBytes, err)
	}
}

// TestListNodeListExtrasAndSettingsCache 验证 ListNodeListExtras 单查询聚合以及 GetSetting 缓存/失效语义。
func TestListNodeListExtrasAndSettingsCache(t *testing.T) {
	ctx := context.Background()
	st := openPerfTestStore(t)

	node, err := st.CreateNode(ctx, "n-extra", "1.2.3.4", "tokhash-extra")
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	extras, anyWarp, err := st.ListNodeListExtras(ctx)
	if err != nil {
		t.Fatalf("ListNodeListExtras: %v", err)
	}
	if anyWarp {
		t.Fatalf("expected anyWarp=false")
	}
	if _, ok := extras[node.ID]; !ok {
		t.Fatalf("expected node %d in extras", node.ID)
	}

	// Settings cache hit + invalidate
	if err := st.SetSetting(ctx, "online_ip_window_sec", "180"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	if v, err := st.GetSetting(ctx, "online_ip_window_sec"); err != nil || v != "180" {
		t.Fatalf("GetSetting 1: v=%q err=%v", v, err)
	}
	if err := st.SetSetting(ctx, "online_ip_window_sec", "240"); err != nil {
		t.Fatalf("SetSetting 2: %v", err)
	}
	if v, err := st.GetSetting(ctx, "online_ip_window_sec"); err != nil || v != "240" {
		t.Fatalf("GetSetting 2 after invalidate: v=%q err=%v", v, err)
	}

	// block_private_ip 不走缓存（直接写库立即可见）
	if _, err := st.DB.ExecContext(ctx, `INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')`); err != nil {
		t.Fatalf("direct sql: %v", err)
	}
	if v, err := st.GetSetting(ctx, "block_private_ip"); err != nil || v != "false" {
		t.Fatalf("expected block_private_ip='false' directly from DB, got %q err=%v", v, err)
	}
}
