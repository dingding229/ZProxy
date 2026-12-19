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

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "1.2.3.4", TokenHash: "tokhash-n1"})
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID:       node.ID,
		Tag:          "socks-1",
		Protocol:     wire.ProtoSocks5,
		Listen:       "::",
		Port:         1080,
		SettingsJSON: `{"udp":true}`,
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
		CountMode: "both", Multiplier: 1, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatalf("CreatePlan p1: %v", err)
	}
	p2, err := st.CreatePlan(ctx, Plan{
		Name: "p-lo", QuotaBytes: 1 << 30, PeriodKind: "monthly", ResetDay: 1,
		CountMode: "both", Multiplier: 1, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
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
	err = st.chargeTrafficItemsTx(ctx, tx, node.ID, now, map[string]int64{"socks-1": inb.ID}, []wire.TrafficItem{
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

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-extra", Address: "1.2.3.4", TokenHash: "tokhash-extra"})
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

	// block_private_ip 走统一 settings 缓存（不再特判），通过 InvalidateSettingsCache / BumpAuthEpoch 立即失效
	if v, err := st.GetSetting(ctx, "block_private_ip"); err != nil || v != "" {
		t.Fatalf("initial block_private_ip: v=%q err=%v", v, err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT OR REPLACE INTO settings(key,value) VALUES('block_private_ip','false')`); err != nil {
		t.Fatalf("direct sql: %v", err)
	}
	st.InvalidateSettingsCache()
	if v, err := st.GetSetting(ctx, "block_private_ip"); err != nil || v != "false" {
		t.Fatalf("expected block_private_ip='false' after invalidate, got %q err=%v", v, err)
	}
}

func TestRenewAndBatchRenewInvalidateOnlineIPLimitsCache(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "renew_ip_limit.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()

	plan, err := st.CreatePlan(ctx, Plan{
		Name: "limited", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, DurationDays: 30,
		MaxOnlineIPs: 3, OnlineIPAction: "reject",
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	u1, err := st.CreateUser(ctx, User{
		Name: "u1", UUID: "uuid-1", SSKey: "ss-1", AnyTLSPass: "ap-1", SocksUser: "su-1", SocksPass: "sp-1", SnellPSK: "psk-1", SubToken: "tok-1", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create u1: %v", err)
	}
	u2, err := st.CreateUser(ctx, User{
		Name: "u2", UUID: "uuid-2", SSKey: "ss-2", AnyTLSPass: "ap-2", SocksUser: "su-2", SocksPass: "sp-2", SnellPSK: "psk-2", SubToken: "tok-2", Enabled: true,
	})
	if err != nil {
		t.Fatalf("create u2: %v", err)
	}

	nowUnix := int64(1_700_000_000)
	expiredAt := nowUnix - 3600
	up1, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u1.ID, PlanID: plan.ID, StartsAt: nowUnix - 86400, ExpiresAt: &expiredAt, Priority: 10,
	}, time.UTC)
	if err != nil {
		t.Fatalf("create up1: %v", err)
	}
	up2, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u2.ID, PlanID: plan.ID, StartsAt: nowUnix - 86400, ExpiresAt: &expiredAt, Priority: 10,
	}, time.UTC)
	if err != nil {
		t.Fatalf("create up2: %v", err)
	}
	// 标记两份套餐为 expired 并预热缓存（此时两者生效限额均为 0）
	prev1 := up1
	up1.Status = PlanStatusExpired
	prev2 := up2
	up2.Status = PlanStatusExpired
	if applied, _, err := st.UpdateUserPlanStateFlagsAndBumpNodesTx(ctx, prev1, up1, nil, nil); err != nil || !applied {
		t.Fatalf("expire up1: %v", err)
	}
	if applied, _, err := st.UpdateUserPlanStateFlagsAndBumpNodesTx(ctx, prev2, up2, nil, nil); err != nil || !applied {
		t.Fatalf("expire up2: %v", err)
	}
	lim0, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 0: %v", err)
	}
	if lim0[u1.ID].MaxOnlineIPs != 0 || lim0[u2.ID].MaxOnlineIPs != 0 {
		t.Fatalf("expected 0 while expired, got u1=%d u2=%d", lim0[u1.ID].MaxOnlineIPs, lim0[u2.ID].MaxOnlineIPs)
	}

	// 1. 单用户续期 RenewUserPlan 恢复为 active -> 缓存必须立即失效并读到 3
	if _, _, err := st.RenewUserPlanWithExpiry(ctx, up1.ID, 30, nil, nowUnix, time.UTC); err != nil {
		t.Fatalf("RenewUserPlan: %v", err)
	}
	lim1, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 1: %v", err)
	}
	if lim1[u1.ID].MaxOnlineIPs != 3 {
		t.Fatalf("expected u1 MaxOnlineIPs=3 after RenewUserPlan, got %d", lim1[u1.ID].MaxOnlineIPs)
	}

	// 2. 批量续期 BatchRenewUserPlans 恢复为 active -> 缓存必须立即失效并读到 3
	if _, _, err := st.BatchRenewUserPlans(ctx, []UserPlan{up2}, 30, nowUnix, time.UTC); err != nil {
		t.Fatalf("BatchRenewUserPlans: %v", err)
	}
	lim2, err := st.LoadEffectiveOnlineIPLimits(ctx)
	if err != nil {
		t.Fatalf("LoadEffectiveOnlineIPLimits 2: %v", err)
	}
	if lim2[u2.ID].MaxOnlineIPs != 3 {
		t.Fatalf("expected u2 MaxOnlineIPs=3 after BatchRenewUserPlans, got %d", lim2[u2.ID].MaxOnlineIPs)
	}
}
