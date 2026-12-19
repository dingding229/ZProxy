package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

// TestN01_SingleAndBatchResetUsageClearBucketsAndChargeIdentically 验证 N01（在旧代码上 BatchResetUserPlanUsage 必败）：
// 单人与批量清零共用同一事务内的 resetUserPlanUsageTx，同时清零 user_plan_usage 与当期 user_plan_usage_buckets，
// 清零后的下一笔扣费行为完全一致。
func TestN01_SingleAndBatchResetUsageClearBucketsAndChargeIdentically(t *testing.T) {
	ctx := context.Background()
	ts := time.Date(2026, 5, 10, 14, 15, 0, 0, time.UTC).Unix()

	// 1. 单人清零
	stSingle, n1, inb1, _, u1, up1 := setupR2BillingFixture(t, "max", 1.0)
	if _, _, _, _, _, err := stSingle.IngestTrafficReportFullWithNet(ctx, n1.ID, 1, ts, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: inb1.Tag, Up: 100, Down: 0},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("single ingest 1: %v", err)
	}
	if _, _, err := stSingle.ResetUserPlanUsage(ctx, up1.ID, ts+60, time.UTC); err != nil {
		t.Fatalf("single reset: %v", err)
	}
	if _, _, _, _, _, err := stSingle.IngestTrafficReportFullWithNet(ctx, n1.ID, 2, ts+90, []wire.TrafficItem{
		{UserID: u1.ID, InboundTag: inb1.Tag, Up: 0, Down: 80},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("single ingest 2: %v", err)
	}
	gotSingle, err := stSingle.GetUserPlan(ctx, up1.ID, ts+90, time.UTC)
	if err != nil {
		t.Fatalf("get single plan: %v", err)
	}

	// 2. 批量清零（旧代码未清 user_plan_usage_buckets，导致 max(100,80)-max(100,0)=0）
	stBatch, n2, inb2, _, u2, up2 := setupR2BillingFixture(t, "max", 1.0)
	if _, _, _, _, _, err := stBatch.IngestTrafficReportFullWithNet(ctx, n2.ID, 1, ts, []wire.TrafficItem{
		{UserID: u2.ID, InboundTag: inb2.Tag, Up: 100, Down: 0},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("batch ingest 1: %v", err)
	}
	if _, _, err := stBatch.BatchResetUserPlanUsage(ctx, []UserPlan{up2}, ts+60, time.UTC); err != nil {
		t.Fatalf("batch reset: %v", err)
	}
	var bucketCount int
	if err := stBatch.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plan_usage_buckets WHERE user_plan_id = ?`, up2.ID).Scan(&bucketCount); err != nil {
		t.Fatalf("count buckets after batch reset: %v", err)
	}
	if bucketCount != 0 {
		t.Fatalf("expected 0 buckets immediately after BatchResetUserPlanUsage, got %d", bucketCount)
	}
	if _, _, _, _, _, err := stBatch.IngestTrafficReportFullWithNet(ctx, n2.ID, 2, ts+90, []wire.TrafficItem{
		{UserID: u2.ID, InboundTag: inb2.Tag, Up: 0, Down: 80},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("batch ingest 2: %v", err)
	}
	gotBatch, err := stBatch.GetUserPlan(ctx, up2.ID, ts+90, time.UTC)
	if err != nil {
		t.Fatalf("get batch plan: %v", err)
	}

	if gotSingle.UsedBytes != 80 || gotBatch.UsedBytes != 80 {
		t.Fatalf("N01 reset+next-charge mismatch: single=%d batch=%d want=80", gotSingle.UsedBytes, gotBatch.UsedBytes)
	}
}

// pinLatestUserPlanTermsEffectiveFrom 将最近一条条款历史记录的 effective_from 固定到指定测试时间，
// 避免测试跨整点执行时因 wall-clock 分钟变化引入不确定性。
func pinLatestUserPlanTermsEffectiveFrom(t *testing.T, st *Store, userPlanID, effectiveFrom int64) int64 {
	t.Helper()
	var id int64
	if err := st.DB.QueryRowContext(context.Background(),
		`SELECT id FROM user_plan_terms_history WHERE user_plan_id = ? ORDER BY id DESC LIMIT 1`, userPlanID,
	).Scan(&id); err != nil {
		t.Fatalf("query latest terms history: %v", err)
	}
	if _, err := st.DB.ExecContext(context.Background(),
		`UPDATE user_plan_terms_history SET effective_from = ? WHERE id = ?`, effectiveFrom, id,
	); err != nil {
		t.Fatalf("pin terms history effective_from: %v", err)
	}
	return id
}

func pinLatestPlanInboundsEffectiveFrom(t *testing.T, st *Store, planID, effectiveFrom int64) {
	t.Helper()
	var id int64
	if err := st.DB.QueryRowContext(context.Background(),
		`SELECT id FROM plan_inbounds_history WHERE plan_id = ? ORDER BY id DESC LIMIT 1`, planID,
	).Scan(&id); err != nil {
		t.Fatalf("query latest plan_inbounds_history: %v", err)
	}
	if _, err := st.DB.ExecContext(context.Background(),
		`UPDATE plan_inbounds_history SET effective_from = ? WHERE id = ?`, effectiveFrom, id,
	); err != nil {
		t.Fatalf("pin plan_inbounds_history effective_from: %v", err)
	}
}

// TestN02_SameHourMultiplierChangeEquivalent 验证 N02 场景 1（同小时改倍率）：
// 14:10 产生流量 -> 14:30 倍率从 1.0 改为 2.0 -> 14:40 产生流量 -> 15:05 产生流量。
// 按 hour-floor 语义：14:10 与 14:40 均归属 14:00 桶（effective_from=14:30 > 14:00，均按 1.0x 扣费），
// 15:05 归属 15:00 桶（14:30 <= 15:00，按 2.0x 进入新 terms_version 桶）。
// 在线逐批、离线按小时压缩、乱序拆分三种路径结果必须完全一致。
func TestN02_SameHourMultiplierChangeEquivalent(t *testing.T) {
	ctx := context.Background()
	h14 := time.Date(2026, 5, 10, 14, 0, 0, 0, time.UTC).Unix()
	t1410 := h14 + 10*60
	t1430 := h14 + 30*60
	t1440 := h14 + 40*60
	t1505 := h14 + 65*60
	newMult := 2.0

	// 路径 A：在线逐批（14:10 -> 14:30 改倍率 -> 14:40 -> 15:05）
	stOnline, nA, inbA, _, uA, upA := setupR2BillingFixture(t, "both", 1.0)
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, nA.ID, 1, t1410, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inbA.Tag, Up: 100, Down: 50},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online ingest 14:10: %v", err)
	}
	if _, _, err := stOnline.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: upA.ID, Multiplier: &newMult}, t1430, time.UTC); err != nil {
		t.Fatalf("online update multiplier: %v", err)
	}
	v2ID := pinLatestUserPlanTermsEffectiveFrom(t, stOnline, upA.ID, t1430)
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, nA.ID, 2, t1440, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inbA.Tag, Up: 40, Down: 10},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online ingest 14:40: %v", err)
	}
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, nA.ID, 3, t1505, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inbA.Tag, Up: 60, Down: 40},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online ingest 15:05: %v", err)
	}
	gotOnline, err := stOnline.GetUserPlan(ctx, upA.ID, t1505, time.UTC)
	if err != nil {
		t.Fatalf("get online plan: %v", err)
	}

	// 验证 14:00 与 15:00 使用了不同的 terms_version 桶
	var distinctVersions int
	if err := stOnline.DB.QueryRowContext(ctx,
		`SELECT COUNT(DISTINCT terms_version) FROM user_plan_usage_buckets WHERE user_plan_id = ?`, upA.ID,
	).Scan(&distinctVersions); err != nil {
		t.Fatalf("count distinct terms_version: %v", err)
	}
	if distinctVersions != 2 || v2ID == 0 {
		t.Fatalf("expected 2 distinct terms_version buckets, got %d (v2ID=%d)", distinctVersions, v2ID)
	}

	// 路径 B：离线按 UTC 小时压缩后补报（先发生 14:30 改倍率，再收到压缩后的 14:00 与 15:00 两批）
	stOffline, nB, inbB, _, uB, upB := setupR2BillingFixture(t, "both", 1.0)
	if _, _, err := stOffline.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: upB.ID, Multiplier: &newMult}, t1430, time.UTC); err != nil {
		t.Fatalf("offline update multiplier: %v", err)
	}
	pinLatestUserPlanTermsEffectiveFrom(t, stOffline, upB.ID, t1430)
	if _, _, _, _, _, err := stOffline.IngestTrafficReportFullWithNet(ctx, nB.ID, 1, h14, []wire.TrafficItem{
		{UserID: uB.ID, InboundTag: inbB.Tag, Up: 140, Down: 60},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("offline ingest h14: %v", err)
	}
	if _, _, _, _, _, err := stOffline.IngestTrafficReportFullWithNet(ctx, nB.ID, 2, h14+3600, []wire.TrafficItem{
		{UserID: uB.ID, InboundTag: inbB.Tag, Up: 60, Down: 40},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("offline ingest h15: %v", err)
	}
	gotOffline, err := stOffline.GetUserPlan(ctx, upB.ID, t1505, time.UTC)
	if err != nil {
		t.Fatalf("get offline plan: %v", err)
	}

	// 路径 C：乱序拆分补报（先报 15:05 的一半，再报 14:40，再报 15:05 的另一半，最后报 14:10）
	stShuf, nC, inbC, _, uC, upC := setupR2BillingFixture(t, "both", 1.0)
	if _, _, err := stShuf.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: upC.ID, Multiplier: &newMult}, t1430, time.UTC); err != nil {
		t.Fatalf("shuffled update multiplier: %v", err)
	}
	pinLatestUserPlanTermsEffectiveFrom(t, stShuf, upC.ID, t1430)
	shufBatches := []struct {
		ts   int64
		up   uint64
		down uint64
	}{
		{t1505, 25, 15},
		{t1440, 40, 10},
		{t1505 + 120, 35, 25},
		{t1410, 100, 50},
	}
	for i, b := range shufBatches {
		if _, _, _, _, _, err := stShuf.IngestTrafficReportFullWithNet(ctx, nC.ID, uint64(i+1), b.ts, []wire.TrafficItem{
			{UserID: uC.ID, InboundTag: inbC.Tag, Up: b.up, Down: b.down},
		}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
			t.Fatalf("shuffled ingest %d: %v", i, err)
		}
	}
	gotShuf, err := stShuf.GetUserPlan(ctx, upC.ID, t1505, time.UTC)
	if err != nil {
		t.Fatalf("get shuffled plan: %v", err)
	}

	// 期望：14:00 桶 (140+60)*1.0 = 200；15:00 桶 (60+40)*2.0 = 200；总计 400。
	const want int64 = 400
	if gotOnline.UsedBytes != want || gotOffline.UsedBytes != want || gotShuf.UsedBytes != want {
		t.Fatalf("N02 same-hour multiplier change mismatch: online=%d offline=%d shuffled=%d want=%d",
			gotOnline.UsedBytes, gotOffline.UsedBytes, gotShuf.UsedBytes, want)
	}
}

// TestN02_NonHourAlignedPlanCrossPeriodEquivalent 验证 N02 场景 2（非整点开始的套餐跨周期）：
// period_kind=days, period_days=1, starts_at=2026-05-01 14:23:17 UTC。
// 跨日边界落在 2026-05-02 14:23:17 UTC；统一按 hour-floor 归属：
// - May 1 14:40 (hourStart=May 1 14:00) -> 处于创建所在小时，有效，归周期 1
// - May 2 14:10 与 May 2 14:40 (hourStart=May 2 14:00 < 14:23:17) -> 同属周期 1
// - May 2 15:05 (hourStart=May 2 15:00 >= 14:23:17) -> 属周期 2
// 在线逐批、离线按小时压缩、乱序拆分三个路径在周期 1 与周期 2 上的用量必须完全一致。
func TestN02_NonHourAlignedPlanCrossPeriodEquivalent(t *testing.T) {
	ctx := context.Background()
	startsAt := time.Date(2026, 5, 1, 14, 23, 17, 0, time.UTC).Unix()
	tDay1 := time.Date(2026, 5, 1, 14, 40, 0, 0, time.UTC).Unix()
	tDay2Before := time.Date(2026, 5, 2, 14, 10, 0, 0, time.UTC).Unix()
	tDay2After := time.Date(2026, 5, 2, 14, 40, 0, 0, time.UTC).Unix()
	tDay2NextHr := time.Date(2026, 5, 2, 15, 5, 0, 0, time.UTC).Unix()

	setupDaysFixture := func(t *testing.T) (*Store, Node, Inbound, User, UserPlan) {
		t.Helper()
		st, err := Open(ctx, filepath.Join(t.TempDir(), "n02_days.db"))
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n", Address: "1.2.3.4", TokenHash: "tok"})
		if err != nil {
			t.Fatalf("create node: %v", err)
		}
		inb, err := st.CreateInboundWithSplit(ctx, Inbound{
			NodeID: node.ID, Tag: "inb-1", Name: "inb-1", Protocol: wire.ProtoSocks5,
			Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
		}, nil)
		if err != nil {
			t.Fatalf("create inbound: %v", err)
		}
		u, err := st.CreateUser(ctx, User{
			Name: "u1", Enabled: true, SubToken: "sub1", UUID: "11111111-2222-3333-4444-555555555556", SocksUser: "u1",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		p, err := st.CreatePlan(ctx, Plan{
			Name: "daily", QuotaBytes: 1 << 40, PeriodKind: PeriodDays, PeriodDays: 1,
			CountMode: "max", Multiplier: 1.0, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
		})
		if err != nil {
			t.Fatalf("create plan: %v", err)
		}
		up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
			UserID: u.ID, PlanID: p.ID, StartsAt: startsAt, Priority: 1,
		}, time.UTC)
		if err != nil {
			t.Fatalf("create user_plan: %v", err)
		}
		return st, node, inb, u, up
	}

	readPeriods := func(t *testing.T, st *Store, upID int64) map[int64]int64 {
		t.Helper()
		periods, err := st.ListUserPlanPeriods(ctx, upID)
		if err != nil {
			t.Fatalf("list periods: %v", err)
		}
		m := make(map[int64]int64, len(periods))
		for _, p := range periods {
			m[p.PeriodStart] = p.UsedBytes
		}
		return m
	}

	// 路径 A：在线逐批
	stA, nA, inbA, uA, upA := setupDaysFixture(t)
	onlineSamples := []struct {
		ts   int64
		up   uint64
		down uint64
	}{
		{tDay1, 100, 0},
		{tDay2Before, 200, 0},
		{tDay2After, 0, 200}, // 同在 May 2 14:00 桶，与上一笔 max 合并为 max(200,200)=200
		{tDay2NextHr, 70, 30},
	}
	for i, s := range onlineSamples {
		if _, _, _, _, _, err := stA.IngestTrafficReportFullWithNet(ctx, nA.ID, uint64(i+1), s.ts, []wire.TrafficItem{
			{UserID: uA.ID, InboundTag: inbA.Tag, Up: s.up, Down: s.down},
		}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
			t.Fatalf("online ingest %d: %v", i, err)
		}
	}
	pA := readPeriods(t, stA, upA.ID)

	// 路径 B：离线按 UTC 小时压缩后补报
	stB, nB, inbB, uB, upB := setupDaysFixture(t)
	offlineSamples := []struct {
		ts   int64
		up   uint64
		down uint64
	}{
		{HourStartUnix(tDay1), 100, 0},
		{HourStartUnix(tDay2Before), 200, 200},
		{HourStartUnix(tDay2NextHr), 70, 30},
	}
	for i, s := range offlineSamples {
		if _, _, _, _, _, err := stB.IngestTrafficReportFullWithNet(ctx, nB.ID, uint64(i+1), s.ts, []wire.TrafficItem{
			{UserID: uB.ID, InboundTag: inbB.Tag, Up: s.up, Down: s.down},
		}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
			t.Fatalf("offline ingest %d: %v", i, err)
		}
	}
	pB := readPeriods(t, stB, upB.ID)

	// 路径 C：乱序拆分
	stC, nC, inbC, uC, upC := setupDaysFixture(t)
	shufSamples := []struct {
		ts   int64
		up   uint64
		down uint64
	}{
		{tDay2After, 0, 120},
		{tDay2NextHr, 70, 30},
		{tDay2Before, 200, 0},
		{tDay1, 100, 0},
		{tDay2After + 60, 0, 80},
	}
	for i, s := range shufSamples {
		if _, _, _, _, _, err := stC.IngestTrafficReportFullWithNet(ctx, nC.ID, uint64(i+1), s.ts, []wire.TrafficItem{
			{UserID: uC.ID, InboundTag: inbC.Tag, Up: s.up, Down: s.down},
		}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
			t.Fatalf("shuffled ingest %d: %v", i, err)
		}
	}
	pC := readPeriods(t, stC, upC.ID)

	ps1, _ := CalcPeriodWindow(upA, HourStartUnix(tDay2Before), time.UTC)
	ps2, _ := CalcPeriodWindow(upA, HourStartUnix(tDay2NextHr), time.UTC)
	if ps1 == ps2 {
		t.Fatalf("expected two distinct periods, both got %d", ps1)
	}
	// 周期 1：May 1 14:00 (100) + May 2 14:00 (max(200,200)=200) = 300
	// 周期 2：May 2 15:00 (max(70,30)=70) = 70
	for name, pm := range map[string]map[int64]int64{"online": pA, "offline": pB, "shuffled": pC} {
		if pm[ps1] != 300 || pm[ps2] != 70 {
			t.Fatalf("N02 non-hour-aligned period mismatch (%s): p1=%d(want 300) p2=%d(want 70)", name, pm[ps1], pm[ps2])
		}
	}
}

// TestN02_OutOfOrderBackfillAcrossTermsAndInboundChange 验证 N02 场景 3（乱序补报跨条款与入站变更）：
// v1 (effective_from=0): mult=1.0, count_mode=both, 绑定 inb1
// v2 (effective_from=12:00): mult=2.5, count_mode=max, 绑定改为 inb2（移除 inb1）
// 乱序上报：先报 13:00(inb2) -> 再补报迟到的 11:00(inb1) -> 再报 13:00(inb2) 第二批。
// 必须与在线顺序上报、离线压缩上报扣费完全一致：
// - 11:00(inb1) 查到 v1 条款与旧入站集合，按 1.0x both 扣费；
// - 13:00(inb2) 查到 v2 条款与新入站集合，按 2.5x max 扣费，且两批 13:00 在同一 v2 桶合并计算 max。
func TestN02_OutOfOrderBackfillAcrossTermsAndInboundChange(t *testing.T) {
	ctx := context.Background()
	h11 := time.Date(2026, 5, 10, 11, 0, 0, 0, time.UTC).Unix()
	h12 := h11 + 3600
	h13 := h11 + 2*3600

	setupInbChangeFixture := func(t *testing.T) (*Store, Node, Inbound, Inbound, User, Plan, UserPlan) {
		t.Helper()
		st, err := Open(ctx, filepath.Join(t.TempDir(), "n02_ooo.db"))
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n", Address: "1.2.3.4", TokenHash: "tok"})
		if err != nil {
			t.Fatalf("create node: %v", err)
		}
		inb1, err := st.CreateInboundWithSplit(ctx, Inbound{
			NodeID: node.ID, Tag: "inb-1", Name: "inb-1", Protocol: wire.ProtoSocks5,
			Listen: "::", Port: 1080, SettingsJSON: `{}`, Enabled: true,
		}, nil)
		if err != nil {
			t.Fatalf("create inb1: %v", err)
		}
		inb2, err := st.CreateInboundWithSplit(ctx, Inbound{
			NodeID: node.ID, Tag: "inb-2", Name: "inb-2", Protocol: wire.ProtoSocks5,
			Listen: "::", Port: 1081, SettingsJSON: `{}`, Enabled: true,
		}, nil)
		if err != nil {
			t.Fatalf("create inb2: %v", err)
		}
		u, err := st.CreateUser(ctx, User{
			Name: "u1", Enabled: true, SubToken: "sub1", UUID: "11111111-2222-3333-4444-555555555557", SocksUser: "u1",
		})
		if err != nil {
			t.Fatalf("create user: %v", err)
		}
		plan, err := st.CreatePlan(ctx, Plan{
			Name: "p1", QuotaBytes: 1 << 40, PeriodKind: PeriodMonthly, ResetDay: 1,
			CountMode: "both", Multiplier: 1.0, DurationDays: 365, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb1.ID),
		})
		if err != nil {
			t.Fatalf("create plan: %v", err)
		}
		up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
			UserID: u.ID, PlanID: plan.ID, StartsAt: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix(), Priority: 1,
		}, time.UTC)
		if err != nil {
			t.Fatalf("create user_plan: %v", err)
		}
		return st, node, inb1, inb2, u, plan, up
	}

	applyV2ChangeAtH12 := func(t *testing.T, st *Store, plan Plan, inb2 Inbound, up UserPlan) {
		t.Helper()
		plan.SubNodeIDs = mustSubNodeIDsForInbounds(t, st, inb2.ID)
		if _, _, err := st.UpdatePlan(ctx, plan); err != nil {
			t.Fatalf("update plan inbounds: %v", err)
		}
		pinLatestPlanInboundsEffectiveFrom(t, st, plan.ID, h12)

		newMode := "max"
		newMult := 2.5
		if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{
			ID: up.ID, CountMode: &newMode, Multiplier: &newMult,
		}, h12, time.UTC); err != nil {
			t.Fatalf("update user_plan terms: %v", err)
		}
		pinLatestUserPlanTermsEffectiveFrom(t, st, up.ID, h12)
	}

	// 路径 A：在线顺序（11:10 inb1 -> 12:00 变更条款与入站 -> 13:10 inb2 -> 13:40 inb2）
	stA, nA, inb1A, inb2A, uA, planA, upA := setupInbChangeFixture(t)
	if _, _, _, _, _, err := stA.IngestTrafficReportFullWithNet(ctx, nA.ID, 1, h11+600, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inb1A.Tag, Up: 100, Down: 50},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online 11:10: %v", err)
	}
	applyV2ChangeAtH12(t, stA, planA, inb2A, upA)
	if _, _, _, _, _, err := stA.IngestTrafficReportFullWithNet(ctx, nA.ID, 2, h13+600, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inb2A.Tag, Up: 100, Down: 0},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online 13:10: %v", err)
	}
	if _, _, _, _, _, err := stA.IngestTrafficReportFullWithNet(ctx, nA.ID, 3, h13+2400, []wire.TrafficItem{
		{UserID: uA.ID, InboundTag: inb2A.Tag, Up: 0, Down: 100},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("online 13:40: %v", err)
	}
	gotA, err := stA.GetUserPlan(ctx, upA.ID, h13+2400, time.UTC)
	if err != nil {
		t.Fatalf("get online: %v", err)
	}

	// 路径 B：乱序补报（已变更 v2 后，先报 13:10 inb2，再补报迟到的 11:10 inb1，再报 13:40 inb2）
	stB, nB, inb1B, inb2B, uB, planB, upB := setupInbChangeFixture(t)
	applyV2ChangeAtH12(t, stB, planB, inb2B, upB)
	if _, _, _, _, _, err := stB.IngestTrafficReportFullWithNet(ctx, nB.ID, 1, h13+600, []wire.TrafficItem{
		{UserID: uB.ID, InboundTag: inb2B.Tag, Up: 100, Down: 0},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ooo 13:10: %v", err)
	}
	if _, _, _, _, _, err := stB.IngestTrafficReportFullWithNet(ctx, nB.ID, 2, h11+600, []wire.TrafficItem{
		{UserID: uB.ID, InboundTag: inb1B.Tag, Up: 100, Down: 50},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ooo late 11:10: %v", err)
	}
	if _, _, _, _, _, err := stB.IngestTrafficReportFullWithNet(ctx, nB.ID, 3, h13+2400, []wire.TrafficItem{
		{UserID: uB.ID, InboundTag: inb2B.Tag, Up: 0, Down: 100},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ooo 13:40: %v", err)
	}
	gotB, err := stB.GetUserPlan(ctx, upB.ID, h13+2400, time.UTC)
	if err != nil {
		t.Fatalf("get ooo: %v", err)
	}

	// 路径 C：离线压缩（先报 13:00 合并桶，再报 11:00 合并桶）
	stC, nC, inb1C, inb2C, uC, planC, upC := setupInbChangeFixture(t)
	applyV2ChangeAtH12(t, stC, planC, inb2C, upC)
	if _, _, _, _, _, err := stC.IngestTrafficReportFullWithNet(ctx, nC.ID, 1, h13, []wire.TrafficItem{
		{UserID: uC.ID, InboundTag: inb2C.Tag, Up: 100, Down: 100},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("offline 13:00: %v", err)
	}
	if _, _, _, _, _, err := stC.IngestTrafficReportFullWithNet(ctx, nC.ID, 2, h11, []wire.TrafficItem{
		{UserID: uC.ID, InboundTag: inb1C.Tag, Up: 100, Down: 50},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("offline 11:00: %v", err)
	}
	gotC, err := stC.GetUserPlan(ctx, upC.ID, h13+2400, time.UTC)
	if err != nil {
		t.Fatalf("get offline: %v", err)
	}

	// 期望：11:00 桶 (100+50)*1.0 = 150；13:00 桶 max(100,100)*2.5 = 250；总计 400。
	const want int64 = 400
	if gotA.UsedBytes != want || gotB.UsedBytes != want || gotC.UsedBytes != want {
		t.Fatalf("N02 out-of-order across terms/inbounds mismatch: online=%d ooo=%d offline=%d want=%d",
			gotA.UsedBytes, gotB.UsedBytes, gotC.UsedBytes, want)
	}
}

// TestN24_ChunkedBillingBucketCleanupAndSeparateRetention 验证 N24：
// 1. CleanupOldUserPlanUsage 不再顺手删除 user_plan_usage_buckets（保留期解耦）；
// 2. CleanupOldUserPlanUsageBuckets 能分块删除超过 BillingBucketCleanupBatchSize (5000) 的过期桶并保留未过期桶。
func TestN24_ChunkedBillingBucketCleanupAndSeparateRetention(t *testing.T) {
	ctx := context.Background()
	st, n, _, _, _, up := setupR2BillingFixture(t, "both", 1.0)

	const expiredRows = BillingBucketCleanupBatchSize + 200
	const freshRows = 10
	cutoff := time.Date(2026, 5, 20, 0, 0, 0, 0, time.UTC).Unix()
	ps := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix()

	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin seed tx: %v", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO user_plan_usage_buckets
			(user_plan_id, period_start, node_id, hour, terms_version, up_bytes, down_bytes, updated_at)
		VALUES (?, ?, ?, ?, 0, 10, 10, ?)`)
	if err != nil {
		tx.Rollback()
		t.Fatalf("prepare seed stmt: %v", err)
	}
	for i := 0; i < expiredRows; i++ {
		if _, err := stmt.ExecContext(ctx, up.ID, ps, n.ID, cutoff-int64(i+1)*3600, cutoff); err != nil {
			stmt.Close()
			tx.Rollback()
			t.Fatalf("insert expired bucket %d: %v", i, err)
		}
	}
	for i := 0; i < freshRows; i++ {
		if _, err := stmt.ExecContext(ctx, up.ID, ps, n.ID, cutoff+int64(i)*3600, cutoff); err != nil {
			stmt.Close()
			tx.Rollback()
			t.Fatalf("insert fresh bucket %d: %v", i, err)
		}
	}
	stmt.Close()
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed tx: %v", err)
	}

	// CleanupOldUserPlanUsage 不应删除桶表
	if _, err := st.CleanupOldUserPlanUsage(ctx, cutoff+365*86400); err != nil {
		t.Fatalf("cleanup old usage: %v", err)
	}
	var countBefore int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plan_usage_buckets`).Scan(&countBefore); err != nil {
		t.Fatalf("count buckets before: %v", err)
	}
	if countBefore != expiredRows+freshRows {
		t.Fatalf("CleanupOldUserPlanUsage unexpectedly touched buckets: got %d want %d", countBefore, expiredRows+freshRows)
	}

	// 分块清理应全部删除 5200 条过期桶，保留 10 条未过期桶
	deleted, err := st.CleanupOldUserPlanUsageBuckets(ctx, cutoff)
	if err != nil {
		t.Fatalf("cleanup old buckets: %v", err)
	}
	if deleted != expiredRows {
		t.Fatalf("expected %d deleted buckets, got %d", expiredRows, deleted)
	}
	var countAfter int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plan_usage_buckets`).Scan(&countAfter); err != nil {
		t.Fatalf("count buckets after: %v", err)
	}
	if countAfter != freshRows {
		t.Fatalf("expected %d fresh buckets remaining, got %d", freshRows, countAfter)
	}
}

// TestN03_SQLiteSynchronousFull 验证 N03：主控 SQLite 默认以 WAL + synchronous=FULL (2) 打开。
func TestN03_SQLiteSynchronousFull(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "n03_sync.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var syncMode int
	if err := st.DB.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatalf("pragma synchronous: %v", err)
	}
	if syncMode != 2 {
		t.Fatalf("expected PRAGMA synchronous=2 (FULL), got %d", syncMode)
	}
	var journalMode string
	if err := st.DB.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("expected PRAGMA journal_mode=wal, got %q", journalMode)
	}
}

// BenchmarkN03_TrafficIngestSyncFullVsNormal 在 20 节点 × 500 用户场景下实测对比
// SQLite WAL + synchronous(NORMAL) 与 synchronous(FULL) 的流量入账吞吐与延迟（N03）。
// 运行方式：./scripts/dev/go.sh test -run=^$ -bench=BenchmarkN03_TrafficIngestSyncFullVsNormal -benchtime=1x -v ./internal/master/store
func BenchmarkN03_TrafficIngestSyncFullVsNormal(b *testing.B) {
	const (
		numNodes      = 20
		numUsers      = 500
		usersPerBatch = 25 // 每节点每 30s 上报 25 活跃用户，20 节点合计覆盖 500 用户
		roundsPerNode = 10 // 每节点 10 轮 = 200 次并发事务提交、5000 条流量记录
	)
	ctx := context.Background()

	runMode := func(b *testing.B, modeName, pragma string) {
		b.Run(modeName, func(b *testing.B) {
			st, err := Open(ctx, filepath.Join(b.TempDir(), "n03_"+modeName+".db"))
			if err != nil {
				b.Fatalf("open store: %v", err)
			}
			defer st.Close()
			if _, err := st.DB.ExecContext(ctx, pragma); err != nil {
				b.Fatalf("set %s: %v", pragma, err)
			}

			// 初始化 20 个节点、每节点 1 个入站
			nodes := make([]Node, numNodes)
			inbounds := make([]Inbound, numNodes)
			inbIDs := make([]int64, numNodes)
			for i := 0; i < numNodes; i++ {
				nd, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: fmt.Sprintf("node-%02d", i), Address: fmt.Sprintf("10.0.0.%d", i+1), TokenHash: fmt.Sprintf("tok-%02d", i)})
				if err != nil {
					b.Fatalf("create node %d: %v", i, err)
				}
				nodes[i] = nd
				inb, err := st.CreateInboundWithSplit(ctx, Inbound{
					NodeID: nd.ID, Tag: fmt.Sprintf("inb-%02d", i), Name: fmt.Sprintf("inb-%02d", i),
					Protocol: wire.ProtoSocks5, Listen: "::", Port: 20000 + i,
					SettingsJSON: `{}`, Enabled: true,
				}, nil)
				if err != nil {
					b.Fatalf("create inbound %d: %v", i, err)
				}
				inbounds[i] = inb
				inbIDs[i] = inb.ID
			}

			plan, err := st.CreatePlan(ctx, Plan{
				Name: "bench-plan", QuotaBytes: 1 << 40, PeriodKind: PeriodMonthly, ResetDay: 1,
				CountMode: "max", Multiplier: 1.5, DurationDays: 365, SubNodeIDs: mustSubNodeIDsForInbounds(b, st, inbIDs...),
			})
			if err != nil {
				b.Fatalf("create plan: %v", err)
			}

			startUnix := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix()
			userIDs := make([]int64, numUsers)
			for i := 0; i < numUsers; i++ {
				u, err := st.CreateUser(ctx, User{
					Name:      fmt.Sprintf("user-%04d", i),
					Enabled:   true,
					SubToken:  fmt.Sprintf("sub-%04d", i),
					UUID:      fmt.Sprintf("00000000-0000-0000-0000-%012d", i+1),
					SocksUser: fmt.Sprintf("su-%04d", i),
				})
				if err != nil {
					b.Fatalf("create user %d: %v", i, err)
				}
				userIDs[i] = u.ID
				if _, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
					UserID: u.ID, PlanID: plan.ID, StartsAt: startUnix, Priority: 1,
				}, time.UTC); err != nil {
					b.Fatalf("assign plan user %d: %v", i, err)
				}
			}

			// 预构造各节点每轮的 TrafficItem
			rng := rand.New(rand.NewPCG(20260510, 3))
			baseTS := time.Date(2026, 5, 10, 14, 0, 0, 0, time.UTC).Unix()
			nodeBatches := make([][][]wire.TrafficItem, numNodes)
			for ni := 0; ni < numNodes; ni++ {
				nodeBatches[ni] = make([][]wire.TrafficItem, roundsPerNode)
				for r := 0; r < roundsPerNode; r++ {
					items := make([]wire.TrafficItem, usersPerBatch)
					for k := 0; k < usersPerBatch; k++ {
						uid := userIDs[(ni*usersPerBatch+k)%numUsers]
						items[k] = wire.TrafficItem{
							UserID:     uid,
							InboundTag: inbounds[ni].Tag,
							Up:         uint64(1024 + rng.IntN(1<<20)),
							Down:       uint64(1024 + rng.IntN(1<<20)),
						}
					}
					nodeBatches[ni][r] = items
				}
			}

			b.ResetTimer()
			for iter := 0; iter < b.N; iter++ {
				latencies := make([]time.Duration, numNodes*roundsPerNode)
				var wg sync.WaitGroup
				errCh := make(chan error, numNodes)
				t0 := time.Now()
				for ni := 0; ni < numNodes; ni++ {
					wg.Add(1)
					go func(nodeIdx int) {
						defer wg.Done()
						nd := nodes[nodeIdx]
						for r := 0; r < roundsPerNode; r++ {
							seq := uint64(iter*roundsPerNode + r + 1)
							ts := baseTS + int64(r*30)
							reqStart := time.Now()
							_, _, _, _, _, err := st.IngestTrafficReportFullWithNet(
								ctx, nd.ID, seq, ts, nodeBatches[nodeIdx][r],
								nil, nil, nil, nil,
								[]wire.NetCounterSnapshot{{
									Time:    ts,
									RxTotal: uint64((r + 1) * 100000),
									TxTotal: uint64((r + 1) * 200000),
								}},
								0, false, time.UTC, nil,
							)
							latencies[nodeIdx*roundsPerNode+r] = time.Since(reqStart)
							if err != nil {
								errCh <- fmt.Errorf("node %d round %d: %w", nodeIdx, r, err)
								return
							}
						}
					}(ni)
				}
				wg.Wait()
				elapsed := time.Since(t0)
				close(errCh)
				for err := range errCh {
					b.Fatal(err)
				}

				slices.Sort(latencies)
				totalCommits := len(latencies)
				totalItems := totalCommits * usersPerBatch
				var sum time.Duration
				for _, d := range latencies {
					sum += d
				}
				avg := sum / time.Duration(totalCommits)
				p50 := latencies[totalCommits*50/100]
				p95 := latencies[totalCommits*95/100]
				p99 := latencies[totalCommits*99/100]
				maxLat := latencies[totalCommits-1]
				commitsPerSec := float64(totalCommits) / elapsed.Seconds()
				itemsPerSec := float64(totalItems) / elapsed.Seconds()
				b.Logf("mode=%s commits=%d items=%d total=%v throughput=%.1f commits/s (%.0f items/s) latency: avg=%v p50=%v p95=%v p99=%v max=%v",
					modeName, totalCommits, totalItems, elapsed.Round(time.Millisecond),
					commitsPerSec, itemsPerSec, avg.Round(time.Microsecond), p50.Round(time.Microsecond),
					p95.Round(time.Microsecond), p99.Round(time.Microsecond), maxLat.Round(time.Microsecond))
			}
		})
	}

	runMode(b, "NORMAL", "PRAGMA synchronous=NORMAL")
	runMode(b, "FULL", "PRAGMA synchronous=FULL")
}
