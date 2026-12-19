package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func TestM14_SingleTxMainAndRoutingStatsAtomic(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-m14", Address: "127.0.0.1", TokenHash: "tok-m14"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, User{Name: "u-m14", SubToken: "sub-m14", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-1", Protocol: wire.ProtoSocks5, Listen: "0.0.0.0", Port: 1080, SettingsJSON: "{}", Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}
	_, rules, err := st.CreateRouteSet(ctx, RouteSet{Name: "rs-m14", DefaultOutbound: "direct"}, []RouteRule{
		{Position: 1, Outbound: "direct", Enabled: true, ConditionsJSON: `{"domains":["example.com"]}`},
	})
	if err != nil || len(rules) != 1 {
		t.Fatalf("create route set: rules=%d err=%v", len(rules), err)
	}
	rule := rules[0]

	// 注入触发器模拟 outbound_traffic_daily 写入失败
	if _, err := st.DB.ExecContext(ctx, `
		CREATE TRIGGER fail_outbound_insert BEFORE INSERT ON outbound_traffic_daily
		BEGIN SELECT RAISE(ABORT, 'injected outbound failure'); END;`); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC).Unix()
	items := []wire.TrafficItem{{UserID: user.ID, InboundTag: "inb-1", Up: 1000, Down: 2000}}
	outs := []wire.OutboundTraffic{{Tag: "direct", Up: 1000, Down: 2000}}
	hits := []wire.RuleHit{{RuleID: rule.ID, Count: 5}}

	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 101, now, items, nil, nil, outs, hits, nil, 0, false, time.UTC, nil)
	if err == nil || applied {
		t.Fatalf("expected full ingest failure on injected outbound error, got applied=%v err=%v", applied, err)
	}

	// 验证整笔事务完全回滚：last_traffic_seq 未推进，traffic_hourly 与 route_rules.hit_count 均为 0
	var lastSeq, hourlyCount, hitCount int64
	_ = st.DB.QueryRowContext(ctx, `SELECT last_traffic_seq FROM nodes WHERE id = ?`, node.ID).Scan(&lastSeq)
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_hourly`).Scan(&hourlyCount)
	_ = st.DB.QueryRowContext(ctx, `SELECT hit_count FROM route_rules WHERE id = ?`, rule.ID).Scan(&hitCount)
	if lastSeq != 0 || hourlyCount != 0 || hitCount != 0 {
		t.Fatalf("expected complete rollback, got lastSeq=%d hourlyCount=%d hitCount=%d", lastSeq, hourlyCount, hitCount)
	}

	// 清除故障后重放相同 seq=101，全部维度必须一次性入账成功
	if _, err := st.DB.ExecContext(ctx, `DROP TRIGGER fail_outbound_insert`); err != nil {
		t.Fatal(err)
	}
	applied, _, _, _, _, err = st.IngestTrafficReportFullWithNet(ctx, node.ID, 101, now, items, nil, nil, outs, hits, nil, 0, false, time.UTC, nil)
	if err != nil || !applied {
		t.Fatalf("expected replay of seq=101 to succeed, got applied=%v err=%v", applied, err)
	}

	var outDown int64
	_ = st.DB.QueryRowContext(ctx, `SELECT last_traffic_seq FROM nodes WHERE id = ?`, node.ID).Scan(&lastSeq)
	_ = st.DB.QueryRowContext(ctx, `SELECT down FROM outbound_traffic_daily WHERE node_id = ? AND outbound_tag = 'direct'`, node.ID).Scan(&outDown)
	_ = st.DB.QueryRowContext(ctx, `SELECT hit_count FROM route_rules WHERE id = ?`, rule.ID).Scan(&hitCount)
	if lastSeq != 101 || outDown != 2000 || hitCount != 5 {
		t.Fatalf("expected all dimensions committed on replay: lastSeq=%d outDown=%d hitCount=%d", lastSeq, outDown, hitCount)
	}
}

func TestM15_HistoricalPlanBillingAndPeriodAssignment(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-m15", Address: "127.0.0.1", TokenHash: "tok-m15"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, User{Name: "u-m15", SubToken: "sub-m15", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-m15", Protocol: wire.ProtoSocks5, Listen: "0.0.0.0", Port: 1081, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	planA, err := st.CreatePlan(ctx, Plan{
		Name: "Plan-A", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1.0,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	planB, err := st.CreatePlan(ctx, Plan{
		Name: "Plan-B", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1.0,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}

	day1 := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC).Unix()
	day5 := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC).Unix()
	day11 := time.Date(2026, 4, 11, 0, 0, 0, 0, time.UTC).Unix()

	// Plan A 在 4 月 1 日至 4 月 11 日有效，随后停用；Plan B 从 4 月 11 日起为当前 active 套餐
	zeroExp := int64(0)
	upA, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: user.ID, PlanID: planA.ID, StartsAt: day1, ExpiresAt: &zeroExp}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `UPDATE user_plans SET status = 'expired', deactivated_at = ?, updated_at = ? WHERE id = ?`, day11, day11, upA.ID); err != nil {
		t.Fatal(err)
	}
	upB, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: user.ID, PlanID: planB.ID, StartsAt: day11, ExpiresAt: &zeroExp}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 收到 4 月 5 日的补报流量：必须记到当时有效的 Plan A，绝不能扣当前 active 的 Plan B
	items := []wire.TrafficItem{{UserID: user.ID, InboundTag: "inb-m15", Up: 1000, Down: 2000}}
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 201, day5, items, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	if err != nil || !applied {
		t.Fatalf("ingest late day5: applied=%v err=%v", applied, err)
	}

	var usedA, usedB int64
	_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(used_bytes), 0) FROM user_plan_usage WHERE user_plan_id = ?`, upA.ID).Scan(&usedA)
	_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(used_bytes), 0) FROM user_plan_usage WHERE user_plan_id = ?`, upB.ID).Scan(&usedB)
	if usedA != 3000 || usedB != 0 {
		t.Fatalf("expected historical Plan A charged 3000 and Plan B charged 0, got A=%d B=%d", usedA, usedB)
	}

	// skipPlanCharge=true（超 90 天过旧补报）：不扣 Plan B
	veryOld := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 202, veryOld, items, nil, nil, nil, nil, nil, 0, true, time.UTC, nil); err != nil {
		t.Fatalf("ingest very old: %v", err)
	}
	_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(used_bytes), 0) FROM user_plan_usage WHERE user_plan_id = ?`, upB.ID).Scan(&usedB)
	if usedB != 0 {
		t.Fatalf("expected Plan B untouched for >90d report, got %d", usedB)
	}
}

func TestM16_NetCounterSnapshotsApportionmentAndMultiPeriodRollover(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-m16", Address: "127.0.0.1", TokenHash: "tok-m16"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes: 100 << 30, QuotaResetDay: 1, QuotaMode: QuotaModeBoth, QuotaCalibBytes: 500, QuotaAction: QuotaActionNone,
	}, nil); err != nil {
		t.Fatal(err)
	}

	// 1. 分时网卡快照跨 3 天上报：每天精确分摊，unapportioned=0
	d1 := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	d2 := time.Date(2026, 1, 11, 12, 0, 0, 0, time.UTC)
	d3 := time.Date(2026, 1, 12, 12, 0, 0, 0, time.UTC)
	// 先建基线
	if _, _, err := st.RecordNodeNetCounters(ctx, node.ID, 1000, 1000, d1.Add(-30*time.Minute).Unix(), time.UTC); err != nil {
		t.Fatal(err)
	}
	snaps := []wire.NetCounterSnapshot{
		{Time: d1.Unix(), RxTotal: 2000, TxTotal: 1500},                                 // d1: +1000/+500
		{Time: d1.Add(11 * time.Hour).Unix(), RxTotal: 2500, TxTotal: 1800},             // d1: +500/+300 -> d1 total 1500/800
		{Time: d2.Add(-11*time.Hour - 30*time.Minute).Unix(), RxTotal: 3500, TxTotal: 2800}, // d2 00:30 (gap=1h30m? let's make gap 30m)
		{Time: d2.Unix(), RxTotal: 4500, TxTotal: 3800},
		{Time: d3.Add(-11*time.Hour - 30*time.Minute).Unix(), RxTotal: 5000, TxTotal: 4300},
		{Time: d3.Unix(), RxTotal: 6000, TxTotal: 5300},
	}
	// 使用逐小时边界避免触发 >1h 跨日未分摊标记
	snaps[1] = wire.NetCounterSnapshot{Time: time.Date(2026, 1, 10, 23, 30, 0, 0, time.UTC).Unix(), RxTotal: 2500, TxTotal: 1800}
	snaps[2] = wire.NetCounterSnapshot{Time: time.Date(2026, 1, 11, 0, 15, 0, 0, time.UTC).Unix(), RxTotal: 3500, TxTotal: 2800}
	snaps[4] = wire.NetCounterSnapshot{Time: time.Date(2026, 1, 11, 23, 30, 0, 0, time.UTC).Unix(), RxTotal: 5000, TxTotal: 4300}
	snaps[5] = wire.NetCounterSnapshot{Time: time.Date(2026, 1, 12, 0, 15, 0, 0, time.UTC).Unix(), RxTotal: 6000, TxTotal: 5300}

	_, drx, dtx, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, d3.Unix(), nil, nil, nil, nil, nil, snaps, d3.Unix(), false, time.UTC, nil)
	if err != nil {
		t.Fatalf("record snapshots: %v", err)
	}
	if drx != 5000 || dtx != 4300 {
		t.Fatalf("unexpected total snapshot delta: rx=%d tx=%d want 5000/4300", drx, dtx)
	}
	daily, _, _, err := st.listNodeTrafficDailyRange(ctx, node.ID, DayStartUnix(d1.Unix(), time.UTC), DayStartUnix(d3.AddDate(0, 0, 1).Unix(), time.UTC), QuotaModeBoth)
	if err != nil {
		t.Fatal(err)
	}
	if len(daily) != 3 {
		t.Fatalf("expected 3 apportioned days, got %d: %+v", len(daily), daily)
	}
	for _, pt := range daily {
		if pt.Unapportioned {
			t.Fatalf("expected apportioned day with hourly snapshots, got unapportioned=true: %+v", pt)
		}
	}

	// 2. 无中间快照直接跨 3 天上报：必须标记 unapportioned=true
	d6 := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	if _, _, err := st.RecordNodeNetCounters(ctx, node.ID, 9000, 8300, d6.Unix(), time.UTC); err != nil {
		t.Fatal(err)
	}
	daily2, _, _, err := st.listNodeTrafficDailyRange(ctx, node.ID, DayStartUnix(d6.Unix(), time.UTC), DayStartUnix(d6.AddDate(0, 0, 1).Unix(), time.UTC), QuotaModeBoth)
	if err != nil || len(daily2) != 1 || !daily2[0].Unapportioned {
		t.Fatalf("expected unapportioned=true for multi-day jump without snapshots, got %+v err=%v", daily2, err)
	}

	// 3. 多周期归档：先初始化在 1 月，再写入 2 月与 3 月流量，最后在 4 月 15 日评估
	if _, err := st.EvaluateNodeQuota(ctx, node.ID, d6, time.UTC); err != nil {
		t.Fatal(err)
	}
	febDay := DayStartUnix(time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC).Unix(), time.UTC)
	marDay := DayStartUnix(time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC).Unix(), time.UTC)
	_, _ = st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 111, 222)`, node.ID, febDay)
	_, _ = st.DB.ExecContext(ctx, `INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, 333, 444)`, node.ID, marDay)

	apr15 := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	res, err := st.EvaluateNodeQuota(ctx, node.ID, apr15, time.UTC)
	if err != nil || !res.RolledOver {
		t.Fatalf("evaluate apr15: res=%+v err=%v", res, err)
	}
	periods, err := st.ListNodeQuotaPeriods(ctx, node.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(periods) != 3 {
		t.Fatalf("expected 3 archived monthly periods (Jan, Feb, Mar), got %d: %+v", len(periods), periods)
	}
	// periods 按 period_start DESC 排列：0=Mar, 1=Feb, 2=Jan
	if periods[0].RxBytes != 333 || periods[0].CalibBytes != 0 {
		t.Fatalf("unexpected Mar period: %+v", periods[0])
	}
	if periods[1].RxBytes != 111 || periods[1].CalibBytes != 0 {
		t.Fatalf("unexpected Feb period: %+v", periods[1])
	}
	if periods[2].CalibBytes != 500 {
		t.Fatalf("expected Jan period to carry original calib 500, got %+v", periods[2])
	}
}

// 复现 R-08：网卡分时快照必须与主账及 last_traffic_seq 在同一个事务内提交；
// 网卡表写入失败时整笔回滚，重放同 seq 后全部维度一次性成功。
func TestReview_R08_NetSnapshotsInSingleTxWithTrafficIngest(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-r08", Address: "127.0.0.1", TokenHash: "tok-r08"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, User{Name: "u-r08", SubToken: "sub-r08", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-r08", Protocol: wire.ProtoSocks5, Listen: "0.0.0.0", Port: 1082, SettingsJSON: "{}", Enabled: true,
	}, nil); err != nil {
		t.Fatal(err)
	}

	d1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC).Unix()
	// 先建立网卡基线
	if _, _, err := st.RecordNodeNetCounters(ctx, node.ID, 1000, 1000, d1-600, time.UTC); err != nil {
		t.Fatal(err)
	}
	// 注入 node_traffic_daily 写入失败
	if _, err := st.DB.ExecContext(ctx, `
		CREATE TRIGGER fail_node_net_daily BEFORE INSERT ON node_traffic_daily
		BEGIN SELECT RAISE(ABORT, 'injected net snapshot failure'); END;`); err != nil {
		t.Fatal(err)
	}

	items := []wire.TrafficItem{{UserID: user.ID, InboundTag: "inb-r08", Up: 500, Down: 700}}
	snaps := []wire.NetCounterSnapshot{{Time: d1, RxTotal: 2500, TxTotal: 2000}}
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 301, d1, items, nil, nil, nil, nil, snaps, d1, false, time.UTC, nil)
	if err == nil || applied {
		t.Fatalf("expected rollback on net snapshot failure, got applied=%v err=%v", applied, err)
	}
	var lastSeq, hourlyCnt int64
	_ = st.DB.QueryRowContext(ctx, `SELECT last_traffic_seq FROM nodes WHERE id = ?`, node.ID).Scan(&lastSeq)
	_ = st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_hourly`).Scan(&hourlyCnt)
	if lastSeq != 0 || hourlyCnt != 0 {
		t.Fatalf("expected full tx rollback, got lastSeq=%d hourlyCnt=%d", lastSeq, hourlyCnt)
	}

	// 清除触发器后重放同 seq=301，全部维度原子提交
	if _, err := st.DB.ExecContext(ctx, `DROP TRIGGER fail_node_net_daily`); err != nil {
		t.Fatal(err)
	}
	applied, drx, dtx, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 301, d1, items, nil, nil, nil, nil, snaps, d1, false, time.UTC, nil)
	if err != nil || !applied || drx != 1500 || dtx != 1000 {
		t.Fatalf("expected replay commit: applied=%v drx=%d dtx=%d err=%v", applied, drx, dtx, err)
	}
}

// 复现 R-10：旧套餐被硬删除后，仅剩 starts_at 晚于采样时刻的新套餐时，
// 历史补报记明细但不误扣新套餐额度。
func TestReview_R10_HardDeletedOldPlanDoesNotChargeNewPlan(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n-r10", Address: "127.0.0.1", TokenHash: "tok-r10"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, User{Name: "u-r10", SubToken: "sub-r10", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "inb-r10", Protocol: wire.ProtoSocks5, Listen: "0.0.0.0", Port: 1083, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	planB, err := st.CreatePlan(ctx, Plan{
		Name: "Plan-New-R10", QuotaBytes: 10 << 30, PeriodKind: PeriodMonthly, ResetDay: 1, CountMode: CountModeBoth, Multiplier: 1.0,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}

	day5 := time.Date(2026, 4, 5, 12, 0, 0, 0, time.UTC).Unix()
	day11 := time.Date(2026, 4, 11, 0, 0, 0, 0, time.UTC).Unix()
	zeroExp := int64(0)
	upB, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: user.ID, PlanID: planB.ID, StartsAt: day11, ExpiresAt: &zeroExp}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	items := []wire.TrafficItem{{UserID: user.ID, InboundTag: "inb-r10", Up: 1000, Down: 2000}}
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 401, day5, items, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	if err != nil || !applied {
		t.Fatalf("ingest day5: applied=%v err=%v", applied, err)
	}

	var dailyDown, usedB int64
	_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(down), 0) FROM traffic_daily WHERE user_id = ?`, user.ID).Scan(&dailyDown)
	_ = st.DB.QueryRowContext(ctx, `SELECT COALESCE(SUM(used_bytes), 0) FROM user_plan_usage WHERE user_plan_id = ?`, upB.ID).Scan(&usedB)
	if dailyDown != 2000 || usedB != 0 {
		t.Fatalf("expected detail recorded (2000) and new plan untouched (0), got dailyDown=%d usedB=%d", dailyDown, usedB)
	}
}
