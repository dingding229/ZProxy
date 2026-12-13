package store

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openAuditTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// H01: 模板每月 1 日重置、用户实例改为每月 15 日重置时，单人与批量加流量/重置用量必须按实例周期写入 user_plan_usage。
func TestH01BatchAndSingleUseInstancePeriodNotTemplate(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	u, err := st.CreateUser(ctx, User{Name: "h01-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name:         "Monthly-1st",
		QuotaBytes:   100 << 20,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID: u.ID,
		PlanID: p.ID,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 将用户实例覆写为每月 15 日重置、独立额度 50 MiB
	resetDay15 := 15
	quota50 := int64(50 << 20)
	up, _, err = st.UpdateUserPlan(ctx, UpdateUserPlanRequest{
		ID:         up.ID,
		ResetDay:   &resetDay15,
		QuotaBytes: &quota50,
	}, Now(), time.UTC)
	if err != nil {
		t.Fatalf("update user_plan: %v", err)
	}

	// 在 5 月 10 日：模板周期为 [May 1, Jun 1)，实例周期为 [Apr 15, May 15)
	nowUnix := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC).Unix()
	wantStart := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC).Unix()
	wantEnd := time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC).Unix()
	templateStart := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix()

	// 批量加流量
	updated, _, err := st.BatchAddUserPlanTraffic(ctx, []UserPlan{up}, 10<<20, nowUnix, time.UTC)
	if err != nil {
		t.Fatalf("BatchAddUserPlanTraffic: %v", err)
	}
	if len(updated) != 1 || updated[0].ExtraBytes != 10<<20 || updated[0].PeriodStart != wantStart {
		t.Fatalf("batch add traffic expected extra=%d period_start=%d, got extra=%d period_start=%d",
			10<<20, wantStart, updated[0].ExtraBytes, updated[0].PeriodStart)
	}

	// 检查数据库中 user_plan_usage 行必须落在 Apr 15，而不是模板的 May 1
	var countTemplate, countInst int
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`, up.ID, templateStart).Scan(&countTemplate); err != nil {
		t.Fatal(err)
	}
	if err := st.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ? AND period_end = ?`, up.ID, wantStart, wantEnd).Scan(&countInst); err != nil {
		t.Fatal(err)
	}
	if countTemplate != 0 || countInst != 1 {
		t.Fatalf("expected usage row only at instance period_start=%d, got templateRows=%d instRows=%d", wantStart, countTemplate, countInst)
	}

	// 写入已用流量后，批量重置用量也必须命中实例周期
	if _, err := st.DB.ExecContext(ctx, `UPDATE user_plan_usage SET used_bytes = 12345 WHERE user_plan_id = ? AND period_start = ?`, up.ID, wantStart); err != nil {
		t.Fatal(err)
	}
	resetList, _, err := st.BatchResetUserPlanUsage(ctx, []UserPlan{up}, nowUnix, time.UTC)
	if err != nil {
		t.Fatalf("BatchResetUserPlanUsage: %v", err)
	}
	if len(resetList) != 1 || resetList[0].UsedBytes != 0 {
		t.Fatalf("expected used_bytes=0 after batch reset, got %+v", resetList)
	}
	var usedAfter int64
	if err := st.DB.QueryRowContext(ctx, `SELECT used_bytes FROM user_plan_usage WHERE user_plan_id = ? AND period_start = ?`, up.ID, wantStart).Scan(&usedAfter); err != nil {
		t.Fatal(err)
	}
	if usedAfter != 0 {
		t.Fatalf("expected instance usage row reset to 0, got %d", usedAfter)
	}
}

// H12: 实例级编辑按合并后结果校验 + CalcPeriodWindow 有界 + CheckInvalidUserPlans 巡检。
func TestH12UserPlanValidationBoundedWindowAndStartupCheck(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	u, err := st.CreateUser(ctx, User{Name: "h12-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name:         "Monthly",
		QuotaBytes:   10 << 30,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 仅改 period_kind=days 但实例 period_days=0 -> 合并后校验应拒绝
	daysKind := PeriodDays
	if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, PeriodKind: &daysKind}, Now(), time.UTC); !errors.Is(err, ErrInvalidUserPlan) {
		t.Fatalf("expected ErrInvalidUserPlan when switching to days with period_days=0, got %v", err)
	}
	// 同时给非法 count_mode / multiplier / reset_day 均应拒绝
	badMode := "bogus"
	if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, CountMode: &badMode}, Now(), time.UTC); !errors.Is(err, ErrInvalidUserPlan) {
		t.Fatalf("expected ErrInvalidUserPlan for bogus count_mode, got %v", err)
	}
	badMult := -1.5
	if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, Multiplier: &badMult}, Now(), time.UTC); !errors.Is(err, ErrInvalidUserPlan) {
		t.Fatalf("expected ErrInvalidUserPlan for negative multiplier, got %v", err)
	}

	// CalcPeriodWindow 对极端脏值有界返回，不会死循环或溢出
	s1, e1 := CalcPeriodWindow(UserPlan{
		PeriodKind: PeriodDays,
		PeriodDays: math.MaxInt32,
		StartsAt:   1,
	}, time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix(), time.UTC)
	if e1 <= s1 {
		t.Fatalf("expected bounded valid window for huge period_days, got [%d, %d)", s1, e1)
	}
	s2, e2 := CalcPeriodWindow(UserPlan{
		PeriodKind: "corrupted_kind",
		StartsAt:   1700000000,
	}, 1700001000, time.UTC)
	if s2 != 1700000000 || e2 != 0 {
		t.Fatalf("expected unknown period_kind fallback to (starts_at, 0), got (%d, %d)", s2, e2)
	}

	// 注入一条坏数据，启动巡检 CheckInvalidUserPlans 必须识别
	if _, err := st.DB.ExecContext(ctx, `UPDATE user_plans SET period_kind = 'broken', multiplier = -5 WHERE id = ?`, up.ID); err != nil {
		t.Fatal(err)
	}
	issues, err := st.CheckInvalidUserPlans(ctx)
	if err != nil {
		t.Fatalf("CheckInvalidUserPlans: %v", err)
	}
	if len(issues) != 1 || issues[0].ID != up.ID {
		t.Fatalf("expected 1 invalid user_plan issue for id=%d, got %+v", up.ID, issues)
	}
}

// M04: 并发部分编辑与续期不得互相覆盖未请求的字段。
func TestM04ConcurrentUpdateAndRenewNoLostUpdate(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	u, err := st.CreateUser(ctx, User{Name: "m04-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name:         "M04Plan",
		QuotaBytes:   10 << 30,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	baseNow := Now()
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	origExpires := up.ExpiresAt

	var wg sync.WaitGroup
	wg.Add(2)
	var err1, err2 error
	go func() {
		defer wg.Done()
		note := "updated-note"
		_, _, err1 = st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, Note: &note}, baseNow, time.UTC)
	}()
	go func() {
		defer wg.Done()
		_, _, err2 = st.RenewUserPlan(ctx, up.ID, 10, baseNow, time.UTC)
	}()
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent update/renew failed: err1=%v err2=%v", err1, err2)
	}

	final, err := st.GetUserPlan(ctx, up.ID, baseNow, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if final.Note != "updated-note" {
		t.Fatalf("lost note update: got %q", final.Note)
	}
	if final.ExpiresAt != origExpires+10*86400 {
		t.Fatalf("lost renew update: want %d got %d", origExpires+10*86400, final.ExpiresAt)
	}
}

// M05: 单人开通/编辑/续期/加流量/重置用量都在事务内递增受影响节点 revision。
func TestM05SingleMutationsBumpNodeRevisionInTx(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	node, err := st.CreateNode(ctx, "m05-node", "1.2.3.4", "tok-m05")
	if err != nil {
		t.Fatal(err)
	}
	ib, err := st.CreateInbound(ctx, Inbound{
		NodeID:   node.ID,
		Name:     "ib1",
		Protocol: "vless",
		Listen:   "0.0.0.0",
		Port:     10001,
		Enabled:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name:         "M05Plan",
		QuotaBytes:   10 << 30,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, ib.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, User{Name: "m05-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	getRev := func() int64 {
		n, err := st.GetNode(ctx, node.ID)
		if err != nil {
			t.Fatal(err)
		}
		return n.Revision
	}

	r0 := getRev()
	up, nodes, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil || len(nodes) == 0 {
		t.Fatalf("CreateUserPlan: err=%v nodes=%v", err, nodes)
	}
	r1 := getRev()
	if r1 <= r0 {
		t.Fatalf("CreateUserPlan did not bump node revision: %d -> %d", r0, r1)
	}

	prio := 5
	if _, _, err := st.UpdateUserPlan(ctx, UpdateUserPlanRequest{ID: up.ID, Priority: &prio}, Now(), time.UTC); err != nil {
		t.Fatal(err)
	}
	r2 := getRev()
	if r2 <= r1 {
		t.Fatalf("UpdateUserPlan did not bump node revision: %d -> %d", r1, r2)
	}

	if _, _, err := st.RenewUserPlan(ctx, up.ID, 5, Now(), time.UTC); err != nil {
		t.Fatal(err)
	}
	r3 := getRev()
	if r3 <= r2 {
		t.Fatalf("RenewUserPlan did not bump node revision: %d -> %d", r2, r3)
	}

	if _, _, err := st.AddUserPlanTraffic(ctx, up.ID, 1<<20, Now(), time.UTC); err != nil {
		t.Fatal(err)
	}
	r4 := getRev()
	if r4 <= r3 {
		t.Fatalf("AddUserPlanTraffic did not bump node revision: %d -> %d", r3, r4)
	}

	if _, _, err := st.ResetUserPlanUsage(ctx, up.ID, Now(), time.UTC); err != nil {
		t.Fatal(err)
	}
	r5 := getRev()
	if r5 <= r4 {
		t.Fatalf("ResetUserPlanUsage did not bump node revision: %d -> %d", r4, r5)
	}
}

// M07: 屏障并发测试证明 LoadTimezone 与 InvalidateTimezoneCache 交错时不会把旧时区回填到缓存。
func TestM07TimezoneCacheBarrierNoStaleBackfill(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	if err := st.SetSetting(ctx, "timezone", "America/New_York"); err != nil {
		t.Fatal(err)
	}
	// 先预热 settingsCache 再清空 tzLoaded，模拟旧双层缓存竞态窗口
	if _, err := st.GetSetting(ctx, "timezone"); err != nil {
		t.Fatal(err)
	}
	st.tzMu.Lock()
	st.tzLoaded = false
	st.tzLoc = nil
	entered := make(chan struct{})
	release := make(chan struct{})
	st.tzLoadHook = func() {
		close(entered)
		<-release
	}
	st.tzMu.Unlock()

	done := make(chan *time.Location, 1)
	go func() {
		done <- st.LoadTimezone(ctx)
	}()

	<-entered
	// 并发写入新时区（触发 InvalidateTimezoneCache）
	if err := st.SetSetting(ctx, "timezone", "Asia/Tokyo"); err != nil {
		t.Fatal(err)
	}
	st.tzMu.Lock()
	st.tzLoadHook = nil
	st.tzMu.Unlock()
	close(release)
	<-done

	got := st.LoadTimezone(ctx)
	if got.String() != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo after concurrent invalidation, got %s (stale backfill!)", got.String())
	}
}

// M12: 加法溢出防护（单人/批量加流量总配额 + 节点额度校准饱和加法）。
func TestM12OverflowProtection(t *testing.T) {
	ctx := context.Background()
	st := openAuditTestStore(t)

	// 1. 单人与批量：quota_bytes + extra_bytes + delta 超过 MaxPlanTrafficBytes 必须拒绝
	u, err := st.CreateUser(ctx, User{Name: "m12-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, Plan{
		Name:         "HugePlan",
		QuotaBytes:   MaxPlanTrafficBytes - 1024,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AddUserPlanTraffic(ctx, up.ID, 2048, Now(), time.UTC); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded on AddUserPlanTraffic effective quota overflow, got %v", err)
	}
	if _, _, err := st.BatchAddUserPlanTraffic(ctx, []UserPlan{up}, 2048, Now(), time.UTC); !errors.Is(err, ErrTrafficOverflow) {
		t.Fatalf("expected ErrTrafficOverflow on BatchAddUserPlanTraffic effective quota overflow, got %v", err)
	}

	// 2. 节点额度校准：大值 + 正校准值不得溢出回绕为负数/0
	if got := SaturatingAddSignedInt64(math.MaxInt64-10, 100); got != math.MaxInt64 {
		t.Fatalf("SaturatingAddSignedInt64 positive overflow = %d, want MaxInt64", got)
	}
	if got := SaturatingAddSignedInt64(100, -200); got != 0 {
		t.Fatalf("SaturatingAddSignedInt64 underflow = %d, want 0", got)
	}
	if got := SaturatingAddSignedInt64(100, math.MinInt64); got != 0 {
		t.Fatalf("SaturatingAddSignedInt64 MinInt64 = %d, want 0", got)
	}

	node, err := st.CreateNode(ctx, "m12-node", "1.2.3.4", "tok-m12")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	pStart, _ := QuotaPeriodBounds(now, 1, time.UTC)
	if _, err := st.DB.ExecContext(ctx, `
		UPDATE nodes SET quota_bytes = ?, quota_calib_bytes = ?, quota_mode = 'both', quota_reset_day = 1, quota_period_start = ?
		WHERE id = ?`,
		int64(1<<40), int64(1<<50), pStart.Unix(), node.ID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `
		INSERT INTO node_traffic_daily (node_id, day, rx, tx) VALUES (?, ?, ?, ?)`,
		node.ID, pStart.Unix(), int64(math.MaxInt64-100), int64(0),
	); err != nil {
		t.Fatal(err)
	}
	res, err := st.EvaluateNodeQuota(ctx, node.ID, now, time.UTC)
	if err != nil {
		t.Fatalf("EvaluateNodeQuota: %v", err)
	}
	if !res.Exceeded {
		t.Fatalf("expected node quota Exceeded=true (not wrapped to 0!)")
	}
}
