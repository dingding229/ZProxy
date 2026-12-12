package plans

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

// B-H02: 套餐 exhausted 跨周期滚动恢复 active 时必须清零 DeactivatedAt，防止新周期流量被误扣到备用套餐。
func TestBH02_PeriodRolloverClearsDeactivatedAt(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "bh02.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting(ctx, "timezone", "UTC"); err != nil {
		t.Fatal(err)
	}

	origNow := store.Now
	curTime := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	t1 := curTime.Unix()
	store.Now = func() int64 { return curTime.Unix() }
	t.Cleanup(func() { store.Now = origNow })

	u, err := st.CreateUser(ctx, store.User{Name: "bh02-u", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	planA, err := st.CreatePlan(ctx, store.Plan{
		Name:         "Primary",
		QuotaBytes:   1000,
		PeriodKind:   store.PeriodMonthly,
		ResetDay:     1,
		CountMode:    store.CountModeBoth,
		Multiplier:   1,
		DurationDays: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	upA, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID:   u.ID,
		PlanID:   planA.ID,
		Priority: 1,
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 第 1 周期用尽流量 -> EvaluateAll 标记 exhausted 并写入 DeactivatedAt = t1
	ps1, pe1 := store.CalcPeriodWindow(upA, t1, time.UTC)
	if _, err := st.DB.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, 1500, 0, ?)`, upA.ID, ps1, pe1, t1); err != nil {
		t.Fatal(err)
	}
	svc := NewService(st, nil, WithNow(func() time.Time { return curTime }))
	svc.EvaluateAll(ctx)

	afterExhaust, err := st.GetUserPlan(ctx, upA.ID, t1, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if afterExhaust.Status != store.PlanStatusExhausted || afterExhaust.DeactivatedAt == 0 {
		t.Fatalf("expected exhausted with DeactivatedAt>0, got status=%s deactivated_at=%d", afterExhaust.Status, afterExhaust.DeactivatedAt)
	}

	// 推进时钟至第 2 周期（5 月 2 日）-> EvaluateAll 应恢复 active 且清零 DeactivatedAt
	curTime = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	t2 := curTime.Unix()
	svc.EvaluateAll(ctx)

	afterRollover, err := st.GetUserPlan(ctx, upA.ID, t2, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if afterRollover.Status != store.PlanStatusActive {
		t.Fatalf("expected active after rollover, got %s", afterRollover.Status)
	}
	if afterRollover.DeactivatedAt != 0 {
		t.Fatalf("B-H02: DeactivatedAt was not cleared on period rollover: got %d, want 0", afterRollover.DeactivatedAt)
	}
}
