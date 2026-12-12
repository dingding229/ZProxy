package plans

import (
	"context"
	"math"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
)

// M12: plans.Service 评估时 QuotaBytes + ExtraBytes 大值不得溢出回绕为负数而误判耗尽。
func TestM12EvaluateUserEffectiveQuotaNoOverflow(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	u, err := st.CreateUser(ctx, store.User{Name: "m12-plan-user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	p, err := st.CreatePlan(ctx, store.Plan{
		Name:         "Huge",
		QuotaBytes:   1 << 30,
		PeriodKind:   store.PeriodMonthly,
		ResetDay:     1,
		CountMode:    store.CountModeBoth,
		Multiplier:   1,
		DurationDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: p.ID}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	nowUnix := store.Now()
	ps, pe := store.CalcPeriodWindow(up, nowUnix, time.UTC)
	// 注入大额 quota_bytes 与 extra_bytes，二者直接相加会溢出 int64
	if _, err := st.DB.ExecContext(ctx, `UPDATE user_plans SET quota_bytes = ? WHERE id = ?`, int64(math.MaxInt64-100), up.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `
		INSERT INTO user_plan_usage (user_plan_id, period_start, period_end, used_bytes, extra_bytes, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		up.ID, ps, pe, int64(1000), int64(500), nowUnix,
	); err != nil {
		t.Fatal(err)
	}

	svc := NewService(st, nil)
	svc.EvaluateUsers(ctx, []int64{u.ID})

	got, err := st.GetUserPlan(ctx, up.ID, nowUnix, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.PlanStatusActive {
		t.Fatalf("expected status active (not falsely exhausted by int64 overflow), got %s", got.Status)
	}
}
