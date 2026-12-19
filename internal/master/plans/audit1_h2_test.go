package plans

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestH2EvaluateDoesNotOverwriteConcurrentAdminChanges 验证评估读完列表后，
// 管理员同秒停用/续期/加流量时，条件更新会跳过而不覆盖管理员的修改。
func TestH2EvaluateDoesNotOverwriteConcurrentAdminChanges(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "h2_cas.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	inb, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18300,
		SettingsJSON: `{}`, Enabled: true,
	}, nil)
	u, _ := st.CreateUser(ctx, store.User{
		Name: "u1", Enabled: true, SubToken: "st1", UUID: "33333333-3333-3333-3333-333333333333",
		SSKey: "k1", AnyTLSPass: "p1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1",
	})
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	p, _ := st.CreatePlan(ctx, store.Plan{
		Name: "p1", QuotaBytes: 1000, PeriodKind: store.PeriodDays, PeriodDays: 10,
		CountMode: store.CountModeBoth, Multiplier: 1.0, DurationDays: 1, SubNodeIDs: []int64{sns[0].ID},
	})

	start := time.Now().UTC().Truncate(time.Second)

	// 场景 1：评估准备把到期套餐写为 expired，写入前管理员续期 → 不得被覆盖为 expired
	t.Run("renew_during_eval", func(t *testing.T) {
		up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
			UserID: u.ID, PlanID: p.ID, StartsAt: start.Unix(),
		}, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		expiredNow := start.Add(2 * 24 * time.Hour)
		svc := NewService(st, nil, WithNow(func() time.Time { return expiredNow }))
		svc.beforeWriteHook = func(prev store.UserPlan) {
			if prev.ID == up.ID {
				_, _, _ = st.RenewUserPlanWithExpiry(ctx, up.ID, 30, nil, expiredNow.Unix(), time.UTC)
			}
		}
		svc.EvaluateUsers(ctx, []int64{u.ID})

		got, err := st.GetUserPlan(ctx, up.ID, expiredNow.Unix(), time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != store.PlanStatusActive {
			t.Fatalf("expected active after concurrent renew, got %s", got.Status)
		}
		_, _, _ = st.DeleteUserPlan(ctx, up.ID)
	})

	// 场景 2：评估准备把到期套餐写为 expired，写入前管理员停用 → 不得被覆盖为 expired
	t.Run("disable_during_eval", func(t *testing.T) {
		up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
			UserID: u.ID, PlanID: p.ID, StartsAt: start.Unix(),
		}, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		expiredNow := start.Add(2 * 24 * time.Hour)
		svc := NewService(st, nil, WithNow(func() time.Time { return expiredNow }))
		svc.beforeWriteHook = func(prev store.UserPlan) {
			if prev.ID == up.ID {
				_, _, _, _ = st.SetUserPlanDisabled(ctx, up.ID, true, expiredNow.Unix(), time.UTC)
			}
		}
		svc.EvaluateUsers(ctx, []int64{u.ID})

		got, err := st.GetUserPlan(ctx, up.ID, expiredNow.Unix(), time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != store.PlanStatusDisabled {
			t.Fatalf("expected disabled after concurrent disable, got %s", got.Status)
		}
		_, _, _ = st.DeleteUserPlan(ctx, up.ID)
	})

	// 场景 3：评估准备把超额套餐写为 exhausted，同秒写入前管理员加流量 → 不得被覆盖为 exhausted
	t.Run("add_traffic_same_second_during_eval", func(t *testing.T) {
		up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
			UserID: u.ID, PlanID: p.ID, StartsAt: start.Unix(),
		}, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, start.Unix(), []wire.TrafficItem{
			{UserID: u.ID, InboundTag: "s1", Up: 600, Down: 600},
		}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)

		svc := NewService(st, nil, WithNow(func() time.Time { return start }))
		svc.beforeWriteHook = func(prev store.UserPlan) {
			if prev.ID == up.ID {
				_, _, _ = st.AddUserPlanTraffic(ctx, up.ID, 5000, start.Unix(), time.UTC)
			}
		}
		svc.EvaluateUsers(ctx, []int64{u.ID})

		got, err := st.GetUserPlan(ctx, up.ID, start.Unix(), time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != store.PlanStatusActive {
			t.Fatalf("expected active after concurrent add-traffic, got %s", got.Status)
		}
	})
}
