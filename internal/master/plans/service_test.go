package plans

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

func TestPlanStateMachineTransitionsAndEvents(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	inb1, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18100,
		SettingsJSON: `{}`, Enabled: true,
	}, nil)
	inb2, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s2", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18101,
		SettingsJSON: `{}`, Enabled: true,
	}, nil)
	u, _ := st.CreateUser(ctx, store.User{
		Name: "u1", Enabled: true, SubToken: "st1", UUID: "11111111-1111-1111-1111-111111111111",
		SSKey: "k1", AnyTLSPass: "p1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1",
	})

	sns1, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb1.ID})
	sns2, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb2.ID})
	p1, _ := st.CreatePlan(ctx, store.Plan{
		Name: "limited-1m", QuotaBytes: 1000, PeriodKind: store.PeriodDays, PeriodDays: 10,
		CountMode: store.CountModeBoth, Multiplier: 1.0, DurationDays: 10, SubNodeIDs: []int64{sns1[0].ID},
	})
	p2, _ := st.CreatePlan(ctx, store.Plan{
		Name: "backup-plan", QuotaBytes: 0, PeriodKind: store.PeriodNone,
		CountMode: store.CountModeBoth, Multiplier: 1.0, DurationDays: 30, SubNodeIDs: []int64{sns2[0].ID},
	})

	now := time.Now().UTC().Truncate(time.Second)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var pushedNodes []int64
	var killedUsers []int64
	svc := NewService(st, nil,
		WithNow(curNow),
		WithOnNodeChanged(func(nid int64) { pushedNodes = append(pushedNodes, nid) }),
		WithOnKillUserOnNode(func(nid, uid int64) { killedUsers = append(killedUsers, uid) }),
	)

	up1, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: p1.ID, StartsAt: now.Unix()}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	up2, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{UserID: u.ID, PlanID: p2.ID, StartsAt: now.Unix()}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Ingest 850 bytes -> 80% event, still active
	_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, now.Unix(), []wire.TrafficItem{{UserID: u.ID, InboundTag: "s1", Up: 400, Down: 450}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	svc.EvaluateUsers(ctx, []int64{u.ID})
	got1, _ := st.GetUserPlan(ctx, up1.ID, now.Unix(), time.UTC)
	if got1.Status != store.PlanStatusActive || !got1.Warned80 || got1.Warned100 {
		t.Fatalf("expected active+warned80, got status=%s w80=%v w100=%v", got1.Status, got1.Warned80, got1.Warned100)
	}

	// 2. Ingest 200 more bytes (1050 >= 1000) -> exhausted, node pushed, NOT full-user killed because up2 is still active on node!
	_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, node.ID, 2, now.Unix(), []wire.TrafficItem{{UserID: u.ID, InboundTag: "s1", Up: 100, Down: 100}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	svc.EvaluateUsers(ctx, []int64{u.ID})
	got1, _ = st.GetUserPlan(ctx, up1.ID, now.Unix(), time.UTC)
	if got1.Status != store.PlanStatusExhausted || !got1.Warned100 {
		t.Fatalf("expected exhausted+warned100, got %+v", got1)
	}
	if len(pushedNodes) == 0 {
		t.Fatalf("expected node revision push on exhaustion")
	}
	if len(killedUsers) != 0 {
		t.Fatalf("should NOT kill entire user while backup plan up2 is still active on same node, got %v", killedUsers)
	}

	// 3. Add traffic (+500 bytes -> quota 1500 > 1050) -> recovers to active!
	_, _, err = st.AddUserPlanTraffic(ctx, up1.ID, 500, now.Unix(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	svc.EvaluateUsers(ctx, []int64{u.ID})
	got1, _ = st.GetUserPlan(ctx, up1.ID, now.Unix(), time.UTC)
	if got1.Status != store.PlanStatusActive {
		t.Fatalf("expected active after add-traffic, got %s", got1.Status)
	}

	// 4. Advance 8 days (2 days before 10-day expiry <= default 3 warn days) -> expiring_soon event
	advance(8 * 24 * time.Hour)
	svc.EvaluateAll(ctx)
	got1, _ = st.GetUserPlan(ctx, up1.ID, curNow().Unix(), time.UTC)
	if !got1.WarnedExpiring || got1.Status != store.PlanStatusActive {
		t.Fatalf("expected warned_expiring=true & active, got %+v", got1)
	}

	// 5. Disable up2, then advance 3 more days so up1 expires -> now ZERO active plans on node -> kill user!
	_, _, _, _ = st.SetUserPlanDisabled(ctx, up2.ID, true, curNow().Unix(), time.UTC)
	advance(3 * 24 * time.Hour)
	svc.EvaluateAll(ctx)
	got1, _ = st.GetUserPlan(ctx, up1.ID, curNow().Unix(), time.UTC)
	if got1.Status != store.PlanStatusExpired {
		t.Fatalf("expected expired, got %s", got1.Status)
	}
	if len(killedUsers) != 1 || killedUsers[0] != u.ID {
		t.Fatalf("expected full user kill when last active plan expired, got %v", killedUsers)
	}

	// Verify events recorded
	evs, total, err := st.ListEvents(ctx, store.EventFilter{UserID: u.ID, Limit: 50})
	if err != nil || total < 4 {
		t.Fatalf("expected >=4 events, got total=%d err=%v evs=%+v", total, err, evs)
	}
}

func TestEvaluateUsersStoreErrorDoesNotDeadlock(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "closed.db"))
	if err != nil {
		t.Fatal(err)
	}
	// 关闭数据库触发 ListUserPlansByUserIDs 返回错误
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	svc := NewService(st, nil)
	svc.EvaluateUsers(ctx, []int64{1})

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.EvaluateUsers(ctx, []int64{1})
		svc.EvaluateAll(ctx)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("EvaluateUsers/EvaluateAll deadlocked after store error")
	}
}

func TestEvaluateUsersCompletesWithCancelledContext(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, _ := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	inb, _ := st.CreateInboundWithSplit(ctx, store.Inbound{
		NodeID: node.ID, Tag: "s1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18200,
		SettingsJSON: `{}`, Enabled: true,
	}, nil)
	u, _ := st.CreateUser(ctx, store.User{
		Name: "u1", Enabled: true, SubToken: "st1", UUID: "22222222-2222-2222-2222-222222222222",
		SSKey: "k1", AnyTLSPass: "p1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1",
	})
	sns, _ := st.ListSubNodes(ctx, store.SubNodeFilter{InboundID: inb.ID})
	p, _ := st.CreatePlan(ctx, store.Plan{
		Name: "short", QuotaBytes: 1000, PeriodKind: store.PeriodDays, PeriodDays: 10,
		CountMode: store.CountModeBoth, Multiplier: 1.0, DurationDays: 1, SubNodeIDs: []int64{sns[0].ID},
	})

	start := time.Now().UTC().Truncate(time.Second)
	up, _, err := st.CreateUserPlan(ctx, store.CreateUserPlanRequest{
		UserID: u.ID, PlanID: p.ID, StartsAt: start.Unix(),
	}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}

	// 将时间推进到到期后，并传入已取消的 ctx
	expiredNow := start.Add(2 * 24 * time.Hour)
	svc := NewService(st, nil, WithNow(func() time.Time { return expiredNow }))

	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()

	svc.EvaluateUsers(cancelledCtx, []int64{u.ID})

	got, err := st.GetUserPlan(ctx, up.ID, expiredNow.Unix(), time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.PlanStatusExpired {
		t.Fatalf("expected status=%s even with cancelled ctx, got %s", store.PlanStatusExpired, got.Status)
	}
}
