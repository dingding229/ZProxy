package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func openPlansTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestCalcPeriodWindow(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Monthly with reset_day=31 across leap year (2024-02-29) and non-leap year (2025-02-28)
	up31 := UserPlan{
		PeriodKind: PeriodMonthly,
		ResetDay:   31,
		StartsAt:   time.Date(2024, 1, 31, 10, 0, 0, 0, shanghai).Unix(),
	}
	// 2024-02-15 -> [2024-01-31 00:00, 2024-02-29 00:00)
	s1, e1 := CalcPeriodWindow(up31, time.Date(2024, 2, 15, 12, 0, 0, 0, shanghai).Unix(), shanghai)
	if gotS, wantS := time.Unix(s1, 0).In(shanghai).Format("2006-01-02"), "2024-01-31"; gotS != wantS {
		t.Fatalf("leap Feb start=%s want=%s", gotS, wantS)
	}
	if gotE, wantE := time.Unix(e1, 0).In(shanghai).Format("2006-01-02"), "2024-02-29"; gotE != wantE {
		t.Fatalf("leap Feb end=%s want=%s", gotE, wantE)
	}

	// 2025-02-28 01:00 (non-leap) -> [2025-02-28 00:00, 2025-03-31 00:00)
	s2, e2 := CalcPeriodWindow(up31, time.Date(2025, 2, 28, 1, 0, 0, 0, shanghai).Unix(), shanghai)
	if gotS, wantS := time.Unix(s2, 0).In(shanghai).Format("2006-01-02"), "2025-02-28"; gotS != wantS {
		t.Fatalf("non-leap Feb28 start=%s want=%s", gotS, wantS)
	}
	if gotE, wantE := time.Unix(e2, 0).In(shanghai).Format("2006-01-02"), "2025-03-31"; gotE != wantE {
		t.Fatalf("non-leap Feb28 end=%s want=%s", gotE, wantE)
	}

	// 2. Monthly with reset_day=0 (binding day = 30 from starts_at 2025-03-30) across April (30 days) and Feb (28 days)
	upBind := UserPlan{
		PeriodKind: PeriodMonthly,
		ResetDay:   0,
		StartsAt:   time.Date(2025, 3, 30, 8, 0, 0, 0, shanghai).Unix(),
	}
	s3, e3 := CalcPeriodWindow(upBind, time.Date(2025, 4, 15, 0, 0, 0, 0, shanghai).Unix(), shanghai)
	if gotS := time.Unix(s3, 0).In(shanghai).Format("2006-01-02"); gotS != "2025-03-30" {
		t.Fatalf("binding day start=%s want=2025-03-30", gotS)
	}
	if gotE := time.Unix(e3, 0).In(shanghai).Format("2006-01-02"); gotE != "2025-04-30" {
		t.Fatalf("binding day end=%s want=2025-04-30", gotE)
	}

	// 3. Days (N=10)
	upDays := UserPlan{
		PeriodKind: PeriodDays,
		PeriodDays: 10,
		StartsAt:   time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
	}
	sd, ed := CalcPeriodWindow(upDays, time.Date(2026, 1, 25, 12, 0, 0, 0, time.UTC).Unix(), time.UTC)
	if gotS := time.Unix(sd, 0).UTC().Format("2006-01-02"); gotS != "2026-01-21" {
		t.Fatalf("days start=%s want=2026-01-21", gotS)
	}
	if gotE := time.Unix(ed, 0).UTC().Format("2006-01-02"); gotE != "2026-01-31" {
		t.Fatalf("days end=%s want=2026-01-31", gotE)
	}

	// 4. None
	upNone := UserPlan{PeriodKind: PeriodNone, StartsAt: 1700000000}
	sn, en := CalcPeriodWindow(upNone, 1750000000, time.UTC)
	if sn != 1700000000 || en != 0 {
		t.Fatalf("none period=(%d,%d) want=(1700000000,0)", sn, en)
	}
}

func TestCalcCountedBytes(t *testing.T) {
	if g := CalcCountedBytes(100, 300, CountModeBoth, 1.0); g != 400 {
		t.Fatalf("both*1=%d", g)
	}
	if g := CalcCountedBytes(100, 300, CountModeBoth, 2.0); g != 800 {
		t.Fatalf("both*2=%d", g)
	}
	if g := CalcCountedBytes(100, 300, CountModeDown, 1.5); g != 450 {
		t.Fatalf("down*1.5=%d", g)
	}
	if g := CalcCountedBytes(100, 300, CountModeUp, 1.0); g != 100 {
		t.Fatalf("up*1=%d", g)
	}
	if g := CalcCountedBytes(100, 300, CountModeMax, 1.0); g != 300 {
		t.Fatalf("max*1=%d", g)
	}
}

func TestMultiPlanPriorityChargingAndConcurrency(t *testing.T) {
	ctx := context.Background()
	st := openPlansTestStore(t)

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "n1", Address: "10.0.0.1", TokenHash: "tok1"})
	if err != nil {
		t.Fatal(err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "socks-1", Protocol: wire.ProtoSocks5, Listen: "::", Port: 18100,
		SettingsJSON: `{"udp":true}`, Enabled: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, User{
		Name: "u1", Enabled: true, SubToken: "st1", UUID: "11111111-1111-1111-1111-111111111111",
		SSKey: "k1", AnyTLSPass: "p1", SocksUser: "su1", SocksPass: "sp1", SnellPSK: "psk1",
	})
	if err != nil {
		t.Fatal(err)
	}

	p1, err := st.CreatePlan(ctx, Plan{
		Name: "plan-a", QuotaBytes: 10000, PeriodKind: PeriodMonthly, CountMode: CountModeBoth, Multiplier: 2.0,
		RateMbps: 10, MaxConns: 5, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.CreatePlan(ctx, Plan{
		Name: "plan-b", QuotaBytes: 20000, PeriodKind: PeriodMonthly, CountMode: CountModeDown, Multiplier: 1.0,
		RateMbps: 20, MaxConns: 10, DurationDays: 30, SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb.ID),
	})
	if err != nil {
		t.Fatal(err)
	}

	// DeletePlan without migrate_to must fail once user_plan exists
	upLow, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p2.ID, Priority: 10}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	upHigh, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{UserID: u.ID, PlanID: p1.ID, Priority: 1}, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DeletePlan(ctx, p1.ID, 0); !errors.Is(err, ErrPlanInUse) {
		t.Fatalf("expected ErrPlanInUse, got %v", err)
	}

	// Verify LoadPlanAccessForNode picks upHigh (priority=1, rate_mbps=10 -> 1250000 B/s, max_conns=5)
	acc, err := st.LoadPlanAccessForNode(ctx, node.ID)
	if err != nil {
		t.Fatal(err)
	}
	lim := acc.Allowed[inb.ID][u.ID]
	if lim.RateUpBps != 1250000 || lim.RateDownBps != 1250000 || lim.MaxConns != 5 {
		t.Fatalf("unexpected rate limit from priority plan: %+v", lim)
	}

	// Concurrent traffic ingestion under -race (10 distinct seqs + duplicate seqs)
	now := Now()
	var wg sync.WaitGroup
	for seq := uint64(1); seq <= 10; seq++ {
		wg.Add(1)
		go func(s uint64) {
			defer wg.Done()
			_, _, _, _, _, _ = st.IngestTrafficReportFullWithNet(ctx, node.ID, s, now, []wire.TrafficItem{
				{UserID: u.ID, InboundTag: "socks-1", Up: 100, Down: 200},
			}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
		}(seq)
	}
	wg.Wait()

	// Also replay seq=1 -> must be deduplicated
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, now, []wire.TrafficItem{
		{UserID: u.ID, InboundTag: "socks-1", Up: 99999, Down: 99999},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	if err != nil || applied {
		t.Fatalf("expected duplicate seq=1 to be skipped, applied=%v err=%v", applied, err)
	}

	gotHigh, _ := st.GetUserPlan(ctx, upHigh.ID, now, time.UTC)
	gotLow, _ := st.GetUserPlan(ctx, upLow.ID, now, time.UTC)
	if gotHigh.UsedBytes <= 0 || gotLow.UsedBytes != 0 {
		t.Fatalf("expected all traffic charged to priority-1 plan: high=%d low=%d", gotHigh.UsedBytes, gotLow.UsedBytes)
	}

	// Disable both plans in a prior UTC hour and ingest tail traffic in the current hour
	// -> under N02 hour-floor attribution neither plan is active at hourStart(now+10),
	// so tail traffic must be charged to the most recently deactivated plan (upLow).
	_, _, _, _ = st.SetUserPlanDisabled(ctx, upHigh.ID, true, now-3605, time.UTC)
	_, _, _, _ = st.SetUserPlanDisabled(ctx, upLow.ID, true, now-3600, time.UTC)
	applied, _, _, _, _, err = st.IngestTrafficReportFullWithNet(ctx, node.ID, 100, now+10, []wire.TrafficItem{
		{UserID: u.ID, InboundTag: "socks-1", Up: 50, Down: 250},
	}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil)
	if err != nil || !applied {
		t.Fatalf("tail traffic ingest failed: applied=%v err=%v", applied, err)
	}
	gotLowAfter, _ := st.GetUserPlan(ctx, upLow.ID, now+10, time.UTC)
	if gotLowAfter.UsedBytes != 250 { // CountModeDown * 1.0
		t.Fatalf("expected tail traffic 250 charged to recently deactivated upLow, got %d", gotLowAfter.UsedBytes)
	}
}
