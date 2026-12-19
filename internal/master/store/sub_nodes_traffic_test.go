package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestSubNodeTrafficDeduplicationAndBoundaries(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// 创建 3 台示例节点：Demo HK（落地）、Demo JP（中转 B）、Demo SG（中转 A）
	landing, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo HK", Address: "203.0.113.10", TokenHash: "tok-hk"})
	if err != nil {
		t.Fatalf("create landing: %v", err)
	}
	relayB, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo JP", Address: "203.0.113.20", TokenHash: "tok-jp"})
	if err != nil {
		t.Fatalf("create relayB: %v", err)
	}
	relayA, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo SG", Address: "203.0.113.30", TokenHash: "tok-sg"})
	if err != nil {
		t.Fatalf("create relayA: %v", err)
	}

	// 用户（traffic_daily 外键）
	user, err := st.CreateUser(ctx, User{Name: "demo-user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 入站 1：纯直连（无任何转发指向）
	inbPure, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landing.ID, Tag: "vless-pure", Name: "Pure Direct",
		Protocol: "vless", Listen: "0.0.0.0", Port: 20001, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbPure: %v", err)
	}

	// 入站 2：有单跳与多跳指向（A -> B -> inbShared）
	inbShared, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landing.ID, Tag: "vless-shared", Name: "Shared Landing",
		Protocol: "vless", Listen: "0.0.0.0", Port: 20002, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbShared: %v", err)
	}

	// 入站 3：测试负值截断（转发流量因开销略大于入站）
	inbClamp, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: landing.ID, Tag: "vless-clamp", Name: "Clamp Landing",
		Protocol: "vless", Listen: "0.0.0.0", Port: 20003, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbClamp: %v", err)
	}

	// 转发 B -> inbShared
	fwdsB, _, err := st.CreateRelayForwards(ctx, inbShared.ID, []RelayCreateItem{{
		NodeID: relayB.ID, Name: "Relay B", Port: 30001, Network: "tcp",
	}})
	if err != nil {
		t.Fatalf("create fwdB: %v", err)
	}
	fwdB := fwdsB[0]
	// 转发 A -> fwdB（多跳，且 B 自身也是订阅节点）
	fwdsA, _, err := st.CreateChainedRelayForwards(ctx, fwdB.ID, []RelayCreateItem{{
		NodeID: relayA.ID, Name: "Relay A", Port: 30002, Network: "tcp",
	}})
	if err != nil {
		t.Fatalf("create fwdA: %v", err)
	}
	fwdA := fwdsA[0]
	// 转发 C -> inbClamp（用于负值截断测试）
	fwdsC, _, err := st.CreateRelayForwards(ctx, inbClamp.ID, []RelayCreateItem{{
		NodeID: relayB.ID, Name: "Relay C", Port: 30003, Network: "tcp",
	}})
	if err != nil {
		t.Fatalf("create fwdC: %v", err)
	}
	fwdC := fwdsC[0]

	// 时区边界测试：Asia/Shanghai 2026-05-01 00:30:00（UTC 仍为 2026-04-30 16:30:00）
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load tz: %v", err)
	}
	nowT := time.Date(2026, 5, 1, 0, 30, 0, 0, loc)
	todayStart := DayStartUnix(nowT.Unix(), loc)
	prevDayStart := DayStartUnix(nowT.AddDate(0, 0, -1).Unix(), loc)

	// 写入今日（5 月 1 日）与昨日（4 月 30 日，跨月边界）数据
	insertDaily := func(inbID, day, up, down int64) {
		t.Helper()
		if _, err := st.DB.ExecContext(ctx,
			`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, ?, ?)`,
			user.ID, inbID, day, up, down,
		); err != nil {
			t.Fatalf("insert traffic_daily: %v", err)
		}
	}
	insertFwd := func(fwdID, hourTS, up, down int64) {
		t.Helper()
		if _, err := st.DB.ExecContext(ctx,
			`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down) VALUES (?, ?, ?, ?)`,
			fwdID, hourTS, up, down,
		); err != nil {
			t.Fatalf("insert forward_traffic_hourly: %v", err)
		}
	}

	// 4 月 30 日流量（不应计入 5 月 1 日今日/本月统计）
	insertDaily(inbPure.ID, prevDayStart, 9999, 9999)
	insertFwd(fwdB.ID, prevDayStart+3600, 8888, 8888)

	// 5 月 1 日流量：
	// - inbPure: up=1000, down=2000（无转发，应为精确值 Estimated=false）
	insertDaily(inbPure.ID, todayStart, 1000, 2000)
	// - inbShared: 总入站 up=10000, down=20000
	//   - fwdB (经 B 进 inbShared，含 A->B->inbShared): up=6000, down=12000
	//   - fwdA (A->B): up=2500, down=5000
	//   预期：
	//   - direct(inbShared) = 10000-6000=4000, 20000-12000=8000, Estimated=true
	//   - relay(fwdB)       = 6000-2500=3500, 12000-5000=7000, Estimated=true
	//   - relay(fwdA)       = 2500, 5000, Estimated=false
	insertDaily(inbShared.ID, todayStart, 10000, 20000)
	insertFwd(fwdB.ID, todayStart, 6000, 12000)
	insertFwd(fwdA.ID, todayStart, 2500, 5000)

	// - inbClamp: 入站 500/800，转发 C 600/900 -> 直连应截断为 0/0，Estimated=true
	insertDaily(inbClamp.ID, todayStart, 500, 800)
	insertFwd(fwdC.ID, todayStart, 600, 900)

	stats, err := st.QuerySubNodeTraffic(ctx, todayStart, nowT.Unix())
	if err != nil {
		t.Fatalf("QuerySubNodeTraffic: %v", err)
	}

	findDirect := func(inbID int64) SubNodeTrafficStat {
		for _, s := range stats {
			if s.SubNode.Kind == SubNodeKindDirect && s.SubNode.InboundID == inbID {
				return s
			}
		}
		t.Fatalf("direct sub-node for inbound %d not found", inbID)
		return SubNodeTrafficStat{}
	}
	findRelay := func(fwdID int64) SubNodeTrafficStat {
		for _, s := range stats {
			if s.SubNode.Kind == SubNodeKindRelay && s.SubNode.ForwardID != nil && *s.SubNode.ForwardID == fwdID {
				return s
			}
		}
		t.Fatalf("relay sub-node for forward %d not found", fwdID)
		return SubNodeTrafficStat{}
	}

	// 1. 纯直连精确值
	gotPure := findDirect(inbPure.ID)
	if gotPure.Up != 1000 || gotPure.Down != 2000 || gotPure.Estimated {
		t.Fatalf("pure direct = (%d, %d, est=%v), want (1000, 2000, false)", gotPure.Up, gotPure.Down, gotPure.Estimated)
	}

	// 2. 多跳去重（direct, relay B, relay A）
	gotShared := findDirect(inbShared.ID)
	if gotShared.Up != 4000 || gotShared.Down != 8000 || !gotShared.Estimated {
		t.Fatalf("shared direct = (%d, %d, est=%v), want (4000, 8000, true)", gotShared.Up, gotShared.Down, gotShared.Estimated)
	}
	gotB := findRelay(fwdB.ID)
	if gotB.Up != 3500 || gotB.Down != 7000 || !gotB.Estimated {
		t.Fatalf("relay B = (%d, %d, est=%v), want (3500, 7000, true)", gotB.Up, gotB.Down, gotB.Estimated)
	}
	gotA := findRelay(fwdA.ID)
	if gotA.Up != 2500 || gotA.Down != 5000 || gotA.Estimated {
		t.Fatalf("relay A = (%d, %d, est=%v), want (2500, 5000, false)", gotA.Up, gotA.Down, gotA.Estimated)
	}

	// 3. 负值截断
	gotClamp := findDirect(inbClamp.ID)
	if gotClamp.Up != 0 || gotClamp.Down != 0 || !gotClamp.Estimated {
		t.Fatalf("clamped direct = (%d, %d, est=%v), want (0, 0, true)", gotClamp.Up, gotClamp.Down, gotClamp.Estimated)
	}

	// 4. 7 天范围应包含 4 月 30 日数据
	sevenDaysFrom := DayStartUnix(nowT.AddDate(0, 0, -6).Unix(), loc)
	stats7d, err := st.QuerySubNodeTraffic(ctx, sevenDaysFrom, nowT.Unix())
	if err != nil {
		t.Fatalf("QuerySubNodeTraffic 7d: %v", err)
	}
	var pure7d SubNodeTrafficStat
	for _, s := range stats7d {
		if s.SubNode.Kind == SubNodeKindDirect && s.SubNode.InboundID == inbPure.ID {
			pure7d = s
			break
		}
	}
	if pure7d.Up != 10999 || pure7d.Down != 11999 {
		t.Fatalf("7d pure direct = (%d, %d), want (10999, 11999)", pure7d.Up, pure7d.Down)
	}
}

func TestOverviewComparisonStats(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo US", Address: "203.0.113.50", TokenHash: "tok-us"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	user, err := st.CreateUser(ctx, User{Name: "u1", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	inb, err := st.CreateInboundWithSplit(ctx, Inbound{
		NodeID: node.ID, Tag: "in-1", Name: "In 1", Protocol: "vless", Listen: "0.0.0.0", Port: 21000, SettingsJSON: "{}", Enabled: true,
	}, nil)
	if err != nil {
		t.Fatalf("create inbound: %v", err)
	}

	loc, _ := time.LoadLocation("Asia/Shanghai")
	nowT := time.Date(2026, 3, 31, 10, 30, 0, 0, loc) // 3 月 31 日，上月只有 28 天（验证截断）
	todayStart := DayStartUnix(nowT.Unix(), loc)

	// 无历史数据时返回 nil（不造假百分比）
	emptyComp, err := st.OverviewComparisonStats(ctx, nowT.Unix(), loc)
	if err != nil {
		t.Fatalf("empty OverviewComparisonStats: %v", err)
	}
	if emptyComp.YesterdaySameTime != nil || emptyComp.LastMonthSameTime != nil {
		t.Fatalf("expected nil comparisons when no history, got %+v", emptyComp)
	}

	// 写入昨日 00:00、09:00、10:00（当前半小时桶）与 15:00（晚于昨日同一时刻，不应计入）
	yestStart := time.Date(2026, 3, 30, 0, 0, 0, 0, loc).Unix()
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO traffic_hourly (user_id, inbound_id, hour, up, down)
		 VALUES (?, ?, ?, 600, 1200), (?, ?, ?, 100, 200), (?, ?, ?, 600, 1200), (?, ?, ?, 900, 900)`,
		user.ID, inb.ID, yestStart,
		user.ID, inb.ID, yestStart+9*3600,
		user.ID, inb.ID, yestStart+10*3600,
		user.ID, inb.ID, yestStart+15*3600,
	); err != nil {
		t.Fatalf("insert traffic_hourly: %v", err)
	}

	// 写入上月（2 月 1 日与 2 月 28 日）日表数据
	feb1 := time.Date(2026, 2, 1, 0, 0, 0, 0, loc).Unix()
	feb28 := time.Date(2026, 2, 28, 0, 0, 0, 0, loc).Unix()
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, 1000, 2000), (?, ?, ?, 2400, 4800)`,
		user.ID, inb.ID, feb1,
		user.ID, inb.ID, feb28,
	); err != nil {
		t.Fatalf("insert traffic_daily: %v", err)
	}

	// 写入今日峰值速率
	if _, err := st.DB.ExecContext(ctx,
		`INSERT INTO node_peak_hourly (node_id, hour, peak_rx, peak_tx) VALUES (?, ?, 300000, 700000)`,
		node.ID, todayStart+3600,
	); err != nil {
		t.Fatalf("insert node_peak_hourly: %v", err)
	}

	// 场景 A：10:30（完整小时 00:00+09:00 = 700/1400，10:00 折算 30/60 = 300/600 => 1000/2000；
	// 上月 2/1 完整 1000/2000 + 2/28 按 10.5/24 = 0.4375 折算 1050/2100 => 2050/4100）
	comp, err := st.OverviewComparisonStats(ctx, nowT.Unix(), loc)
	if err != nil {
		t.Fatalf("OverviewComparisonStats 10:30: %v", err)
	}
	if comp.YesterdaySameTime == nil || comp.YesterdaySameTime.Up != 1000 || comp.YesterdaySameTime.Down != 2000 {
		t.Fatalf("10:30 YesterdaySameTime = %+v, want {1000 2000}", comp.YesterdaySameTime)
	}
	if comp.LastMonthSameTime == nil || comp.LastMonthSameTime.Up != 2050 || comp.LastMonthSameTime.Down != 4100 {
		t.Fatalf("10:30 LastMonthSameTime = %+v, want {2050 4100}", comp.LastMonthSameTime)
	}
	if comp.TodayPeakBps != 1000000 {
		t.Fatalf("TodayPeakBps = %d, want 1000000", comp.TodayPeakBps)
	}

	// 场景 B：00:10 刚过零点（昨日 00:00 桶按 10/60 折算 = 100/200；上月 2/28 按 600/86400 折算 = 17/33 => 1017/2033）
	afterMidnight := time.Date(2026, 3, 31, 0, 10, 0, 0, loc)
	compMid, err := st.OverviewComparisonStats(ctx, afterMidnight.Unix(), loc)
	if err != nil {
		t.Fatalf("OverviewComparisonStats 00:10: %v", err)
	}
	if compMid.YesterdaySameTime == nil || compMid.YesterdaySameTime.Up != 100 || compMid.YesterdaySameTime.Down != 200 {
		t.Fatalf("00:10 YesterdaySameTime = %+v, want {100 200}", compMid.YesterdaySameTime)
	}
	if compMid.LastMonthSameTime == nil || compMid.LastMonthSameTime.Up != 1017 || compMid.LastMonthSameTime.Down != 2033 {
		t.Fatalf("00:10 LastMonthSameTime = %+v, want {1017 2033}", compMid.LastMonthSameTime)
	}
}

func TestSubNodeTrafficPerf100Nodes30Days(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "perf.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo Perf", Address: "203.0.113.99", TokenHash: "tok-perf"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	relay, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "Demo Relay", Address: "203.0.113.100", TokenHash: "tok-relay"})
	if err != nil {
		t.Fatalf("create relay: %v", err)
	}
	user, err := st.CreateUser(ctx, User{Name: "perf-user", Enabled: true})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}

	// 创建 50 个入站 + 50 个中转转发 = 100 个订阅节点
	inbIDs := make([]int64, 50)
	fwdIDs := make([]int64, 50)
	for i := 0; i < 50; i++ {
		inb, err := st.CreateInboundWithSplit(ctx, Inbound{
			NodeID: node.ID, Tag: fmt.Sprintf("in-%d", i), Name: fmt.Sprintf("Demo In %d", i),
			Protocol: "vless", Listen: "0.0.0.0", Port: 25000 + i, SettingsJSON: "{}", Enabled: true,
		}, nil)
		if err != nil {
			t.Fatalf("create inbound %d: %v", i, err)
		}
		inbIDs[i] = inb.ID
		fwds, _, err := st.CreateRelayForwards(ctx, inb.ID, []RelayCreateItem{{
			NodeID: relay.ID, Name: fmt.Sprintf("Demo Fwd %d", i), Port: 35000 + i, Network: "tcp",
		}})
		if err != nil {
			t.Fatalf("create forward %d: %v", i, err)
		}
		fwdIDs[i] = fwds[0].ID
	}

	// 写入 30 天数据（50*30=1500 行 traffic_daily + 50*30*6=9000 行 forward_traffic_hourly）
	now := time.Now().Truncate(time.Hour).Unix()
	dayBase := DayStartUnix(now, time.UTC)
	tx, err := st.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	for d := 0; d < 30; d++ {
		dayTS := dayBase - int64(d)*86400
		for i := 0; i < 50; i++ {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO traffic_daily (user_id, inbound_id, day, up, down) VALUES (?, ?, ?, ?, ?)`,
				user.ID, inbIDs[i], dayTS, int64(10000+i*100), int64(20000+i*200),
			); err != nil {
				t.Fatalf("insert daily: %v", err)
			}
			for h := 0; h < 6; h++ {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO forward_traffic_hourly (forward_id, hour_ts, up, down) VALUES (?, ?, ?, ?)`,
					fwdIDs[i], dayTS+int64(h)*3600, int64(1000+i*10), int64(2000+i*20),
				); err != nil {
					t.Fatalf("insert fwd hourly: %v", err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	from := dayBase - 29*86400
	start := time.Now()
	stats, err := st.QuerySubNodeTraffic(ctx, from, now)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("QuerySubNodeTraffic: %v", err)
	}
	if len(stats) != 100 {
		t.Fatalf("expected 100 sub-nodes, got %d", len(stats))
	}
	t.Logf("QuerySubNodeTraffic (100 sub-nodes, 30 days) elapsed: %v (race=%v)", elapsed, testRaceEnabled)
	if !testRaceEnabled && elapsed >= 200*time.Millisecond {
		t.Fatalf("QuerySubNodeTraffic took %v, want < 200ms", elapsed)
	}
}
