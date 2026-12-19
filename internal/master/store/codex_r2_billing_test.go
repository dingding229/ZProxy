package store

import (
	"context"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"zproxy/internal/wire"
)

func setupR2BillingFixture(t *testing.T, countMode string, multiplier float64) (*Store, Node, Inbound, Inbound, User, UserPlan) {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "r2_billing.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "billing-node", Address: "1.2.3.4", TokenHash: "tok-r2"})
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
		Name: "r2-user", Enabled: true, SubToken: "sub-r2", UUID: "11111111-2222-3333-4444-555555555555", SocksUser: "r2u",
	})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	plan, err := st.CreatePlan(ctx, Plan{
		Name:         "r2-plan",
		QuotaBytes:   1 << 40,
		PeriodKind:   PeriodMonthly,
		ResetDay:     1,
		CountMode:    countMode,
		Multiplier:   multiplier,
		DurationDays: 365,
		SubNodeIDs: mustSubNodeIDsForInbounds(t, st, inb1.ID, inb2.ID),
	})
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	startUnix := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix()
	up, _, err := st.CreateUserPlan(ctx, CreateUserPlanRequest{
		UserID:   u.ID,
		PlanID:   plan.ID,
		StartsAt: startUnix,
		Priority: 1,
	}, time.UTC)
	if err != nil {
		t.Fatalf("assign plan: %v", err)
	}
	return st, node, inb1, inb2, u, up
}

// TestR2_03_CountModeMaxAndMultiplierRoundingInvariant 验证 R2-03 核心场景（在旧代码上必败）：
// 1. count_mode=max 下在线逐批 (100,0)+(0,100) 与离线压缩 (100,100) 扣费同为 100；
// 2. multiplier=1.5 下在线 5 次 (1,0) 与离线压缩 (5,0) 扣费同为 8；
// 3. ResetUserPlanUsage 清零当期用量时同步清零计费桶，重置后流量正常计费。
func TestR2_03_CountModeMaxAndMultiplierRoundingInvariant(t *testing.T) {
	ctx := context.Background()
	ts := time.Date(2026, 5, 10, 14, 15, 0, 0, time.UTC).Unix()

	// 场景 1：count_mode = max
	stOnline, n1, inb1, _, u1, up1 := setupR2BillingFixture(t, "max", 1.0)
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, n1.ID, 1, ts, []wire.TrafficItem{{UserID: u1.ID, InboundTag: inb1.Tag, Up: 100, Down: 0}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest online 1: %v", err)
	}
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, n1.ID, 2, ts+30, []wire.TrafficItem{{UserID: u1.ID, InboundTag: inb1.Tag, Up: 0, Down: 100}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest online 2: %v", err)
	}
	gotOnline, err := stOnline.GetUserPlan(ctx, up1.ID, ts, time.UTC)
	if err != nil {
		t.Fatalf("get online plan: %v", err)
	}

	stOffline, n2, inb2, _, u2, up2 := setupR2BillingFixture(t, "max", 1.0)
	if _, _, _, _, _, err := stOffline.IngestTrafficReportFullWithNet(ctx, n2.ID, 1, ts, []wire.TrafficItem{{UserID: u2.ID, InboundTag: inb2.Tag, Up: 100, Down: 100}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest offline: %v", err)
	}
	gotOffline, err := stOffline.GetUserPlan(ctx, up2.ID, ts, time.UTC)
	if err != nil {
		t.Fatalf("get offline plan: %v", err)
	}
	if gotOnline.UsedBytes != 100 || gotOffline.UsedBytes != 100 {
		t.Fatalf("count_mode=max invariant broken: online=%d offline=%d want=100", gotOnline.UsedBytes, gotOffline.UsedBytes)
	}

	// 验证 ResetUserPlanUsage 同步清零计费桶：重置后再上报 (0, 50) 应扣 50 而非 max(100,150)-max(100,100)=50 或 max(100,50)-max(100,0)=0
	if _, _, err := stOnline.ResetUserPlanUsage(ctx, up1.ID, ts+60, time.UTC); err != nil {
		t.Fatalf("reset usage: %v", err)
	}
	if _, _, _, _, _, err := stOnline.IngestTrafficReportFullWithNet(ctx, n1.ID, 3, ts+90, []wire.TrafficItem{{UserID: u1.ID, InboundTag: inb1.Tag, Up: 0, Down: 50}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest after reset: %v", err)
	}
	gotAfterReset, err := stOnline.GetUserPlan(ctx, up1.ID, ts+90, time.UTC)
	if err != nil {
		t.Fatalf("get after reset: %v", err)
	}
	if gotAfterReset.UsedBytes != 50 {
		t.Fatalf("expected UsedBytes=50 after reset+50, got %d", gotAfterReset.UsedBytes)
	}

	// 场景 2：multiplier = 1.5（逐条四舍五入不可加：5*round(1.5)=10 vs round(7.5)=8）
	stM1, mn1, minb1, _, mu1, mup1 := setupR2BillingFixture(t, "both", 1.5)
	for seq := uint64(1); seq <= 5; seq++ {
		if _, _, _, _, _, err := stM1.IngestTrafficReportFullWithNet(ctx, mn1.ID, seq, ts+int64(seq*10), []wire.TrafficItem{{UserID: mu1.ID, InboundTag: minb1.Tag, Up: 1, Down: 0}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
			t.Fatalf("ingest mult online %d: %v", seq, err)
		}
	}
	gotM1, err := stM1.GetUserPlan(ctx, mup1.ID, ts, time.UTC)
	if err != nil {
		t.Fatalf("get mult online: %v", err)
	}

	stM2, mn2, minb2, _, mu2, mup2 := setupR2BillingFixture(t, "both", 1.5)
	if _, _, _, _, _, err := stM2.IngestTrafficReportFullWithNet(ctx, mn2.ID, 1, ts, []wire.TrafficItem{{UserID: mu2.ID, InboundTag: minb2.Tag, Up: 5, Down: 0}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
		t.Fatalf("ingest mult offline: %v", err)
	}
	gotM2, err := stM2.GetUserPlan(ctx, mup2.ID, ts, time.UTC)
	if err != nil {
		t.Fatalf("get mult offline: %v", err)
	}
	if gotM1.UsedBytes != 8 || gotM2.UsedBytes != 8 {
		t.Fatalf("multiplier=1.5 rounding invariant broken: online=%d offline=%d want=8", gotM1.UsedBytes, gotM2.UsedBytes)
	}
}

// TestR2_03_PropertyRandomTracesSplitMergeShuffle 属性测试（R2-03）：
// 随机流量轨迹 × 全部 count_mode × 小数倍率 × 跨小时多入站，
// 经「在线逐条」「离线整小时压缩」「随机拆批+乱序」三条路径入账，总扣费必须完全一致。
func TestR2_03_PropertyRandomTracesSplitMergeShuffle(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewPCG(20260510, 42))
	baseHour := time.Date(2026, 5, 10, 10, 0, 0, 0, time.UTC).Unix()

	modes := []string{"both", "max", "up", "down"}
	mults := []float64{0.3, 0.7, 1.0, 1.5, 2.33}

	type rawEvent struct {
		hourOffset int64
		secInHour  int64
		inbIdx     int
		up         uint64
		down       uint64
	}

	for trial := 0; trial < 20; trial++ {
		mode := modes[trial%len(modes)]
		mult := mults[trial%len(mults)]

		// 生成 3 个小时内 12~25 条随机事件（包含单向 0 值以放大 count_mode=max 与小数取整差异）
		nEvents := 12 + rng.IntN(14)
		events := make([]rawEvent, nEvents)
		expectedByHour := make(map[int64][2]uint64)
		for i := range events {
			hOff := int64(rng.IntN(3))
			var up, down uint64
			switch rng.IntN(3) {
			case 0:
				up = uint64(1 + rng.IntN(500))
			case 1:
				down = uint64(1 + rng.IntN(500))
			default:
				up = uint64(1 + rng.IntN(500))
				down = uint64(1 + rng.IntN(500))
			}
			events[i] = rawEvent{
				hourOffset: hOff,
				secInHour:  int64(rng.IntN(3500)),
				inbIdx:     rng.IntN(2),
				up:         up,
				down:       down,
			}
			pair := expectedByHour[hOff]
			pair[0] += up
			pair[1] += down
			expectedByHour[hOff] = pair
		}
		var expectedTotal int64
		for _, pair := range expectedByHour {
			expectedTotal += CalcCountedBytes(pair[0], pair[1], mode, mult)
		}

		// 路径 A：在线逐条入账
		stA, nA, inbA1, inbA2, uA, upA := setupR2BillingFixture(t, mode, mult)
		tagsA := [2]string{inbA1.Tag, inbA2.Tag}
		for i, ev := range events {
			ts := baseHour + ev.hourOffset*3600 + ev.secInHour
			if _, _, _, _, _, err := stA.IngestTrafficReportFullWithNet(ctx, nA.ID, uint64(i+1), ts, []wire.TrafficItem{{
				UserID: uA.ID, InboundTag: tagsA[ev.inbIdx], Up: ev.up, Down: ev.down,
			}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
				t.Fatalf("trial %d path A step %d: %v", trial, i, err)
			}
		}
		resA, err := stA.GetUserPlan(ctx, upA.ID, baseHour, time.UTC)
		if err != nil {
			t.Fatalf("trial %d get A: %v", trial, err)
		}

		// 路径 B：离线按小时整桶压缩（每小时合并成单条）
		stB, nB, inbB1, _, uB, upB := setupR2BillingFixture(t, mode, mult)
		var seqB uint64
		for hOff := int64(0); hOff < 3; hOff++ {
			pair := expectedByHour[hOff]
			if pair[0] == 0 && pair[1] == 0 {
				continue
			}
			seqB++
			ts := baseHour + hOff*3600 + 120
			if _, _, _, _, _, err := stB.IngestTrafficReportFullWithNet(ctx, nB.ID, seqB, ts, []wire.TrafficItem{{
				UserID: uB.ID, InboundTag: inbB1.Tag, Up: pair[0], Down: pair[1],
			}}, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
				t.Fatalf("trial %d path B hour %d: %v", trial, hOff, err)
			}
		}
		resB, err := stB.GetUserPlan(ctx, upB.ID, baseHour, time.UTC)
		if err != nil {
			t.Fatalf("trial %d get B: %v", trial, err)
		}

		// 路径 C：同小时内随机拆批 + 跨小时随机乱序入账
		stC, nC, inbC1, inbC2, uC, upC := setupR2BillingFixture(t, mode, mult)
		tagsC := [2]string{inbC1.Tag, inbC2.Tag}
		type batchSpec struct {
			ts    int64
			items []wire.TrafficItem
		}
		var batches []batchSpec
		for hOff := int64(0); hOff < 3; hOff++ {
			var hEvs []rawEvent
			for _, ev := range events {
				if ev.hourOffset == hOff {
					hEvs = append(hEvs, ev)
				}
			}
			rng.Shuffle(len(hEvs), func(i, j int) { hEvs[i], hEvs[j] = hEvs[j], hEvs[i] })
			for pos := 0; pos < len(hEvs); {
				chunk := 1 + rng.IntN(4)
				if pos+chunk > len(hEvs) {
					chunk = len(hEvs) - pos
				}
				var items []wire.TrafficItem
				for _, ev := range hEvs[pos : pos+chunk] {
					items = append(items, wire.TrafficItem{
						UserID: uC.ID, InboundTag: tagsC[ev.inbIdx], Up: ev.up, Down: ev.down,
					})
				}
				batches = append(batches, batchSpec{
					ts:    baseHour + hOff*3600 + int64(rng.IntN(3500)),
					items: items,
				})
				pos += chunk
			}
		}
		rng.Shuffle(len(batches), func(i, j int) { batches[i], batches[j] = batches[j], batches[i] })
		for i, b := range batches {
			if _, _, _, _, _, err := stC.IngestTrafficReportFullWithNet(ctx, nC.ID, uint64(i+1), b.ts, b.items, nil, nil, nil, nil, nil, 0, false, time.UTC, nil); err != nil {
				t.Fatalf("trial %d path C batch %d: %v", trial, i, err)
			}
		}
		resC, err := stC.GetUserPlan(ctx, upC.ID, baseHour, time.UTC)
		if err != nil {
			t.Fatalf("trial %d get C: %v", trial, err)
		}

		if resA.UsedBytes != expectedTotal || resB.UsedBytes != expectedTotal || resC.UsedBytes != expectedTotal {
			t.Fatalf("trial %d (mode=%s mult=%.2f) billing invariant mismatch: online=%d offline=%d shuffled=%d expected=%d",
				trial, mode, mult, resA.UsedBytes, resB.UsedBytes, resC.UsedBytes, expectedTotal)
		}
	}
}

// TestR2_10_LateNetSnapshotReconcilesArchivedQuotaPeriod 验证 R2-10（在旧代码上必败）：
// 月底节点离线、主控先完成周期归档至 node_quota_periods，次日节点补报月底网卡快照后：
// 1. node_traffic_daily 与已归档 node_quota_periods 同步更新，两页用量严格一致；
// 2. 重算保留该历史周期归档时的 quota_mode 与 calib_bytes（不受新周期修改影响）；
// 3. events 表记录可审计的 node.quota_period_adjusted 事件。
func TestR2_10_LateNetSnapshotReconcilesArchivedQuotaPeriod(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "r2_quota.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "quota-r2-10", Address: "1.2.3.4", TokenHash: "tok-r2-10"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	// 配置 1 月额度：reset_day=1, mode=both, calib=500
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes:      1 << 30,
		QuotaResetDay:   1,
		QuotaMode:       QuotaModeBoth,
		QuotaCalibBytes: 500,
		QuotaAction:     QuotaActionNone,
	}, nil); err != nil {
		t.Fatalf("UpdateNodeQuota: %v", err)
	}

	jan1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	jan30 := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
	jan31 := time.Date(2026, 1, 31, 20, 0, 0, 0, time.UTC)
	feb1Early := time.Date(2026, 2, 1, 0, 5, 0, 0, time.UTC)
	feb1Late := time.Date(2026, 2, 1, 8, 0, 0, 0, time.UTC)

	// 1. 1 月 30 日初始化基线 + 增量（rx=1000, tx=2000），并评估额度初始化 quota_period_start = Jan 1
	if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, node.ID, 1, jan30.Unix(), nil, nil, nil, nil, nil, []wire.NetCounterSnapshot{
		{Time: jan30.Unix() - 60, RxTotal: 100, TxTotal: 200},
		{Time: jan30.Unix(), RxTotal: 1100, TxTotal: 2200},
	}, jan30.Unix(), false, time.UTC, nil); err != nil {
		t.Fatalf("seed jan30 snapshots: %v", err)
	}
	if _, err := st.EvaluateNodeQuota(ctx, node.ID, jan30, time.UTC); err != nil {
		t.Fatalf("eval jan30: %v", err)
	}

	// 2. 2 月 1 日 00:05 节点仍离线，主控执行跨周期归档：[Jan 1, Feb 1) 写入 node_quota_periods（rx=1000, tx=2000, calib=500, used=3500）
	evalRes, err := st.EvaluateNodeQuota(ctx, node.ID, feb1Early, time.UTC)
	if err != nil || !evalRes.RolledOver {
		t.Fatalf("expected feb1 rollover, got res=%+v err=%v", evalRes, err)
	}

	// 管理员在 2 月把节点的 quota_mode 改为 up（验证 1 月归档重算仍按 1 月的 both + calib=500）
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, NodeQuotaConfig{
		QuotaBytes:      1 << 30,
		QuotaResetDay:   1,
		QuotaMode:       QuotaModeUp,
		QuotaCalibBytes: 0,
		QuotaAction:     QuotaActionNone,
	}, nil); err != nil {
		t.Fatalf("update feb quota_mode: %v", err)
	}

	// 3. 2 月 1 日 08:00 节点重连，通过 IngestTrafficReportFullWithNet 补报 1 月 31 日（+3000/+5000）与 2 月 1 日（+500/+500）网卡快照
	applied, _, _, _, _, err := st.IngestTrafficReportFullWithNet(
		ctx, node.ID, 10, jan31.Unix(),
		nil, nil, nil, nil, nil,
		[]wire.NetCounterSnapshot{
			{Time: jan31.Unix(), RxTotal: 4100, TxTotal: 7200},
			{Time: feb1Late.Unix(), RxTotal: 4600, TxTotal: 7700},
		},
		feb1Late.Unix(),
		false, time.UTC, nil,
	)
	if err != nil || !applied {
		t.Fatalf("ingest late snapshots: applied=%v err=%v", applied, err)
	}

	// 4. 核对已归档的 1 月周期：rx=4000, tx=7000, used=4000+7000+500=11500（与 node_traffic_daily 1 月合计完全一致）
	periods, err := st.ListNodeQuotaPeriods(ctx, node.ID, 10)
	if err != nil {
		t.Fatalf("ListNodeQuotaPeriods: %v", err)
	}
	if len(periods) != 1 {
		t.Fatalf("expected 1 archived period, got %+v", periods)
	}
	p := periods[0]
	if p.PeriodStart != jan1.Unix() || p.RxBytes != 4000 || p.TxBytes != 7000 || p.UsedBytes != 11500 {
		t.Fatalf("archived jan period not reconciled: got rx=%d tx=%d used=%d (want 4000/7000/11500)", p.RxBytes, p.TxBytes, p.UsedBytes)
	}

	// 5. 核对 events 表存在可审计的 node.quota_period_adjusted 事件
	var adjCount int
	if err := st.DB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events WHERE type = ? AND node_id = ?`,
		EventNodeQuotaPeriodAdjusted, node.ID,
	).Scan(&adjCount); err != nil {
		t.Fatalf("query adjustment events: %v", err)
	}
	if adjCount != 1 {
		t.Fatalf("expected 1 %s event, got %d", EventNodeQuotaPeriodAdjusted, adjCount)
	}
}
