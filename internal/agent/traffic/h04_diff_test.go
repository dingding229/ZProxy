package traffic

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

type dailyRow struct {
	Day           int64
	Rx            int64
	Tx            int64
	Unapportioned int
}

type periodRow struct {
	PeriodStart int64
	PeriodEnd   int64
	RxBytes     int64
	TxBytes     int64
	UsedBytes   int64
	CalibBytes  int64
	QuotaMode   string
}

type nodeNetState struct {
	LastRx  int64
	LastTx  int64
	LastAt  int64
	Daily   []dailyRow
	Periods []periodRow
}

func openH04TestStore(t *testing.T, name string) (*store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), name+".db"))
	if err != nil {
		t.Fatalf("open store %s: %v", name, err)
	}
	t.Cleanup(func() { _ = st.Close() })

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "h04-node", Address: "198.51.100.1", TokenHash: "tok-h04"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, _, _, err := st.UpdateNodeConfigTxWithRegion(ctx, node.ID, node.Name, node.Address, node.RelayAddress, node.EgressIPs, node.CountryCode, node.Enabled, node.Sort, node.RouteSetID, store.NodeQuotaConfig{
		QuotaBytes:      1 << 30,
		QuotaResetDay:   1,
		QuotaMode:       store.QuotaModeBoth,
		QuotaCalibBytes: 500,
		QuotaAction:     store.QuotaActionNone,
	}, nil); err != nil {
		t.Fatalf("update node quota: %v", err)
	}
	return st, node.ID
}

func readNodeNetState(t *testing.T, st *store.Store, nodeID int64) nodeNetState {
	t.Helper()
	ctx := context.Background()
	var state nodeNetState
	if err := st.DB.QueryRowContext(ctx,
		`SELECT last_net_rx, last_net_tx, last_net_at FROM nodes WHERE id = ?`, nodeID,
	).Scan(&state.LastRx, &state.LastTx, &state.LastAt); err != nil {
		t.Fatalf("query node net state: %v", err)
	}

	rows, err := st.DB.QueryContext(ctx,
		`SELECT day, rx, tx, unapportioned FROM node_traffic_daily WHERE node_id = ? ORDER BY day ASC`, nodeID,
	)
	if err != nil {
		t.Fatalf("query node_traffic_daily: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r dailyRow
		if err := rows.Scan(&r.Day, &r.Rx, &r.Tx, &r.Unapportioned); err != nil {
			t.Fatalf("scan daily: %v", err)
		}
		state.Daily = append(state.Daily, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate daily: %v", err)
	}

	prows, err := st.DB.QueryContext(ctx,
		`SELECT period_start, period_end, rx_bytes, tx_bytes, used_bytes, calib_bytes, quota_mode
		   FROM node_quota_periods WHERE node_id = ? ORDER BY period_start ASC`, nodeID,
	)
	if err != nil {
		t.Fatalf("query node_quota_periods: %v", err)
	}
	defer prows.Close()
	for prows.Next() {
		var p periodRow
		if err := prows.Scan(&p.PeriodStart, &p.PeriodEnd, &p.RxBytes, &p.TxBytes, &p.UsedBytes, &p.CalibBytes, &p.QuotaMode); err != nil {
			t.Fatalf("scan period: %v", err)
		}
		state.Periods = append(state.Periods, p)
	}
	if err := prows.Err(); err != nil {
		t.Fatalf("iterate periods: %v", err)
	}
	return state
}

func feedSnapshots(t *testing.T, st *store.Store, nodeID int64, batches []trafficBatch, masterNow int64, loc *time.Location) {
	t.Helper()
	ctx := context.Background()
	for i, b := range batches {
		if len(b.NetSnapshots) == 0 {
			continue
		}
		if _, _, _, _, _, err := st.IngestTrafficReportFullWithNet(ctx, nodeID, uint64(i+2), masterNow, nil, nil, nil, nil, nil, b.NetSnapshots, masterNow, false, loc, nil); err != nil {
			t.Fatalf("batch[%d] RecordNodeNetCounterSnapshots: %v", i, err)
		}
	}
}

func assertNodeNetStateEqual(t *testing.T, label string, want, got nodeNetState) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("H04 differential mismatch (%s):\nwant(raw):  %+v\ngot(comp):  %+v", label, want, got)
	}
}

// TestH04_NetSnapshotCompactionDifferentialWithStore 端到端差分测试：
// 将真实压缩器（coalesceTailBatches / aggregateBatchGroup / splitBatch）输出直接写入真实 SQLite store，
// 逐项比对 nodes.last_net_rx/tx/at、node_traffic_daily（含 unapportioned）及 node_quota_periods 归档额度，
// 覆盖组首复位、初次采样/双零样本、跨日与归档重算、多次再压缩、以及超过 512 点分批不裁点。
func TestH04_NetSnapshotCompactionDifferentialWithStore(t *testing.T) {
	ctx := context.Background()
	lim := DefaultBatchLimits()

	t.Run("group_head_reset", func(t *testing.T) {
		rawSt, rawID := openH04TestStore(t, "raw-head-reset")
		compSt, compID := openH04TestStore(t, "comp-head-reset")

		base := time.Date(2026, 3, 10, 10, 0, 0, 0, time.UTC).Unix()
		// 队头 batches[0] 不可合并，基线为 (100, 200)；后续同小时压缩组首点 (20, 40) 为网卡复位后首点
		rawBatches := []trafficBatch{
			{Seq: 1, Time: base, NetSnapshots: []wire.NetCounterSnapshot{{Time: base, RxTotal: 100, TxTotal: 200}}},
			{Seq: 2, Time: base + 60, NetSnapshots: []wire.NetCounterSnapshot{{Time: base + 60, RxTotal: 20, TxTotal: 40}}},
			{Seq: 3, Time: base + 120, NetSnapshots: []wire.NetCounterSnapshot{{Time: base + 120, RxTotal: 80, TxTotal: 120}}},
			{Seq: 4, Time: base + 180, NetSnapshots: []wire.NetCounterSnapshot{{Time: base + 180, RxTotal: 150, TxTotal: 260}}},
		}
		compacted, changed := coalesceTailBatches(rawBatches, 2, lim)
		if !changed {
			t.Fatalf("expected coalesceTailBatches to compact tail")
		}

		masterNow := base + 300
		feedSnapshots(t, rawSt, rawID, rawBatches, masterNow, time.UTC)
		feedSnapshots(t, compSt, compID, compacted, masterNow, time.UTC)

		want := readNodeNetState(t, rawSt, rawID)
		got := readNodeNetState(t, compSt, compID)
		assertNodeNetStateEqual(t, "group_head_reset", want, got)
		// 明确校验未丢失复位前增长：rx = 20 + (150-20) = 150，tx = 40 + (260-40) = 260
		if len(got.Daily) != 1 || got.Daily[0].Rx != 150 || got.Daily[0].Tx != 260 {
			t.Fatalf("unexpected daily totals: %+v", got.Daily)
		}
	})

	t.Run("initial_sampling_and_zero_zero", func(t *testing.T) {
		rawSt, rawID := openH04TestStore(t, "raw-init-zero")
		compSt, compID := openH04TestStore(t, "comp-init-zero")

		base := time.Date(2026, 3, 10, 11, 0, 0, 0, time.UTC).Unix()
		// 无历史基线：以双零样本建基线，随后增长、复位归零 (0,0)、再增长
		rawSnaps := []wire.NetCounterSnapshot{
			{Time: base, RxTotal: 0, TxTotal: 0},
			{Time: base + 60, RxTotal: 50, TxTotal: 30},
			{Time: base + 120, RxTotal: 120, TxTotal: 90},
			{Time: base + 180, RxTotal: 0, TxTotal: 0},
			{Time: base + 240, RxTotal: 200, TxTotal: 150},
		}
		rawBatches := make([]trafficBatch, 0, len(rawSnaps))
		for i, s := range rawSnaps {
			rawBatches = append(rawBatches, trafficBatch{
				Seq:          uint64(i + 1),
				Time:         s.Time,
				NetSnapshots: []wire.NetCounterSnapshot{s},
			})
		}
		// 整组压缩（模拟初始队列首组即发生压缩）
		compacted := aggregateBatchGroup(rawBatches, lim)

		masterNow := base + 300
		feedSnapshots(t, rawSt, rawID, rawBatches, masterNow, time.UTC)
		feedSnapshots(t, compSt, compID, compacted, masterNow, time.UTC)

		want := readNodeNetState(t, rawSt, rawID)
		got := readNodeNetState(t, compSt, compID)
		assertNodeNetStateEqual(t, "initial_sampling_and_zero_zero", want, got)
		// rx = 0->120 (+120), reset->0 (+0), 0->200 (+200) => 320; tx = 90 + 150 = 240
		if len(got.Daily) != 1 || got.Daily[0].Rx != 320 || got.Daily[0].Tx != 240 {
			t.Fatalf("unexpected zero-zero daily totals: %+v", got.Daily)
		}
	})

	t.Run("cross_day_unapportioned_and_archived_quota", func(t *testing.T) {
		rawSt, rawID := openH04TestStore(t, "raw-cross-day")
		compSt, compID := openH04TestStore(t, "comp-cross-day")

		jan30 := time.Date(2026, 1, 30, 12, 0, 0, 0, time.UTC)
		feb1Rollover := time.Date(2026, 2, 1, 0, 10, 0, 0, time.UTC)
		// 先在两库建立 1 月 30 日初始基线并触发 2 月 1 日周期归档，使后续 1 月 31 日迟到快照触发归档重算
		for _, pair := range []struct {
			st *store.Store
			id int64
		}{{rawSt, rawID}, {compSt, compID}} {
			if _, _, _, _, _, err := pair.st.IngestTrafficReportFullWithNet(ctx, pair.id, 1, jan30.Unix(), nil, nil, nil, nil, nil, []wire.NetCounterSnapshot{
				{Time: jan30.Unix() - 60, RxTotal: 100, TxTotal: 200},
				{Time: jan30.Unix(), RxTotal: 1100, TxTotal: 2200},
			}, jan30.Unix(), false, time.UTC, nil); err != nil {
				t.Fatalf("seed jan30: %v", err)
			}
			if _, err := pair.st.EvaluateNodeQuota(ctx, pair.id, jan30, time.UTC); err != nil {
				t.Fatalf("eval jan30: %v", err)
			}
			if res, err := pair.st.EvaluateNodeQuota(ctx, pair.id, feb1Rollover, time.UTC); err != nil || !res.RolledOver {
				t.Fatalf("expected feb1 rollover: res=%+v err=%v", res, err)
			}
		}

		// 离线样本跨 1 月 31 日 23:30 -> 2 月 1 日 00:05 -> 2 月 1 日 00:55（跨日间隔 35 分钟 <= 1h，unapportioned 必须为 0），
		// 再跨 2 月 1 日 22:00 -> 2 月 2 日 00:30（跨日间隔 2.5 小时 > 1h，unapportioned 必须为 1）
		jan31_2330 := time.Date(2026, 1, 31, 23, 30, 0, 0, time.UTC).Unix()
		feb1_0005 := time.Date(2026, 2, 1, 0, 5, 0, 0, time.UTC).Unix()
		feb1_0055 := time.Date(2026, 2, 1, 0, 55, 0, 0, time.UTC).Unix()
		feb1_2200 := time.Date(2026, 2, 1, 22, 0, 0, 0, time.UTC).Unix()
		feb2_0030 := time.Date(2026, 2, 2, 0, 30, 0, 0, time.UTC).Unix()
		feb2_0050 := time.Date(2026, 2, 2, 0, 50, 0, 0, time.UTC).Unix()

		rawBatches := []trafficBatch{
			{Seq: 1, Time: jan31_2330, NetSnapshots: []wire.NetCounterSnapshot{{Time: jan31_2330, RxTotal: 2100, TxTotal: 3200}}},
			{Seq: 2, Time: feb1_0005, NetSnapshots: []wire.NetCounterSnapshot{{Time: feb1_0005, RxTotal: 2400, TxTotal: 3500}}},
			{Seq: 3, Time: feb1_0055, NetSnapshots: []wire.NetCounterSnapshot{{Time: feb1_0055, RxTotal: 2900, TxTotal: 4000}}},
			{Seq: 4, Time: feb1_2200, NetSnapshots: []wire.NetCounterSnapshot{{Time: feb1_2200, RxTotal: 3000, TxTotal: 4100}}},
			{Seq: 5, Time: feb2_0030, NetSnapshots: []wire.NetCounterSnapshot{{Time: feb2_0030, RxTotal: 3500, TxTotal: 4600}}},
			{Seq: 6, Time: feb2_0050, NetSnapshots: []wire.NetCounterSnapshot{{Time: feb2_0050, RxTotal: 3900, TxTotal: 5000}}},
		}
		compacted, _ := coalesceTailBatches(rawBatches, 3, lim)

		masterNow := feb2_0050 + 60
		feedSnapshots(t, rawSt, rawID, rawBatches, masterNow, time.UTC)
		feedSnapshots(t, compSt, compID, compacted, masterNow, time.UTC)

		want := readNodeNetState(t, rawSt, rawID)
		got := readNodeNetState(t, compSt, compID)
		assertNodeNetStateEqual(t, "cross_day_unapportioned_and_archived_quota", want, got)
		// 验证 2 月 1 日 unapportioned=0，2 月 2 日 unapportioned=1，且 1 月归档周期已重算
		if len(got.Periods) != 1 || got.Periods[0].RxBytes != 2000 || got.Periods[0].TxBytes != 3000 {
			t.Fatalf("unexpected archived Jan period: %+v", got.Periods)
		}
		byDay := map[int64]dailyRow{}
		for _, d := range got.Daily {
			byDay[d.Day] = d
		}
		feb1Day := store.DayStartUnix(feb1_0005, time.UTC)
		feb2Day := store.DayStartUnix(feb2_0030, time.UTC)
		if byDay[feb1Day].Unapportioned != 0 {
			t.Fatalf("feb1 should have unapportioned=0, got %+v", byDay[feb1Day])
		}
		if byDay[feb2Day].Unapportioned != 1 {
			t.Fatalf("feb2 should have unapportioned=1, got %+v", byDay[feb2Day])
		}
	})

	t.Run("multiple_recompactions", func(t *testing.T) {
		rawSt, rawID := openH04TestStore(t, "raw-recompact")
		compSt, compID := openH04TestStore(t, "comp-recompact")

		base := time.Date(2026, 3, 15, 22, 0, 0, 0, time.UTC).Unix()
		round1 := []wire.NetCounterSnapshot{
			{Time: base, RxTotal: 500, TxTotal: 400},
			{Time: base + 60, RxTotal: 50, TxTotal: 40},   // 组首复位
			{Time: base + 120, RxTotal: 120, TxTotal: 90}, // 单调增长
			{Time: base + 180, RxTotal: 200, TxTotal: 180},
		}
		round2 := []wire.NetCounterSnapshot{
			{Time: base + 240, RxTotal: 300, TxTotal: 250},
			{Time: base + 300, RxTotal: 0, TxTotal: 0},    // 双零复位
			{Time: base + 360, RxTotal: 100, TxTotal: 80}, // 归零后增长
			{Time: base + 3600, RxTotal: 400, TxTotal: 350},
			{Time: base + 3660, RxTotal: 450, TxTotal: 410},
		}
		round3 := []wire.NetCounterSnapshot{
			{Time: base + 3720, RxTotal: 30, TxTotal: 20}, // 新小时内复位
			{Time: base + 3780, RxTotal: 90, TxTotal: 70},
			{Time: base + 7200, RxTotal: 190, TxTotal: 170}, // 跨日（00:00）
			{Time: base + 7260, RxTotal: 250, TxTotal: 210},
		}

		var allRaw []trafficBatch
		var curComp []trafficBatch
		var seq uint64
		appendRound := func(snaps []wire.NetCounterSnapshot) {
			for _, s := range snaps {
				seq++
				b := trafficBatch{Seq: seq, Time: s.Time, NetSnapshots: []wire.NetCounterSnapshot{s}}
				allRaw = append(allRaw, b)
				curComp = append(curComp, b)
			}
			curComp, _ = coalesceTailBatches(curComp, 2, lim)
		}
		appendRound(round1)
		appendRound(round2)
		appendRound(round3)

		masterNow := base + 7500
		feedSnapshots(t, rawSt, rawID, allRaw, masterNow, time.UTC)
		feedSnapshots(t, compSt, compID, curComp, masterNow, time.UTC)

		want := readNodeNetState(t, rawSt, rawID)
		got := readNodeNetState(t, compSt, compID)
		assertNodeNetStateEqual(t, "multiple_recompactions", want, got)
	})

	t.Run("over_512_points_split_not_trimmed", func(t *testing.T) {
		rawSt, rawID := openH04TestStore(t, "raw-over-512")
		compSt, compID := openH04TestStore(t, "comp-over-512")

		base := time.Date(2026, 3, 20, 8, 0, 0, 0, time.UTC).Unix()
		// 构造 620 个交替峰谷复位点（超过 DefaultMaxNetSnapshots=512），压缩器不得裁点，而是分批发送
		const totalPts = 620
		rawBatches := make([]trafficBatch, 0, totalPts)
		for i := 0; i < totalPts; i++ {
			var rx, tx uint64
			if i%2 == 0 {
				rx = 1000 + uint64(i)
				tx = 2000 + uint64(i)
			} else {
				rx = 100
				tx = 200
			}
			ts := base + int64(i)
			rawBatches = append(rawBatches, trafficBatch{
				Seq:          uint64(i + 1),
				Time:         ts,
				NetSnapshots: []wire.NetCounterSnapshot{{Time: ts, RxTotal: rx, TxTotal: tx}},
			})
		}

		compacted := aggregateBatchGroup(rawBatches, lim)
		if len(compacted) < 2 {
			t.Fatalf("H04: expected >512 preserved snapshots to split into >=2 batches, got %d", len(compacted))
		}
		totalCompPts := 0
		for i, b := range compacted {
			if len(b.NetSnapshots) > DefaultMaxNetSnapshots {
				t.Fatalf("batch[%d] has %d net snapshots > limit %d", i, len(b.NetSnapshots), DefaultMaxNetSnapshots)
			}
			totalCompPts += len(b.NetSnapshots)
		}
		if totalCompPts != totalPts {
			t.Fatalf("H04: expected all %d reset boundary points preserved without trimming, got %d", totalPts, totalCompPts)
		}

		masterNow := base + totalPts + 60
		feedSnapshots(t, rawSt, rawID, rawBatches, masterNow, time.UTC)
		feedSnapshots(t, compSt, compID, compacted, masterNow, time.UTC)

		want := readNodeNetState(t, rawSt, rawID)
		got := readNodeNetState(t, compSt, compID)
		assertNodeNetStateEqual(t, "over_512_points_split_not_trimmed", want, got)
	})
}
