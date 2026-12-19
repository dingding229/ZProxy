package store

import (
	"context"
	"math"
	"path/filepath"
	"testing"

	"zproxy/internal/wire"
)

func openTestProbeStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProbeTargetsAndSettings(t *testing.T) {
	ctx := context.Background()
	st := openTestProbeStore(t)

	n1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "node-a", Address: "10.0.0.1", TokenHash: "hash-a"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}

	// 默认设置
	cfg, err := st.GetProbeSettings(ctx)
	if err != nil {
		t.Fatalf("get default settings: %v", err)
	}
	if cfg.IntervalSec != DefaultProbeIntervalSec || cfg.Count != DefaultProbeCount {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	if err := st.SaveProbeSettings(ctx, ProbeSettings{IntervalSec: 30, Count: 3}); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	cfg, err = st.GetProbeSettings(ctx)
	if err != nil || cfg.IntervalSec != 30 || cfg.Count != 3 {
		t.Fatalf("unexpected saved settings: %+v, err=%v", cfg, err)
	}

	// 创建 custom 与 node 目标
	tCustom, err := st.CreateProbeTarget(ctx, "Cloudflare", ProbeKindCustom, nil, "1.1.1.1:443", true)
	if err != nil {
		t.Fatalf("create custom target: %v", err)
	}
	nid := n1.ID
	tNode, err := st.CreateProbeTarget(ctx, "To Node A", ProbeKindNode, &nid, "10.0.0.1:443", true)
	if err != nil {
		t.Fatalf("create node target: %v", err)
	}

	all, err := st.ListProbeTargets(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("list targets: len=%d err=%v", len(all), err)
	}

	// 禁用一个目标
	if _, err := st.UpdateProbeTarget(ctx, tCustom.ID, "Cloudflare", ProbeKindCustom, nil, "1.1.1.1:443", false); err != nil {
		t.Fatalf("disable target: %v", err)
	}
	enabled, err := st.ListEnabledProbeTargets(ctx)
	if err != nil || len(enabled) != 1 || enabled[0].ID != tNode.ID {
		t.Fatalf("list enabled targets: %+v err=%v", enabled, err)
	}

	if err := st.DeleteProbeTarget(ctx, tCustom.ID); err != nil {
		t.Fatalf("delete target: %v", err)
	}
}

func TestProbeResultsAggregationMatrixAndCleanup(t *testing.T) {
	ctx := context.Background()
	st := openTestProbeStore(t)

	n1, err := st.CreateNodeAtomic(ctx, CreateNodeAtomicParams{Name: "node-1", Address: "10.0.0.1", TokenHash: "hash-1"})
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	t1, err := st.CreateProbeTarget(ctx, "Target 1", ProbeKindCustom, nil, "1.1.1.1:443", true)
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	baseHour := int64(1700000000/3600) * 3600 // 对齐整点

	// 写入同一小时内两条、下一小时内一条，以及一个不存在的目标（应安全忽略）
	if err := st.InsertProbeResults(ctx, n1.ID, baseHour+60, []wire.ProbeResult{
		{TargetID: t1.ID, Sent: 5, Lost: 1, MinMs: 10, AvgMs: 20, MaxMs: 30, JitterMs: 4},
		{TargetID: 999999, Sent: 5, Lost: 0, MinMs: 1, AvgMs: 1, MaxMs: 1},
	}); err != nil {
		t.Fatalf("insert 1: %v", err)
	}
	if err := st.InsertProbeResults(ctx, n1.ID, baseHour+120, []wire.ProbeResult{
		{TargetID: t1.ID, Sent: 5, Lost: 0, MinMs: 12, AvgMs: 40, MaxMs: 50, JitterMs: 8},
	}); err != nil {
		t.Fatalf("insert 2: %v", err)
	}
	if err := st.InsertProbeResults(ctx, n1.ID, baseHour+3660, []wire.ProbeResult{
		{TargetID: t1.ID, Sent: 5, Lost: 5, Error: "timeout"},
	}); err != nil {
		t.Fatalf("insert 3: %v", err)
	}

	// 1. <= 2 天区间：不聚合，返回 3 条原始点
	rawRows, agg, err := st.QueryNodeProbes(ctx, n1.ID, t1.ID, baseHour, baseHour+7200)
	if err != nil {
		t.Fatalf("query raw: %v", err)
	}
	if agg || len(rawRows) != 3 {
		t.Fatalf("expected raw 3 rows, got agg=%v len=%d", agg, len(rawRows))
	}
	if rawRows[2].LossPct != 100 || rawRows[2].Error != "timeout" {
		t.Errorf("unexpected 3rd raw row: %+v", rawRows[2])
	}

	// 2. > 2 天区间：按 1 小时聚合，返回 2 个桶
	aggRows, agg, err := st.QueryNodeProbes(ctx, n1.ID, t1.ID, baseHour, baseHour+3*86400)
	if err != nil {
		t.Fatalf("query aggregated: %v", err)
	}
	if !agg || len(aggRows) != 2 {
		t.Fatalf("expected aggregated 2 buckets, got agg=%v len=%d", agg, len(aggRows))
	}
	// 第一桶：sent=10, lost=1, loss_pct=10, min=10, max=50, avg=(20+40)/2=30, jitter=(4+8)/2=6
	b0 := aggRows[0]
	if b0.TS != baseHour || b0.Sent != 10 || b0.Lost != 1 || b0.LossPct != 10 ||
		b0.MinMs != 10 || b0.MaxMs != 50 || math.Abs(b0.AvgMs-30) > 0.01 || math.Abs(b0.JitterMs-6) > 0.01 {
		t.Errorf("unexpected bucket 0: %+v", b0)
	}
	// 第二桶：全部丢包 sent=5, lost=5, loss_pct=100, avg=0
	b1 := aggRows[1]
	if b1.TS != baseHour+3600 || b1.Sent != 5 || b1.Lost != 5 || b1.LossPct != 100 || b1.AvgMs != 0 {
		t.Errorf("unexpected bucket 1: %+v", b1)
	}

	// 3. 矩阵查询（窗口覆盖全部 3 条）
	cells, err := st.QueryProbeMatrix(ctx, baseHour)
	if err != nil {
		t.Fatalf("query matrix: %v", err)
	}
	if len(cells) != 1 {
		t.Fatalf("expected 1 cell, got %d", len(cells))
	}
	c := cells[0]
	if c.NodeID != n1.ID || c.TargetID != t1.ID || c.Sent != 15 || c.Lost != 6 || c.LossPct != 40 || math.Abs(c.AvgMs-30) > 0.01 {
		t.Errorf("unexpected matrix cell: %+v", c)
	}

	// 4. 清理旧数据
	deleted, err := st.CleanupOldProbeResults(ctx, baseHour+3600)
	if err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 deleted rows, got %d", deleted)
	}
}
