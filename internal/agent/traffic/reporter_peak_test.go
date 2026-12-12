package traffic

import (
	"path/filepath"
	"testing"

	"zproxy/internal/core/stats"
)

func TestReporterMergesPeakSpeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending.json")
	r, err := NewReporter(path)
	if err != nil {
		t.Fatalf("NewReporter: %v", err)
	}

	rep1, err := r.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "in-1", Up: 1000, Down: 2000, PeakUpBps: 800, PeakDownBps: 1500},
	}, nil)
	if err != nil {
		t.Fatalf("CollectAndSave 1: %v", err)
	}
	if len(rep1.Items) != 1 || rep1.Items[0].PeakUpBps != 800 || rep1.Items[0].PeakDownBps != 1500 {
		t.Fatalf("unexpected rep1: %+v", rep1.Items)
	}

	// 未 ack 前连续两次收集：in-flight 保持不变，后续增量合并入 buffered（流量累加，峰值取两者最大值）
	rep2, err := r.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "in-1", Up: 500, Down: 3000, PeakUpBps: 400, PeakDownBps: 2500},
	}, nil)
	if err != nil {
		t.Fatalf("CollectAndSave 2: %v", err)
	}
	if rep2.Seq != rep1.Seq || len(rep2.Items) != 1 || rep2.Items[0].Up != 1000 {
		t.Fatalf("expected immutable in-flight rep1, got: %+v", rep2)
	}
	if _, err := r.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "in-1", Up: 700, Down: 1000, PeakUpBps: 900, PeakDownBps: 1200},
	}, nil); err != nil {
		t.Fatalf("CollectAndSave 3: %v", err)
	}

	// 重载磁盘 spool 后 ack rep1：默认保留各自时间桶批次（M15），逐批验证流量总和与峰值保留
	_ = r.Close()
	r2, err := NewReporter(path)
	if err != nil {
		t.Fatalf("reload NewReporter: %v", err)
	}
	defer r2.Close()
	if err := r2.Ack(rep1.Seq); err != nil {
		t.Fatalf("ack rep1: %v", err)
	}
	p2, ok := r2.Pending(nil)
	if !ok || len(p2.Items) != 1 {
		t.Fatalf("reloaded batch 2 mismatch: ok=%v pending=%+v", ok, p2)
	}
	if p2.Items[0].Up != 500 || p2.Items[0].Down != 3000 || p2.Items[0].PeakUpBps != 400 || p2.Items[0].PeakDownBps != 2500 {
		t.Fatalf("batch 2 mismatch: got %+v", p2.Items[0])
	}
	if err := r2.Ack(p2.Seq); err != nil {
		t.Fatalf("ack p2: %v", err)
	}
	p3, ok := r2.Pending(nil)
	if !ok || len(p3.Items) != 1 {
		t.Fatalf("reloaded batch 3 mismatch: ok=%v pending=%+v", ok, p3)
	}
	if p3.Items[0].Up != 700 || p3.Items[0].Down != 1000 || p3.Items[0].PeakUpBps != 900 || p3.Items[0].PeakDownBps != 1200 {
		t.Fatalf("batch 3 mismatch: got %+v", p3.Items[0])
	}

	// 有界队列触发合并时（WithMaxQueuedBatches(2)），流量累加且峰值取两者最大值
	path2 := filepath.Join(t.TempDir(), "pending-coalesce.json")
	rc, err := NewReporter(path2, WithMaxQueuedBatches(2))
	if err != nil {
		t.Fatalf("NewReporter coalesce: %v", err)
	}
	c1, err := rc.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "in-1", Up: 1000, Down: 2000, PeakUpBps: 800, PeakDownBps: 1500}}, nil)
	if err != nil {
		t.Fatalf("coalesce 1: %v", err)
	}
	if _, err := rc.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "in-1", Up: 500, Down: 3000, PeakUpBps: 400, PeakDownBps: 2500}}, nil); err != nil {
		t.Fatalf("coalesce 2: %v", err)
	}
	if _, err := rc.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "in-1", Up: 700, Down: 1000, PeakUpBps: 900, PeakDownBps: 1200}}, nil); err != nil {
		t.Fatalf("coalesce 3: %v", err)
	}
	if err := rc.Ack(c1.Seq); err != nil {
		t.Fatalf("ack c1: %v", err)
	}
	merged, ok := rc.Pending(nil)
	if !ok || len(merged.Items) != 1 {
		t.Fatalf("coalesced pending mismatch: ok=%v pending=%+v", ok, merged)
	}
	got := merged.Items[0]
	if got.Up != 1200 || got.Down != 4000 || got.PeakUpBps != 900 || got.PeakDownBps != 2500 {
		t.Fatalf("merged buffered peaks mismatch: got %+v", got)
	}
}
