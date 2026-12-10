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

	// 重载磁盘 pending.json 后 ack rep1，验证 buffered 提升且峰值合并结果保留
	r2, err := NewReporter(path)
	if err != nil {
		t.Fatalf("reload NewReporter: %v", err)
	}
	if err := r2.Ack(rep1.Seq); err != nil {
		t.Fatalf("ack rep1: %v", err)
	}
	pending, ok := r2.Pending(nil)
	if !ok || len(pending.Items) != 1 {
		t.Fatalf("reloaded promoted pending mismatch: ok=%v pending=%+v", ok, pending)
	}
	got := pending.Items[0]
	if got.Up != 1200 || got.Down != 4000 || got.PeakUpBps != 900 || got.PeakDownBps != 2500 {
		t.Fatalf("merged buffered peaks mismatch: got %+v", got)
	}
}
