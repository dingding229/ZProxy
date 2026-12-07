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

	// 未 ack 前再次收集：合并流量累加，峰值取两者最大值
	rep2, err := r.CollectAndSave([]stats.Item{
		{UserID: 1, InboundTag: "in-1", Up: 500, Down: 3000, PeakUpBps: 400, PeakDownBps: 2500},
	}, nil)
	if err != nil {
		t.Fatalf("CollectAndSave 2: %v", err)
	}
	if len(rep2.Items) != 1 {
		t.Fatalf("unexpected rep2 len: %+v", rep2.Items)
	}
	got := rep2.Items[0]
	if got.Up != 1500 || got.Down != 5000 || got.PeakUpBps != 800 || got.PeakDownBps != 2500 {
		t.Fatalf("merged peaks mismatch: got %+v", got)
	}

	// 重载磁盘 pending.json 后峰值仍保留
	r2, err := NewReporter(path)
	if err != nil {
		t.Fatalf("reload NewReporter: %v", err)
	}
	pending, ok := r2.Pending(nil)
	if !ok || len(pending.Items) != 1 || pending.Items[0].PeakUpBps != 800 || pending.Items[0].PeakDownBps != 2500 {
		t.Fatalf("reloaded pending mismatch: %+v", pending.Items)
	}
}
