package client

import (
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/sysinfo"
)

// TestH04_CollectNetSnapshotsPreservesZeroZero 验证 H04：
// 1. 网卡首次采样返回 (0, 0, true) 时必须产出快照用于建立零基线；
// 2. 连续重复 (0, 0) 不重复落盘；
// 3. 计数器增长后发生网卡复位归零 (0, 0) 时必须产出复位快照，不丢弃双零样本。
func TestH04_CollectNetSnapshotsPreservesZeroZero(t *testing.T) {
	var step atomic.Int32
	readings := []struct {
		rx, tx uint64
		ok     bool
	}{
		{0, 0, true},     // init in NewSamplerWithDeps
		{0, 0, true},     // 1st collect: initial zero-zero baseline
		{0, 0, true},     // 2nd collect: unchanged -> deduplicated
		{100, 200, true}, // 3rd collect: growth
		{0, 0, true},     // 4th collect: reset to zero-zero
	}
	sampler := sysinfo.NewSamplerWithDeps(time.Now, nil, func() (uint64, uint64, bool) {
		idx := int(step.Add(1) - 1)
		if idx >= len(readings) {
			idx = len(readings) - 1
		}
		r := readings[idx]
		return r.rx, r.tx, r.ok
	})

	c := &Client{sampler: sampler}

	snaps1 := c.collectNetSnapshots(false)
	if len(snaps1) != 1 || snaps1[0].RxTotal != 0 || snaps1[0].TxTotal != 0 {
		t.Fatalf("H04: expected initial (0,0) snapshot, got %+v", snaps1)
	}

	snaps2 := c.collectNetSnapshots(false)
	if len(snaps2) != 0 {
		t.Fatalf("H04: expected duplicate (0,0) deduplicated, got %+v", snaps2)
	}

	snaps3 := c.collectNetSnapshots(true)
	if len(snaps3) != 1 || snaps3[0].RxTotal != 100 || snaps3[0].TxTotal != 200 {
		t.Fatalf("expected (100,200) snapshot, got %+v", snaps3)
	}

	snaps4 := c.collectNetSnapshots(false)
	if len(snaps4) != 1 || snaps4[0].RxTotal != 0 || snaps4[0].TxTotal != 0 {
		t.Fatalf("H04: expected post-reset (0,0) snapshot, got %+v", snaps4)
	}
}
