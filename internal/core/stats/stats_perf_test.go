package stats

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestStatsCounterHandleAndEventDrivenSampler(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New()
	s.StartPeakSampler(ctx)

	// 空载时应处于休眠态
	if s.active.Load() {
		t.Fatalf("expected sampler to start idle")
	}

	c := s.GetCounter(42, "socks-1")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				c.AddUp(100)
				c.AddDown(200)
			}
		}()
	}
	wg.Wait()

	if !s.active.Load() {
		t.Fatalf("expected sampler to wake up on traffic")
	}

	s.SampleOnce()
	items := s.Snapshot()
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].Up != 40000 || items[0].Down != 80000 {
		t.Fatalf("unexpected totals: %+v", items[0])
	}
	if items[0].PeakUpBps != 40000 || items[0].PeakDownBps != 80000 {
		t.Fatalf("unexpected peaks: %+v", items[0])
	}

	// 验证连续无流量后采样器回到休眠态
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if !s.active.Load() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected sampler to return to idle after no traffic")
}

// TestStatsContinuousPeakAndBurstDecay 验证事件驱动采样器与常驻 1s ticker 语义完全一致：
// 1. 连续多秒流量按每秒窗口取最大峰值；
// 2. 突发后归零：保留本次上报周期内的突发峰值，Snapshot 清零后下周期无流量时归零且采样器回休眠。
func TestStatsContinuousPeakAndBurstDecay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	s := New()
	s.StartPeakSampler(ctx)

	// 第 1 秒：1000 up / 5000 down
	s.AddUp(7, "in-1", 1000)
	s.AddDown(7, "in-1", 5000)
	time.Sleep(1150 * time.Millisecond)

	// 第 2 秒（峰值秒）：3000 up / 12000 down
	s.AddUp(7, "in-1", 3000)
	s.AddDown(7, "in-1", 12000)
	time.Sleep(1150 * time.Millisecond)

	// 第 3 秒（回落秒）：500 up / 1000 down
	s.AddUp(7, "in-1", 500)
	s.AddDown(7, "in-1", 1000)
	time.Sleep(1150 * time.Millisecond)

	items := s.Snapshot()
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if items[0].Up != 4500 || items[0].Down != 18000 {
		t.Fatalf("unexpected cumulative traffic: %+v", items[0])
	}
	if items[0].PeakUpBps < 3000 || items[0].PeakDownBps < 12000 {
		t.Fatalf("expected peaks >= (3000, 12000), got (%d, %d)", items[0].PeakUpBps, items[0].PeakDownBps)
	}

	// 突发后归零：轮询等待采样器回休眠，避免高负载下固定 sleep 误判
	sleepDeadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(sleepDeadline) && s.active.Load() {
		time.Sleep(100 * time.Millisecond)
	}
	if s.active.Load() {
		t.Fatalf("expected sampler to sleep after burst silence")
	}
	if after := s.Snapshot(); len(after) != 0 {
		t.Fatalf("expected empty snapshot after silence, got %+v", after)
	}

	// 再次突发应能重新唤醒并准确计入新周期峰值
	s.AddUp(7, "in-1", 9000)
	time.Sleep(1150 * time.Millisecond)
	burst2 := s.Snapshot()
	if len(burst2) != 1 || burst2[0].Up != 9000 || burst2[0].PeakUpBps != 9000 {
		t.Fatalf("unexpected second burst snapshot: %+v", burst2)
	}
}
