package stats

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestStatsPeakSampling(t *testing.T) {
	s := New()

	// 第 1 秒：上行 500 KB，下行 1 MB
	s.AddUp(1, "in-a", 500_000)
	s.AddDown(1, "in-a", 1_000_000)
	s.SampleOnce()

	// 第 2 秒：上行 2 MB，下行 300 KB
	s.AddUp(1, "in-a", 2_000_000)
	s.AddDown(1, "in-a", 300_000)
	s.SampleOnce()

	// 第 3 秒：上行 200 KB，下行 400 KB
	s.AddUp(1, "in-a", 200_000)
	s.AddDown(1, "in-a", 400_000)
	s.SampleOnce()

	snap := s.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 item, got %+v", snap)
	}
	it := snap[0]
	if it.Up != 2_700_000 || it.Down != 1_700_000 {
		t.Fatalf("unexpected totals: %+v", it)
	}
	if it.PeakUpBps != 2_000_000 || it.PeakDownBps != 1_000_000 {
		t.Fatalf("unexpected peaks: up=%d down=%d, want up=2000000 down=1000000", it.PeakUpBps, it.PeakDownBps)
	}

	// 新区间应清零峰值
	s.AddUp(1, "in-a", 123_456)
	snap2 := s.Snapshot()
	if len(snap2) != 1 || snap2[0].PeakUpBps != 123_456 || snap2[0].PeakDownBps != 0 {
		t.Fatalf("unexpected second snapshot: %+v", snap2)
	}
}

func TestStatsPeakConcurrentRace(t *testing.T) {
	s := New()
	ctx, cancel := context.WithCancel(context.Background())
	s.StartPeakSampler(ctx)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(uid int64) {
			defer wg.Done()
			for i := 0; i < 5000; i++ {
				s.AddUp(uid, "in-race", 1024)
				s.AddDown(uid, "in-race", 2048)
			}
		}(int64(g + 1))
	}

	// 并发采样与快照
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			s.SampleOnce()
			_ = s.Snapshot()
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()
	cancel()
}
