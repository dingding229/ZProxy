package ondemand

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// TestLoop_ConcurrentStartStopAndAutoExit 验证高频并发启停与自动退出交替时无竞态、无丢失运行态。
func TestLoop_ConcurrentStartStopAndAutoExit(t *testing.T) {
	var loop Loop
	defer loop.Stop()

	var need atomic.Bool
	var ticks atomic.Int64

	start := func() {
		loop.Start(context.Background(), 200*time.Microsecond, func() {
			ticks.Add(1)
		}, func() bool {
			return need.Load()
		})
	}

	for i := 0; i < 1000; i++ {
		need.Store(false)
		if i%3 == 0 {
			loop.Stop()
		}
		need.Store(true)
		start()
	}

	if !loop.Running() {
		t.Fatalf("expected loop to be running after 1000 start/stop cycles")
	}

	before := ticks.Load()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ticks.Load() > before {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if ticks.Load() == before {
		t.Fatalf("loop reported running but did not tick")
	}

	// 关闭需求后应自动退出
	need.Store(false)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !loop.Running() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected loop to auto-exit when keepRunning returns false")
}
