package stats_test

import (
	"sync"
	"sync/atomic"
	"testing"

	"zproxy/internal/core/stats"
)

func TestStatsConcurrentConservation(t *testing.T) {
	st := stats.New()

	const (
		workers = 8
		iters   = 2000
		upPer   = 137
		downPer = 251
	)

	var snapUp, snapDown atomic.Uint64
	stopSnap := make(chan struct{})
	var snapWG sync.WaitGroup
	snapWG.Add(1)
	go func() {
		defer snapWG.Done()
		for {
			select {
			case <-stopSnap:
				return
			default:
				for _, it := range st.Snapshot() {
					snapUp.Add(it.Up)
					snapDown.Add(it.Down)
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		uid := int64(w%3 + 1)
		go func(userID int64) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				st.AddUp(userID, "socks-1", upPer)
				st.AddDown(userID, "socks-1", downPer)
			}
		}(uid)
	}
	wg.Wait()
	close(stopSnap)
	snapWG.Wait()

	// 最后再取一次快照，确保所有残留增量被归集
	for _, it := range st.Snapshot() {
		snapUp.Add(it.Up)
		snapDown.Add(it.Down)
	}

	wantUp := uint64(workers * iters * upPer)
	wantDown := uint64(workers * iters * downPer)
	if snapUp.Load() != wantUp || snapDown.Load() != wantDown {
		t.Fatalf("conservation mismatch: got (up=%d, down=%d), want (up=%d, down=%d)",
			snapUp.Load(), snapDown.Load(), wantUp, wantDown)
	}

	// 再次快照应为空
	if rem := st.Snapshot(); len(rem) != 0 {
		t.Fatalf("expected empty snapshot, got %+v", rem)
	}
}
