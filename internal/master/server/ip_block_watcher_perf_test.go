package server

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

// TestIPBlockExpiryWatcherOnDemandStartStopAndWake 验证按需到期监视器：
// 1. 空表时启动后自动退出（watchRunning == false），不再每 5s 空转查库；
// 2. 新增限时条目并调用 NotifyExpiryChanged 后自动重启监视；
// 3. 并发 NotifyExpiryChanged 与 Stop 无竞态。
func TestIPBlockExpiryWatcherOnDemandStartStopAndWake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ib.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	defer h.Close()
	cfg := config.Default()

	mgr := newIPBlockManager(&cfg, st, h, log, time.Now)
	var wg sync.WaitGroup
	mgr.StartExpiryWatcher(ctx, &wg)

	// 空表：监视协程应在短时间内自动退出
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.watchMu.Lock()
		running := mgr.watchRunning
		mgr.watchMu.Unlock()
		if !running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mgr.watchMu.Lock()
	if mgr.watchRunning {
		mgr.watchMu.Unlock()
		t.Fatalf("expected expiry watcher to exit when ip_blocks table is empty")
	}
	mgr.watchMu.Unlock()

	// 写入一条限时屏蔽条目后唤醒监视器
	if _, _, _, err := st.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:    "203.0.113.55/32",
		Remark:    "temp",
		Source:    "manual",
		AllNodes:  true,
		Enabled:   true,
		ExpiresAt: time.Now().Unix() + 300,
	}, false); err != nil {
		t.Fatalf("UpsertIPBlock: %v", err)
	}
	mgr.NotifyExpiryChanged()

	deadline = time.Now().Add(2 * time.Second)
	started := false
	for time.Now().Before(deadline) {
		mgr.watchMu.Lock()
		started = mgr.watchRunning
		mgr.watchMu.Unlock()
		if started {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !started {
		t.Fatalf("expected expiry watcher to wake up when expiring ip_block is inserted")
	}

	// 并发唤醒 + 停止无竞态
	var storm sync.WaitGroup
	for i := 0; i < 8; i++ {
		storm.Add(1)
		go func() {
			defer storm.Done()
			for j := 0; j < 20; j++ {
				mgr.NotifyExpiryChanged()
			}
		}()
	}
	storm.Wait()
	// 仅调用 Stop()（不取消 ctx）也应立即唤醒并退出监视协程
	stopDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(stopDone)
	}()
	mgr.Stop()
	select {
	case <-stopDone:
	case <-time.After(500 * time.Millisecond):
		cancel()
		t.Fatalf("expected Stop() to wake and terminate expiry watcher immediately without ctx cancel")
	}
	cancel()
}
