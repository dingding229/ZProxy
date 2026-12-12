package server

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/config"
	"zproxy/internal/master/hub"
	"zproxy/internal/master/store"
)

// X10.2: ResetState 必须递增 watchResetGen 令运行中到期监视协程复位 lastCheck 并立即感知恢复后的到期条目。
func TestCross1_X10_2_ResetStateResetsWatcherLastCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "x10_2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var curUnix atomic.Int64
	curUnix.Store(1_700_010_000)

	cfg := config.Default()
	h := hub.New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer h.Close()
	mgr := newIPBlockManager(&cfg, st, h, slog.New(slog.NewTextHandler(io.Discard, nil)), func() time.Time {
		return time.Unix(curUnix.Load(), 0)
	})

	// 插入一条远期到期条目让 watcher 保持运行状态（lastCheck 初始化为 1_700_010_000）
	if _, _, _, err := st.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:    "203.0.113.10/32",
		Source:    "manual",
		AllNodes:  true,
		Enabled:   true,
		ExpiresAt: curUnix.Load() + 3600,
	}, false); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	mgr.StartExpiryWatcher(ctx, &wg)
	defer func() {
		mgr.Stop()
		cancel()
		wg.Wait()
	}()

	// 等待 watcher 启动
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.watchMu.Lock()
		running := mgr.watchRunning
		mgr.watchMu.Unlock()
		if running {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 模拟数据库恢复到更早时间点（时钟或恢复数据回退到 1_700_000_000），并存在一条在 1_700_000_001 到期的条目
	curUnix.Store(1_700_000_000)
	if _, _, _, err := st.UpsertIPBlock(ctx, store.IPBlock{
		Prefix:    "203.0.113.20/32",
		Source:    "manual",
		AllNodes:  true,
		Enabled:   true,
		ExpiresAt: 1_700_000_001,
	}, false); err != nil {
		t.Fatal(err)
	}

	mgr.watchMu.Lock()
	genBefore := mgr.watchResetGen
	mgr.watchMu.Unlock()

	mgr.ResetState(ctx)

	mgr.watchMu.Lock()
	genAfter := mgr.watchResetGen
	mgr.watchMu.Unlock()
	if genAfter <= genBefore {
		t.Fatalf("expected watchResetGen to increment on ResetState: %d -> %d", genBefore, genAfter)
	}

	mgr.pushMu.Lock()
	beforePush := mgr.pushScheduled
	mgr.pushMu.Unlock()

	// 推进时钟越过 1_700_000_001 并唤醒，若 lastCheck 已按 ResetState 时的时间戳复位，
	// 即使监视协程延迟唤醒也必能检测到该过期条目并触发调度推送
	curUnix.Store(1_700_000_005)
	mgr.NotifyExpiryChanged()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mgr.pushMu.Lock()
		pushed := mgr.pushScheduled > beforePush
		mgr.pushMu.Unlock()
		if pushed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("X10.2: watcher did not reset lastCheck after ResetState; expired entry at 1700000001 was not processed")
}
