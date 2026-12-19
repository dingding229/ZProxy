package ipcontrol_test

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zproxy/internal/master/hub"
	"zproxy/internal/master/mod/ipcontrol"
	"zproxy/internal/master/store"
)

func TestIPListOnDatabaseRestoredAtomicPushFlag(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := hub.New(st, log)
	defer h.Close()
	ctx := context.Background()

	// 创建一条已启用但本地正文缺失的 URL 名单（不可达地址，RefreshListSync 不会成功写文件）
	if _, err := st.CreateIPList(ctx, store.IPList{
		Name:         "missing-url",
		Kind:         store.IPListKindURL,
		URL:          "http://127.0.0.1:1/unreachable.txt",
		RefreshHours: 24,
		Action:       store.IPListActionBlock,
		Enabled:      true,
		AllNodes:     true,
		SHA256:       strings.Repeat("a", 64),
	}); err != nil {
		t.Fatalf("create ip list: %v", err)
	}

	mgr := ipcontrol.NewListManager(st.IPControlRepository(), h, nil, dir, log, time.Now)
	mgr.InitRevision(ctx)
	mgr.Fetcher().AllowPrivateIPs = true
	mgr.SetDebounce(time.Hour) // 避免定时器真触发推送，直接观测 pushAll 状态

	// 反复并发执行 OnDatabaseRestored 与 worker 侧的 popQueuedOrConsumeRestore：
	// 在旧顺序（先入队再 Store(true)）下，worker 会在 Store(true) 之前排空队列并 Swap(false)，导致 pushAll 漏设、pushAfterRestore 残留 true。
	for iter := 0; iter < 30; iter++ {
		mgr.ResetQueueProbe()

		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, ok, pushAll := mgr.PopQueuedOrConsumeRestore()
				if !ok {
					if pushAll {
						mgr.SchedulePushAll()
						return
					}
					select {
					case <-done:
						for {
							_, ok2, pa2 := mgr.PopQueuedOrConsumeRestore()
							if !ok2 {
								if pa2 {
									mgr.SchedulePushAll()
								}
								return
							}
						}
					default:
						time.Sleep(50 * time.Microsecond)
					}
				}
			}
		}()

		mgr.OnDatabaseRestored(ctx)
		close(done)
		wg.Wait()

		gotPushAll, _ := mgr.PendingPush()
		if !gotPushAll {
			t.Fatalf("iter %d: expected SchedulePushAll triggered after restore queue drain, got pushAll=false (pushAfterRestore=%v)", iter, mgr.AfterRestore())
		}
		if mgr.AfterRestore() {
			t.Fatalf("iter %d: pushAfterRestore flag leaked as true after drain", iter)
		}
	}
}
