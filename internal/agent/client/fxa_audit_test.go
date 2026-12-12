package client

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/wire"
)

// TestFXA_M05_PolicyQueueCoalescesSnapshotsWithoutBlockingOrDropping 验证 FA-A-M05：
// worker 被慢任务阻塞时，全量快照类策略入队绝不阻塞读循环，同类按 latest-wins 合并，
// 最终每类都必然执行最新一份状态且不丢。
func TestFXA_M05_PolicyQueueCoalescesSnapshotsWithoutBlockingOrDropping(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:18080", Token: "tok", DataDir: t.TempDir()}
	mgr := manager.New(cfg.DataDir, log)
	defer mgr.Close()
	c := New(cfg, log, WithManager(mgr))

	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	q := c.startPolicyWorker(sessCtx, &wg, nil)

	block := make(chan struct{})
	entered := make(chan struct{})
	c.enqueuePolicyEvent(q, func() {
		close(entered)
		<-block
	})
	<-entered

	var lastByKind [policySnapshotCount]atomic.Int64
	var runsByKind [policySnapshotCount]atomic.Int64

	done := make(chan struct{})
	go func() {
		defer close(done)
		for rev := int64(1); rev <= 200; rev++ {
			r := rev
			for k := policySnapshotKind(0); k < policySnapshotCount; k++ {
				kind := k
				c.enqueuePolicySnapshot(q, kind, func() {
					lastByKind[kind].Store(r)
					runsByKind[kind].Add(1)
				})
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		close(block)
		cancel()
		wg.Wait()
		t.Fatalf("FA-A-M05: enqueuePolicySnapshot blocked while worker was busy")
	}

	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		allLatest := true
		for k := policySnapshotKind(0); k < policySnapshotCount; k++ {
			if lastByKind[k].Load() != 200 {
				allLatest = false
				break
			}
		}
		if allLatest {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	wg.Wait()

	for k := policySnapshotKind(0); k < policySnapshotCount; k++ {
		if got := lastByKind[k].Load(); got != 200 {
			t.Fatalf("FA-A-M05: snapshot kind %d did not execute latest state: got %d, want 200", k, got)
		}
		if runs := runsByKind[k].Load(); runs != 1 {
			t.Fatalf("FA-A-M05: snapshot kind %d expected coalesced into 1 run, got %d", k, runs)
		}
	}
}

// TestFXA_M05_PolicyQueuePreservesEventsInOrder 验证 FA-A-M05：
// 增量/事件类任务（如 KickUserIP）在 worker 阻塞期间入队不阻塞，且全部按 FIFO 顺序执行不丢。
func TestFXA_M05_PolicyQueuePreservesEventsInOrder(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:18080", Token: "tok", DataDir: t.TempDir()}
	mgr := manager.New(cfg.DataDir, log)
	defer mgr.Close()
	c := New(cfg, log, WithManager(mgr))

	sessCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup
	q := c.startPolicyWorker(sessCtx, &wg, nil)

	block := make(chan struct{})
	entered := make(chan struct{})
	c.enqueuePolicyEvent(q, func() {
		close(entered)
		<-block
	})
	<-entered

	const total = 200
	var mu sync.Mutex
	got := make([]int, 0, total)
	allDone := make(chan struct{})

	enqueueDone := make(chan struct{})
	go func() {
		defer close(enqueueDone)
		for i := 1; i <= total; i++ {
			v := i
			c.enqueuePolicyEvent(q, func() {
				mu.Lock()
				got = append(got, v)
				finished := len(got) == total
				mu.Unlock()
				if finished {
					close(allDone)
				}
			})
		}
	}()

	select {
	case <-enqueueDone:
	case <-time.After(200 * time.Millisecond):
		close(block)
		cancel()
		wg.Wait()
		t.Fatalf("FA-A-M05: enqueuePolicyEvent blocked while worker was busy")
	}

	close(block)
	select {
	case <-allDone:
	case <-time.After(2 * time.Second):
		cancel()
		wg.Wait()
		mu.Lock()
		n := len(got)
		mu.Unlock()
		t.Fatalf("FA-A-M05: events dropped or stalled: executed %d/%d", n, total)
	}
	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(got) != total {
		t.Fatalf("got %d events, want %d", len(got), total)
	}
	for i, v := range got {
		if v != i+1 {
			t.Fatalf("event order mismatch at index %d: got %d, want %d", i, v, i+1)
		}
	}
}

// TestFXA_M05_PolicyQueueEventOverflowTriggersResync 验证 FA-A-M05：
// 当增量/事件类队列达到硬上限时，不再继续积压，而是记录 Error 日志并主动触发重同步回调（断开会话重连）。
func TestFXA_M05_PolicyQueueEventOverflowTriggersResync(t *testing.T) {
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	var overflowCalls atomic.Int32
	q := newPolicyQueue(log, 4, func() {
		overflowCalls.Add(1)
		sessCancel()
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		q.run(sessCtx)
	}()

	block := make(chan struct{})
	entered := make(chan struct{})
	if !q.EnqueueEvent(func() {
		close(entered)
		<-block
	}) {
		t.Fatalf("failed to enqueue initial blocking task")
	}
	<-entered

	// 恰好填满硬上限 4 条：不得触发溢出
	for i := 0; i < 4; i++ {
		if !q.EnqueueEvent(func() {}) {
			t.Fatalf("event %d unexpectedly overflowed before limit", i)
		}
	}
	if overflowCalls.Load() != 0 {
		t.Fatalf("unexpected overflow before exceeding limit")
	}

	// 第 5、6 条超出上限：不阻塞、不继续增长、只触发一次重同步回调并记录 Error 日志
	if q.EnqueueEvent(func() {}) {
		t.Fatalf("5th queued event should report overflow")
	}
	if q.EnqueueEvent(func() {}) {
		t.Fatalf("6th queued event should report overflow")
	}

	close(block)
	wg.Wait()

	if got := overflowCalls.Load(); got != 1 {
		t.Fatalf("expected onOverflow called exactly once, got %d", got)
	}
	if sessCtx.Err() == nil {
		t.Fatalf("expected overflow callback to cancel session context for full resync")
	}
	q.mu.Lock()
	queued := len(q.events) - q.eventHead
	q.mu.Unlock()
	if queued > 4 {
		t.Fatalf("event queue grew past hard limit 4: got %d", queued)
	}
	if !strings.Contains(logBuf.String(), "level=ERROR") || !strings.Contains(logBuf.String(), "policy event queue overflow") {
		t.Fatalf("expected ERROR log on overflow, got: %s", logBuf.String())
	}
}

// TestFXA_L06_OnlineIPNotMergedWhenReporterNil 验证 FA-A-L06：
// 当 c.reporter == nil 时，不得将 online_ip 上报判定为已合并进流量协程。
func TestFXA_L06_OnlineIPNotMergedWhenReporterNil(t *testing.T) {
	if shouldMergeOnlineIPWithReporter(false, "", 30*time.Second) {
		t.Fatalf("FA-A-L06: must not merge online IP report when reporter is nil")
	}
	if !shouldMergeOnlineIPWithReporter(true, "", 30*time.Second) {
		t.Fatalf("expected merge when reporter is present and interval is 30s")
	}
}

// TestFXA_L05_SanitizeURLForLog 验证 FA-A-L05：
// 日志与错误中的 URL 必须脱敏 userinfo 与 query 参数。
func TestFXA_L05_SanitizeURLForLog(t *testing.T) {
	got := sanitizeURLForLog("https://admin:supersecret@panel.example.com/zproxy/ws?token=abc123&sig=xyz")
	if got != "https://admin:xxxxx@panel.example.com/zproxy/ws" && got != "https://panel.example.com/zproxy/ws" {
		t.Fatalf("unexpected sanitized URL: %q", got)
	}
	if containsAny(got, "supersecret", "abc123", "xyz") {
		t.Fatalf("sanitized URL leaked secret: %q", got)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}

var _ = wire.TypeOnlineIPPolicy
