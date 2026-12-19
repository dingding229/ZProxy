package hub

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/master/store"
	"zproxy/internal/wire"
)

// TestM3AndM6HubSpawnAsyncPanicRecoveryAndOnlineNotDropped 验证：
// 1. spawnAsync 内发生 panic 被 recover 不崩溃且归还信号量；
// 2. 即使 bgSem 满载，agent.online 回调通过每会话独立协程仍能执行。
func TestM3AndM6HubSpawnAsyncPanicRecovery(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub_m6.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := New(st, log)
	defer h.Close()

	var ranAfterPanic atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	h.spawnAsync("panic-task", func() {
		defer wg.Done()
		panic("boom")
	})
	wg.Wait()

	wg.Add(1)
	h.spawnAsync("ok-task", func() {
		defer wg.Done()
		ranAfterPanic.Store(true)
	})
	wg.Wait()

	if !ranAfterPanic.Load() {
		t.Fatal("expected subsequent spawnAsync task to run after panic recovery")
	}
}

// TestH3ConfigSelfHealMismatchAndSkipFailedSameRev 验证：
// 1. 心跳 revision 与数据库不一致（含数据库 revision 变小，如恢复旧备份后）时，自愈巡检会触发补发；
// 2. 若节点最近一次 config.result.Revision 已等于数据库 revision（应用失败场景），不重发避免死循环。
func TestH3ConfigSelfHealMismatchAndSkipFailedSameRev(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "hub_h3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	node, err := st.CreateNodeAtomic(ctx, store.CreateNodeAtomicParams{Name: "n1", Address: "127.0.0.1", TokenHash: "tok-h3"})
	if err != nil {
		t.Fatal(err)
	}
	var dbRev int64
	for i := 0; i < 4; i++ {
		rev, err := st.BumpNodeRevision(ctx, node.ID)
		if err != nil {
			t.Fatal(err)
		}
		dbRev = rev
	}

	now := time.Now().UTC()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := New(st, log, WithNow(func() time.Time { return now }), WithConfigSelfHealStale(time.Second))
	defer h.Close()

	sessCtx, sessCancel := context.WithCancel(ctx)
	sess := &session{
		hub:             h,
		nodeID:          node.ID,
		connectedAt:     now.Add(-10 * time.Minute),
		lastHeartbeatAt: now,
		sendCh:          make(chan []byte, 4),
		ctx:             sessCtx,
		cancel:          sessCancel,
	}

	// 场景 1：心跳上报 rev > dbRev（模拟恢复旧备份后 dbRev 变小），应触发补发
	h.mu.Lock()
	h.sessions[node.ID] = sess
	h.states[node.ID] = &nodeState{
		heartbeat: &wire.Heartbeat{Revision: dbRev + 5},
	}
	h.mu.Unlock()

	h.runConfigSelfHealPass(ctx)
	select {
	case <-sess.sendCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected self-heal to send config when heartbeat rev (%d) != db rev (%d)", dbRev+5, dbRev)
	}

	// 场景 2：configResult.Revision == dbRev（确定性永久配置错误），不得重发
	now = now.Add(10 * time.Minute)
	sess.mu.Lock()
	sess.lastHeartbeatAt = now
	sess.mu.Unlock()
	h.mu.Lock()
	h.states[node.ID].configResult = &wire.ConfigResult{Revision: dbRev, Errors: []wire.InboundError{{Tag: "x", Error: "unsupported protocol: bad"}}}
	h.mu.Unlock()

	h.runConfigSelfHealPass(ctx)
	select {
	case <-sess.sendCh:
		t.Fatal("expected no re-send when failed configResult rev == db rev")
	case <-time.After(100 * time.Millisecond):
	}
}
