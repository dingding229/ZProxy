package client

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/wire"
)

func TestR4M07LiveConnectionPeriodicRetryOnDroppedAckAndRestartAfterFailed(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// 1. 模拟进程在 failed 入队后重启：新 Client 实例启动后能通过 reportPendingUpgradeResults 投递持久化 failed
	if err := upgrade.EnqueueOutbox(dir, upgrade.OutboxEntry{
		UpgradeID:    801,
		TaskUID:      "uid-801",
		DBInstanceID: "db-inst-1",
		OK:           false,
		Version:      "1.2.0",
		Phase:        wire.UpgradePhaseFailed,
		Error:        "download failed before restart",
	}); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}

	c := New(&config.Config{DataDir: dir}, logger)
	c.masterHasUpgradeV2.Store(true)
	c.outboxRetryInterval = 20 * time.Millisecond

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	var (
		sendCount atomic.Int32
		acked     atomic.Bool
		lastRes   wire.UpgradeResult
		resMu     sync.Mutex
	)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
		if typ != wire.TypeUpgradeResult {
			return nil
		}
		res, ok := data.(wire.UpgradeResult)
		if !ok {
			return nil
		}
		resMu.Lock()
		lastRes = res
		resMu.Unlock()
		n := sendCount.Add(1)
		// 模拟前两次发送主控 ACK 丢失（连接未断开）；第 3 次重发后收到 ACK 清理 outbox
		if n >= 3 && acked.CompareAndSwap(false, true) {
			_, _ = upgrade.AckOutboxExact(dir, res.UpgradeID, res.TaskUID, res.DBInstanceID, res.Phase, res.Generation)
		}
		return nil
	}

	var wg sync.WaitGroup
	c.startUpgradeOutboxRetryWorker(sessCtx, &wg, writeMsg)
	c.reportPendingUpgradeResults(sessCtx, writeMsg)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries, err := upgrade.LoadOutbox(dir)
		if err == nil && len(entries) == 0 && sendCount.Load() >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	sessCancel()
	wg.Wait()

	if sendCount.Load() < 3 {
		t.Fatalf("M07: expected periodic retry on live connection without disconnect, got sendCount=%d", sendCount.Load())
	}
	resMu.Lock()
	got := lastRes
	resMu.Unlock()
	if got.UpgradeID != 801 || got.TaskUID != "uid-801" || got.DBInstanceID != "db-inst-1" || got.Phase != wire.UpgradePhaseFailed {
		t.Fatalf("M07: unexpected delivered failed entry after restart: %+v", got)
	}
	entries, err := upgrade.LoadOutbox(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("M07: expected outbox cleared after ACK, entries=%+v err=%v", entries, err)
	}
}
