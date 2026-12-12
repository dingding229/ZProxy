package client

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/upgrade"
	"zproxy/internal/logx"
	"zproxy/internal/wire"
)

// R5-18: startUpgradeOutboxRetryWorker 遇到临时读取错误不得与空队列混同而休眠等待唤醒，
// 必须在无外部唤醒情况下按有界退避自动重试并送出待投递终态，同时输出带 reason_code 的限频告警。
func TestR5_18_UpgradeOutboxReadErrorRetriesWithBoundedBackoff(t *testing.T) {
	dir := t.TempDir()
	if err := upgrade.EnqueueOutbox(dir, upgrade.OutboxEntry{
		UpgradeID: 77,
		OK:        true,
		Version:   "v1.0.1",
		Phase:     wire.UpgradePhaseConfirmed,
	}); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := logx.NewWithWriter(logx.Config{Level: "info", Format: logx.FormatJSON}, &lockedWriter{mu: &logMu, w: &logBuf})

	c := New(&config.Config{DataDir: dir}, logger)
	c.masterHasUpgradeV2.Store(true)
	c.outboxRetryInterval = 20 * time.Millisecond

	var calls atomic.Int32
	c.loadOutboxFn = func(dataDir string) ([]upgrade.OutboxEntry, error) {
		if calls.Add(1) <= 2 {
			return nil, errors.New("transient disk EIO")
		}
		return upgrade.LoadOutbox(dataDir)
	}

	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	delivered := make(chan wire.UpgradeResult, 4)
	writeMsg := func(_ context.Context, msgType wire.Type, _ string, data any) error {
		if msgType == wire.TypeUpgradeResult {
			if got, ok := data.(wire.UpgradeResult); ok {
				delivered <- got
			}
		}
		return nil
	}

	var wg sync.WaitGroup
	// 故意不调用 wakeOutboxRetry()：旧代码在首次读取失败后会永久阻塞在 <-c.outboxWakeCh
	c.startUpgradeOutboxRetryWorker(sessCtx, &wg, writeMsg)

	select {
	case got := <-delivered:
		if got.UpgradeID != 77 || got.Phase != wire.UpgradePhaseConfirmed {
			t.Fatalf("unexpected delivered upgrade result: %+v", got)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("R5-18: outbox worker slept after transient read error instead of retrying with bounded backoff (load calls=%d)", calls.Load())
	}

	sessCancel()
	wg.Wait()

	logMu.Lock()
	logText := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logText, `"reason_code":"outbox_read_failed"`) {
		t.Fatalf("R5-18: expected reason_code=outbox_read_failed in warn log, got: %s", logText)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
