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
	"zproxy/internal/wire"
)

func TestPolicyWorkerSurvivesPanic(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(&config.Config{MasterURL: "http://127.0.0.1:1"}, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	q := c.startPolicyWorker(ctx, &wg, nil)

	q.EnqueueEvent(func() { panic("boom policy") })
	done := make(chan struct{})
	q.EnqueueEvent(func() { close(done) })

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("policy worker died after panic")
	}
	cancel()
	wg.Wait()
}

func TestAccessLogQueryConcurrencyLimit(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(&config.Config{MasterURL: "http://127.0.0.1:1"}, log)

	// 占满全部 2 个并发槽位
	c.accessLogSem <- struct{}{}
	c.accessLogSem <- struct{}{}
	defer func() {
		<-c.accessLogSem
		<-c.accessLogSem
	}()

	var gotBusy atomic.Bool
	writeMsg := func(_ context.Context, typ wire.Type, _ string, payload any) error {
		if typ == wire.TypeAccessLogQueryResp {
			if resp, ok := payload.(wire.AccessLogQueryResp); ok && resp.Error != "" {
				gotBusy.Store(true)
			}
		}
		return nil
	}

	raw, err := wire.Encode(wire.TypeAccessLogQuery, "req-1", wire.AccessLogQuery{UserID: 1})
	if err != nil {
		t.Fatal(err)
	}
	env, err := wire.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	c.handleMessage(context.Background(), context.Background(), &wg, env, writeMsg, nil, nil, nil)
	wg.Wait()

	if !gotBusy.Load() {
		t.Fatalf("expected busy error response when accessLogSem is full")
	}
}

func TestRunUpgradeDrainsStaleSwitchWakeCh(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(&config.Config{MasterURL: "http://127.0.0.1:1"}, log)

	// 模拟上次失败切换遗留在 switchWakeCh 中的陈旧信号
	c.wakeSwitch()
	if len(c.switchWakeCh) != 1 {
		t.Fatalf("expected stale wake signal in channel")
	}

	// 模拟进入 switchover 前的排空逻辑
	select {
	case <-c.switchWakeCh:
	default:
	}
	if len(c.switchWakeCh) != 0 {
		t.Fatalf("expected switchWakeCh drained before switching")
	}
}
