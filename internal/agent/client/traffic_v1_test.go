package client_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"zproxy/internal/agent/client"
	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/traffic"
)

// TestH06_ProcessLevelTrafficSamplingWhileDisconnected 验证 WS 断线期间，
// 进程级采样协程仍按周期将内存流量落盘到 spool 队列（旧代码在断线时停止采样，QueueLen 为 0）。
func TestH06_ProcessLevelTrafficSamplingWhileDisconnected(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfg := &config.Config{
		MasterURL: "http://127.0.0.1:1", // 不可达地址，保持 WS 断线
		Token:     "test-token",
		DataDir:   dataDir,
	}
	mgr := manager.New(dataDir, log)
	defer mgr.Close()

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}

	c := client.New(cfg, log,
		client.WithManager(mgr),
		client.WithTrafficReporter(rep),
		client.WithBackoff(5*time.Second, 5*time.Second, 5*time.Second),
		client.WithTrafficInterval(60*time.Millisecond),
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx)
	}()

	waitQueueLen := func(want int) bool {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if rep.QueueLen() >= want {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return rep.QueueLen() >= want
	}

	// 断线期间分两段注入流量，等待进程级采集协程落盘
	mgr.Stats().AddUp(1, "vless-1", 1000)
	mgr.Stats().AddDown(1, "vless-1", 2000)
	if !waitQueueLen(1) {
		cancel()
		<-done
		t.Fatalf("expected >= 1 persisted offline batch while WS disconnected, got %d", rep.QueueLen())
	}

	mgr.Stats().AddUp(1, "vless-1", 3000)
	mgr.Stats().AddDown(1, "vless-1", 4000)
	if !waitQueueLen(2) {
		cancel()
		<-done
		t.Fatalf("expected >= 2 persisted offline batches while WS disconnected, got %d", rep.QueueLen())
	}

	cancel()
	<-done
	_ = rep.Close()

	// 模拟进程异常重启后从磁盘重新加载 spool，验证断线期间全部字节均已落盘
	rep2, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("reload reporter after simulated crash: %v", err)
	}
	defer rep2.Close()
	var gotUp, gotDown uint64
	for {
		b, ok := rep2.Pending(nil)
		if !ok {
			break
		}
		for _, it := range b.Items {
			gotUp += it.Up
			gotDown += it.Down
		}
		if err := rep2.Ack(b.Seq); err != nil {
			t.Fatalf("ack: %v", err)
		}
	}
	if gotUp != 4000 || gotDown != 6000 {
		t.Fatalf("offline persisted traffic mismatch: got up=%d down=%d, want 4000/6000", gotUp, gotDown)
	}
}
