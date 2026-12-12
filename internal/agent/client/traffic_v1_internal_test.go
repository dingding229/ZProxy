package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/config"
	"zproxy/internal/agent/manager"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/core"
	"zproxy/internal/wire"
)

// TestX01_OnlineIPWriteFailTriggersReconnect 验证合并在线 IP 上报写失败时必须调用 sessCancel + closeAbort 触发重连，
// 避免流量发送协程静默退出导致节点假在线而计费永久停止（旧代码直接 return，abortCalled=false）。
func TestX01_OnlineIPWriteFailTriggersReconnect(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok", DataDir: dataDir}
	mgr := manager.New(dataDir, log)
	defer mgr.Close()

	// 登记一条在线连接，确保 CollectOnlineIPReport 返回非空用户列表以触发 online_ip.report 发送
	mgr.Tracker().Register(core.Metadata{
		UserID:      1,
		Inbound:     "socks-1",
		Network:     "tcp",
		Source:      netip.MustParseAddrPort("198.51.100.10:50000"),
		Destination: core.Destination{Host: "example.com", Port: 443},
	}, func() error { return nil })

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	c := New(cfg, log,
		WithManager(mgr),
		WithTrafficReporter(rep),
		WithTrafficInterval(30*time.Millisecond),
	)

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	var abortCalled atomic.Bool
	var wg sync.WaitGroup
	writeMsg := func(_ context.Context, typ wire.Type, _ string, _ any) error {
		if typ == wire.TypeOnlineIPReport {
			return errors.New("injected ws write failure")
		}
		return nil
	}

	c.startTrafficSender(runCtx, sessCtx, &wg, 1, true, writeMsg, sessCancel, func() {
		abortCalled.Store(true)
	})

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		sessCancel()
		t.Fatalf("startTrafficSender did not exit after online_ip write failure")
	}

	if !abortCalled.Load() {
		t.Fatalf("expected closeAbort to be called on online_ip.report write failure (X01)")
	}
	if sessCtx.Err() == nil {
		t.Fatalf("expected sessCancel to cancel sessCtx on online_ip.report write failure (X01)")
	}
}

// TestX07_2_ShouldMergeOnlineIPOnlyWhenIntervalsMatch 验证仅当流量间隔严格等于默认在线 IP 间隔（30s）
// 且未通过环境变量覆盖时才合并在线 IP 上报（X07.2）。
func TestX07_2_ShouldMergeOnlineIPOnlyWhenIntervalsMatch(t *testing.T) {
	if !shouldMergeOnlineIP("", 30*time.Second) {
		t.Fatalf("expected merge when env empty and trafficInterval==30s")
	}
	if shouldMergeOnlineIP("", 10*time.Second) {
		t.Fatalf("must not merge when trafficInterval=10s != 30s")
	}
	if shouldMergeOnlineIP("", 60*time.Second) {
		t.Fatalf("must not merge when trafficInterval=60s != 30s")
	}
	if shouldMergeOnlineIP("30", 30*time.Second) {
		t.Fatalf("must not merge when ZPROXY_ONLINE_IP_REPORT_SEC is explicitly set")
	}
	if !shouldMergeOnlineIP("   ", 30*time.Second) {
		t.Fatalf("whitespace-only env should behave as unset")
	}
}
