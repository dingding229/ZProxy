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
	"zproxy/internal/agent/sysinfo"
	"zproxy/internal/agent/traffic"
	"zproxy/internal/core"
	"zproxy/internal/core/stats"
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

// 复现 R-02：队列中存在待补报历史流量时，心跳不得携带 NetRxTotal/NetTxTotal 抢先推进主控 last_net_at；
// 待历史队列 ACK 清空后，心跳恢复正常上报网卡累计值。
func TestReview_R02_HeartbeatSuppressesNetTotalsWhileTrafficPending(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok", DataDir: dataDir}
	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	pend, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "s1", Up: 10, Down: 20}}, nil)
	if err != nil {
		t.Fatal(err)
	}

	c := New(cfg, log, WithTrafficReporter(rep))
	c.sampler = sysinfo.NewSamplerWithDeps(
		time.Now,
		nil,
		func() (uint64, uint64, bool) { return 999999, 888888, true },
	)

	hbCh := make(chan wire.Heartbeat, 4)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, payload any) error {
		if typ == wire.TypeHeartbeat {
			hbCh <- payload.(wire.Heartbeat)
		}
		return nil
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	var wg sync.WaitGroup
	c.startHeartbeatWorker(runCtx, sessCtx, &wg, 1, writeMsg, sessCancel, func() {})

	// 首条心跳在 HasPending()==true 期间发出：NetRxTotal/NetTxTotal 必须为 0
	select {
	case hb1 := <-hbCh:
		if hb1.NetRxTotal != 0 || hb1.NetTxTotal != 0 {
			sessCancel()
			wg.Wait()
			t.Fatalf("expected heartbeat net totals suppressed while pending traffic exists, got rx=%d tx=%d", hb1.NetRxTotal, hb1.NetTxTotal)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("timed out waiting for initial heartbeat")
	}

	// ACK 清空待补报队列后，下一条心跳必须恢复上报真实网卡累计值
	if err := rep.Ack(pend.Seq); err != nil {
		sessCancel()
		wg.Wait()
		t.Fatal(err)
	}
	select {
	case hb2 := <-hbCh:
		if hb2.NetRxTotal != 999999 || hb2.NetTxTotal != 888888 {
			sessCancel()
			wg.Wait()
			t.Fatalf("expected heartbeat net totals restored after queue drained, got rx=%d tx=%d", hb2.NetRxTotal, hb2.NetTxTotal)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("timed out waiting for second heartbeat")
	}

	sessCancel()
	wg.Wait()
}
