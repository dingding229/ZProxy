package client

import (
	"context"
	"encoding/json"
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

// TestFinal_T03_IdleNodeAcksPolicyRevisionOnce 复现终审 T-03：
// 空载节点（无在线用户）在收到新 PolicyRevision 后，必须仍发送一次带 PolicyRevision 的空 online_ip.report 回执主控，
// 避免主控每 15 秒向空载节点重发策略；回执完成后后续空载周期恢复跳过，直到版本再次变化。
func TestFinal_T03_IdleNodeAcksPolicyRevisionOnce(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok", DataDir: dataDir}
	mgr := manager.New(dataDir, log)
	defer mgr.Close()

	// 应用一个非零策略版本，但不登记任何在线连接（完全空载）
	mgr.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{Revision: 42})

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	c := New(cfg, log,
		WithManager(mgr),
		WithTrafficReporter(rep),
		WithTrafficInterval(25*time.Millisecond),
	)

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	ipCh := make(chan wire.OnlineIPReport, 16)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
		if typ == wire.TypeOnlineIPReport {
			if r, ok := data.(wire.OnlineIPReport); ok {
				select {
				case ipCh <- r:
				default:
				}
			}
		}
		return nil
	}

	var wg sync.WaitGroup
	c.startTrafficSender(runCtx, sessCtx, &wg, 1, true, writeMsg, sessCancel, func() {})

	// 第 1 次 tick 必须发送一次带 PolicyRevision=42 的回执
	select {
	case got := <-ipCh:
		if got.PolicyRevision != 42 {
			t.Fatalf("expected PolicyRevision=42, got %d", got.PolicyRevision)
		}
		if len(got.Users) != 0 {
			t.Fatalf("expected empty users on idle node, got %d", len(got.Users))
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("T-03: idle node never acked PolicyRevision=42")
	}

	// 连续等待多个空载周期，不得重复发送相同版本的空报告
	select {
	case extra := <-ipCh:
		sessCancel()
		wg.Wait()
		t.Fatalf("expected idle node to skip subsequent reports after acking rev 42, got extra: %+v", extra)
	case <-time.After(120 * time.Millisecond):
	}

	// 策略版本推进到 43 后，必须再发一次回执
	mgr.ApplyOnlineIPPolicy(context.Background(), wire.OnlineIPPolicy{Revision: 43})
	select {
	case got := <-ipCh:
		if got.PolicyRevision != 43 {
			t.Fatalf("expected PolicyRevision=43, got %d", got.PolicyRevision)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("T-03: idle node did not ack updated PolicyRevision=43")
	}

	sessCancel()
	wg.Wait()
}

// TestFinal_T05_TickerDoesNotBypassNackBackoff 复现终审 T-05：
// 收到 NACK 并进入退避窗口后，startTrafficSender 的周期 ticker 调用 sendPending(true) 不得绕过退避提前重发。
func TestFinal_T05_TickerDoesNotBypassNackBackoff(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok", DataDir: dataDir}
	mgr := manager.New(dataDir, log)
	defer mgr.Close()

	rep, err := traffic.NewReporter(cfg.PendingTrafficPath())
	if err != nil {
		t.Fatalf("new reporter: %v", err)
	}
	defer rep.Close()

	// 写入一个不可再拆分的单条批次
	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "vless", Up: 100, Down: 200}}, nil); err != nil {
		t.Fatalf("record: %v", err)
	}
	pend, ok := rep.Pending(nil)
	if !ok {
		t.Fatalf("expected pending batch")
	}

	c := New(cfg, log,
		WithManager(mgr),
		WithTrafficReporter(rep),
		WithTrafficInterval(20*time.Millisecond), // 极短 ticker，若绕过退避会立刻触发多次重发
	)

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	var sentCount atomic.Int32
	firstSent := make(chan struct{}, 1)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
		if typ == wire.TypeTrafficReport {
			if r, ok := data.(wire.TrafficReport); ok && r.Seq == pend.Seq {
				if sentCount.Add(1) == 1 {
					select {
					case firstSent <- struct{}{}:
					default:
					}
				}
			}
		}
		return nil
	}

	var wg sync.WaitGroup
	c.startTrafficSender(runCtx, sessCtx, &wg, 1, false, writeMsg, sessCancel, func() {})

	// 等待首次发送完成
	select {
	case <-firstSent:
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("timed out waiting for initial traffic report")
	}

	// 模拟收到主控 NACK（不可拆分批次将进入 ≥2s 的指数退避）
	rawNack, err := json.Marshal(wire.TrafficNack{
		Seq:    pend.Seq,
		Reason: "db_busy",
	})
	if err != nil {
		t.Fatalf("marshal nack: %v", err)
	}
	env := wire.Envelope{
		Type: wire.TypeTrafficNack,
		Data: rawNack,
	}
	c.handleTrafficNack(env)
	countAfterNack := sentCount.Load()

	// 等待 150ms（约 7 个 ticker 周期），退避窗口内不得再重发
	time.Sleep(150 * time.Millisecond)
	if got := sentCount.Load(); got != countAfterNack {
		sessCancel()
		wg.Wait()
		t.Fatalf("T-05: ticker bypassed NACK backoff: sentCount grew from %d to %d within 150ms", countAfterNack, got)
	}

	sessCancel()
	wg.Wait()
}


// TestR2_09_OnlineUsersSeparatedFromBillingAndBounded 验证 R2-09：
// 1. 计费流量报告（Seq > 0）不再附带 Online 用户列表，避免大在线集合把计费批次撑爆 1 MiB；
// 2. 在线用户列表独立以 Seq == 0 发送，并对完整 wire.Envelope 编码做硬预算保护。
func TestR2_09_OnlineUsersSeparatedFromBillingAndBounded(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{MasterURL: "http://127.0.0.1:1", Token: "tok", DataDir: dataDir}
	mgr := manager.New(dataDir, log)
	defer mgr.Close()

	// 登记 1 个在线用户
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
	defer rep.Close()

	if _, err := rep.CollectAndSave([]stats.Item{{UserID: 1, InboundTag: "socks-1", Up: 500, Down: 600}}, nil); err != nil {
		t.Fatalf("collect: %v", err)
	}

	c := New(cfg, log,
		WithManager(mgr),
		WithTrafficReporter(rep),
		WithTrafficInterval(25*time.Millisecond),
	)

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	defer sessCancel()

	billingCh := make(chan wire.TrafficReport, 8)
	onlineCh := make(chan wire.TrafficReport, 8)
	writeMsg := func(_ context.Context, typ wire.Type, _ string, data any) error {
		if typ == wire.TypeTrafficReport {
			if r, ok := data.(wire.TrafficReport); ok {
				if r.Seq > 0 {
					select {
					case billingCh <- r:
					default:
					}
				} else {
					select {
					case onlineCh <- r:
					default:
					}
				}
			}
		}
		return nil
	}

	var wg sync.WaitGroup
	c.startTrafficSender(runCtx, sessCtx, &wg, 1, false, writeMsg, sessCancel, func() {})

	select {
	case bRep := <-billingCh:
		if len(bRep.Online) != 0 || bRep.OnlineSnapshot {
			sessCancel()
			wg.Wait()
			t.Fatalf("R2-09/N13: billing TrafficReport (seq=%d) must not attach Online users or set OnlineSnapshot=true, got online=%d snap=%v", bRep.Seq, len(bRep.Online), bRep.OnlineSnapshot)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("timed out waiting for billing TrafficReport")
	}

	select {
	case oRep := <-onlineCh:
		if oRep.Seq != 0 || len(oRep.Online) != 1 || !oRep.OnlineSnapshot {
			sessCancel()
			wg.Wait()
			t.Fatalf("R2-09/N13: expected separate Seq=0 online TrafficReport with OnlineSnapshot=true and 1 user, got seq=%d online=%d snap=%v", oRep.Seq, len(oRep.Online), oRep.OnlineSnapshot)
		}
	case <-time.After(2 * time.Second):
		sessCancel()
		wg.Wait()
		t.Fatalf("timed out waiting for separate Seq=0 online TrafficReport")
	}

	sessCancel()
	wg.Wait()

	// 验证 boundOnlineUsersToEnvelopeBudget 对超大在线集合按完整 Envelope 严格截断
	bigOnline := make([]wire.OnlineUser, 500)
	for i := range bigOnline {
		bigOnline[i] = wire.OnlineUser{
			UserID: int64(i + 1),
			IPs:    []string{"203.0.113.10", "203.0.113.11", "203.0.113.12"},
		}
	}
	bounded, truncated := boundOnlineUsersToEnvelopeBudget(bigOnline, 4096)
	if !truncated || len(bounded) == 0 || len(bounded) >= len(bigOnline) {
		t.Fatalf("R2-09: expected big online list truncated within 4096B budget, truncated=%v len=%d", truncated, len(bounded))
	}
	raw, _ := json.Marshal(wire.TrafficReport{Seq: 0, Time: time.Now().Unix(), Online: bounded})
	env, _ := json.Marshal(wire.Envelope{Type: wire.TypeTrafficReport, Data: raw})
	if len(env) > 4096 {
		t.Fatalf("R2-09: bounded online Envelope size %d exceeds 4096", len(env))
	}
}
