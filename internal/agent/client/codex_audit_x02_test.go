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

	"zproxy/internal/agent/logreport"
	"zproxy/internal/agent/manager"
	"zproxy/internal/core"
	"zproxy/internal/wire"
)

// TestCodexAudit_X02_AuxReportWorkerAbortsOnWriteErrAndRequeues 验证 X02：
// 1. startAuxReportWorker 任一路 writeMsg 失败时，必须调用 sessCancel()+closeAbort() 触发重连并放回已消费数据；
// 2. Manager.RequeueIPBlockReport 在 ip_block.report 发送失败放回后，下次 CollectIPBlockReport 不会丢失增量。
func TestCodexAudit_X02_AuxReportWorkerAbortsOnWriteErrAndRequeues(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := manager.New(t.TempDir(), log)
	defer mgr.Close()

	// 1. 验证 RequeueIPBlockReport + CollectIPBlockReport 合并保留增量
	mgr.RequeueIPBlockReport(wire.IPBlockReport{
		Time: 1000,
		Hits: []wire.IPBlockHit{{EntryID: 7, Count: 3, Packets: 12, LastSeen: 1000}},
		Failures: []wire.IPBlockAuthFails{
			{IP: "203.0.113.9", Count: 4, Ports: []int{443}},
		},
	})
	mgr.RequeueIPBlockReport(wire.IPBlockReport{
		Time: 1005,
		Hits: []wire.IPBlockHit{{EntryID: 7, Count: 2, Packets: 8, LastSeen: 1005}},
		Failures: []wire.IPBlockAuthFails{
			{IP: "203.0.113.9", Count: 1, Ports: []int{80, 443}},
		},
	})
	rep, ok := mgr.CollectIPBlockReport(context.Background())
	if !ok {
		t.Fatal("expected requeued IPBlockReport to be returned by CollectIPBlockReport")
	}
	if len(rep.Hits) != 1 || rep.Hits[0].EntryID != 7 || rep.Hits[0].Count != 5 || rep.Hits[0].Packets != 20 {
		t.Fatalf("unexpected merged hits: %+v", rep.Hits)
	}
	if len(rep.Failures) != 1 || rep.Failures[0].IP != "203.0.113.9" || rep.Failures[0].Count != 5 || len(rep.Failures[0].Ports) != 2 {
		t.Fatalf("unexpected merged failures: %+v", rep.Failures)
	}
	// 再次采集应为空
	if _, ok2 := mgr.CollectIPBlockReport(context.Background()); ok2 {
		t.Fatal("expected empty report after draining requeued deltas")
	}

	// 2. 验证 startAuxReportWorker 写失败时触发 sessCancel + closeAbort 并放回 logReporter 批次
	lr := logreport.New(100)
	now := time.Now().Unix()
	lr.Record(wire.LogReportItem{
		Level:     "warn",
		Component: "test",
		Message:   "boom",
		Detail:    "detail",
		Count:     1,
		FirstAt:   now,
		LastAt:    now,
	})

	c := &Client{
		mgr:         mgr,
		log:         log,
		logReporter: lr,
	}
	runCtx := context.Background()
	sessCtx, sessCancel := context.WithCancel(runCtx)
	var aborted atomic.Bool
	var wg sync.WaitGroup
	writeErr := func(_ context.Context, _ wire.Type, _ string, _ any) error {
		return errors.New("broken pipe")
	}
	c.startAuxReportWorker(
		runCtx, sessCtx, &wg,
		[]string{wire.CapLogReport},
		true, true,
		writeErr,
		sessCancel,
		func() { aborted.Store(true) },
	)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		sessCancel()
		t.Fatal("startAuxReportWorker did not exit after write failure")
	}

	if sessCtx.Err() == nil {
		t.Fatal("expected sessCancel() to be called on write failure")
	}
	if !aborted.Load() {
		t.Fatal("expected closeAbort() to be called on write failure")
	}
	// 验证失败的日志批次已被放回
	items, _, _ := lr.DrainBatch(logreport.MaxBatchEncodedBytes)
	if len(items) != 1 || items[0].Message != "boom" {
		t.Fatalf("expected failed log batch to be requeued, got %+v", items)
	}
}

// TestFinal_A05_StandaloneReportWorkersReconnectAndRequeue 验证 A05：
// 4 个独立上报协程（startOnlineIPWorker、startIPBlockReportWorker、startIPListReportWorker、startPortGuardReportWorker）
// 在 writeMsg 失败且会话未结束时，均触发 sessCancel()+closeAbort() 重连，且已消费的增量通过 requeue 保留不丢失。
func TestFinal_A05_StandaloneReportWorkersReconnectAndRequeue(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	writeErr := func(_ context.Context, _ wire.Type, _ string, _ any) error {
		return errors.New("ws write timeout")
	}

	waitExit := func(t *testing.T, wg *sync.WaitGroup, cancel context.CancelFunc, name string) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("%s did not exit after write failure", name)
		}
	}

	// 1. startPortGuardReportWorker（初始状态写失败 + 丢包增量放回）
	t.Run("port_guard_worker", func(t *testing.T) {
		t.Setenv("ZPROXY_PORTGUARD_DROP_SEC", "1")
		mgr := manager.New(t.TempDir(), log)
		defer mgr.Close()

		// 验证 RequeuePortGuardDrops 合并与保留
		mgr.RequeuePortGuardDrops([]wire.PortGuardDrop{{Proto: "tcp", Port: 22, IP: "1.2.3.4", Count: 3, Time: 100}})
		mgr.RequeuePortGuardDrops([]wire.PortGuardDrop{{Proto: "tcp", Port: 22, IP: "1.2.3.4", Count: 2, Time: 105}})
		rep := mgr.CollectPortGuardReport(true)
		if len(rep.Drops) != 1 || rep.Drops[0].Count != 5 || rep.Drops[0].Time != 105 {
			t.Fatalf("unexpected merged portguard drops: %+v", rep.Drops)
		}

		// 验证 initial 写失败立即触发重连
		c := &Client{mgr: mgr, log: log}
		runCtx := context.Background()
		sessCtx, sessCancel := context.WithCancel(runCtx)
		var aborted atomic.Bool
		var wg sync.WaitGroup
		c.startPortGuardReportWorker(runCtx, sessCtx, &wg, writeErr, sessCancel, func() { aborted.Store(true) })
		waitExit(t, &wg, sessCancel, "startPortGuardReportWorker")
		if sessCtx.Err() == nil || !aborted.Load() {
			t.Fatalf("expected sessCancel+closeAbort on port_guard write failure, err=%v aborted=%v", sessCtx.Err(), aborted.Load())
		}

		// 验证 drop 周期上报写失败触发重连并放回 Drops
		mgr.RequeuePortGuardDrops([]wire.PortGuardDrop{{Proto: "udp", Port: 443, IP: "5.6.7.8", Count: 7, Time: 200}})
		sessCtx2, sessCancel2 := context.WithCancel(runCtx)
		var aborted2 atomic.Bool
		var calls atomic.Int32
		failSecond := func(_ context.Context, _ wire.Type, _ string, _ any) error {
			if calls.Add(1) == 1 {
				return nil // initial ok
			}
			return errors.New("broken pipe")
		}
		var wg2 sync.WaitGroup
		c.startPortGuardReportWorker(runCtx, sessCtx2, &wg2, failSecond, sessCancel2, func() { aborted2.Store(true) })
		waitExit(t, &wg2, sessCancel2, "startPortGuardReportWorker(drops)")
		if sessCtx2.Err() == nil || !aborted2.Load() {
			t.Fatalf("expected sessCancel+closeAbort on port_guard drops write failure")
		}
		after := mgr.CollectPortGuardReport(true)
		if len(after.Drops) != 1 || after.Drops[0].Count != 7 {
			t.Fatalf("expected port_guard drops to be requeued on write failure, got %+v", after.Drops)
		}
	})

	// 2. startIPListReportWorker（初始状态写失败触发重连并重置发送态）
	t.Run("ip_list_worker", func(t *testing.T) {
		t.Setenv("ZPROXY_IPLIST_REPORT_SEC", "1")
		mgr := manager.New(t.TempDir(), log)
		defer mgr.Close()

		c := &Client{mgr: mgr, log: log}
		runCtx := context.Background()
		sessCtx, sessCancel := context.WithCancel(runCtx)
		var aborted atomic.Bool
		var wg sync.WaitGroup
		c.startIPListReportWorker(runCtx, sessCtx, &wg, writeErr, sessCancel, func() { aborted.Store(true) })
		waitExit(t, &wg, sessCancel, "startIPListReportWorker")
		if sessCtx.Err() == nil || !aborted.Load() {
			t.Fatalf("expected sessCancel+closeAbort on ip_list write failure, err=%v aborted=%v", sessCtx.Err(), aborted.Load())
		}
		// 写失败后 RequeueIPListReport 重置了 lastSentState，下次 CollectIPListReport(false) 仍会重新上报
		if _, ok := mgr.CollectIPListReport(false); !ok {
			t.Fatal("expected IPListReport to be re-collected after requeue on write failure")
		}
	})

	// 3. startIPBlockReportWorker（写失败触发重连并放回增量）
	t.Run("ip_block_worker", func(t *testing.T) {
		t.Setenv("ZPROXY_IPBLOCK_REPORT_SEC", "1")
		mgr := manager.New(t.TempDir(), log)
		defer mgr.Close()
		mgr.RequeueIPBlockReport(wire.IPBlockReport{
			Time: 1000,
			Hits: []wire.IPBlockHit{{EntryID: 9, Count: 4, Packets: 10, LastSeen: 1000}},
		})

		c := &Client{mgr: mgr, log: log}
		runCtx := context.Background()
		sessCtx, sessCancel := context.WithCancel(runCtx)
		var aborted atomic.Bool
		var wg sync.WaitGroup
		c.startIPBlockReportWorker(runCtx, sessCtx, &wg, writeErr, sessCancel, func() { aborted.Store(true) })
		waitExit(t, &wg, sessCancel, "startIPBlockReportWorker")
		if sessCtx.Err() == nil || !aborted.Load() {
			t.Fatalf("expected sessCancel+closeAbort on ip_block write failure, err=%v aborted=%v", sessCtx.Err(), aborted.Load())
		}
		rep, ok := mgr.CollectIPBlockReport(context.Background())
		if !ok || len(rep.Hits) != 1 || rep.Hits[0].Count != 4 {
			t.Fatalf("expected IPBlockReport to be requeued on write failure, got ok=%v rep=%+v", ok, rep)
		}
	})

	// 4. startOnlineIPWorker（写失败触发重连）
	t.Run("online_ip_worker", func(t *testing.T) {
		t.Setenv("ZPROXY_ONLINE_IP_REPORT_SEC", "1")
		mgr := manager.New(t.TempDir(), log)
		defer mgr.Close()
		// 注册一条活跃连接让 CollectOnlineIPReport 非空
		ent := mgr.Tracker().Register(core.Metadata{
			Inbound: "s5",
			UserID:  42,
			Network: "tcp",
			Source:  netip.MustParseAddrPort("198.51.100.7:12345"),
		}, nil)
		defer mgr.Tracker().Unregister(ent.ID)

		c := &Client{mgr: mgr, log: log}
		runCtx := context.Background()
		sessCtx, sessCancel := context.WithCancel(runCtx)
		var aborted atomic.Bool
		var wg sync.WaitGroup
		c.startOnlineIPWorker(runCtx, sessCtx, &wg, writeErr, sessCancel, func() { aborted.Store(true) })
		waitExit(t, &wg, sessCancel, "startOnlineIPWorker")
		if sessCtx.Err() == nil || !aborted.Load() {
			t.Fatalf("expected sessCancel+closeAbort on online_ip write failure, err=%v aborted=%v", sessCtx.Err(), aborted.Load())
		}
	})
}
