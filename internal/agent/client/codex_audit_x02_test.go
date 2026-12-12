package client

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/logreport"
	"zproxy/internal/agent/manager"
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
