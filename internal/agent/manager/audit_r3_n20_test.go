package manager

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/wire"
)

type n20RunnerFunc func(ctx context.Context, stdin string, args ...string) ([]byte, error)

func (f n20RunnerFunc) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	return f(ctx, stdin, args...)
}

func TestN20PendingPortHopReconcileDrivenByLoopAndVisibleStatus(t *testing.T) {
	var probeAttempts atomic.Int32
	var flushed atomic.Bool

	nftMgr := nft.NewWithRunner(n20RunnerFunc(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "list" && args[1] == "chain" {
			if probeAttempts.Add(1) == 1 {
				// 首次探测失败（临时权限故障）
				return nil, nft.ErrNoPermission
			}
			// 恢复后探测发现残留 prerouting 链
			return []byte("table inet zproxy { chain prerouting { udp dport 20000-20010 redirect to :18106 } }\n"), nil
		}
		if strings.Contains(stdin, "flush chain inet zproxy prerouting") {
			flushed.Store(true)
		}
		return nil, nil
	}), slog.Default())

	m := New(t.TempDir(), slog.Default())
	defer m.Close()
	m.nftMgr = nftMgr
	m.portHopTickDur = 20 * time.Millisecond

	var warnNotified atomic.Int32
	m.SetOnRuntimeWarnChange(func() {
		warnNotified.Add(1)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. 首次空配置 Apply：探测失败 -> 结果与 CurrentConfigResult 必须包含可见 nft:port_hops 待对账告警，且启动后台维护循环
	res := m.Apply(ctx, wire.ConfigApply{Revision: 1})
	foundWarn := false
	for _, e := range res.Errors {
		if e.Tag == "nft:port_hops" && strings.Contains(e.Error, "reconciliation pending") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected visible nft:port_hops pending warning in Apply result, got %+v", res.Errors)
	}
	if !m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop to be running when reconciliation is pending")
	}
	curRes, ok := m.CurrentConfigResult()
	if !ok {
		t.Fatalf("expected CurrentConfigResult ok=true")
	}
	foundCurWarn := false
	for _, e := range curRes.Errors {
		if e.Tag == "nft:port_hops" {
			foundCurWarn = true
		}
	}
	if !foundCurWarn {
		t.Fatalf("expected visible nft:port_hops warning in CurrentConfigResult, got %+v", curRes.Errors)
	}

	// 2. 无需再次调用 Apply，维护循环到期后自动重试并清理残留链、通知告警清除并自动休眠退出
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if flushed.Load() && !m.nftMgr.PortHopReconcilePending() && !m.portHopLoop.Running() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !flushed.Load() {
		t.Fatalf("expected background maintenance loop to retry and flush stale prerouting chain")
	}
	if m.nftMgr.PortHopReconcilePending() {
		t.Fatalf("expected PortHopReconcilePending=false after flush")
	}
	if m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop to auto-sleep after reconciliation succeeded")
	}
	if warnNotified.Load() == 0 {
		t.Fatalf("expected onRuntimeWarnChange notified when pending reconciliation cleared")
	}
	curRes2, _ := m.CurrentConfigResult()
	for _, e := range curRes2.Errors {
		if e.Tag == "nft:port_hops" {
			t.Fatalf("expected nft:port_hops warning cleared after reconciliation, got %+v", curRes2.Errors)
		}
	}
}
