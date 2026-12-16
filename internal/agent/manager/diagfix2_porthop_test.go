package manager

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zproxy/internal/agent/nft"
	"zproxy/internal/wire"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDiagfix2B1_PortHopRetryDeduplicatesSameWarnAndLogsRecovery(t *testing.T) {
	var attempts atomic.Int32
	var failUntil atomic.Int32
	failUntil.Store(4) // 前 4 次都失败，第 5 次恢复成功

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	nftMgr := nft.NewWithRunner(n20RunnerFunc(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		n := attempts.Add(1)
		if n <= failUntil.Load() {
			return nil, errors.New("nft apply failed: transient netlink error")
		}
		return nil, nil
	}), logger)
	// 让退避足够短以便快速触发多次重试
	nftMgr.SetPortHopBackoffForTest(15*time.Millisecond, 25*time.Millisecond)

	m := New(t.TempDir(), logger)
	defer m.Close()
	m.nftMgr = nftMgr
	m.portHopTickDur = 15 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 先制造一次带端口跳跃规则的失败以进入待重试状态
	_ = nftMgr.SyncPortHops(ctx, []nft.PortHopRule{
		{Tag: "hy2-demo", PortStart: 20000, PortEnd: 20010, TargetPort: 18443},
	})
	if !nftMgr.PortHopReconcilePending() {
		t.Fatalf("expected PortHopReconcilePending=true")
	}
	m.startPortHopReconcileLoop(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for m.nftMgr.PortHopReconcilePending() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if m.nftMgr.PortHopReconcilePending() {
		t.Fatalf("expected port hop retry to recover before deadline")
	}

	logs := logBuf.String()
	warnCount := strings.Count(logs, "retry pending nft port hops failed")
	if warnCount != 1 {
		t.Fatalf("expected exactly 1 WARN for repeated identical port hop retry error, got %d; logs:\n%s", warnCount, logs)
	}
	if !strings.Contains(logs, "nft port hop stale chain reconciliation completed") {
		t.Fatalf("expected recovery INFO log, got:\n%s", logs)
	}
}

func TestDiagfix2B1_EmptyPortHopsNoNFTProducesNoLoopOrWarn(t *testing.T) {
	// 隔离宿主机 PATH 中的真实 nft（如 CI 的非 root ubuntu 环境），确保 snell-audit 等 Apply 路径组件
	// 均按「nft 不存在」(exec.ErrNotFound) 行为执行，不依赖运行机器是否安装 nft 或是否 root。
	t.Setenv("PATH", t.TempDir())

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	nftMgr := nft.NewWithRunner(n20RunnerFunc(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, nft.ErrUnavailable
	}), logger)

	m := New(t.TempDir(), logger)
	defer m.Close()
	m.nftMgr = nftMgr
	m.portHopTickDur = 10 * time.Millisecond

	res := m.Apply(context.Background(), wire.ConfigApply{Revision: 1})
	if !res.OK || len(res.Errors) != 0 {
		t.Fatalf("expected clean Apply without port hops and without nft, got %+v", res)
	}
	if m.nftMgr.PortHopReconcilePending() {
		t.Fatalf("expected PortHopReconcilePending=false")
	}
	if m.portHopLoop.Running() {
		t.Fatalf("expected portHopLoop not running")
	}
	if logBuf.String() != "" {
		t.Fatalf("expected no WARN logs, got:\n%s", logBuf.String())
	}
}
