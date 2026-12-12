package nft

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type r4M04Runner struct {
	mu           sync.Mutex
	calls        int
	scripts      []string
	onCall       func(callIdx int, stdin string, args []string) ([]byte, error)
}

func (r *r4M04Runner) Run(_ context.Context, stdin string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls++
	idx := r.calls
	if stdin != "" {
		r.scripts = append(r.scripts, stdin)
	}
	fn := r.onCall
	r.mu.Unlock()
	if fn != nil {
		return fn(idx, stdin, args)
	}
	return nil, nil
}

// TestR4_M04_FlushFailureRecordsPendingAndBackoff 验证 R4-M04：
// 首次 list chain 探测成功（链存在），但随后执行 flush 脚本失败时，
// 必须记录失败计数与退避并保持 PortHopReconcilePending()=true，以便后台循环重试。
func TestR4_M04_FlushFailureRecordsPendingAndBackoff(t *testing.T) {
	var failFlush atomic.Bool
	failFlush.Store(true)
	runner := &r4M04Runner{
		onCall: func(_ int, stdin string, args []string) ([]byte, error) {
			if len(args) > 0 && args[0] == "list" {
				// 模拟内核存在残留 prerouting 链
				return []byte("table inet zproxy { chain prerouting {} }"), nil
			}
			if failFlush.Load() {
				return nil, errors.New("nft flush failed: netlink busy")
			}
			return nil, nil
		},
	}

	now := time.Unix(1_700_000_000, 0)
	var nowMu sync.Mutex
	m := NewWithRunner(runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	m.probeBackoffBase = 5 * time.Second
	m.probeBackoffMax = 30 * time.Second

	// 1. 首次空期望 SyncPortHops：探测到链存在，但 flush 失败
	if err := m.SyncPortHops(context.Background(), nil); err == nil {
		t.Fatalf("expected flush error")
	}
	st := m.PortHopStatus()
	if !st.Pending || st.Failures != 1 {
		t.Fatalf("R4-M04: expected Pending=true Failures=1 after flush failure, got %+v", st)
	}

	// 2. 退避窗口内重试应跳过执行
	reconciled, err := m.RetryPendingPortHops(context.Background())
	if err != nil || reconciled {
		t.Fatalf("expected backoff skip (reconciled=false, err=nil), got reconciled=%v err=%v", reconciled, err)
	}

	// 3. 推进时钟越过退避并恢复 runner → 重试成功完成对账
	nowMu.Lock()
	now = now.Add(6 * time.Second)
	nowMu.Unlock()
	failFlush.Store(false)

	reconciled, err = m.RetryPendingPortHops(context.Background())
	if err != nil || !reconciled {
		t.Fatalf("expected reconciled=true after retry success, got reconciled=%v err=%v", reconciled, err)
	}
	if m.PortHopReconcilePending() {
		t.Fatalf("expected pending=false after reconciliation")
	}
}

// TestR4_M04_RetryUsesLatestDesiredHopsAndNeverWipesNewRules 验证 R4-M04：
// 当旧空期望处于 pending 时，并发/随后 Apply 设置了非空 hops，
// RetryPendingPortHops 必须按最新期望应用，绝不得用旧空期望覆盖清除新规则。
func TestR4_M04_RetryUsesLatestDesiredHopsAndNeverWipesNewRules(t *testing.T) {
	failNonEmptyOnce := atomic.Bool{}
	failNonEmptyOnce.Store(true)
	runner := &r4M04Runner{
		onCall: func(_ int, stdin string, args []string) ([]byte, error) {
			if len(args) > 0 && args[0] == "list" {
				return nil, errors.New("nft list timeout")
			}
			if strings.Contains(stdin, "redirect to :18443") && failNonEmptyOnce.Swap(false) {
				return nil, errors.New("transient nft apply failure")
			}
			return nil, nil
		},
	}

	now := time.Unix(1_700_000_000, 0)
	m := NewWithRunner(runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	m.nowFn = func() time.Time { return now }
	m.probeBackoffBase = 2 * time.Second
	m.probeBackoffMax = 10 * time.Second

	// 1. 初始空期望探测失败，进入 pending
	_ = m.SyncPortHops(context.Background(), nil)
	if !m.PortHopReconcilePending() {
		t.Fatalf("expected pending after probe error")
	}

	// 2. 新配置下发非空 hops，但首次应用遇到瞬时错误
	want := []PortHopRule{{Tag: "hy2-1", PortStart: 20000, PortEnd: 20100, TargetPort: 18443}}
	if err := m.SyncPortHops(context.Background(), want); err == nil {
		t.Fatalf("expected transient apply failure")
	}
	if !m.PortHopReconcilePending() {
		t.Fatalf("R4-M04: expected pending after non-empty SyncPortHops apply failure")
	}

	// 3. 越过退避后执行 RetryPendingPortHops：必须应用最新的非空 hops（含 redirect to :18443），绝不能 flush 空规则
	now = now.Add(5 * time.Second)
	reconciled, err := m.RetryPendingPortHops(context.Background())
	if err != nil || !reconciled {
		t.Fatalf("expected reconciled=true on retry, got reconciled=%v err=%v", reconciled, err)
	}
	runner.mu.Lock()
	lastScript := ""
	if len(runner.scripts) > 0 {
		lastScript = runner.scripts[len(runner.scripts)-1]
	}
	runner.mu.Unlock()
	if !strings.Contains(lastScript, "redirect to :18443") {
		t.Fatalf("R4-M04: RetryPendingPortHops applied stale empty hops instead of latest desired hops; lastScript=%q", lastScript)
	}
}
