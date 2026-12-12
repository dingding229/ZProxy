package nft

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestR221ProbeErrorKeepsPendingAndRetriesWithBackoff(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var calls []fakeCall
	probeMode := "perm" // "perm" -> "timeout" -> "stale_exists"

	m := NewWithRunner(runnerFunc(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		calls = append(calls, fakeCall{stdin: stdin, args: append([]string(nil), args...)})
		if len(args) >= 2 && args[0] == "list" && args[1] == "chain" {
			switch probeMode {
			case "perm":
				return nil, ErrNoPermission
			case "timeout":
				return nil, context.DeadlineExceeded
			case "stale_exists":
				return []byte("table inet zproxy { chain prerouting { udp dport 20000-20010 redirect to :18106 } }\n"), nil
			}
		}
		return nil, nil
	}), nil)
	m.nowFn = func() time.Time { return now }
	m.probeBackoffBase = 5 * time.Second
	m.probeBackoffMax = 30 * time.Second

	ctx := context.Background()

	// 1. 首次探测遇到权限错误：不得标记已对账（旧代码会直接置 portHopsReconciled=true 并返回 nil）
	if err := m.SyncPortHops(ctx, nil); !errors.Is(err, ErrNoPermission) {
		t.Fatalf("expected ErrNoPermission on first probe, got: %v", err)
	}
	if m.portHopsReconciled {
		t.Fatalf("portHopsReconciled must remain false after ErrNoPermission")
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 nft call, got %d", len(calls))
	}

	// 2. 退避窗口内（+3s < 5s）再次调用：走退避跳过，不触发 nft，仍保持未对账
	now = now.Add(3 * time.Second)
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("expected nil during backoff window, got: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected no nft call during backoff window, got %d", len(calls))
	}
	if m.portHopsReconciled {
		t.Fatalf("portHopsReconciled must remain false during backoff")
	}

	// 3. 超过第 1 次退避（+2s -> 共 5s），第 2 次探测遇到超时：仍保持未对账且退避翻倍至 10s
	now = now.Add(2 * time.Second)
	probeMode = "timeout"
	if err := m.SyncPortHops(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on second probe, got: %v", err)
	}
	if len(calls) != 2 || m.portHopsReconciled {
		t.Fatalf("expected 2 calls and reconciled=false, got calls=%d reconciled=%v", len(calls), m.portHopsReconciled)
	}

	// +9s 仍在 10s 退避窗口内 -> 跳过
	now = now.Add(9 * time.Second)
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("expected nil during 10s backoff, got: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected still 2 calls during 10s backoff, got %d", len(calls))
	}

	// 4. 权限恢复且超过 10s 退避：探测发现残留 prerouting 链 -> 执行 flush 清理并标记已对账
	now = now.Add(1 * time.Second)
	probeMode = "stale_exists"
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("expected stale chain flush to succeed after recovery, got: %v", err)
	}
	if !m.portHopsReconciled {
		t.Fatalf("expected portHopsReconciled=true after flushing stale chain")
	}
	if len(calls) != 4 || !strings.Contains(calls[3].stdin, "flush chain inet zproxy prerouting") {
		t.Fatalf("expected probe + flush (4 total calls), got %d calls: %+v", len(calls), calls)
	}

	// 5. 已对账后再次空同步：走快路径不再调用 nft
	now = now.Add(1 * time.Hour)
	if err := m.SyncPortHops(ctx, nil); err != nil {
		t.Fatalf("fast-path after reconcile: %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("expected no extra calls after reconcile, got %d", len(calls))
	}
}

func TestR221ExplicitNotFoundReconcilesImmediately(t *testing.T) {
	for _, msg := range []string{
		"nft list chain inet zproxy prerouting: Error: No such file or directory",
		"nft list chain inet zproxy prerouting: chain prerouting does not exist",
	} {
		var calls int
		m := NewWithRunner(runnerFunc(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			calls++
			return nil, errors.New(msg)
		}), nil)
		if err := m.SyncPortHops(context.Background(), nil); err != nil {
			t.Fatalf("explicit not-found (%q) should return nil, got: %v", msg, err)
		}
		if !m.portHopsReconciled {
			t.Fatalf("explicit not-found (%q) should mark reconciled=true", msg)
		}
		// 第二次走快路径
		if err := m.SyncPortHops(context.Background(), nil); err != nil {
			t.Fatalf("second call: %v", err)
		}
		if calls != 1 {
			t.Fatalf("expected 1 probe call total, got %d", calls)
		}
	}
}
