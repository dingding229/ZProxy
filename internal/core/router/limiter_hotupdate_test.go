package router

import (
	"context"
	"testing"
	"time"

	"zproxy/internal/core"
)

// TestLimitTableHotEnableOnExistingConn 验证：
// 连接在用户未限速（rate=0）时建立并持有桶引用 -> 之后热更新启用限速 -> 旧连接立刻受限，且并发上限生效。
func TestLimitTableHotEnableOnExistingConn(t *testing.T) {
	tbl := newLimitTable()

	// 1. 初始不限速
	tbl.ApplyInbound("socks-1", []core.User{
		{ID: 101, RateUpBps: 0, RateDownBps: 0, MaxConns: 0},
	})

	// 2. 模拟连接建立时取出桶引用
	e := tbl.getOrCreate(LimitKey{UserID: 101, InboundTag: "socks-1"})
	upBucket := &e.up
	downBucket := &e.down

	ctx := context.Background()
	t0 := time.Now()
	if err := upBucket.WaitN(ctx, 1<<20); err != nil {
		t.Fatalf("unlimited WaitN failed: %v", err)
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("unlimited WaitN blocked unexpectedly: %v", d)
	} else if d > 50*time.Millisecond {
		t.Logf("unlimited WaitN took %v under load", d)
	}

	// 3. 在线热更新启用限速（10 KB/s，burst=2500 B）与并发上限（3）
	tbl.ApplyInbound("socks-1", []core.User{
		{ID: 101, RateUpBps: 10_000, RateDownBps: 10_000, MaxConns: 3},
	})

	if got := e.maxConns.Load(); got != 3 {
		t.Fatalf("expected existing entry maxConns=3, got %d", got)
	}
	if got := upBucket.Rate(); got != 10_000 {
		t.Fatalf("expected existing upBucket rate=10000, got %d", got)
	}
	if got := downBucket.Rate(); got != 10_000 {
		t.Fatalf("expected existing downBucket rate=10000, got %d", got)
	}

	// 4. 旧连接持有的桶立刻受限：消耗 5000 B（超过 2500 B burst 2500 B -> 需等待约 250ms）
	t1 := time.Now()
	if err := upBucket.WaitN(ctx, 5000); err != nil {
		t.Fatalf("rate-limited WaitN failed: %v", err)
	}
	elapsed := time.Since(t1)
	if elapsed < 180*time.Millisecond {
		t.Fatalf("expected existing connection bucket to throttle >=180ms, got %v", elapsed)
	}
}
