package server

import (
	"fmt"
	"testing"
	"time"
)

// TestL02_LoginAuditThrottlerFullCapacityFastPathAndBudgetedEviction 验证 L02：
// 1. 满容量时命中已有键走 O(1) 快路径，不触发全表扫描清理；
// 2. 满容量新增键按最旧 lastSeen（LRU 尾部）在 O(1) 淘汰，且长度始终不超过 maxKeys；
// 3. 过期淘汰按固定预算（loginAuditPruneBudget）分摊执行，不在单次调用内全表扫描。
func TestL02_LoginAuditThrottlerFullCapacityFastPathAndBudgetedEviction(t *testing.T) {
	const maxKeys = 64
	win := 5 * time.Minute
	th := newLoginAuditThrottler(win, maxKeys)
	base := time.Unix(1_700_000_000, 0)

	// 填满容量
	for i := 0; i < maxKeys; i++ {
		emit, sup := th.Allow(fmt.Sprintf("k-%03d", i), base.Add(time.Duration(i)*time.Second))
		if !emit || sup != 0 {
			t.Fatalf("seed %d: emit=%v sup=%d, want true/0", i, emit, sup)
		}
	}
	if len(th.entries) != maxKeys {
		t.Fatalf("len(entries) = %d, want %d", len(th.entries), maxKeys)
	}

	// 1. 推进到超过 window 后，命中已有键 k-000：
	//    快路径不得在命中分支执行全表清理（在旧代码上此处会全表清理所有 64 项，导致 len 骤降为 1）。
	tHit := base.Add(win + 2*time.Minute)
	emit, sup := th.Allow("k-000", tHit)
	if !emit || sup != 0 {
		t.Fatalf("hit existing after window: emit=%v sup=%d, want true/0", emit, sup)
	}
	if len(th.entries) != maxKeys {
		t.Fatalf("existing-key hit should take O(1) fast path without full-table prune: len=%d, want %d", len(th.entries), maxKeys)
	}
	if th.head == nil || th.head.key != "k-000" {
		t.Fatalf("expected k-000 moved to head, got %v", th.head)
	}

	// 2. 插入 1 个新键：按固定预算（loginAuditPruneBudget=8）从尾部最多清理 8 个过期项，
	//    不会一次性清完剩余 63 个过期项（旧代码会全表清空）。
	emit, _ = th.Allow("k-new-1", tHit.Add(time.Second))
	if !emit {
		t.Fatalf("new key should emit")
	}
	wantAfterBudget := maxKeys - loginAuditPruneBudget + 1
	if len(th.entries) != wantAfterBudget {
		t.Fatalf("budgeted prune len(entries) = %d, want %d (budget=%d)", len(th.entries), wantAfterBudget, loginAuditPruneBudget)
	}

	// 3. 验证满容量且全部新鲜时，新键淘汰的是最久未见的尾部键，并保持容量上限。
	th2 := newLoginAuditThrottler(win, 4)
	for i := 0; i < 4; i++ {
		th2.Allow(fmt.Sprintf("a-%d", i), base.Add(time.Duration(i)*time.Second))
	}
	// 刷新 a-0 使其移到头部，此时最旧的应是 a-1
	emit, _ = th2.Allow("a-0", base.Add(10*time.Second))
	if emit {
		t.Fatalf("a-0 within window should be suppressed")
	}
	th2.Allow("a-4", base.Add(11*time.Second))
	if len(th2.entries) != 4 {
		t.Fatalf("len(th2.entries) = %d, want 4", len(th2.entries))
	}
	if _, exists := th2.entries["a-1"]; exists {
		t.Fatalf("expected oldest key a-1 to be evicted")
	}
	if _, exists := th2.entries["a-0"]; !exists {
		t.Fatalf("expected recently-hit key a-0 to remain")
	}

	// 4. Reset 清空 map 与链表
	th2.Reset()
	if len(th2.entries) != 0 || th2.head != nil || th2.tail != nil {
		t.Fatalf("Reset did not clear entries/head/tail")
	}
}

// TestCross1_X10_3_BudgetedPruneNotBlockedBySuppressedTail 验证 X10.3：
// 当链表尾部存在已过 window、未到 staleTTL 且 suppressed > 0 的条目时，
// 预算扫描不得被该尾部条目阻断，必须继续向前回收可清理的过期条目（仍受 budget 约束）。
func TestCross1_X10_3_BudgetedPruneNotBlockedBySuppressedTail(t *testing.T) {
	win := 5 * time.Minute
	th := newLoginAuditThrottler(win, 64)
	base := time.Unix(1_700_000_000, 0)

	// 1. 插入最旧尾部键 tail-sup，并再命中一次使其 suppressed = 1
	th.Allow("tail-sup", base)
	emit, _ := th.Allow("tail-sup", base.Add(1*time.Second))
	if emit {
		t.Fatalf("expected second hit on tail-sup within window to be suppressed")
	}

	// 2. 插入 4 个较新但随后也会超过 window 的可回收键（suppressed == 0）
	for i := 0; i < 4; i++ {
		th.Allow(fmt.Sprintf("clean-%d", i), base.Add(time.Duration(10+i)*time.Second))
	}
	if th.tail == nil || th.tail.key != "tail-sup" {
		t.Fatalf("expected tail-sup at tail, got %v", th.tail)
	}

	// 3. 推进到超过 window 但小于 staleTTL（30m），插入新键触发预算清理
	tLater := base.Add(win + 2*time.Minute)
	th.Allow("new-key", tLater)

	// tail-sup 仍有 suppressed=1 且未过 staleTTL，应被保留；
	// 其前方的 clean-0..3 已过 window 且 suppressed==0，必须被回收（旧代码会在 tail-sup 处直接 break 导致全部残留）。
	if _, ok := th.entries["tail-sup"]; !ok {
		t.Fatalf("expected tail-sup with pending suppressed count to be preserved before staleTTL")
	}
	for i := 0; i < 4; i++ {
		k := fmt.Sprintf("clean-%d", i)
		if _, ok := th.entries[k]; ok {
			t.Fatalf("expected expired clean entry %q ahead of suppressed tail to be pruned (X10.3)", k)
		}
	}
}

func BenchmarkLoginAuditThrottlerFullCapacityHit(b *testing.B) {
	th := newLoginAuditThrottler(5*time.Minute, loginAuditThrottleMaxKeys)
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < loginAuditThrottleMaxKeys; i++ {
		th.Allow(fmt.Sprintf("auth.login_failed|10.0.%d.%d|rate_limited", i/256, i%256), base)
	}
	hotKey := "auth.login_failed|10.0.0.1|rate_limited"
	now := base.Add(time.Minute)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		th.Allow(hotKey, now)
	}
}

func BenchmarkLoginAuditThrottlerFullCapacityChurn(b *testing.B) {
	th := newLoginAuditThrottler(5*time.Minute, loginAuditThrottleMaxKeys)
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < loginAuditThrottleMaxKeys; i++ {
		th.Allow(fmt.Sprintf("seed-%d", i), base)
	}
	keys := make([]string, 1024)
	for i := range keys {
		keys[i] = fmt.Sprintf("churn-%d", i)
	}
	now := base.Add(time.Minute)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		th.Allow(keys[i&1023], now)
	}
}
