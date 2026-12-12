package stats

import (
	"testing"
)

// TestCORE09_CounterRefreshesAfterIdleEviction 验证长空闲连接条目被 Snapshot 回收后，
// Counter 再次写入时自动刷新底层指针并恢复零查表热路径，且正确记录流量与峰值。
func TestCORE09_CounterRefreshesAfterIdleEviction(t *testing.T) {
	s := New()
	h := s.GetCounter(42, "in-1")
	orig := h.c.Load()
	if orig == nil {
		t.Fatalf("expected non-nil counter")
	}

	// 连续两次空 Snapshot 触发 idleTicks >= 2 回收
	_ = s.Snapshot()
	_ = s.Snapshot()
	if !orig.deleted.Load() {
		t.Fatalf("expected orig counter to be marked deleted after 2 idle snapshots")
	}

	h.AddUp(1024)
	h.AddDown(2048)

	cur := h.c.Load()
	if cur == nil || cur == orig || cur.deleted.Load() {
		t.Fatalf("CORE-09: expected Counter to refresh pointer to a new live counter (orig=%p cur=%p)", orig, cur)
	}

	items := s.Snapshot()
	if len(items) != 1 || items[0].Up != 1024 || items[0].Down != 2048 {
		t.Fatalf("CORE-09: unexpected snapshot items: %+v", items)
	}
}
