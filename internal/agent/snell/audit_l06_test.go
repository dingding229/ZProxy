package snell

import (
	"os"
	"path/filepath"
	"testing"
)

func TestL06SlotAllocatorRollbackOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	// 将 audit-slots.json 占位为非空目录，使持久化必然失败
	blocker := filepath.Join(dir, "snell", "audit-slots.json", "blocker")
	if err := os.MkdirAll(blocker, 0o755); err != nil {
		t.Fatal(err)
	}

	a := NewSlotAllocator(dir)
	if _, err := a.Allocate("snell-1", 100); err == nil {
		t.Fatalf("expected Allocate to return error when persisting audit-slots.json fails")
	}

	// 验证内存分配已被撤销，未泄漏槽位
	a.mu.Lock()
	byKeyLen := len(a.byKey)
	usedLen := len(a.used)
	a.mu.Unlock()
	if byKeyLen != 0 || usedLen != 0 {
		t.Fatalf("expected in-memory slot allocation rolled back, got byKey=%d used=%d", byKeyLen, usedLen)
	}
}

func TestL06SlotAllocatorReclaimUnused(t *testing.T) {
	dir := t.TempDir()
	a := NewSlotAllocator(dir)

	s1, err := a.Allocate("snell-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := a.Allocate("snell-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	s3, err := a.Allocate("snell-2", 3)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Slot == s2.Slot || s2.Slot == s3.Slot {
		t.Fatalf("expected distinct slots, got %d %d %d", s1.Slot, s2.Slot, s3.Slot)
	}

	// 仅保留 snell-1:2，安全回收另外两个槽位
	reclaimed, err := a.ReclaimUnused(map[string]struct{}{
		slotKey("snell-1", 2): {},
	})
	if err != nil {
		t.Fatalf("ReclaimUnused: %v", err)
	}
	if reclaimed != 2 {
		t.Fatalf("expected 2 reclaimed slots, got %d", reclaimed)
	}

	// 重启重新加载，确认磁盘上也仅剩 snell-1:2
	a2 := NewSlotAllocator(dir)
	a2.mu.Lock()
	gotLen := len(a2.byKey)
	gotSlot2 := a2.byKey[slotKey("snell-1", 2)]
	a2.mu.Unlock()
	if gotLen != 1 || gotSlot2 != s2.Slot {
		t.Fatalf("expected only snell-1:2 persisted with slot %d, got len=%d slot=%d", s2.Slot, gotLen, gotSlot2)
	}
}
