package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/wire"
)

func TestM27PortGuardDisablePersistFailureWritesSafeOffAndDistinguishesStates(t *testing.T) {
	dir := t.TempDir()
	r := &scriptFakeNFTRunner{}
	m := newTestPortGuardManager(t, dir, r, []int{22})
	defer m.stopPortGuardLoop()

	// 1. 先正常开启并确认（portguard.json 落盘 active）
	apply1 := wire.PortGuardApply{
		Enabled:    true,
		Revision:   1,
		Confirmed:  false,
		ConfirmSec: 60,
		SSHPorts:   []int{22},
	}
	m.ApplyPortGuard(context.Background(), apply1)
	apply1.Confirmed = true
	m.ApplyPortGuard(context.Background(), apply1)

	repActive := m.CollectPortGuardReport(false)
	if repActive.State != "active" || repActive.KernelState != "active" || repActive.PersistedState != "active" {
		t.Fatalf("expected active/active/active, got %+v", repActive)
	}

	// 2. 注入持久化失败：把 portguard.json 替换成非空目录，保留 portguard.safe-off 可写
	stateFile := portGuardStatePath(dir)
	savedActiveJSON, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read active state: %v", err)
	}
	if err := os.Remove(stateFile); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stateFile, "blocker"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 3. 下发关闭：写 portguard.json 失败，但必须写独立安全标记 portguard.safe-off、内核删表(off)、上报 error + persist_error + persisted_state=active
	m.ApplyPortGuard(context.Background(), wire.PortGuardApply{
		Enabled:  false,
		Revision: 2,
	})

	repAfter := m.CollectPortGuardReport(false)
	if repAfter.State != "error" {
		t.Fatalf("expected State=error when disable persist fails, got %+v", repAfter)
	}
	if !strings.Contains(repAfter.PersistError, "persist_failed") {
		t.Fatalf("expected PersistError to contain persist_failed, got %+v", repAfter)
	}
	if repAfter.KernelState != "off" {
		t.Fatalf("expected KernelState=off (fail-open table removed), got %+v", repAfter)
	}
	if repAfter.PersistedState != "active" {
		t.Fatalf("expected PersistedState=active (old disk state), got %+v", repAfter)
	}
	if _, err := os.Stat(portGuardSafeOffMarkerPath(dir)); err != nil {
		t.Fatalf("expected portguard.safe-off marker written: %v", err)
	}

	// 4. 模拟重启：磁盘上仍是旧的 active portguard.json，但存在 portguard.safe-off（rev=2 >= 1）→ 必须保持关闭，不得复活旧规则！
	_ = os.RemoveAll(stateFile)
	if err := os.WriteFile(stateFile, savedActiveJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := &scriptFakeNFTRunner{}
	m2 := newTestPortGuardManager(t, dir, r2, []int{22})
	defer m2.stopPortGuardLoop()
	if err := m2.LoadPortGuard(); err != nil {
		t.Fatalf("LoadPortGuard after restart: %v", err)
	}
	repRestart := m2.CollectPortGuardReport(false)
	if repRestart.State != "off" || repRestart.KernelState != "off" {
		t.Fatalf("after restart with safe-off marker, expected off/off (no resurrection), got %+v", repRestart)
	}
}
