package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"zproxy/internal/agent/nft"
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

type tableAbsentNFTRunner struct {
	scriptFakeNFTRunner
}

func (r *tableAbsentNFTRunner) Run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "list" && args[1] == "table" {
		return nil, os.ErrNotExist
	}
	return r.scriptFakeNFTRunner.Run(ctx, stdin, args...)
}

func TestB04HostRebootRestoresActiveAndSameBootRunMarkerKeepsOff(t *testing.T) {
	dir := t.TempDir()
	runMarker := filepath.Join(t.TempDir(), "portguard.safe-off")

	// 1. 先正常开启并确认（portguard.json 落盘 active）
	r1 := &scriptFakeNFTRunner{}
	m1 := newTestPortGuardManager(t, dir, r1, []int{22})
	m1.pgRuntimeSafeOffPath = runMarker
	defer m1.stopPortGuardLoop()

	apply1 := wire.PortGuardApply{Enabled: true, Revision: 1, Confirmed: false, ConfirmSec: 60, SSHPorts: []int{22}}
	m1.ApplyPortGuard(context.Background(), apply1)
	apply1.Confirmed = true
	m1.ApplyPortGuard(context.Background(), apply1)

	stateFile := portGuardStatePath(dir)
	savedActiveJSON, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}

	// 2. 模拟同一次开机内 dataDir 不可写（portguard.json 与 dataDir/portguard.safe-off 均失败），但 /run tmpfs 可写
	_ = os.Remove(stateFile)
	_ = os.MkdirAll(filepath.Join(stateFile, "blocker"), 0o755)
	_ = os.MkdirAll(filepath.Join(portGuardSafeOffMarkerPath(dir), "blocker"), 0o755)

	m1.ApplyPortGuard(context.Background(), wire.PortGuardApply{Enabled: false, Revision: 2})
	rep := m1.CollectPortGuardReport(false)
	if rep.State != "error" || !strings.Contains(rep.PersistError, "data_safe_off_failed") {
		t.Fatalf("expected State=error and data_safe_off_failed in PersistError, got %+v", rep)
	}
	if _, err := os.Stat(runMarker); err != nil {
		t.Fatalf("expected /run tmpfs safe-off marker written: %v", err)
	}

	// 3. 模拟同一次开机内进程重启：磁盘仍是旧 active portguard.json，但 /run 标记仍在 → 必须保持关闭
	_ = os.RemoveAll(stateFile)
	_ = os.RemoveAll(portGuardSafeOffMarkerPath(dir))
	if err := os.WriteFile(stateFile, savedActiveJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	rSameBoot := &scriptFakeNFTRunner{}
	mSameBoot := newTestPortGuardManager(t, dir, rSameBoot, []int{22})
	mSameBoot.pgRuntimeSafeOffPath = runMarker
	defer mSameBoot.stopPortGuardLoop()
	if err := mSameBoot.LoadPortGuard(); err != nil {
		t.Fatalf("LoadPortGuard (same-boot restart): %v", err)
	}
	repSameBoot := mSameBoot.CollectPortGuardReport(false)
	if repSameBoot.State != "off" || repSameBoot.KernelState != "off" {
		t.Fatalf("same-boot restart with /run marker must stay off, got %+v", repSameBoot)
	}

	// 4. 模拟机器重启：/run tmpfs 被清空、无任何 safe-off 标记、内核表不存在，磁盘 portguard.json 为 active → 必须保持 active 并重新下发 nft 规则
	_ = os.RemoveAll(runMarker)
	_ = os.RemoveAll(portGuardSafeOffMarkerPath(dir))
	if err := os.WriteFile(stateFile, savedActiveJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	rReboot := &tableAbsentNFTRunner{}
	mReboot := newTestPortGuardManager(t, dir, &rReboot.scriptFakeNFTRunner, []int{22})
	mReboot.portGuardNFT = nft.NewPortGuardManagerWithRunner(rReboot, nil)
	mReboot.pgRuntimeSafeOffPath = runMarker
	defer mReboot.stopPortGuardLoop()
	if err := mReboot.LoadPortGuard(); err != nil {
		t.Fatalf("LoadPortGuard (host reboot): %v", err)
	}
	mReboot.SyncPortGuardNFT(context.Background())
	repReboot := mReboot.CollectPortGuardReport(false)
	if repReboot.State != "active" || repReboot.KernelState != "active" {
		t.Fatalf("host reboot (empty /run, no kernel table) must restore active and re-apply nft, got %+v", repReboot)
	}

	// 5. 两个标记（dataDir 与 /run）都写失败时：上报 persist_error 且明确包含「重启后会恢复为启用」
	_ = os.Remove(stateFile)
	_ = os.MkdirAll(filepath.Join(stateFile, "blocker"), 0o755)
	_ = os.MkdirAll(filepath.Join(portGuardSafeOffMarkerPath(dir), "blocker"), 0o755)
	_ = os.MkdirAll(filepath.Join(runMarker, "blocker"), 0o755)
	mReboot.ApplyPortGuard(context.Background(), wire.PortGuardApply{Enabled: false, Revision: 3})
	repBothFail := mReboot.CollectPortGuardReport(false)
	if repBothFail.State != "error" || !strings.Contains(repBothFail.PersistError, "safe_off_marker_failed") || !strings.Contains(repBothFail.PersistError, "重启后会恢复为启用") {
		t.Fatalf("expected PersistError mentioning safe_off_marker_failed and 重启后会恢复为启用, got %+v", repBothFail)
	}
}
