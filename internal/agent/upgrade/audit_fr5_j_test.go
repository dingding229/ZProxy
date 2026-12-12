package upgrade

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFR5R508NextInstallAndReinstallPreserveUnackedTerminalAndExactAck(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()

	// 1. 任务 A 完成确认但未收到主控 ACK（PendingDelivery 在 state.json）
	stA := State{
		UpgradeID:      901,
		TaskUID:        "uid-A",
		DBInstanceID:   "db-1",
		Generation:     "gen-A",
		TargetVersion:  "1.3.0",
		PrevVersion:    "1.2.0",
		SwitchedAt:     now.Add(-10 * time.Minute).Unix(),
		SwitchedAtNano: now.Add(-10 * time.Minute).UnixNano(),
		ReadyAtNano:    now.Add(-10 * time.Minute).UnixNano(),
		TargetSHA256:   "sha-A",
	}
	if err := MarkUnconfirmed(dataDir, stA); err != nil {
		t.Fatalf("MarkUnconfirmed A: %v", err)
	}
	if _, ok, err := ConfirmWithIdentity(dataDir, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      901,
		Generation:     "gen-A",
		Version:        "1.3.0",
		BinarySHA256:   "sha-A",
		ProcessStartAt: now.Add(-10 * time.Minute),
		Now:            now,
		Window:         5 * time.Minute,
	}); err != nil || !ok {
		t.Fatalf("ConfirmWithIdentity A: ok=%v err=%v", ok, err)
	}

	// 2. 任务 A 未 ACK 时，任务 B 安装写入 unconfirmed -> 必须先将任务 A 的未 ACK 终态转存到 outbox.json，绝不丢失！
	stB := State{
		UpgradeID:      902,
		TaskUID:        "uid-B",
		DBInstanceID:   "db-1",
		Generation:     "gen-B",
		TargetVersion:  "1.4.0",
		PrevVersion:    "1.3.0",
		SwitchedAt:     now.Add(-10 * time.Minute).Unix(),
		SwitchedAtNano: now.Add(-10 * time.Minute).UnixNano(),
		ReadyAtNano:    now.Add(-10 * time.Minute).UnixNano(),
		TargetSHA256:   "sha-B",
	}
	if err := MarkUnconfirmed(dataDir, stB); err != nil {
		t.Fatalf("MarkUnconfirmed B: %v", err)
	}
	diskB, ok, err := LoadState(dataDir)
	if err != nil || !ok || diskB.StateGen < 2 {
		t.Fatalf("R5-08: expected incremented StateGen on task B, got %+v err=%v", diskB, err)
	}
	if _, ok, err := ConfirmWithIdentity(dataDir, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      902,
		Generation:     "gen-B",
		Version:        "1.4.0",
		BinarySHA256:   "sha-B",
		ProcessStartAt: now.Add(-10 * time.Minute),
		Now:            now,
		Window:         5 * time.Minute,
	}); err != nil || !ok {
		t.Fatalf("ConfirmWithIdentity B: ok=%v err=%v", ok, err)
	}

	// 此时 LoadOutbox 必须同时包含任务 A 和任务 B 两条未 ACK 终态！
	entries, err := LoadOutbox(dataDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("R5-08: expected both task A and task B preserved in outbox, got %+v err=%v", entries, err)
	}

	// 3. 缺 TaskUID 的模糊 ACK 绝不能误清强绑定任务 A
	removed, err := AckOutboxExact(dataDir, 901, "", "db-1", string(PhaseConfirmed), "gen-A")
	if err != nil || removed {
		t.Fatalf("R5-08: ACK missing TaskUID must NOT clear bound task A, removed=%v err=%v", removed, err)
	}

	// 4. 精确 ACK 清理任务 A，任务 B 必须保持完好
	removed, err = AckOutboxExact(dataDir, 901, "uid-A", "db-1", string(PhaseConfirmed), "gen-A")
	if err != nil || !removed {
		t.Fatalf("R5-08: exact ACK for task A failed: removed=%v err=%v", removed, err)
	}
	entries, err = LoadOutbox(dataDir)
	if err != nil || len(entries) != 1 || entries[0].TaskUID != "uid-B" {
		t.Fatalf("R5-08: expected only task B remaining after task A ACK, got %+v err=%v", entries, err)
	}

	// 5. 模拟重装前保全待报（PreservePendingDeliveryToOutbox + 删除 state.json）-> 任务 B 仍不丢失！
	preserved, err := PreservePendingDeliveryToOutbox(dataDir)
	if err != nil || !preserved {
		t.Fatalf("R5-08: PreservePendingDeliveryToOutbox failed: preserved=%v err=%v", preserved, err)
	}
	if err := os.Remove(statePath(dataDir)); err != nil {
		t.Fatalf("remove state.json (simulate reinstall): %v", err)
	}
	entries, err = LoadOutbox(dataDir)
	if err != nil || len(entries) != 1 || entries[0].TaskUID != "uid-B" {
		t.Fatalf("R5-08: task B must survive reinstall state.json deletion, got %+v err=%v", entries, err)
	}
}

func TestFR5R518LoadOutboxPropagatesLoadStateError(t *testing.T) {
	dataDir := t.TempDir()
	// 将 state.json 占位为目录，模拟 state.json 读取 I/O 错误（EISDIR）
	if err := os.MkdirAll(filepath.Join(statePath(dataDir), "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOutbox(dataDir); err == nil {
		t.Fatalf("R5-18: LoadOutbox must propagate LoadState error instead of silently returning empty")
	}
}

func TestFR9JStateDirDoesNotBlockOutboxLoadAndAck(t *testing.T) {
	dataDir := t.TempDir()
	// 复现 e2e-f2 Case 4d H10 Fault 2：state.json 占位为目录，同时 outbox.json 写入 failed 记录
	if err := os.MkdirAll(filepath.Join(statePath(dataDir), "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := EnqueueOutbox(dataDir, OutboxEntry{
		UpgradeID:    9901,
		TaskUID:      "uid-fr9-fault2",
		DBInstanceID: "db-inst-1",
		OK:           false,
		Version:      "1.5.0",
		Phase:        "failed",
		Error:        "state.json is a directory",
	}); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}

	// LoadOutbox 必须同时返回 outbox.json 中的有效条目（绝不阻断投递）以及 state.json 读取错误
	entries, err := LoadOutbox(dataDir)
	if err == nil {
		t.Fatalf("FR9-J: expected state.json read error returned alongside outbox entries")
	}
	if len(entries) != 1 || entries[0].UpgradeID != 9901 || entries[0].TaskUID != "uid-fr9-fault2" {
		t.Fatalf("FR9-J: expected outbox.json entry returned despite state.json dir error, got %+v", entries)
	}

	// AckOutboxExact 必须在可读介质 outbox.json 上成功清除并返回 (true, nil)
	removed, aerr := AckOutboxExact(dataDir, 9901, "uid-fr9-fault2", "db-inst-1", "failed", "")
	if aerr != nil || !removed {
		t.Fatalf("FR9-J: AckOutboxExact should clear outbox.json despite state.json dir error, removed=%v err=%v", removed, aerr)
	}
	after, _ := LoadOutbox(dataDir)
	if len(after) != 0 {
		t.Fatalf("FR9-J: expected outbox.json empty after ACK, got %+v", after)
	}
}
