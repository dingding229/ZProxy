package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR4H12ConfirmAndOutboxSingleDurableCommitPoint(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()
	st := State{
		UpgradeID:      401,
		TaskUID:        "uid-h12-confirm",
		DBInstanceID:   "db-inst-1",
		Generation:     "gen-h12",
		TargetVersion:  "1.2.0",
		PrevVersion:    "1.1.0",
		Phase:          PhaseUnconfirmed,
		SwitchedAt:     now.Add(-10 * time.Minute).Unix(),
		SwitchedAtNano: now.Add(-10 * time.Minute).UnixNano(),
		ReadyAtNano:    now.Add(-10 * time.Minute).UnixNano(),
		TargetSHA256:   "sha-target-401",
	}
	if err := MarkUnconfirmed(dataDir, st); err != nil {
		t.Fatalf("MarkUnconfirmed: %v", err)
	}

	id := ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      401,
		Generation:     "gen-h12",
		Version:        "1.2.0",
		BinarySHA256:   "sha-target-401",
		ProcessStartAt: now.Add(-10 * time.Minute),
		Now:            now,
		Window:         5 * time.Minute,
	}

	// 1. 注入原子落盘/目录 fsync 失败：不得产生任何未提交的可发送 outbox 记录，state.json 必须仍为 unconfirmed
	origWrite := writeFileAtomicFn
	writeFileAtomicFn = func(dst string, data []byte, perm os.FileMode) error {
		return errors.New("injected fsync dir error")
	}
	_, confirmed, err := ConfirmWithIdentity(dataDir, id)
	writeFileAtomicFn = origWrite
	if err == nil || confirmed {
		t.Fatalf("H12: expected confirm failure on atomic write/sync error, confirmed=%v err=%v", confirmed, err)
	}
	diskSt, ok, lerr := LoadState(dataDir)
	if lerr != nil || !ok || diskSt.Phase != PhaseUnconfirmed {
		t.Fatalf("H12: state must remain unconfirmed after failed commit, ok=%v phase=%s err=%v", ok, diskSt.Phase, lerr)
	}
	entries, oerr := LoadOutbox(dataDir)
	if oerr != nil || len(entries) != 0 {
		t.Fatalf("H12: uncommitted confirm must NOT appear in outbox, entries=%+v err=%v", entries, oerr)
	}

	// 2. 故障恢复后重试 ConfirmWithIdentity：单次原子提交同时落盘 confirmed 与 PendingDelivery
	confirmedSt, confirmed, err := ConfirmWithIdentity(dataDir, id)
	if err != nil || !confirmed || confirmedSt.Phase != PhaseConfirmed {
		t.Fatalf("H12: expected confirm success on retry, confirmed=%v phase=%s err=%v", confirmed, confirmedSt.Phase, err)
	}
	entries, oerr = LoadOutbox(dataDir)
	if oerr != nil || len(entries) != 1 {
		t.Fatalf("H12: expected 1 confirmed outbox entry from single commit point, entries=%+v err=%v", entries, oerr)
	}
	if entries[0].TaskUID != "uid-h12-confirm" || entries[0].DBInstanceID != "db-inst-1" || entries[0].Phase != string(PhaseConfirmed) {
		t.Fatalf("H12: unexpected outbox entry: %+v", entries[0])
	}

	// 3. ACK 后清除 PendingDelivery 并记录 AckedDeliveryKey
	removed, aerr := AckOutboxExact(dataDir, 401, "uid-h12-confirm", "db-inst-1", string(PhaseConfirmed), "gen-h12")
	if aerr != nil || !removed {
		t.Fatalf("H12: AckOutboxExact failed: removed=%v err=%v", removed, aerr)
	}
	entries, oerr = LoadOutbox(dataDir)
	if oerr != nil || len(entries) != 0 {
		t.Fatalf("H12: expected empty outbox after ACK, entries=%+v err=%v", entries, oerr)
	}
}

func TestR4H12EnqueueOutboxDoesNotWipeOnIOErrorAndPropagatesDirSyncError(t *testing.T) {
	dataDir := t.TempDir()
	// 1. 将 outbox.json 占位为目录，模拟非损坏类读取 I/O 错误（EISDIR）
	p := outboxPath(dataDir)
	if err := os.MkdirAll(filepath.Join(p, "keep"), 0o700); err != nil {
		t.Fatalf("mkdir outbox dir: %v", err)
	}
	err := EnqueueOutbox(dataDir, OutboxEntry{
		UpgradeID: 501,
		TaskUID:   "uid-501",
		OK:        false,
		Version:   "1.2.0",
		Phase:     "failed",
		Error:     "boom",
	})
	if err == nil {
		t.Fatalf("H12: expected EnqueueOutbox to fail on non-corrupt I/O error")
	}
	var ce *CorruptOutboxError
	if errors.As(err, &ce) {
		t.Fatalf("H12: I/O error must NOT be misclassified as CorruptOutboxError: %v", err)
	}
	// 确认目录未被隔离重命名或覆写
	if _, statErr := os.Stat(filepath.Join(p, "keep")); statErr != nil {
		t.Fatalf("H12: EnqueueOutbox must not quarantine/wipe path on I/O error: %v", statErr)
	}

	// 2. 真正的 JSON 损坏仍应隔离并重建
	dataDir2 := t.TempDir()
	p2 := outboxPath(dataDir2)
	if err := os.MkdirAll(filepath.Dir(p2), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(p2, []byte("{bad-json"), 0o600); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	if err := EnqueueOutbox(dataDir2, OutboxEntry{
		UpgradeID: 502,
		OK:        false,
		Version:   "1.2.0",
		Phase:     "failed",
		Error:     "boom",
	}); err != nil {
		t.Fatalf("H12: corrupt JSON should be quarantined and reinitialized, err=%v", err)
	}

	// 3. saveOutboxLocked 清空最后一条记录时，目录 fsync 错误必须上抛
	origSyncDir := syncDirFn
	syncDirFn = func(dir string) error {
		return errors.New("injected syncDir failure")
	}
	_, ackErr := AckOutbox(dataDir2, 502, "failed")
	syncDirFn = origSyncDir
	if ackErr == nil || !strings.Contains(ackErr.Error(), "injected syncDir failure") {
		t.Fatalf("H12: expected dir sync error propagated on empty outbox removal, got %v", ackErr)
	}
}

func TestR4M07NoRollbackRegenerationAfterAckAcrossReconnects(t *testing.T) {
	dataDir := t.TempDir()
	st := State{
		UpgradeID:     601,
		TaskUID:       "uid-rb-601",
		DBInstanceID:  "db-inst-1",
		Generation:    "gen-601",
		TargetVersion: "1.2.0",
		PrevVersion:   "1.1.0",
		BinPath:       "/usr/local/bin/zproxy-agent",
		PrevBinPath:   "/usr/local/bin/zproxy-agent.prev",
	}
	j := InstallJournal{
		Op:             JournalOpRollback,
		UpgradeID:      601,
		TaskUID:        "uid-rb-601",
		DBInstanceID:   "db-inst-1",
		Generation:     "gen-601",
		TargetVersion:  "1.2.0",
		PrevVersion:    "1.1.0",
		BinPath:        st.BinPath,
		PrevBinPath:    st.PrevBinPath,
		OldSHA256:      "old-sha",
		NewSHA256:      "new-sha",
		RollbackReason: "crashed within window",
	}
	if err := finalizeRollbackStateAndOutbox(dataDir, &st, j); err != nil {
		t.Fatalf("finalizeRollbackStateAndOutbox: %v", err)
	}

	// 首次连接：可读取到 rolled_back 待报项
	entries, err := LoadOutbox(dataDir)
	if err != nil || len(entries) != 1 || entries[0].Phase != string(PhaseRolledBack) {
		t.Fatalf("M07: expected 1 rolled_back entry before ACK, entries=%+v err=%v", entries, err)
	}

	// 主控 ACK 后清除
	if removed, err := AckOutboxExact(dataDir, 601, "uid-rb-601", "db-inst-1", string(PhaseRolledBack), "gen-601"); err != nil || !removed {
		t.Fatalf("M07: AckOutboxExact failed: removed=%v err=%v", removed, err)
	}

	// 连续两次重连（每次都执行 EnsureLegacyRolledBackInOutbox + LoadOutbox）：绝不能再生成回滚待报项
	for i := 1; i <= 2; i++ {
		if err := EnsureLegacyRolledBackInOutbox(dataDir); err != nil {
			t.Fatalf("M07 reconnect #%d EnsureLegacyRolledBackInOutbox: %v", i, err)
		}
		entries, err = LoadOutbox(dataDir)
		if err != nil {
			t.Fatalf("M07 reconnect #%d LoadOutbox: %v", i, err)
		}
		if len(entries) != 0 {
			t.Fatalf("M07 reconnect #%d: rolled_back must NOT regenerate after ACK, got %+v", i, entries)
		}
	}
}

func TestR4M07ClearMaintenanceRequiresBinaryCheckAndExplicitForceForJournal(t *testing.T) {
	dataDir := t.TempDir()
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "zproxy-agent")

	// 写入一个可执行的假二进制脚本，输出合法版本字符串
	script := "#!/bin/sh\necho 'zproxy-agent v1.2.3 (commit abc)'\n"
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock bin: %v", err)
	}

	if err := SaveMaintenanceState(dataDir, MaintenanceState{
		Reason:  "install_digest_mismatch",
		Detail:  "test maintenance",
		BinPath: binPath,
	}); err != nil {
		t.Fatalf("SaveMaintenanceState: %v", err)
	}
	// 放一个未完成 journal
	if err := saveInstallJournal(dataDir, InstallJournal{
		Op:            JournalOpInstall,
		TargetVersion: "1.2.3",
		BinPath:       binPath,
		Stage:         JournalStageBinaryReplaced,
	}); err != nil {
		t.Fatalf("saveInstallJournal: %v", err)
	}

	// 1. 存在未完成 journal 且 force=false -> 拒绝盲删退出
	if _, err := ClearMaintenanceState(context.Background(), dataDir, "", false); err == nil {
		t.Fatalf("M07: expected ClearMaintenanceState to refuse clearing while unresolved journal exists without force")
	}

	// 2. force=true -> 校验二进制通过、归档 journal（不盲删）、移除 maintenance.json
	res, err := ClearMaintenanceState(context.Background(), dataDir, "", true)
	if err != nil {
		t.Fatalf("M07: ClearMaintenanceState(force=true) failed: %v", err)
	}
	if !res.Existed || res.VerifiedVersion != "1.2.3" || res.ArchivedJournal == "" {
		t.Fatalf("M07: unexpected ClearMaintenanceResult: %+v", res)
	}
	if _, err := os.Stat(res.ArchivedJournal); err != nil {
		t.Fatalf("M07: expected archived journal preserved at %s: %v", res.ArchivedJournal, err)
	}
	if _, exists, err := LoadMaintenanceState(dataDir); err != nil || exists {
		t.Fatalf("M07: maintenance.json should be cleared, exists=%v err=%v", exists, err)
	}
}
