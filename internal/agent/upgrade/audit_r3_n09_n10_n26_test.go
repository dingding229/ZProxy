package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestN09StartupCheckNeverConfirmsAfterPowerOffExceedingWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	window := 5 * time.Minute

	t.Run("systemd CheckRollback after poweroff > window stays unconfirmed and requires full continuous uptime", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		prevPath := binPath + ".prev"
		_ = os.WriteFile(binPath, []byte("new-v2"), 0o755)
		_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
		newSHA, _ := fileSHA256(binPath)
		oldSHA, _ := fileSHA256(prevPath)

		installedAt := now.Add(-1 * time.Hour) // 主机关机 1 小时（远超 5m 观察期）
		if err := MarkUnconfirmed(dir, State{
			UpgradeID:      301,
			Generation:     "gen-301",
			TargetVersion:  "v2.0.0",
			PrevVersion:    "v1.0.0",
			SwitchedAt:     installedAt.Unix(),
			SwitchedAtNano: installedAt.UnixNano(),
			ReadyAtNano:    installedAt.UnixNano(),
			BinPath:        binPath,
			PrevBinPath:    prevPath,
			TargetSHA256:   newSHA,
			PrevSHA256:     oldSHA,
			Mode:           "systemd",
		}); err != nil {
			t.Fatal(err)
		}

		// 1. 断电超过观察期后首次启动执行 CheckRollback：绝不得写 confirmed
		rolled, st, err := CheckRollback(dir, binPath, now, window)
		if err != nil {
			t.Fatalf("CheckRollback: %v", err)
		}
		if rolled || st.Phase != PhaseUnconfirmed || !st.BootObserved {
			t.Fatalf("expected unconfirmed + BootObserved=true, got rolled=%v st=%+v", rolled, st)
		}

		// 2. 启动后仅运行 10 秒：虽然距 installedAt 已过 1 小时，但本进程连续存活不足 5m，绝不得确认
		bootStart := now.Add(1 * time.Second)
		_, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
			IsUpgradeChild: false,
			Version:        "v2.0.0",
			BinarySHA256:   newSHA,
			ProcessStartAt: bootStart,
			Now:            bootStart.Add(10 * time.Second),
			Window:         window,
		})
		if err != nil || confirmed {
			t.Fatalf("must NOT confirm after only 10s continuous uptime, confirmed=%v err=%v", confirmed, err)
		}

		// 3. 连续存活满 5m 后才允许确认，且自动写入持久 outbox
		gotSt, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
			IsUpgradeChild: false,
			Version:        "v2.0.0",
			BinarySHA256:   newSHA,
			ProcessStartAt: bootStart,
			Now:            bootStart.Add(window + time.Second),
			Window:         window,
		})
		if err != nil || !confirmed || gotSt.Phase != PhaseConfirmed {
			t.Fatalf("expected confirmed after full continuous uptime, confirmed=%v st=%+v err=%v", confirmed, gotSt, err)
		}
		outbox, err := LoadOutbox(dir)
		if err != nil || len(outbox) != 1 || outbox[0].UpgradeID != 301 || outbox[0].Phase != string(PhaseConfirmed) {
			t.Fatalf("expected confirmed outbox entry persisted, got %+v err=%v", outbox, err)
		}
	})

	t.Run("openrc CheckOpenRCStartupRollback after poweroff > window never confirms", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		prevPath := binPath + ".prev"
		_ = os.WriteFile(binPath, []byte("new-v2"), 0o755)
		_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
		installedAt := now.Add(-2 * time.Hour)
		if err := MarkUnconfirmed(dir, State{
			UpgradeID:      302,
			TargetVersion:  "v2.0.0",
			PrevVersion:    "v1.0.0",
			SwitchedAt:     installedAt.Unix(),
			SwitchedAtNano: installedAt.UnixNano(),
			ReadyAtNano:    installedAt.UnixNano(),
			BinPath:        binPath,
			PrevBinPath:    prevPath,
			Mode:           "openrc",
		}); err != nil {
			t.Fatal(err)
		}
		rolled, st, err := CheckOpenRCStartupRollback(dir, binPath, now, window, DefaultOpenRCCrashThreshold)
		if err != nil {
			t.Fatalf("CheckOpenRCStartupRollback: %v", err)
		}
		if rolled || st.Phase != PhaseUnconfirmed || st.BootAttempts != 1 {
			t.Fatalf("expected openrc first boot after poweroff to stay unconfirmed (BootAttempts=1), got rolled=%v st=%+v", rolled, st)
		}
	})
}

func TestN10RollbackJournalDoubleInterruptAndMaintenanceMode(t *testing.T) {
	defer resetJournalHooksForTest()

	// 1. 回滚中途任意阶段被再次打断两次，恢复后收敛到 old-v1 + PhaseRolledBack + outbox + 无残留 journal
	for _, tc := range []struct {
		name          string
		binAtCrash    string
		stageAtCrash  JournalStage
		interruptStep string
	}{
		{"crash_before_restore_retry_case_b", "bad-v2", JournalStageRollbackPrepared, "rollback_case_b_before_restore"},
		{"crash_after_restore_before_finalize_case_b", "bad-v2", JournalStageRollbackPrepared, "rollback_case_b_after_restore"},
		{"crash_after_restore_before_state_case_a", "good-v1", JournalStageRollbackRestored, "rollback_case_a_before_finalize"},
		{"crash_after_finalize_before_journal_del_case_a", "good-v1", JournalStageRollbackStateWritten, "rollback_case_a_before_remove_journal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetJournalHooksForTest()
			defer resetJournalHooksForTest()

			dir := t.TempDir()
			binPath := filepath.Join(dir, "zproxy-agent")
			prevPath := binPath + ".prev"
			_ = os.WriteFile(binPath, []byte(tc.binAtCrash), 0o755)
			_ = os.WriteFile(prevPath, []byte("good-v1"), 0o755)
			oldSHA, _ := fileSHA256(prevPath)
			newSHA := strings.Repeat("f", 64)

			if err := MarkUnconfirmed(dir, State{
				UpgradeID:     401,
				Generation:    "gen-401",
				TargetVersion: "v2.0.0",
				PrevVersion:   "v1.0.0",
				BinPath:       binPath,
				PrevBinPath:   prevPath,
				TargetSHA256:  newSHA,
				PrevSHA256:    oldSHA,
			}); err != nil {
				t.Fatal(err)
			}
			if err := saveInstallJournal(dir, InstallJournal{
				Op:             JournalOpRollback,
				UpgradeID:      401,
				Generation:     "gen-401",
				TargetVersion:  "v2.0.0",
				PrevVersion:    "v1.0.0",
				BinPath:        binPath,
				PrevBinPath:    prevPath,
				OldSHA256:      oldSHA,
				NewSHA256:      newSHA,
				Stage:          tc.stageAtCrash,
				CreatedAt:      time.Now().Unix(),
				RollbackReason: "crashed within 5m",
			}); err != nil {
				t.Fatal(err)
			}

			// 第 1 次恢复：在指定 step 注入二次中断
			recoveryStepHook = func(step string) error {
				if step == tc.interruptStep {
					return errors.New("simulated second kill -9 at " + step)
				}
				return nil
			}
			if _, err := RecoverInstallJournal(dir); err == nil {
				t.Fatalf("expected interrupted recovery at %s", tc.interruptStep)
			}

			// 第 2 次恢复：无故障完成，且 .prev 仍未被过早删除
			recoveryStepHook = nil
			rolled, st, err := CheckRollback(dir, binPath, time.Now(), 5*time.Minute)
			if err != nil || !rolled || st.Phase != PhaseRolledBack {
				t.Fatalf("expected idempotent rollback completion, rolled=%v st=%+v err=%v", rolled, st, err)
			}
			gotBin, _ := os.ReadFile(binPath)
			if string(gotBin) != "good-v1" {
				t.Fatalf("expected binPath=good-v1, got %q", string(gotBin))
			}
			if _, statErr := os.Stat(journalPath(dir)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected rollback journal removed, statErr=%v", statErr)
			}
			// N26：outbox 必须保留 rolled_back，state.json 保持 rolled_back（绝不被改写为 confirmed）
			entries, oerr := LoadOutbox(dir)
			if oerr != nil || len(entries) != 1 || entries[0].UpgradeID != 401 || entries[0].Phase != string(PhaseRolledBack) {
				t.Fatalf("expected rolled_back outbox entry, got %+v err=%v", entries, oerr)
			}
			diskSt, ok, _ := LoadState(dir)
			if !ok || diskSt.Phase != PhaseRolledBack {
				t.Fatalf("expected state.json to remain rolled_back, got ok=%v st=%+v", ok, diskSt)
			}
		})
	}

	// 2. 无法确定安装/回滚状态时返回 MaintenanceRequiredError 且保留 journal 供诊断
	t.Run("indeterminate digest triggers MaintenanceRequiredError and preserves journal", func(t *testing.T) {
		dir := t.TempDir()
		binPath := filepath.Join(dir, "zproxy-agent")
		prevPath := binPath + ".prev"
		_ = os.WriteFile(binPath, []byte("corrupt-unknown"), 0o755)
		_ = os.WriteFile(prevPath, []byte("also-corrupt"), 0o755)
		if err := saveInstallJournal(dir, InstallJournal{
			Op:            JournalOpRollback,
			UpgradeID:     402,
			TargetVersion: "v2.0.0",
			PrevVersion:   "v1.0.0",
			BinPath:       binPath,
			PrevBinPath:   prevPath,
			OldSHA256:     strings.Repeat("1", 64),
			NewSHA256:     strings.Repeat("2", 64),
			Stage:         JournalStageRollbackPrepared,
		}); err != nil {
			t.Fatal(err)
		}
		_, err := RecoverInstallJournal(dir)
		if !IsMaintenanceRequired(err) {
			t.Fatalf("expected MaintenanceRequiredError, got %v", err)
		}
		if _, statErr := os.Stat(journalPath(dir)); statErr != nil {
			t.Fatalf("expected journal preserved for diagnosis, statErr=%v", statErr)
		}
	})

	// 3. 保全既有 .prev 失败时必须中止安装，不得当成「原来没有 .prev」
	t.Run("failing to preserve existing prev aborts install transaction", func(t *testing.T) {
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		_ = os.MkdirAll(binDir, 0o755)
		binPath := filepath.Join(binDir, "zproxy-agent")
		prevPath := binPath + ".prev"
		prevBackupBlocker := prevPath + ".pre-upgrade"
		newBin := filepath.Join(dir, "zproxy-agent.new")
		_ = os.WriteFile(binPath, []byte("cur-v1"), 0o755)
		_ = os.WriteFile(prevPath, []byte("prior-v0"), 0o755)
		_ = os.WriteFile(newBin, []byte("new-v2"), 0o755)
		// 将 .prev.pre-upgrade 占位为非空目录，强制保全既有 .prev 失败
		_ = os.MkdirAll(filepath.Join(prevBackupBlocker, "blocker"), 0o755)

		_, err := runInstallTransaction(installTxnRequest{
			DataDir:       dir,
			BinPath:       binPath,
			NewBinPath:    newBin,
			TargetVersion: "v2.0.0",
			PrevVersion:   "v1.0.0",
			UpgradeID:     403,
			Generation:    "gen-403",
			Mode:          "systemd",
		})
		if err == nil {
			t.Fatalf("expected install transaction to fail when preserving existing .prev fails")
		}
		gotBin, _ := os.ReadFile(binPath)
		gotPrev, _ := os.ReadFile(prevPath)
		if string(gotBin) != "cur-v1" || string(gotPrev) != "prior-v0" {
			t.Fatalf("expected bin and prior prev untouched, got bin=%q prev=%q", string(gotBin), string(gotPrev))
		}
	})
}
