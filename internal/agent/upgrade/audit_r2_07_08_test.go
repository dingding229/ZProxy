package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resetJournalHooksForTest() {
	renameFn = os.Rename
	chmodFn = os.Chmod
	removeFn = os.Remove
	syncDirFn = defaultSyncDir
	journalStageHook = nil
	afterReplaceBinHook = nil
	recoveryStepHook = nil
}

func TestR207DistinguishPreReplaceVsPostReplaceChmodAndSyncDir(t *testing.T) {
	defer resetJournalHooksForTest()

	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "zproxy-agent")
	newBin := filepath.Join(dir, "upgrade", "zproxy-agent.new")
	if err := os.MkdirAll(filepath.Dir(newBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("old-binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBin, []byte("new-binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. 注入 rename 后 chmod(binPath) 失败：必须识别为 PostReplaceError 并自动从 .prev 回滚正式二进制。
	var chmodFailOnce bool
	chmodFn = func(name string, mode os.FileMode) error {
		if name == binPath && !chmodFailOnce {
			chmodFailOnce = true
			return errors.New("injected chmod EPERM after rename")
		}
		return os.Chmod(name, mode)
	}
	var syncedDirs []string
	syncDirFn = func(d string) error {
		syncedDirs = append(syncedDirs, filepath.Clean(d))
		return defaultSyncDir(d)
	}

	_, err := runInstallTransaction(installTxnRequest{
		DataDir:       dir,
		BinPath:       binPath,
		NewBinPath:    newBin,
		TargetVersion: "v2.0.0",
		PrevVersion:   "v1.0.0",
		UpgradeID:     101,
		Generation:    "gen-101",
		Mode:          "systemd",
	})
	if err == nil {
		t.Fatalf("expected runInstallTransaction to fail on post-replace chmod error")
	}
	if !IsPostReplaceError(err) {
		t.Fatalf("expected PostReplaceError to distinguish post-replace failure, got: %v", err)
	}
	gotBin, rerr := os.ReadFile(binPath)
	if rerr != nil {
		t.Fatalf("read binPath after rollback: %v", rerr)
	}
	if string(gotBin) != "old-binary-v1" {
		t.Fatalf("expected binPath rolled back to old-binary-v1 after post-replace chmod failure, got %q", string(gotBin))
	}
	if _, statErr := os.Stat(journalPath(dir)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected journal cleaned up after rollback, statErr=%v", statErr)
	}

	// 2. 正常替换时验证 binDir 与 upgrade 目录均执行了父目录 fsync。
	resetJournalHooksForTest()
	syncedDirs = nil
	syncDirFn = func(d string) error {
		syncedDirs = append(syncedDirs, filepath.Clean(d))
		return defaultSyncDir(d)
	}
	if err := os.WriteFile(newBin, []byte("new-binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := runInstallTransaction(installTxnRequest{
		DataDir:       dir,
		BinPath:       binPath,
		NewBinPath:    newBin,
		TargetVersion: "v2.0.0",
		PrevVersion:   "v1.0.0",
		UpgradeID:     102,
		Generation:    "gen-102",
		Mode:          "systemd",
	})
	if err != nil {
		t.Fatalf("expected clean install transaction to succeed, got: %v", err)
	}
	if st.TargetSHA256 == "" || st.PrevSHA256 == "" || st.Generation != "gen-102" {
		t.Fatalf("expected state to carry digests and generation, got %+v", st)
	}
	sawBinDir := false
	sawUpDir := false
	for _, d := range syncedDirs {
		if d == filepath.Clean(binDir) {
			sawBinDir = true
		}
		if d == filepath.Clean(filepath.Join(dir, "upgrade")) {
			sawUpDir = true
		}
	}
	if !sawBinDir || !sawUpDir {
		t.Fatalf("expected dir sync on both binDir (%v) and upgradeDir (%v), got %v", sawBinDir, sawUpDir, syncedDirs)
	}
}

func TestR207InstallJournalExhaustiveCrashPointsAndDoubleInterrupt(t *testing.T) {
	defer resetJournalHooksForTest()

	type crashCase struct {
		name           string
		hadPriorPrev   bool
		crashPoint     string
		wantFinalBin   string
		wantFinalPrev  string // "" means .prev should not exist
		wantStatePhase Phase  // "" means no unconfirmed state expected
		recoverySteps  []string
	}

	cases := []crashCase{
		{
			name:          "crash_after_prepared_no_prior_prev",
			hadPriorPrev:  false,
			crashPoint:    "after_prepared",
			wantFinalBin:  "old-v1",
			wantFinalPrev: "",
			recoverySteps: []string{"case_b_before_restore_prev", "case_b_after_restore_prev", "case_b_before_remove_journal"},
		},
		{
			name:          "crash_after_prepared_with_prior_prev",
			hadPriorPrev:  true,
			crashPoint:    "after_prepared",
			wantFinalBin:  "old-v1",
			wantFinalPrev: "prior-v0",
			recoverySteps: []string{"case_b_before_restore_prev", "case_b_after_restore_prev", "case_b_before_remove_journal"},
		},
		{
			name:          "crash_after_prev_backed_up_no_prior_prev",
			hadPriorPrev:  false,
			crashPoint:    "after_prev_backed_up",
			wantFinalBin:  "old-v1",
			wantFinalPrev: "",
			recoverySteps: []string{"case_b_before_restore_prev", "case_b_after_restore_prev", "case_b_before_remove_journal"},
		},
		{
			name:          "crash_after_prev_backed_up_with_prior_prev",
			hadPriorPrev:  true,
			crashPoint:    "after_prev_backed_up",
			wantFinalBin:  "old-v1",
			wantFinalPrev: "prior-v0",
			recoverySteps: []string{"case_b_before_restore_prev", "case_b_after_restore_prev", "case_b_before_remove_journal"},
		},
		{
			name:           "crash_immediately_after_rename_before_journal_update",
			hadPriorPrev:   true,
			crashPoint:     "after_replace_before_journal",
			wantFinalBin:   "new-v2",
			wantFinalPrev:  "old-v1",
			wantStatePhase: PhaseUnconfirmed,
			recoverySteps:  []string{"case_a_start", "case_a_before_mark_unconfirmed", "case_a_after_mark_unconfirmed", "case_a_before_remove_journal"},
		},
		{
			name:           "crash_after_binary_replaced_before_state_json",
			hadPriorPrev:   false,
			crashPoint:     "after_binary_replaced",
			wantFinalBin:   "new-v2",
			wantFinalPrev:  "old-v1",
			wantStatePhase: PhaseUnconfirmed,
			recoverySteps:  []string{"case_a_start", "case_a_before_mark_unconfirmed", "case_a_after_mark_unconfirmed", "case_a_before_remove_journal"},
		},
		{
			name:           "crash_after_state_written_before_journal_delete",
			hadPriorPrev:   true,
			crashPoint:     "after_state_written",
			wantFinalBin:   "new-v2",
			wantFinalPrev:  "old-v1",
			wantStatePhase: PhaseUnconfirmed,
			recoverySteps:  []string{"case_a_start", "case_a_before_cleanup", "case_a_before_remove_journal"},
		},
		{
			name:          "crash_missing_formal_binary_with_valid_prev",
			hadPriorPrev:  true,
			crashPoint:    "missing_bin_with_prev",
			wantFinalBin:  "old-v1",
			wantFinalPrev: "prior-v0",
			recoverySteps: []string{"case_c_before_restore_bin", "case_c_after_restore_bin"},
		},
	}

	for _, tc := range cases {
		for _, interruptStep := range tc.recoverySteps {
			subName := tc.name + "/double_interrupt_" + interruptStep
			t.Run(subName, func(t *testing.T) {
				resetJournalHooksForTest()
				defer resetJournalHooksForTest()

				dir := t.TempDir()
				binDir := filepath.Join(dir, "bin")
				if err := os.MkdirAll(binDir, 0o755); err != nil {
					t.Fatal(err)
				}
				binPath := filepath.Join(binDir, "zproxy-agent")
				prevPath := binPath + ".prev"
				prevBackupPath := prevPath + ".pre-upgrade"
				newBin := filepath.Join(dir, "upgrade", "zproxy-agent.new")
				if err := os.MkdirAll(filepath.Dir(newBin), 0o700); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(binPath, []byte("old-v1"), 0o755); err != nil {
					t.Fatal(err)
				}
				if tc.hadPriorPrev {
					if err := os.WriteFile(prevPath, []byte("prior-v0"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(prevBackupPath, []byte("prior-v0"), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(newBin, []byte("new-v2"), 0o755); err != nil {
					t.Fatal(err)
				}

				oldSHA, _ := fileSHA256(binPath)
				newSHA, _ := fileSHA256(newBin)
				priorSHA := ""
				if tc.hadPriorPrev {
					priorSHA, _ = fileSHA256(prevPath)
				}

				now := time.Now()
				j := InstallJournal{
					UpgradeID:       77,
					Generation:      "gen-77",
					TargetVersion:   "v2.0.0",
					PrevVersion:     "v1.0.0",
					BinPath:         binPath,
					PrevBinPath:     prevPath,
					PrevBackupPath:  prevBackupPath,
					HadPriorPrev:    tc.hadPriorPrev,
					PriorPrevSHA256: priorSHA,
					NewBinPath:      newBin,
					OldSHA256:       oldSHA,
					NewSHA256:       newSHA,
					Stage:           JournalStagePrepared,
					CreatedAt:       now.Unix(),
					UpdatedAt:       now.Unix(),
					ReadyAtNano:     now.UnixNano(),
					Mode:            "systemd",
				}

				// 构造精确的掉电/kill -9 磁盘现场
				switch tc.crashPoint {
				case "after_prepared":
					// binPath=old, prevPath=prior(or absent), journal=prepared
				case "after_prev_backed_up":
					_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
					j.Stage = JournalStagePrevBackedUp
				case "after_replace_before_journal":
					_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
					_ = os.WriteFile(binPath, []byte("new-v2"), 0o755)
					j.Stage = JournalStagePrevBackedUp // 尚未更新到 binary_replaced 就断电
				case "after_binary_replaced":
					_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
					_ = os.WriteFile(binPath, []byte("new-v2"), 0o755)
					j.Stage = JournalStageBinaryReplaced
				case "after_state_written":
					_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
					_ = os.WriteFile(binPath, []byte("new-v2"), 0o755)
					if err := MarkUnconfirmed(dir, State{
						UpgradeID:      77,
						Generation:     "gen-77",
						TargetVersion:  "v2.0.0",
						PrevVersion:    "v1.0.0",
						SwitchedAt:     now.Unix(),
						SwitchedAtNano: now.UnixNano(),
						ReadyAtNano:    now.UnixNano(),
						BinPath:        binPath,
						PrevBinPath:    prevPath,
						TargetSHA256:   newSHA,
						PrevSHA256:     oldSHA,
						Mode:           "systemd",
					}); err != nil {
						t.Fatal(err)
					}
					j.Stage = JournalStageStateWritten
				case "missing_bin_with_prev":
					_ = os.WriteFile(prevPath, []byte("old-v1"), 0o755)
					_ = os.Remove(binPath)
					j.Stage = JournalStagePrevBackedUp
				}
				if err := saveInstallJournal(dir, j); err != nil {
					t.Fatal(err)
				}

				// 第 1 次恢复：在指定 step 注入二次崩溃
				recoveryStepHook = func(step string) error {
					if step == interruptStep {
						return errors.New("simulated second crash at " + step)
					}
					return nil
				}
				if _, err := RecoverInstallJournal(dir); err == nil {
					t.Fatalf("expected first recovery to be interrupted at %s", interruptStep)
				}

				// 第 2 次恢复：无故障重试，必须收敛到确定最终状态
				recoveryStepHook = nil
				if _, err := RecoverInstallJournal(dir); err != nil {
					t.Fatalf("second recovery after interrupt at %s failed: %v", interruptStep, err)
				}

				// 验证 journal 与 .pre-upgrade 均已清理
				if _, err := os.Stat(journalPath(dir)); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("journal must be removed after recovery, stat err=%v", err)
				}
				if _, err := os.Stat(prevBackupPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("prevBackupPath must be removed after recovery, stat err=%v", err)
				}

				// 验证正式二进制内容
				gotBin, err := os.ReadFile(binPath)
				if err != nil {
					t.Fatalf("read final binPath: %v", err)
				}
				if string(gotBin) != tc.wantFinalBin {
					t.Fatalf("final binPath=%q, want %q", string(gotBin), tc.wantFinalBin)
				}

				// 验证 .prev 状态
				if tc.wantFinalPrev == "" {
					if _, err := os.Stat(prevPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("expected .prev absent, stat err=%v", err)
					}
				} else {
					gotPrev, err := os.ReadFile(prevPath)
					if err != nil {
						t.Fatalf("read final .prev: %v", err)
					}
					if string(gotPrev) != tc.wantFinalPrev {
						t.Fatalf("final .prev=%q, want %q", string(gotPrev), tc.wantFinalPrev)
					}
				}

				// 验证 state.json 状态；若是 unconfirmed，再验证 CheckRollback 能正常回滚到 old-v1
				if tc.wantStatePhase != "" {
					st, ok, err := LoadState(dir)
					if err != nil || !ok {
						t.Fatalf("expected state.json present after Case A recovery, ok=%v err=%v", ok, err)
					}
					if st.Phase != tc.wantStatePhase {
						t.Fatalf("state phase=%q, want %q", st.Phase, tc.wantStatePhase)
					}
					rolled, rbSt, rbErr := CheckRollback(dir, binPath, now.Add(5*time.Second), 5*time.Minute)
					if rbErr != nil || !rolled || rbSt.Phase != PhaseRolledBack {
						t.Fatalf("expected CheckRollback to roll back recovered unconfirmed state, rolled=%v st=%+v err=%v", rolled, rbSt, rbErr)
					}
					afterRb, _ := os.ReadFile(binPath)
					if string(afterRb) != "old-v1" {
						t.Fatalf("expected binPath restored to old-v1 after CheckRollback, got %q", string(afterRb))
					}
				}
			})
		}
	}
}

func TestR208OnlyMatchingNewProcessMayConfirmFromReadyTime(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	readyAt := now.Add(10 * time.Second) // 新进程在安装就绪时刻 T+10s 才完成就绪

	st := State{
		UpgradeID:      88,
		Generation:     "gen-new-88",
		TargetVersion:  "v2.0.0",
		PrevVersion:    "v1.0.0",
		SwitchedAt:     readyAt.Unix(),
		SwitchedAtNano: readyAt.UnixNano(),
		ReadyAtNano:    readyAt.UnixNano(),
		BinPath:        "/usr/local/bin/zproxy-agent",
		PrevBinPath:    "/usr/local/bin/zproxy-agent.prev",
		TargetSHA256:   strings.Repeat("a", 64),
		PrevSHA256:     strings.Repeat("b", 64),
		Mode:           "systemd",
	}
	if err := MarkUnconfirmed(dir, st); err != nil {
		t.Fatalf("MarkUnconfirmed: %v", err)
	}
	st, _, err := LoadState(dir)
	if err != nil {
		t.Fatalf("LoadState: %v", err)
	}

	window := 5 * time.Minute
	afterWindow := readyAt.Add(window + time.Second)

	// 1. 旧进程（版本不符/摘要不符/无代次）即使观察期已满也绝不得确认
	_, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: false,
		UpgradeID:      0,
		Generation:     "",
		Version:        "v1.0.0",
		BinarySHA256:   st.PrevSHA256,
		ProcessStartAt: now.Add(-4 * time.Minute),
		Now:            afterWindow,
		Window:         window,
	})
	if err != nil || confirmed {
		t.Fatalf("old process must NOT confirm upgrade: confirmed=%v err=%v", confirmed, err)
	}

	// 2. 同版本重装场景：旧进程版本和摘要碰巧一致，但 generation/upgrade_id 不匹配，仍绝不得确认
	_, confirmed, err = ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      87, // 旧任务 ID
		Generation:     "gen-old-87",
		Version:        "v2.0.0",
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: now.Add(-4 * time.Minute),
		Now:            afterWindow,
		Window:         window,
	})
	if err != nil || confirmed {
		t.Fatalf("stale generation process must NOT confirm new upgrade: confirmed=%v err=%v", confirmed, err)
	}

	// 3. 匹配的新进程，但距离 readyAt 尚未满 window（即便距离进程启动已满 window）：不得提前确认
	earlyNow := readyAt.Add(window - 5*time.Second)
	eligible, rem := EvaluateConfirm(st, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      88,
		Generation:     "gen-new-88",
		Version:        "v2.0.0",
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: now,
		Now:            earlyNow,
		Window:         window,
	})
	if !eligible || rem != 5*time.Second {
		t.Fatalf("expected eligible=true remaining=5s before readyAt+window, got eligible=%v rem=%v", eligible, rem)
	}
	_, confirmed, err = ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      88,
		Generation:     "gen-new-88",
		Version:        "v2.0.0",
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: now,
		Now:            earlyNow,
		Window:         window,
	})
	if err != nil || confirmed {
		t.Fatalf("matching new process must NOT confirm before readyAt+window: confirmed=%v err=%v", confirmed, err)
	}

	// 4. 匹配的新进程在 readyAt + window 后：允许确认
	gotSt, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: true,
		UpgradeID:      88,
		Generation:     "gen-new-88",
		Version:        "2.0.0", // v 前缀规范化兼容
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: now,
		Now:            afterWindow,
		Window:         window,
	})
	if err != nil || !confirmed || gotSt.Phase != PhaseConfirmed {
		t.Fatalf("expected matching new process to confirm after readyAt+window: confirmed=%v st=%+v err=%v", confirmed, gotSt, err)
	}
}

func TestR208OpenRCOldDrainingProcessCannotConfirm(t *testing.T) {
	dir := t.TempDir()
	oldStart := time.Now().Add(-10 * time.Minute)
	switched := time.Now()

	st := State{
		UpgradeID:      99,
		Generation:     "gen-openrc-99",
		TargetVersion:  "v2.0.0",
		PrevVersion:    "v2.0.0", // 同版本重装极端场景
		SwitchedAt:     switched.Unix(),
		SwitchedAtNano: switched.UnixNano(),
		ReadyAtNano:    switched.UnixNano(),
		BinPath:        "/usr/local/bin/zproxy-agent",
		PrevBinPath:    "/usr/local/bin/zproxy-agent.prev",
		TargetSHA256:   strings.Repeat("c", 64),
		PrevSHA256:     strings.Repeat("c", 64),
		Mode:           "openrc",
	}
	if err := MarkUnconfirmed(dir, st); err != nil {
		t.Fatal(err)
	}

	// OpenRC 排空中的旧进程（启动早于 switched）：即使同版本同摘要也不得确认
	_, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: false,
		Version:        "v2.0.0",
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: oldStart,
		Now:            switched.Add(6 * time.Minute),
		Window:         5 * time.Minute,
	})
	if err != nil || confirmed {
		t.Fatalf("openrc old draining process must NOT confirm: confirmed=%v err=%v", confirmed, err)
	}

	// OpenRC supervise-daemon 在 switched 后拉起的新进程：允许在满观察期后确认
	newStart := switched.Add(2 * time.Second)
	gotSt, confirmed, err := ConfirmWithIdentity(dir, ConfirmIdentity{
		IsUpgradeChild: false,
		Version:        "v2.0.0",
		BinarySHA256:   st.TargetSHA256,
		ProcessStartAt: newStart,
		Now:            switched.Add(6 * time.Minute),
		Window:         5 * time.Minute,
	})
	if err != nil || !confirmed || gotSt.Phase != PhaseConfirmed {
		t.Fatalf("openrc new process should confirm after window: confirmed=%v st=%+v err=%v", confirmed, gotSt, err)
	}
}
