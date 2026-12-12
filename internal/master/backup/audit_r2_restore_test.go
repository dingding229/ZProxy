package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"zproxy/internal/master/store"
)

// TestAuditR2_05_FlockBlocksConcurrentRecovery 验证跨进程恢复锁（flock）：
// 持有恢复锁期间，RecoverPendingRestore 必须立即返回 ErrRestoreInProgress，不得修改 journal 或数据库。
func TestAuditR2_05_FlockBlocksConcurrentRecovery(t *testing.T) {
	ctx := context.Background()
	st, _, dataDir := openTestBackupEnv(t)
	makeUser(t, st, "alive-user")

	// 写入一个模拟活跃恢复的 preparing journal
	j := RestoreJournal{
		Version:     2,
		State:       journalStateSwapping,
		DBPath:      st.DBPath(),
		WorkDir:     filepath.Join(dataDir, ".restore-active"),
		RollbackDir: filepath.Join(dataDir, ".restore-active", "rollback"),
		StashedMain: false,
	}
	if err := writeRestoreJournal(dataDir, j); err != nil {
		t.Fatalf("writeRestoreJournal: %v", err)
	}

	lock, err := TryAcquireRestoreLock(dataDir)
	if err != nil {
		t.Fatalf("TryAcquireRestoreLock: %v", err)
	}
	defer lock.Release()

	// 锁被持有时，并发恢复/CLI 必须拒绝并返回 ErrRestoreInProgress
	err = RecoverPendingRestore(ctx, dataDir, st.DBPath(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !errors.Is(err, ErrRestoreInProgress) {
		t.Fatalf("expected ErrRestoreInProgress while lock held, got %v", err)
	}
	// journal 必须保持原样未被清除
	if _, statErr := os.Stat(restoreJournalPath(dataDir)); statErr != nil {
		t.Fatalf("journal should remain untouched while active restore holds flock: %v", statErr)
	}

	// 释放锁后，RecoverPendingRestore 正常执行并清理
	lock.Release()
	if err := RecoverPendingRestore(ctx, dataDir, st.DBPath(), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("RecoverPendingRestore after lock release failed: %v", err)
	}
}

// TestAuditR2_05_CommitBeforeResumeAndWriteFailureMustNotSucceed 验证 R2-05：
// 1. 必须先持久写 committed 再开放新库连接池；
// 2. 写 committed 失败时必须回滚原库并返回错误，绝不得开放新库或报告成功。
func TestAuditR2_05_CommitBeforeResumeAndWriteFailureMustNotSucceed(t *testing.T) {
	ctx := context.Background()

	t.Run("write_committed_failure_rolls_back_and_errors", func(t *testing.T) {
		st, svc, dataDir := openTestBackupEnv(t)
		makeUser(t, st, "v1-user")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "v2-only-user")

		var beforeResumeCalled atomic.Bool
		svc.AddBeforeResume(func() {
			beforeResumeCalled.Store(true)
		})

		svc.fsOps = &restoreFSOps{
			writeJournal: func(dir string, j RestoreJournal) error {
				if j.State == journalStateCommitted {
					return errors.New("injected disk full on committed journal")
				}
				return writeRestoreJournal(dir, j)
			},
		}

		if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil {
			t.Fatalf("expected RestoreFromFile to fail when writing committed journal fails")
		}
		if beforeResumeCalled.Load() {
			t.Fatalf("beforeResume hooks must not run when committed journal write fails")
		}
		// 原库必须已回滚且完好，v2-only-user 仍在库中
		if _, err := st.GetUserByName(ctx, "v2-only-user"); err != nil {
			t.Fatalf("expected original DB to remain active after failed committed write: %v", err)
		}
		if _, err := os.Stat(restoreJournalPath(dataDir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected journal cleaned after rollback, err=%v", err)
		}
	})

	t.Run("db_still_paused_when_writing_committed", func(t *testing.T) {
		st, svc, _ := openTestBackupEnv(t)
		makeUser(t, st, "v1-user")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "v2-only-user")

		var checkedCommitted atomic.Bool
		svc.fsOps = &restoreFSOps{
			writeJournal: func(dir string, j RestoreJournal) error {
				if j.State == journalStateCommitted {
					checkedCommitted.Store(true)
					// 写 committed 时连接池必须仍处于暂停状态，新库尚未对外开放
					pingCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
					defer cancel()
					if err := st.DB.PingContext(pingCtx); err == nil {
						return errors.New("database connection pool was already open before committed journal was written")
					}
				}
				return writeRestoreJournal(dir, j)
			},
		}

		if _, err := svc.RestoreFromFile(ctx, fi.Name); err != nil {
			t.Fatalf("RestoreFromFile failed: %v", err)
		}
		if !checkedCommitted.Load() {
			t.Fatalf("expected committed journal write hook to be invoked")
		}
		// 新库现在对外开放且不含 v2-only-user
		if _, err := st.GetUserByName(ctx, "v2-only-user"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expected restored v1 DB without v2-only-user, got err=%v", err)
		}
	})
}

// TestAuditR2_05_ExhaustiveCrashAndDoubleInterruptFaultInjection 穷举恢复 swap 的每一个崩溃点，
// 并在每个崩溃点上再穷举启动回滚每一步的「第二次中断」（double interrupt），验证：
// 1. 原 WAL 未暂存时崩溃绝不删除目标 WAL，未 checkpoint 事务零丢失；
// 2. 任意阶段崩溃 + 回滚中途再次崩溃，最终重启都能幂等收敛到唯一确定的数据库（committed 前为原库，committed 后为新库）。
func TestAuditR2_05_ExhaustiveCrashAndDoubleInterruptFaultInjection(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	type crashSpec struct {
		name            string
		expectCommitted bool
		// setup 构造该崩溃点的磁盘状态，返回 dataDir, dbPath
		setup func(t *testing.T) (dataDir, dbPath string)
	}

	// 一次性构造包含未 checkpoint WAL 事务的原库快照 + 已准备好的候选库字节，
	// 每个子测试直接拷贝模板文件，既保持 100% 真实 SQLite/WAL 覆盖，又避免在 -race 下重复执行 200 次全量迁移。
	tmplDir := t.TempDir()
	tmplDBPath := filepath.Join(tmplDir, "zproxy.db")
	tmplSt, err := store.Open(ctx, tmplDBPath)
	if err != nil {
		t.Fatalf("store.Open template: %v", err)
	}
	if _, err := tmplSt.CreateAdmin(ctx, "admin", "$2a$04$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha"); err != nil {
		t.Fatalf("CreateAdmin template: %v", err)
	}
	makeUser(t, tmplSt, "common-user")
	tmplCandPath := filepath.Join(tmplDir, "candidate.db")
	if err := tmplSt.VacuumInto(ctx, tmplCandPath); err != nil {
		t.Fatalf("VacuumInto template: %v", err)
	}
	if err := store.PrepareCandidateDB(ctx, tmplCandPath); err != nil {
		t.Fatalf("PrepareCandidateDB template: %v", err)
	}
	_ = os.Remove(tmplCandPath + "-wal")
	_ = os.Remove(tmplCandPath + "-shm")
	tmplCandBytes, err := os.ReadFile(tmplCandPath)
	if err != nil {
		t.Fatalf("read template candidate: %v", err)
	}

	if _, err := tmplSt.DB.ExecContext(ctx, `PRAGMA wal_autocheckpoint = 0`); err != nil {
		t.Fatalf("disable wal_autocheckpoint: %v", err)
	}
	makeUser(t, tmplSt, "orig-wal-user")
	tmplMainBytes, err := os.ReadFile(tmplDBPath)
	if err != nil {
		t.Fatalf("read template main db: %v", err)
	}
	tmplWalBytes, err := os.ReadFile(tmplDBPath + "-wal")
	if err != nil || len(tmplWalBytes) == 0 {
		t.Fatalf("expected non-empty WAL file, err=%v len=%d", err, len(tmplWalBytes))
	}
	tmplShmBytes, _ := os.ReadFile(tmplDBPath + "-shm")
	_ = tmplSt.Close()

	prepareEnvWithActiveWAL := func(t *testing.T) (dataDir, dbPath, workDir, rollbackDir, candidateDB string) {
		t.Helper()
		dataDir = t.TempDir()
		dbPath = filepath.Join(dataDir, "zproxy.db")
		workDir = filepath.Join(dataDir, ".restore-crash")
		rollbackDir = filepath.Join(workDir, "rollback")
		if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
			t.Fatalf("mkdir rollbackDir: %v", err)
		}
		candidateDB = filepath.Join(workDir, "candidate.db")
		if err := os.WriteFile(candidateDB, tmplCandBytes, 0o600); err != nil {
			t.Fatalf("write candidateDB: %v", err)
		}
		if err := os.WriteFile(dbPath, tmplMainBytes, 0o600); err != nil {
			t.Fatalf("write snapMain: %v", err)
		}
		if err := os.WriteFile(dbPath+"-wal", tmplWalBytes, 0o600); err != nil {
			t.Fatalf("write snapWal: %v", err)
		}
		if len(tmplShmBytes) > 0 {
			if err := os.WriteFile(dbPath+"-shm", tmplShmBytes, 0o600); err != nil {
				t.Fatalf("write snapShm: %v", err)
			}
		}
		return dataDir, dbPath, workDir, rollbackDir, candidateDB
	}

	crashes := []crashSpec{
		{
			name: "crash_after_preparing_journal",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				j := RestoreJournal{Version: 2, State: journalStatePreparing, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_stash_main_before_journal_update",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				j := RestoreJournal{Version: 2, State: journalStatePreparing, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_stash_main_before_stash_wal_must_keep_orig_wal",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				j := RestoreJournal{Version: 2, State: journalStateSwapping, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_stash_wal_before_journal_update",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				j := RestoreJournal{Version: 2, State: journalStateSwapping, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_stash_wal_and_shm",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				stashedShm, err := moveIfExistsWith(os.Rename, dbPath+"-shm", filepath.Join(rollbackDir, "main.db-shm"))
				if err != nil {
					t.Fatal(err)
				}
				j := RestoreJournal{Version: 2, State: journalStateSwapping, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true, StashedWal: true, StashedShm: stashedShm}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_candidate_installing_before_rename",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				stashedShm, _ := moveIfExistsWith(os.Rename, dbPath+"-shm", filepath.Join(rollbackDir, "main.db-shm"))
				j := RestoreJournal{Version: 2, State: journalStateSwapping, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true, StashedWal: true, StashedShm: stashedShm, CandidateInstalling: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_after_candidate_rename_before_migrating_journal",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				stashedShm, _ := moveIfExistsWith(os.Rename, dbPath+"-shm", filepath.Join(rollbackDir, "main.db-shm"))
				j := RestoreJournal{Version: 2, State: journalStateSwapping, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true, StashedWal: true, StashedShm: stashedShm, CandidateInstalling: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(candidateDB, dbPath); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name: "crash_during_migrating_with_candidate_wal",
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				stashedShm, _ := moveIfExistsWith(os.Rename, dbPath+"-shm", filepath.Join(rollbackDir, "main.db-shm"))
				if err := os.Rename(candidateDB, dbPath); err != nil {
					t.Fatal(err)
				}
				// 模拟候选库在 migrating 阶段产生了自己的 -wal/-shm
				if err := os.WriteFile(dbPath+"-wal", []byte("candidate-dirty-wal"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dbPath+"-shm", []byte("candidate-dirty-shm"), 0o600); err != nil {
					t.Fatal(err)
				}
				j := RestoreJournal{Version: 2, State: journalStateMigrating, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true, StashedWal: true, StashedShm: stashedShm, CandidateInstalling: true, MovedCandidate: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
		{
			name:            "crash_after_committed_journal",
			expectCommitted: true,
			setup: func(t *testing.T) (string, string) {
				dataDir, dbPath, workDir, rollbackDir, candidateDB := prepareEnvWithActiveWAL(t)
				if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(dbPath+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
					t.Fatal(err)
				}
				stashedShm, _ := moveIfExistsWith(os.Rename, dbPath+"-shm", filepath.Join(rollbackDir, "main.db-shm"))
				if err := os.Rename(candidateDB, dbPath); err != nil {
					t.Fatal(err)
				}
				j := RestoreJournal{Version: 2, State: journalStateCommitted, DBPath: dbPath, WorkDir: workDir, CandidateDB: candidateDB, RollbackDir: rollbackDir, StashedMain: true, StashedWal: true, StashedShm: stashedShm, CandidateInstalling: true, MovedCandidate: true}
				if err := writeRestoreJournal(dataDir, j); err != nil {
					t.Fatal(err)
				}
				return dataDir, dbPath
			},
		},
	}

	verifyDB := func(t *testing.T, dataDir, dbPath string, expectCommitted bool) {
		t.Helper()
		if _, err := os.Stat(restoreJournalPath(dataDir)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected journal removed after recovery, err=%v", err)
		}
		db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatalf("sql.Open after recovery: %v", err)
		}
		defer db.Close()

		var commonCnt int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE name = 'common-user'`).Scan(&commonCnt); err != nil || commonCnt != 1 {
			t.Fatalf("expected common-user in recovered DB: cnt=%d err=%v", commonCnt, err)
		}
		var walCnt int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE name = 'orig-wal-user'`).Scan(&walCnt); err != nil {
			t.Fatalf("query orig-wal-user: %v", err)
		}
		if expectCommitted {
			if walCnt != 0 {
				t.Fatalf("expected committed candidate DB without orig-wal-user, got cnt=%d", walCnt)
			}
		} else {
			if walCnt != 1 {
				t.Fatalf("expected rolled-back original DB WITH uncommitted WAL user orig-wal-user, got cnt=%d", walCnt)
			}
		}
	}

	for _, cs := range crashes {
		t.Run(cs.name, func(t *testing.T) {
			// 1. 首次恢复（无二次中断），同时统计恢复执行的总步数以便后续穷举每一步的二次中断
			dataDir, dbPath := cs.setup(t)
			var totalOps int
			countingOps := defaultRestoreFSOps()
			origRename := countingOps.rename
			origRemove := countingOps.remove
			origRemoveAll := countingOps.removeAll
			origWrite := countingOps.writeJournal
			origRemoveJ := countingOps.removeJournal
			countingOps.rename = func(a, b string) error { totalOps++; return origRename(a, b) }
			countingOps.remove = func(p string) error { totalOps++; return origRemove(p) }
			countingOps.removeAll = func(p string) error { totalOps++; return origRemoveAll(p) }
			countingOps.writeJournal = func(d string, j RestoreJournal) error { totalOps++; return origWrite(d, j) }
			countingOps.removeJournal = func(d string) error { totalOps++; return origRemoveJ(d) }

			if err := recoverPendingRestoreWithOps(ctx, dataDir, dbPath, logger, countingOps); err != nil {
				t.Fatalf("single recovery failed: %v", err)
			}
			verifyDB(t, dataDir, dbPath, cs.expectCommitted)

			// 2. 穷举每一个恢复操作点的「第二次中断」（在操作前失败 & 操作后崩溃）
			for failAt := 1; failAt <= totalOps; failAt++ {
				for _, failAfterOp := range []bool{false, true} {
					mode := "before"
					if failAfterOp {
						mode = "after"
					}
					t.Run(fmt.Sprintf("double_crash_%s_step_%d", mode, failAt), func(t *testing.T) {
						dDir, dPath := cs.setup(t)
						step := 0
						injectedErr := fmt.Errorf("simulated second crash %s step %d", mode, failAt)
						wrap := func(fn func() error) error {
							step++
							if step == failAt && !failAfterOp {
								return injectedErr
							}
							err := fn()
							if step == failAt && failAfterOp {
								return injectedErr
							}
							return err
						}
						faultOps := defaultRestoreFSOps()
						faultOps.rename = func(a, b string) error { return wrap(func() error { return os.Rename(a, b) }) }
						faultOps.remove = func(p string) error { return wrap(func() error { return os.Remove(p) }) }
						faultOps.removeAll = func(p string) error { return wrap(func() error { return os.RemoveAll(p) }) }
						faultOps.writeJournal = func(d string, j RestoreJournal) error { return wrap(func() error { return writeRestoreJournal(d, j) }) }
						faultOps.removeJournal = func(d string) error { return wrap(func() error { return removeRestoreJournal(d) }) }

						err := recoverPendingRestoreWithOps(ctx, dDir, dPath, logger, faultOps)
						if !errors.Is(err, injectedErr) {
							t.Fatalf("expected injected second crash error at step %d (%s), got %v", failAt, mode, err)
						}

						// 第二次中断后再次启动恢复，必须 100% 幂等收敛成功！
						if err := RecoverPendingRestore(ctx, dDir, dPath, logger); err != nil {
							t.Fatalf("recovery after second crash (%s step %d) failed: %v", mode, failAt, err)
						}
						verifyDB(t, dDir, dPath, cs.expectCommitted)
					})
				}
			}
		})
	}
}

// TestAuditR2_12_PersistMetadataAndProtectLastVerifiedRestorable 验证 R2-12：
// 1. 备份元数据持久化（List 重新列文件不丢失 verified/restorable/server_restorable/web_uploadable/remote_restorable/uncompressed_size）；
// 2. 自动保留清理至少保护最后一个已验证且可在线恢复的版本不被后续超限大备份挤掉；
// 3. 远程上传拒绝解压超限（不可在线恢复）的本地备份。
func TestAuditR2_12_PersistMetadataAndProtectLastVerifiedRestorable(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := openTestBackupEnv(t)
	makeUser(t, st, "r2-12-user")

	now := time.Date(2026, 12, 12, 4, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	// 1. 创建第一份正常的自动备份（已验证且可在线恢复）
	if err := svc.SaveSettings(ctx, Settings{Enabled: true, Time: "04:00", Keep: 2}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	fiGood, err := svc.RunAutoBackup(ctx)
	if err != nil {
		t.Fatalf("RunAutoBackup(good): %v", err)
	}
	if fiGood.Verified == nil || !*fiGood.Verified || fiGood.Restorable == nil || !*fiGood.Restorable {
		t.Fatalf("expected good auto backup verified & restorable, got %+v", fiGood)
	}

	// 验证 List() 持久化恢复元数据不丢失
	listed, err := svc.List()
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: len=%d err=%v", len(listed), err)
	}
	if listed[0].Verified == nil || !*listed[0].Verified ||
		listed[0].Restorable == nil || !*listed[0].Restorable ||
		listed[0].ServerRestorable == nil || !*listed[0].ServerRestorable ||
		listed[0].WebUploadable == nil || !*listed[0].WebUploadable ||
		listed[0].RemoteRestorable == nil || !*listed[0].RemoteRestorable ||
		listed[0].UncompressedSize <= 0 {
		t.Fatalf("expected persisted metadata in List(), got %+v", listed[0])
	}

	// 2. 调小 maxUncompressedSize，连续创建 3 份超出在线恢复上限的自动备份（keep=2）
	origUncomp := maxUncompressedSize
	maxUncompressedSize = 1024
	defer func() { maxUncompressedSize = origUncomp }()

	var badNames []string
	for i := 1; i <= 3; i++ {
		now = now.Add(time.Hour)
		fiBad, err := svc.RunAutoBackup(ctx)
		if err != nil {
			t.Fatalf("RunAutoBackup(bad #%d): %v", i, err)
		}
		if fiBad.Restorable == nil || *fiBad.Restorable || fiBad.RestoreIssue == "" {
			t.Fatalf("expected oversized backup #%d to be non-restorable, got %+v", i, fiBad)
		}
		badNames = append(badNames, fiBad.Name)
	}

	// 3. 检查保留结果：最新的 2 份超限备份保留，且最早的那份已验证可在线恢复的 fiGood 必须受到保护未被删除！
	// 而第 1 份超限备份（badNames[0]）应已被清理。
	afterList, err := svc.List()
	if err != nil {
		t.Fatalf("List after prune: %v", err)
	}
	found := make(map[string]FileInfo, len(afterList))
	for _, f := range afterList {
		found[f.Name] = f
	}
	if _, ok := found[fiGood.Name]; !ok {
		t.Fatalf("last verified online-restorable backup %s was pruned! remaining=%v", fiGood.Name, afterList)
	}
	if _, ok := found[badNames[0]]; ok {
		t.Fatalf("older non-restorable backup %s should have been pruned", badNames[0])
	}
	for _, wantBad := range badNames[1:] {
		fi, ok := found[wantBad]
		if !ok {
			t.Fatalf("expected recent backup %s to remain", wantBad)
		}
		if fi.Restorable == nil || *fi.Restorable || fi.RestoreIssue == "" {
			t.Fatalf("expected List() to preserve restorable=false & restore_issue for %s, got %+v", wantBad, fi)
		}
	}

	// 4. 验证远程上传拒绝解压超限的本地备份
	if err := svc.SaveRemoteSettings(ctx, RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       "http://127.0.0.1:1/dav",
		Passphrase:     "strong-passphrase-1234",
		Keep:           5,
		AllowPrivateIP: true,
	}); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}
	if _, err := svc.UploadLocalToRemote(ctx, badNames[2]); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("expected ErrBackupTooLarge when uploading uncompressed-oversized backup, got %v", err)
	}
	// 避免 unused sql import 警告
	_ = sql.ErrNoRows
	_ = strings.Contains
}
