package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"zproxy/internal/master/store"
	"zproxy/internal/master/store/storetest"
)

func openTestBackupEnv(t *testing.T) (*store.Store, *Service, string) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	dbPath := filepath.Join(dataDir, "zproxy.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.CreateAdmin(ctx, "admin", "$2a$04$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha"); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	svc := NewService(st, dataDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return st, svc, dataDir
}

func makeUser(t *testing.T, st *store.Store, name string) store.User {
	t.Helper()
	u, err := st.CreateUser(context.Background(), store.User{
		Name:          name,
		Enabled:       true,
		SubToken:      "tok-" + name,
		UUID:          "uuid-" + name,
		SSKey:         "ss-" + name,
		AnyTLSPass:    "at-" + name,
		SocksUser:     "su-" + name,
		SocksPass:     "sp-" + name,
		SnellPSK:      "sn-" + name,
		ShadowTLSPass: "st-" + name,
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

// TestAuditV1_H02_RollbackFaultInjection 回归 H02：
// 分别对 swap/rollback 的每一个文件操作注入失败，验证：
// 1. 原库未暂存前失败绝不删除原库；
// 2. 中途失败只撤销已完成步骤，原库数据完好；
// 3. 回滚失败时保留恢复目录和恢复日志，并将数据库标记为明确不可用状态。
func TestAuditV1_H02_RollbackFaultInjection(t *testing.T) {
	ctx := context.Background()

	t.Run("stash_main_fails_must_not_delete_original_db", func(t *testing.T) {
		st, svc, _ := openTestBackupEnv(t)
		makeUser(t, st, "orig-user")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "newer-user")

		svc.fsOps = &restoreFSOps{
			rename: func(oldpath, newpath string) error {
				if oldpath == st.DBPath() {
					return errors.New("injected rename error on stash main db")
				}
				return os.Rename(oldpath, newpath)
			},
		}
		if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil {
			t.Fatalf("expected restore to fail when stash main db fails")
		}
		// 原库文件必须完好无损，且 newer-user 仍在库中（旧代码会在 rollback 中把原库删掉！）
		if _, err := os.Stat(st.DBPath()); err != nil {
			t.Fatalf("original DB must still exist after failed stash main: %v", err)
		}
		if _, err := st.GetUserByName(ctx, "newer-user"); err != nil {
			t.Fatalf("original DB data should be intact: %v", err)
		}
		if st.UnavailableError() != nil {
			t.Fatalf("healthy rollback should not mark store unavailable: %v", st.UnavailableError())
		}
	})

	t.Run("stash_wal_fails_restores_main_only", func(t *testing.T) {
		st, svc, _ := openTestBackupEnv(t)
		makeUser(t, st, "orig-wal")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "after-wal")

		svc.fsOps = &restoreFSOps{
			rename: func(oldpath, newpath string) error {
				if strings.HasSuffix(oldpath, "-wal") {
					return errors.New("injected rename error on stash wal")
				}
				return os.Rename(oldpath, newpath)
			},
		}
		if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil {
			t.Fatalf("expected restore to fail when stash wal fails")
		}
		if _, err := st.GetUserByName(ctx, "after-wal"); err != nil {
			t.Fatalf("original DB should be restored intact after stash wal failure: %v", err)
		}
	})

	t.Run("rename_candidate_fails_restores_original", func(t *testing.T) {
		st, svc, _ := openTestBackupEnv(t)
		makeUser(t, st, "orig-cand")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}
		makeUser(t, st, "after-cand")

		svc.fsOps = &restoreFSOps{
			rename: func(oldpath, newpath string) error {
				if filepath.Base(oldpath) == "candidate.db" {
					return errors.New("injected rename error on candidate db")
				}
				return os.Rename(oldpath, newpath)
			},
		}
		if _, err := svc.RestoreFromFile(ctx, fi.Name); err == nil {
			t.Fatalf("expected restore to fail when candidate rename fails")
		}
		if _, err := st.GetUserByName(ctx, "after-cand"); err != nil {
			t.Fatalf("original DB should be restored intact after candidate rename failure: %v", err)
		}
	})

	t.Run("rollback_failure_preserves_workdir_and_marks_unavailable", func(t *testing.T) {
		st, svc, dataDir := openTestBackupEnv(t)
		makeUser(t, st, "orig-unavail")
		fi, err := svc.CreateManual(ctx)
		if err != nil {
			t.Fatalf("CreateManual: %v", err)
		}

		svc.afterSwapHook = func(string) error {
			return errors.New("injected post-swap failure")
		}
		svc.fsOps = &restoreFSOps{
			rename: func(oldpath, newpath string) error {
				if filepath.Base(oldpath) == "main.db" && newpath == st.DBPath() {
					return errors.New("injected rollback restore main failure")
				}
				return os.Rename(oldpath, newpath)
			},
		}
		_, err = svc.RestoreFromFile(ctx, fi.Name)
		if err == nil {
			t.Fatalf("expected restore to fail")
		}
		if !errors.Is(err, store.ErrRestoreUnavailable) {
			t.Fatalf("expected ErrRestoreUnavailable, got: %v", err)
		}
		if st.UnavailableError() == nil {
			t.Fatalf("expected store.UnavailableError() != nil after failed rollback")
		}
		// 恢复目录必须被保留，以便管理员人工抢救
		matches, _ := filepath.Glob(filepath.Join(dataDir, ".restore-*"))
		if len(matches) == 0 {
			t.Fatalf("expected .restore-* workdir to be preserved after failed rollback")
		}
		if _, err := os.Stat(filepath.Join(dataDir, RestoreJournalFilename)); err != nil {
			t.Fatalf("expected restore journal to be preserved after failed rollback: %v", err)
		}
	})
}

// TestAuditV1_M31_CrashRecoveryJournal 回归 M31：
// 模拟进程在 swap/migrating/committed 各步骤之间异常终止，验证启动时 RecoverPendingRestore
// 正确回滚未提交事务或清理已提交事务，且无法恢复时拒绝静默建空库。
func TestAuditV1_M31_CrashRecoveryJournal(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("crash_after_stashing_main_db_rolls_back_to_original", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		_, _ = st.CreateAdmin(ctx, "admin", "hash")
		makeUser(t, st, "survivor-user")
		_ = st.Close()

		workDir := filepath.Join(dataDir, ".restore-crash-1")
		rollbackDir := filepath.Join(workDir, "rollback")
		if err := os.MkdirAll(rollbackDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// 模拟主库已移走、候选库尚未移入时进程被 SIGKILL
		if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
			t.Fatal(err)
		}
		if err := writeRestoreJournal(dataDir, RestoreJournal{
			Version:     1,
			State:       journalStateSwapping,
			DBPath:      dbPath,
			WorkDir:     workDir,
			RollbackDir: rollbackDir,
			StashedMain: true,
		}); err != nil {
			t.Fatal(err)
		}

		if err := RecoverPendingRestore(ctx, dataDir, dbPath, log); err != nil {
			t.Fatalf("RecoverPendingRestore: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, RestoreJournalFilename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected journal removed after recovery, err=%v", err)
		}
		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer st2.Close()
		if _, err := st2.GetUserByName(ctx, "survivor-user"); err != nil {
			t.Fatalf("expected original user recovered after crash, got: %v", err)
		}
	})

	t.Run("crash_after_moving_candidate_before_commit_rolls_back", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.CreateAdmin(ctx, "admin", "hash")
		makeUser(t, st, "original-before-swap")
		_ = st.Close()

		workDir := filepath.Join(dataDir, ".restore-crash-2")
		rollbackDir := filepath.Join(workDir, "rollback")
		_ = os.MkdirAll(rollbackDir, 0o700)
		if err := os.Rename(dbPath, filepath.Join(rollbackDir, "main.db")); err != nil {
			t.Fatal(err)
		}
		// 写入一个未提交的候选占位文件到 dbPath
		if err := os.WriteFile(dbPath, []byte("uncommitted-candidate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writeRestoreJournal(dataDir, RestoreJournal{
			Version:        1,
			State:          journalStateMigrating,
			DBPath:         dbPath,
			WorkDir:        workDir,
			RollbackDir:    rollbackDir,
			StashedMain:    true,
			MovedCandidate: true,
		}); err != nil {
			t.Fatal(err)
		}

		if err := RecoverPendingRestore(ctx, dataDir, dbPath, log); err != nil {
			t.Fatalf("RecoverPendingRestore: %v", err)
		}
		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("reopen store: %v", err)
		}
		defer st2.Close()
		if _, err := st2.GetUserByName(ctx, "original-before-swap"); err != nil {
			t.Fatalf("expected original user restored, got: %v", err)
		}
	})

	t.Run("crash_after_commit_cleans_up_journal_and_keeps_new_db", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = st.CreateAdmin(ctx, "admin", "hash")
		makeUser(t, st, "committed-user")
		_ = st.Close()

		workDir := filepath.Join(dataDir, ".restore-crash-3")
		rollbackDir := filepath.Join(workDir, "rollback")
		_ = os.MkdirAll(rollbackDir, 0o700)
		if err := writeRestoreJournal(dataDir, RestoreJournal{
			Version:        1,
			State:          journalStateCommitted,
			DBPath:         dbPath,
			WorkDir:        workDir,
			RollbackDir:    rollbackDir,
			StashedMain:    true,
			MovedCandidate: true,
		}); err != nil {
			t.Fatal(err)
		}

		if err := RecoverPendingRestore(ctx, dataDir, dbPath, log); err != nil {
			t.Fatalf("RecoverPendingRestore: %v", err)
		}
		if _, err := os.Stat(workDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected committed workdir cleaned up")
		}
		st2, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st2.Close()
		if _, err := st2.GetUserByName(ctx, "committed-user"); err != nil {
			t.Fatalf("expected committed user kept, got: %v", err)
		}
	})

	t.Run("missing_both_target_and_stash_refuses_to_open_empty_db", func(t *testing.T) {
		dataDir := t.TempDir()
		dbPath := filepath.Join(dataDir, "zproxy.db")
		workDir := filepath.Join(dataDir, ".restore-crash-4")
		rollbackDir := filepath.Join(workDir, "rollback")
		_ = os.MkdirAll(rollbackDir, 0o700)
		if err := writeRestoreJournal(dataDir, RestoreJournal{
			Version:     1,
			State:       journalStateSwapping,
			DBPath:      dbPath,
			WorkDir:     workDir,
			RollbackDir: rollbackDir,
			StashedMain: true,
		}); err != nil {
			t.Fatal(err)
		}
		if err := RecoverPendingRestore(ctx, dataDir, dbPath, log); err == nil {
			t.Fatalf("expected error when both target and stashed main db are missing")
		}
	})
}

// TestAuditV1_H03_CandidateSessionClearAndBarrier 回归 H03：
// 验证管理会话与门户会话在候选库切换前即被清理，且 RestoreGeneration 推进与 beforeResume 钩子
// 在连接池重新开放前的同一屏障内执行。
func TestAuditV1_H03_CandidateSessionClearAndBarrier(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := openTestBackupEnv(t)
	admin, err := st.GetAdminByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	u := makeUser(t, st, "portal-user")
	enabled := true
	if _, err := st.UpdateUserPortalConfig(ctx, u.ID, &enabled, nil, false); err != nil { t.Fatal(err) }

	// 在备份前写入有效的管理员会话与门户会话
	if err := storetest.SeedAdminSession(ctx, st, store.Session{
		TokenHash: "admin-sess-hash-in-backup",
		AdminID:   admin.ID,
		IP:        "127.0.0.1",
		CreatedAt: store.Now(),
		ExpiresAt: store.Now() + 3600,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storetest.SeedPortalSession(ctx, st, store.UserSession{
		TokenHash:  "portal-sess-hash-in-backup",
		UserID:     u.ID,
		IP:         "127.0.0.1",
		CreatedAt:  store.Now(),
		ExpiresAt:  store.Now() + 3600,
		LastSeenAt: store.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	fi, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual: %v", err)
	}

	genBefore := st.RestoreGeneration()
	var seenGenInBeforeResume atomic.Uint64
	svc.AddBeforeResume(func() {
		seenGenInBeforeResume.Store(st.RestoreGeneration())
	})

	if _, err := svc.RestoreFromFile(ctx, fi.Name); err != nil {
		t.Fatalf("RestoreFromFile: %v", err)
	}

	if seenGenInBeforeResume.Load() <= genBefore {
		t.Fatalf("expected restoreGen bumped inside beforeResume barrier (before=%d, in_barrier=%d)", genBefore, seenGenInBeforeResume.Load())
	}

	// 两类会话必须全部被清空
	if _, _, err := st.GetSessionWithAdmin(ctx, "admin-sess-hash-in-backup", store.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected admin session cleared in restored db, got err=%v", err)
	}
	if _, err := st.GetUserSessionByHash(ctx, "portal-sess-hash-in-backup"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected portal session cleared in restored db, got err=%v", err)
	}
}

// TestAuditV1_M17_BackupRestorabilityAndRemoteSizeSymmetry 回归 M17：
// 1. 创建备份按恢复端契约校验解压大小上限，并在结果中标明 restorable / restore_issue；
// 2. 远程上传与远程恢复使用对称的大小上限，超限时均返回 ErrBackupTooLarge。
func TestAuditV1_M17_BackupRestorabilityAndRemoteSizeSymmetry(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := openTestBackupEnv(t)

	// 1. 正常备份应标明 restorable=true
	fiOK, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual normal: %v", err)
	}
	if fiOK.Restorable == nil || !*fiOK.Restorable || fiOK.RestoreIssue != "" {
		t.Fatalf("expected restorable=true with empty issue, got %+v", fiOK)
	}

	// 2. 调小 maxUncompressedSize，验证创建备份明确标明 restorable=false
	origUncomp := maxUncompressedSize
	maxUncompressedSize = 1024 // 1 KiB，小于任何有效 SQLite 库
	defer func() { maxUncompressedSize = origUncomp }()

	fiTooBig, err := svc.CreateManual(ctx)
	if err != nil {
		t.Fatalf("CreateManual oversized: %v", err)
	}
	if fiTooBig.Restorable == nil || *fiTooBig.Restorable || fiTooBig.RestoreIssue == "" {
		t.Fatalf("expected restorable=false with non-empty issue for oversized DB, got %+v", fiTooBig)
	}
	maxUncompressedSize = origUncomp

	// 3. 远程上传与远程恢复大小限制对称
	origRemoteLimit := maxRemoteEncryptedSize
	maxRemoteEncryptedSize = 512 // 512 字节，小于任意真实加密备份
	defer func() { maxRemoteEncryptedSize = origRemoteLimit }()

	var storedBody []byte
	davSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			storedBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(storedBody)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer davSrv.Close()

	cfg := RemoteSettings{
		Enabled:        true,
		Type:           RemoteTypeWebDAV,
		Endpoint:       davSrv.URL,
		AccessKey:      "user",
		SecretKey:      "pass",
		Passphrase:     "strong-passphrase-1234",
		Keep:           5,
		AllowPrivateIP: true,
	}
	if err := svc.SaveRemoteSettings(ctx, cfg); err != nil {
		t.Fatalf("SaveRemoteSettings: %v", err)
	}

	// 上传应因超限被拒绝并返回 ErrBackupTooLarge
	if _, err := svc.UploadLocalToRemote(ctx, fiOK.Name); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("expected ErrBackupTooLarge on remote upload, got: %v", err)
	}

	// 模拟远端已有超过对称上限的合法加密文件，RestoreFromRemote 也必须对称返回 ErrBackupTooLarge
	var encBuf bytes.Buffer
	if err := EncryptStream(&encBuf, bytes.NewReader(bytes.Repeat([]byte("Z"), 2048)), cfg.Passphrase); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	storedBody = encBuf.Bytes()
	if _, err := svc.RestoreFromRemote(ctx, fiOK.Name+encSuffix, ""); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("expected ErrBackupTooLarge on remote restore, got: %v", err)
	}
	_ = st
}

// TestAuditV1_M18_RestoreSchemaAndFKVerification 回归 M18：
// 验证缺关键列/索引、或存在外键违规的候选库（即便 goose_db_version 自报最新）在切换前即被拒绝。
func TestAuditV1_M18_RestoreSchemaAndFKVerification(t *testing.T) {
	ctx := context.Background()
	st, svc, _ := openTestBackupEnv(t)
	makeUser(t, st, "keep-me")

	makeGzipFromFile := func(path string) io.Reader {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write(raw)
		_ = gz.Close()
		return &buf
	}

	t.Run("missing_required_index_rejected", func(t *testing.T) {
		cand := filepath.Join(t.TempDir(), "missing-idx.db")
		if err := st.VacuumInto(ctx, cand); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", cand)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DROP INDEX idx_user_sessions_user`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		if _, err := svc.RestoreFromReader(ctx, makeGzipFromFile(cand)); !errors.Is(err, ErrInvalidBackup) {
			t.Fatalf("expected ErrInvalidBackup for missing required index, got: %v", err)
		}
		if _, err := st.GetUserByName(ctx, "keep-me"); err != nil {
			t.Fatalf("original db should remain untouched: %v", err)
		}
	})

	t.Run("foreign_key_violation_rejected", func(t *testing.T) {
		cand := filepath.Join(t.TempDir(), "bad-fk.db")
		if err := st.VacuumInto(ctx, cand); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", cand)
		if err != nil {
			t.Fatal(err)
		}
		// 关闭 foreign_keys 强行插入一条悬空外键记录（指向不存在的 admin_id）
		if _, err := db.Exec(`PRAGMA foreign_keys = OFF; INSERT INTO sessions (token_hash, admin_id, ip, user_agent, created_at, expires_at) VALUES ('orphan', 999999, '127.0.0.1', '', 1, 9999999999);`); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()

		if _, err := svc.RestoreFromReader(ctx, makeGzipFromFile(cand)); !errors.Is(err, ErrInvalidBackup) {
			t.Fatalf("expected ErrInvalidBackup for foreign key violation, got: %v", err)
		}
		if _, err := st.GetUserByName(ctx, "keep-me"); err != nil {
			t.Fatalf("original db should remain untouched: %v", err)
		}
	})
}

var _ = time.Second
