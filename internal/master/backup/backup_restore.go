package backup

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zproxy/internal/master/store"
)

// restoreFSOps 封装恢复替换阶段的所有文件与日志操作，便于对每个操作单独注入失败（H02/M31）。
type restoreFSOps struct {
	rename        func(oldpath, newpath string) error
	remove        func(path string) error
	removeAll     func(path string) error
	chmod         func(name string, mode os.FileMode) error
	syncDir       func(dir string) error
	writeJournal  func(dataDir string, j RestoreJournal) error
	removeJournal func(dataDir string) error
}

func (s *Service) effectiveFSOps() restoreFSOps {
	ops := defaultRestoreFSOps()
	if s.fsOps != nil {
		if s.fsOps.rename != nil {
			ops.rename = s.fsOps.rename
		}
		if s.fsOps.remove != nil {
			ops.remove = s.fsOps.remove
		}
		if s.fsOps.removeAll != nil {
			ops.removeAll = s.fsOps.removeAll
		}
		if s.fsOps.chmod != nil {
			ops.chmod = s.fsOps.chmod
		}
		if s.fsOps.syncDir != nil {
			ops.syncDir = s.fsOps.syncDir
		}
		if s.fsOps.writeJournal != nil {
			ops.writeJournal = s.fsOps.writeJournal
		}
		if s.fsOps.removeJournal != nil {
			ops.removeJournal = s.fsOps.removeJournal
		}
	}
	return ops
}

// RestoreFromFile 使用服务器上已有的备份文件恢复数据库。
func (s *Service) RestoreFromFile(ctx context.Context, name string) (RestoreResult, error) {
	return s.RestoreFromFileWithInstance(ctx, name, "")
}

// RestoreFromFileWithInstance 在取得恢复排他权后核对鉴权时的 db_instance_id，不一致直接拒绝（N06）。
func (s *Service) RestoreFromFileWithInstance(ctx context.Context, name, expectedDBInstanceID string) (RestoreResult, error) {
	if !ValidFilename(name) {
		return RestoreResult{}, ErrInvalidName
	}
	if !s.opMu.TryLock() {
		return RestoreResult{}, ErrBusy
	}
	s.running.Store(true)
	defer func() {
		s.running.Store(false)
		s.opMu.Unlock()
	}()

	if expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID {
		return RestoreResult{}, ErrStaleDBInstance
	}

	f, _, err := s.Open(name)
	if err != nil {
		return RestoreResult{}, err
	}
	defer f.Close()
	return s.restoreFromReaderLocked(ctx, f, expectedDBInstanceID)
}

// RestoreFromReader 从上传的数据流（.db.gz 或 .db）恢复数据库。
func (s *Service) RestoreFromReader(ctx context.Context, r io.Reader) (RestoreResult, error) {
	return s.RestoreFromReaderWithInstance(ctx, r, "")
}

// RestoreFromReaderWithInstance 在取得恢复排他权后核对鉴权时的 db_instance_id，不一致直接拒绝（N06）。
func (s *Service) RestoreFromReaderWithInstance(ctx context.Context, r io.Reader, expectedDBInstanceID string) (RestoreResult, error) {
	if !s.opMu.TryLock() {
		return RestoreResult{}, ErrBusy
	}
	s.running.Store(true)
	defer func() {
		s.running.Store(false)
		s.opMu.Unlock()
	}()
	return s.restoreFromReaderLocked(ctx, r, expectedDBInstanceID)
}

func (s *Service) restoreFromReaderLocked(ctx context.Context, r io.Reader, expectedDBInstanceID string) (RestoreResult, error) {
	dbPath := s.store.DBPath()
	dataDir := filepath.Dir(dbPath)

	// R2-05：获取跨进程排他恢复锁（flock），防止应急 CLI 或另一进程在恢复期间并发打开/回滚数据库。
	restoreLock, err := TryAcquireRestoreLock(dataDir)
	if err != nil {
		return RestoreResult{}, err
	}
	defer restoreLock.Release()

	// N06：取得排他恢复权后、产生任何副作用（创建临时目录、解压、pre-restore 备份等）前核对 db_instance_id。
	oldInstanceID := s.store.CurrentDBInstanceID()
	if expectedDBInstanceID != "" && oldInstanceID != expectedDBInstanceID {
		return RestoreResult{}, ErrStaleDBInstance
	}
	restoreStart := time.Now()
	s.log.Info("backup: starting database restore",
		"db_path", dbPath,
		"old_instance_id", oldInstanceID,
	)

	workDir, err := os.MkdirTemp(dataDir, ".restore-*")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create restore workdir: %w", err)
	}
	keepWorkDir := false
	defer func() {
		if !keepWorkDir {
			_ = os.RemoveAll(workDir)
		}
	}()
	_ = os.Chmod(workDir, 0o700)

	// 1. 将输入流解压（若是 gzip）或原样写入临时文件
	candidateDB := filepath.Join(workDir, "candidate.db")
	if err := stageCandidateDB(ctx, r, candidateDB); err != nil {
		return RestoreResult{}, err
	}

	// 2. 在尚未对外开放的候选库上完成基础校验、迁移、结构指纹/FK/只读查询（M18）以及清理并校验管理与门户会话（H03）。
	// 任何一步失败均直接中止，绝不进入数据库切换。
	if err := store.PrepareCandidateDB(ctx, candidateDB); err != nil {
		if errors.Is(err, store.ErrInvalidBackup) {
			return RestoreResult{}, fmt.Errorf("%w: %v", ErrInvalidBackup, err)
		}
		return RestoreResult{}, err
	}

	// 清理验证/迁移阶段可能产生的临时 -wal/-shm 文件并 fsync candidateDB
	_ = os.Remove(candidateDB + "-wal")
	_ = os.Remove(candidateDB + "-shm")
	if err := syncFile(candidateDB); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: sync prepared candidate db: %w", err)
	}

	// 3. 恢复前对当前库做一次 pre-restore 备份（手动类型）
	preBackup, err := s.createBackupLocked(ctx, kindPreRestore)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create pre-restore backup: %w", err)
	}

	// 4. 准备回滚目录与恢复屏障（H04：先禁止新批量任务并等在途批次退出再换库）
	rollbackDir := filepath.Join(workDir, "rollback")
	if err := os.Mkdir(rollbackDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create rollback dir: %w", err)
	}

	s.hooksMu.Lock()
	barriers := append([]restoreBarrier(nil), s.restoreBarriers...)
	beforeHooks := append(([]func())(nil), s.beforeResumeHooks...)
	hooks := append(([]func())(nil), s.onRestored...)
	s.hooksMu.Unlock()

	enteredBarriers := make([]restoreBarrier, 0, len(barriers))
	defer func() {
		for i := len(enteredBarriers) - 1; i >= 0; i-- {
			if enteredBarriers[i].exit != nil {
				enteredBarriers[i].exit()
			}
		}
	}()
	for _, b := range barriers {
		if b.enter != nil {
			if err := b.enter(ctx); err != nil {
				return RestoreResult{}, fmt.Errorf("backup: enter restore barrier: %w", err)
			}
		}
		enteredBarriers = append(enteredBarriers, b)
	}

	if s.onRestorePause != nil {
		s.onRestorePause()
	}
	if s.onRestoreResume != nil {
		defer s.onRestoreResume()
	}

	ops := s.effectiveFSOps()
	journal := RestoreJournal{
		Version:     2,
		State:       journalStatePreparing,
		DBPath:      dbPath,
		WorkDir:     workDir,
		CandidateDB: candidateDB,
		RollbackDir: rollbackDir,
	}

	// 精确记录每一步已成功的移动（H02/R2-05）：只撤销真正完成的步骤，原库/WAL 未成功暂存前绝不删除目标。
	var journalWritten bool

	persistJournal := func() error {
		if err := ops.writeJournal(dataDir, journal); err != nil {
			return err
		}
		journalWritten = true
		return nil
	}

	stashMainPath := filepath.Join(rollbackDir, "main.db")
	stashWalPath := filepath.Join(rollbackDir, "main.db-wal")
	stashShmPath := filepath.Join(rollbackDir, "main.db-shm")

	swap := func(targetDB string) error {
		// M01：在写入 preparing 日志及移动任何原库文件之前，按依赖顺序持久化工作目录及其子目录入口：
		// dataDir（含 workDir 目录项）-> workDir（含 rollback 与 candidate.db 目录项）-> rollbackDir。
		if err := ops.syncDir(dataDir); err != nil {
			return fmt.Errorf("sync data dir before restore swap: %w", err)
		}
		if err := ops.syncDir(workDir); err != nil {
			return fmt.Errorf("sync work dir before restore swap: %w", err)
		}
		if err := ops.syncDir(rollbackDir); err != nil {
			return fmt.Errorf("sync rollback dir before restore swap: %w", err)
		}

		// 先落盘 preparing 日志（M31）
		journal.State = journalStatePreparing
		if err := persistJournal(); err != nil {
			return fmt.Errorf("write preparing journal: %w", err)
		}

		// 暂存原主库（N17：跨目录 rename 后同步源/目标双目录，再推进 journal）
		moved, err := moveIfExistsWith(ops.rename, targetDB, stashMainPath)
		if err != nil {
			return fmt.Errorf("stash main db: %w", err)
		}
		if moved {
			if err := syncDirsForRename(ops.syncDir, targetDB, stashMainPath); err != nil {
				return fmt.Errorf("sync dirs after stash main db: %w", err)
			}
		}
		journal.StashedMain = moved
		journal.State = journalStateSwapping
		if err := persistJournal(); err != nil {
			return fmt.Errorf("write swapping journal (main): %w", err)
		}

		// 暂存原 -wal / -shm
		moved, err = moveIfExistsWith(ops.rename, targetDB+"-wal", stashWalPath)
		if err != nil {
			return fmt.Errorf("stash wal: %w", err)
		}
		journal.StashedWal = moved
		if journal.StashedWal {
			if err := syncDirsForRename(ops.syncDir, targetDB+"-wal", stashWalPath); err != nil {
				return fmt.Errorf("sync dirs after stash wal: %w", err)
			}
			if err := persistJournal(); err != nil {
				return fmt.Errorf("write swapping journal (wal): %w", err)
			}
		}

		moved, err = moveIfExistsWith(ops.rename, targetDB+"-shm", stashShmPath)
		if err != nil {
			return fmt.Errorf("stash shm: %w", err)
		}
		journal.StashedShm = moved
		if journal.StashedShm {
			if err := syncDirsForRename(ops.syncDir, targetDB+"-shm", stashShmPath); err != nil {
				return fmt.Errorf("sync dirs after stash shm: %w", err)
			}
			if err := persistJournal(); err != nil {
				return fmt.Errorf("write swapping journal (shm): %w", err)
			}
		}

		// 移入候选库前先持久化 CandidateInstalling，确保即便在 rename 后立即崩溃，
		// 启动恢复也能准确识别 targetDB 属于候选库而非原库（R2-05）。
		if err := ops.chmod(candidateDB, 0o600); err != nil {
			return fmt.Errorf("chmod candidate db: %w", err)
		}
		journal.CandidateInstalling = true
		if err := persistJournal(); err != nil {
			return fmt.Errorf("write swapping journal (candidate_installing): %w", err)
		}

		if err := ops.rename(candidateDB, targetDB); err != nil {
			return fmt.Errorf("rename candidate db: %w", err)
		}
		journal.MovedCandidate = true

		// 清理目标路径残留的 -wal/-shm（原库的已暂存，此处仅防御性移除）
		if err := removeIfExistsWith(ops.remove, targetDB+"-wal"); err != nil {
			return fmt.Errorf("remove stale target wal: %w", err)
		}
		if err := removeIfExistsWith(ops.remove, targetDB+"-shm"); err != nil {
			return fmt.Errorf("remove stale target shm: %w", err)
		}
		if err := syncDirsForRename(ops.syncDir, candidateDB, targetDB); err != nil {
			return fmt.Errorf("sync dirs after candidate rename: %w", err)
		}

		journal.State = journalStateMigrating
		if err := persistJournal(); err != nil {
			return fmt.Errorf("write migrating journal: %w", err)
		}

		if s.afterSwapHook != nil {
			if err := s.afterSwapHook(targetDB); err != nil {
				return err
			}
		}
		return nil
	}

	rollback := func(targetDB string) error {
		if !journalWritten {
			// preparing 日志都未落盘，磁盘未发生任何移动，直接返回。
			return nil
		}
		if err := rollbackRestoreJournal(dataDir, targetDB, &journal, ops, false); err != nil {
			return err
		}
		journalWritten = false
		return nil
	}

	// R2-05：在 ReplaceDBWithCommit 开放连接池前的同一恢复屏障内，先持久写 committed 日志；
	// 若写 committed 失败，则直接返回错误并触发回滚（绝不开放新库，绝不报成功）。
	commitJournal := func() error {
		journal.State = journalStateCommitted
		if err := persistJournal(); err != nil {
			return fmt.Errorf("write committed restore journal: %w", err)
		}
		return nil
	}
	// H03：committed 落盘且 restoreGen 推进后、开放连接池前刷新上层内存鉴权态与缓存（不读 DB）。
	beforeResume := func() {
		s.ReloadKeyCache()
		for _, fn := range beforeHooks {
			fn()
		}
	}

	// 开始替换数据库后改用 context.WithoutCancel，保证恢复与清理一定执行。
	replaceCtx := context.WithoutCancel(ctx)
	if err := s.store.ReplaceDBWithCommit(replaceCtx, swap, rollback, commitJournal, beforeResume); err != nil {
		if errors.Is(err, store.ErrRestoreUnavailable) {
			// H02/R2-05：回滚失败或提交后重开失败，必须保留恢复目录与恢复日志，服务进入明确不可用状态。
			keepWorkDir = true
			s.log.Error("backup: restore failed and database marked unavailable; preserving recovery directory and journal",
				"work_dir", workDir, "rollback_dir", rollbackDir, "err", err)
		} else if journalWritten {
			// 正常回滚成功时尽量确保日志已移除
			_ = ops.removeJournal(dataDir)
		}
		return RestoreResult{}, fmt.Errorf("backup: replace database: %w", err)
	}

	// 5. 新库已持久提交并对外开放：先清理 workDir 再移除 committed journal（即使此时崩溃，重启也会安全清理）。
	if err := ops.removeAll(workDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("backup: remove restore workdir after commit failed", "work_dir", workDir, "err", err)
		keepWorkDir = true
	} else {
		keepWorkDir = true // 已清理完毕，避免 defer 重复删除
	}
	if err := ops.removeJournal(dataDir); err != nil {
		s.log.Warn("backup: remove committed restore journal failed", "err", err)
	}

	// 6. 执行上层恢复后重载回调（允许读取新库以刷新 admin_path、trusted_proxies、secret.key 检查等）。
	for _, fn := range hooks {
		fn()
	}

	s.NotifySettingsChanged()
	s.log.Info("backup: database restore committed and active",
		"db_path", dbPath,
		"old_instance_id", oldInstanceID,
		"new_instance_id", s.store.CurrentDBInstanceID(),
		"pre_restore_backup", preBackup.Name,
		"duration_ms", time.Since(restoreStart).Milliseconds(),
	)
	return RestoreResult{PreRestoreBackup: preBackup.Name}, nil
}

// stageCandidateDB 将输入流（自动识别 gzip 魔数或原始 SQLite）写入 dstPath。
func stageCandidateDB(ctx context.Context, r io.Reader, dstPath string) error {
	header := make([]byte, 2)
	n, err := io.ReadFull(r, header)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: read input: %v", ErrInvalidBackup, err)
	}
	if n < 2 {
		return fmt.Errorf("%w: empty or truncated file", ErrInvalidBackup)
	}

	combined := io.MultiReader(strings.NewReader(string(header)), r)

	var src io.Reader
	var gz *gzip.Reader
	if header[0] == 0x1f && header[1] == 0x8b {
		gz, err = gzip.NewReader(combined)
		if err != nil {
			return fmt.Errorf("%w: invalid gzip header: %v", ErrInvalidBackup, err)
		}
		defer gz.Close()
		src = gz
	} else {
		src = combined
	}

	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("backup: create candidate db: %w", err)
	}
	defer dst.Close()

	limit := maxUncompressedSize
	if limit <= 0 {
		limit = MaxUncompressedSize
	}
	limited := io.LimitReader(&ctxReader{ctx: ctx, r: src}, limit+1)
	written, err := io.Copy(dst, limited)
	if err != nil {
		if gz != nil {
			return fmt.Errorf("%w: corrupt gzip stream: %v", ErrInvalidBackup, err)
		}
		return fmt.Errorf("%w: read backup stream: %v", ErrInvalidBackup, err)
	}
	if written > limit {
		return fmt.Errorf("%w: uncompressed database exceeds limit", ErrInvalidBackup)
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return fmt.Errorf("%w: corrupt gzip trailer: %v", ErrInvalidBackup, err)
		}
	}
	if err := dst.Sync(); err != nil {
		return fmt.Errorf("backup: fsync candidate db: %w", err)
	}
	return dst.Close()
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func moveIfExistsWith(renameFn func(string, string) error, src, dst string) (bool, error) {
	if err := renameFn(src, dst); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func removeIfExistsWith(removeFn func(string) error, path string) error {
	if err := removeFn(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// syncDirsForRename 对跨目录 rename 的目标目录与源目录均执行 fsync，任一失败立即上抛（N17）。
func syncDirsForRename(syncFn func(string) error, src, dst string) error {
	dstDir := filepath.Dir(dst)
	if err := syncFn(dstDir); err != nil {
		return err
	}
	srcDir := filepath.Dir(src)
	if srcDir != dstDir {
		if err := syncFn(srcDir); err != nil {
			return err
		}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
