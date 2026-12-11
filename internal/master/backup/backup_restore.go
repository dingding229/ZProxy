package backup

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"

	"zproxy/internal/master/store"
)

// RestoreFromFile 使用服务器上已有的备份文件恢复数据库。
func (s *Service) RestoreFromFile(ctx context.Context, name string) (RestoreResult, error) {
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

	f, _, err := s.Open(name)
	if err != nil {
		return RestoreResult{}, err
	}
	defer f.Close()
	return s.restoreFromReaderLocked(ctx, f)
}

// RestoreFromReader 从上传的数据流（.db.gz 或 .db）恢复数据库。
func (s *Service) RestoreFromReader(ctx context.Context, r io.Reader) (RestoreResult, error) {
	if !s.opMu.TryLock() {
		return RestoreResult{}, ErrBusy
	}
	s.running.Store(true)
	defer func() {
		s.running.Store(false)
		s.opMu.Unlock()
	}()
	return s.restoreFromReaderLocked(ctx, r)
}

func (s *Service) restoreFromReaderLocked(ctx context.Context, r io.Reader) (RestoreResult, error) {
	dbPath := s.store.DBPath()
	dataDir := filepath.Dir(dbPath)
	workDir, err := os.MkdirTemp(dataDir, ".restore-*")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create restore workdir: %w", err)
	}
	defer os.RemoveAll(workDir)
	_ = os.Chmod(workDir, 0o700)

	// 1. 将输入流解压（若是 gzip）或原样写入临时文件
	candidateDB := filepath.Join(workDir, "candidate.db")
	if err := stageCandidateDB(ctx, r, candidateDB); err != nil {
		return RestoreResult{}, err
	}

	// 2. 校验临时 SQLite 文件
	if err := store.ValidateSQLiteFile(ctx, candidateDB); err != nil {
		if errors.Is(err, store.ErrInvalidBackup) {
			return RestoreResult{}, fmt.Errorf("%w: %v", ErrInvalidBackup, err)
		}
		return RestoreResult{}, err
	}

	// 清理验证阶段可能产生的临时 -wal/-shm 文件
	_ = os.Remove(candidateDB + "-wal")
	_ = os.Remove(candidateDB + "-shm")

	// 3. 恢复前对当前库做一次 pre-restore 备份（手动类型）
	preBackup, err := s.createBackupLocked(ctx, kindPreRestore)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create pre-restore backup: %w", err)
	}

	// 4. 关闭所有数据库连接，原子替换数据库文件，重新打开并迁移；失败时回滚
	rollbackDir := filepath.Join(workDir, "rollback")
	if err := os.Mkdir(rollbackDir, 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create rollback dir: %w", err)
	}

	swap := func(targetDB string) error {
		if err := moveIfExists(targetDB, filepath.Join(rollbackDir, "main.db")); err != nil {
			return fmt.Errorf("stash main db: %w", err)
		}
		if err := moveIfExists(targetDB+"-wal", filepath.Join(rollbackDir, "main.db-wal")); err != nil {
			return fmt.Errorf("stash wal: %w", err)
		}
		if err := moveIfExists(targetDB+"-shm", filepath.Join(rollbackDir, "main.db-shm")); err != nil {
			return fmt.Errorf("stash shm: %w", err)
		}
		if err := os.Chmod(candidateDB, 0o600); err != nil {
			return fmt.Errorf("chmod candidate db: %w", err)
		}
		if err := os.Rename(candidateDB, targetDB); err != nil {
			return fmt.Errorf("rename candidate db: %w", err)
		}
		_ = os.Remove(targetDB + "-wal")
		_ = os.Remove(targetDB + "-shm")
		if err := syncDir(filepath.Dir(targetDB)); err != nil {
			return fmt.Errorf("sync data dir: %w", err)
		}
		if s.afterSwapHook != nil {
			if err := s.afterSwapHook(targetDB); err != nil {
				return err
			}
		}
		return nil
	}

	rollback := func(targetDB string) error {
		_ = os.Remove(targetDB)
		_ = os.Remove(targetDB + "-wal")
		_ = os.Remove(targetDB + "-shm")
		var firstErr error
		if err := moveIfExists(filepath.Join(rollbackDir, "main.db"), targetDB); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := moveIfExists(filepath.Join(rollbackDir, "main.db-wal"), targetDB+"-wal"); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := moveIfExists(filepath.Join(rollbackDir, "main.db-shm"), targetDB+"-shm"); err != nil && firstErr == nil {
			firstErr = err
		}
		_ = syncDir(filepath.Dir(targetDB))
		return firstErr
	}

	if s.onRestorePause != nil {
		s.onRestorePause()
	}
	if s.onRestoreResume != nil {
		defer s.onRestoreResume()
	}
	// 开始替换数据库后改用 context.WithoutCancel，保证清会话与上层刷新一定执行（M7）
	replaceCtx := context.WithoutCancel(ctx)
	if err := s.store.ReplaceDB(replaceCtx, swap, rollback); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: replace database: %w", err)
	}

	// 5. 清空所有管理员与用户门户会话，强制重新登录
	if err := s.store.DeleteAllSessions(replaceCtx); err != nil {
		s.log.Warn("backup: clear sessions after restore failed", "err", err)
	}
	if err := s.store.DeleteExpiredUserSessions(replaceCtx, math.MaxInt64); err != nil {
		s.log.Warn("backup: clear portal user sessions after restore failed", "err", err)
	}
	s.ReloadKeyCache()

	// 6. 断开所有 Agent 使其重连并重新下发配置，并刷新所有上层内存缓存
	s.hooksMu.Lock()
	hooks := make([]func(), len(s.onRestored))
	copy(hooks, s.onRestored)
	s.hooksMu.Unlock()
	for _, fn := range hooks {
		fn()
	}
	s.NotifySettingsChanged()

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

	limited := io.LimitReader(&ctxReader{ctx: ctx, r: src}, MaxUncompressedSize+1)
	written, err := io.Copy(dst, limited)
	if err != nil {
		if gz != nil {
			return fmt.Errorf("%w: corrupt gzip stream: %v", ErrInvalidBackup, err)
		}
		return fmt.Errorf("%w: read backup stream: %v", ErrInvalidBackup, err)
	}
	if written > MaxUncompressedSize {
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

func moveIfExists(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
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
