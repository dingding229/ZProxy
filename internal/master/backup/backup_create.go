package backup

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"zproxy/internal/runtimeutil"
)

// CreateManual 立即执行一次手动备份（不计入 keep 清理）。
func (s *Service) CreateManual(ctx context.Context) (FileInfo, error) {
	if !s.opMu.TryLock() {
		return FileInfo{}, ErrBusy
	}
	fi, err := func() (FileInfo, error) {
		s.running.Store(true)
		defer func() {
			s.running.Store(false)
			s.opMu.Unlock()
		}()
		return s.createBackupLocked(ctx, kindManual)
	}()
	if err == nil {
		s.maybeAutoUpload(ctx, fi.Name, true)
	}
	runtimeutil.ReleaseMemory()
	return fi, err
}

// RunAutoBackup 执行一次自动备份，清理超出 keep 的旧自动备份，记录最近结果与系统审计日志。
func (s *Service) RunAutoBackup(ctx context.Context) (FileInfo, error) {
	if !s.opMu.TryLock() {
		return FileInfo{}, ErrBusy
	}
	skipped := false
	fi, runErr := func() (FileInfo, error) {
		s.running.Store(true)
		defer func() {
			s.running.Store(false)
			s.opMu.Unlock()
		}()

		adminCount, err := s.store.CountAdmins(ctx)
		if err != nil {
			s.log.Error("auto backup: count admins failed", "err", err)
			return FileInfo{}, err
		}
		if adminCount < 1 {
			skipped = true
			s.log.Info("auto backup skipped: admin not set up yet")
			return FileInfo{}, nil
		}

		cfg, err := s.LoadSettings(ctx)
		if err != nil {
			s.log.Error("auto backup: load settings failed", "err", err)
			return FileInfo{}, err
		}
		prevResult, _ := s.LoadLastResult(ctx)
		var lastSuccessAt int64
		if prevResult != nil {
			lastSuccessAt = prevResult.LastSuccessAt
		}

		nowUnix := s.now().Unix()
		fi, runErr := s.createBackupLocked(ctx, kindAuto)
		if runErr == nil {
			if pruneErr := s.PruneAutoContext(ctx, cfg.Keep); pruneErr != nil {
				s.log.Error("auto backup: prune old backups failed", "err", pruneErr)
				runErr = pruneErr
			}
		}

		res := LastResult{
			Time:          nowUnix,
			LastSuccessAt: lastSuccessAt,
		}
		if runErr == nil {
			res.Success = true
			res.File = fi.Name
			res.Size = fi.Size
			res.LastSuccessAt = nowUnix
			res.Restorable = fi.Restorable
			res.RestoreIssue = fi.RestoreIssue
			s.log.Info("auto backup completed", "file", fi.Name, "size", fi.Size, "restorable", fi.Restorable != nil && *fi.Restorable)
		} else {
			res.Success = false
			res.Error = runErr.Error()
			s.log.Error("auto backup failed", "err", runErr)
		}

		metaCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if saveErr := s.saveLastResult(metaCtx, res); saveErr != nil {
			s.log.Error("auto backup: save last result failed", "err", saveErr)
		}
		target := fi.Name
		detail := map[string]any{"status": "success", "size": fi.Size}
		if runErr != nil {
			target = "backup"
			detail = map[string]any{"status": "failed", "error": runErr.Error()}
		}
		if auditErr := s.store.CreateAuditLog(metaCtx, "system", "backup.auto", target, detail, ""); auditErr != nil {
			s.log.Warn("auto backup: write audit log failed", "err", auditErr)
		}
		return fi, runErr
	}()

	if skipped {
		return FileInfo{}, nil
	}

	// 远程上传在释放 opMu / running 后进行，避免大文件慢网上传长期阻塞手动备份与恢复。
	if runErr == nil {
		s.maybeAutoUpload(ctx, fi.Name, false)
	}
	runtimeutil.ReleaseMemory()

	return fi, runErr
}

func isVerifiedOnlineRestorable(f FileInfo) bool {
	return f.Verified != nil && *f.Verified && f.Restorable != nil && *f.Restorable
}

func isVerifiedServerRestorable(f FileInfo) bool {
	return f.Verified != nil && *f.Verified && f.ServerRestorable != nil && *f.ServerRestorable
}

// PruneAuto 仅清理超出 keep 数量的自动备份（手动与 pre-restore 备份不计入也不删除）。
// R2-12/N16/H09/R5-17：
// 1. 若元数据补写失败或存在无法确认验证状态的自动备份，禁止执行破坏性清理；
// 2. 若最新 keep 份自动备份中没有任何已验证且可在线恢复的版本，
//    必须保护旧备份中最新的一份已验证且可在线恢复（或至少可服务端在线恢复）的版本不被清理。
func (s *Service) PruneAuto(keep int) error {
	return s.PruneAutoContext(context.Background(), keep)
}

// PruneAutoContext 支持透传 ctx 取消信号执行保留清理前的完整核验（R5-17）。
func (s *Service) PruneAutoContext(ctx context.Context, keep int) error {
	if keep < MinKeep {
		keep = MinKeep
	}
	files, metaWriteFailed, err := s.listWithMeta(ctx, true)
	if err != nil {
		return err
	}
	var autoFiles []FileInfo
	for _, f := range files {
		if f.Type == TypeAuto {
			autoFiles = append(autoFiles, f)
		}
	}
	if len(autoFiles) <= keep {
		return nil
	}
	if metaWriteFailed {
		return errors.New("backup: refusing to prune auto backups while backup metadata persistence failed")
	}
	for _, f := range autoFiles {
		if f.Verified == nil || f.VerifyState == VerifyStateUnknown || f.VerifyState == "" {
			return fmt.Errorf("backup: refusing to prune auto backups with unknown verification state for %s", f.Name)
		}
	}

	hasRestorableInKept := false
	for _, f := range autoFiles[:keep] {
		if isVerifiedOnlineRestorable(f) {
			hasRestorableInKept = true
			break
		}
	}

	protectedName := ""
	if !hasRestorableInKept {
		for _, f := range autoFiles[keep:] {
			if isVerifiedOnlineRestorable(f) {
				protectedName = f.Name
				break
			}
		}
		if protectedName == "" {
			for _, f := range autoFiles[keep:] {
				if isVerifiedServerRestorable(f) {
					protectedName = f.Name
					break
				}
			}
		}
	}

	for _, f := range autoFiles[keep:] {
		if f.Name == protectedName {
			s.log.Warn("backup: preserving last verified online-restorable auto backup beyond keep limit",
				"file", f.Name, "keep", keep)
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, f.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("backup: prune %s: %w", f.Name, err)
		}
		_ = os.Remove(backupMetaPath(s.dir, f.Name))
	}
	return syncDir(s.dir)
}

func (s *Service) ensureDir() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("backup: mkdir %s: %w", s.dir, err)
	}
	if err := os.Chmod(s.dir, 0o700); err != nil {
		return fmt.Errorf("backup: chmod %s: %w", s.dir, err)
	}
	return nil
}

func (s *Service) createBackupLocked(ctx context.Context, kind backupKind) (FileInfo, error) {
	if err := s.ensureDir(); err != nil {
		return FileInfo{}, err
	}
	tok, err := randomHex(8)
	if err != nil {
		return FileInfo{}, err
	}

	// 1. 使用 VACUUM INTO 生成一致性临时快照
	tmpDB := filepath.Join(s.dir, ".vacuum-"+tok+".db")
	defer os.Remove(tmpDB)
	if err := s.store.VacuumInto(ctx, tmpDB); err != nil {
		return FileInfo{}, fmt.Errorf("backup: vacuum: %w", err)
	}
	_ = os.Chmod(tmpDB, 0o600)

	// M17/H09：按恢复端同等契约（PrepareCandidateDB：完整性、迁移、结构/约束、会话清理）校验快照，
	// 并在校验/checkpoint 后读取解压尺寸，在结果中标明可否在线恢复。
	if err := validateBackupSQLiteFn(ctx, tmpDB); err != nil {
		return FileInfo{}, fmt.Errorf("backup: verify created snapshot: %w", err)
	}
	_ = os.Remove(tmpDB + "-wal")
	_ = os.Remove(tmpDB + "-shm")
	snapInfo, err := os.Lstat(tmpDB)
	if err != nil {
		return FileInfo{}, fmt.Errorf("backup: stat vacuum snapshot: %w", err)
	}
	uncompressedSize := snapInfo.Size()

	verified := true
	serverRestorable := true
	restoreIssue := ""
	uncompLimit := maxUncompressedSize
	if uncompLimit <= 0 {
		uncompLimit = MaxUncompressedSize
	}
	if uncompressedSize > uncompLimit {
		serverRestorable = false
		restoreIssue = fmt.Sprintf("uncompressed database size (%d bytes) exceeds online restore limit (%d bytes); use offline/CLI restore", uncompressedSize, uncompLimit)
		s.log.Warn("backup: created backup exceeds online restore uncompressed size limit",
			"uncompressed_size", uncompressedSize, "limit", uncompLimit)
	}

	// 2. 流式 gzip 压缩到临时文件，fsync 后关闭
	tmpGZ := filepath.Join(s.dir, ".backup-"+tok+".tmp")
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpGZ)
		}
	}()

	src, err := os.Open(tmpDB)
	if err != nil {
		return FileInfo{}, fmt.Errorf("backup: open vacuum snapshot: %w", err)
	}
	dst, err := os.OpenFile(tmpGZ, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		src.Close()
		return FileInfo{}, fmt.Errorf("backup: create temp archive: %w", err)
	}

	hasher := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(dst, hasher))
	_, copyErr := io.Copy(gz, src)
	src.Close()
	gzErr := gz.Close()
	archiveSHA256 := hex.EncodeToString(hasher.Sum(nil))
	if copyErr != nil {
		dst.Close()
		return FileInfo{}, fmt.Errorf("backup: compress snapshot: %w", copyErr)
	}
	if gzErr != nil {
		dst.Close()
		return FileInfo{}, fmt.Errorf("backup: finish gzip: %w", gzErr)
	}
	if err := dst.Sync(); err != nil {
		dst.Close()
		return FileInfo{}, fmt.Errorf("backup: fsync temp archive: %w", err)
	}
	if err := dst.Close(); err != nil {
		return FileInfo{}, fmt.Errorf("backup: close temp archive: %w", err)
	}

	// 3. 选择不冲突的目标文件名（主控时区），原子 rename 并 fsync 目录
	loc := s.store.LoadTimezone(ctx)
	baseTime := s.now().In(loc)
	var finalName, finalPath string
	for attempt := 0; attempt < 60; attempt++ {
		t := baseTime.Add(time.Duration(attempt) * time.Second)
		cand := formatBackupName(t, kind)
		candPath := filepath.Join(s.dir, cand)
		if _, err := os.Lstat(candPath); errors.Is(err, os.ErrNotExist) {
			finalName = cand
			finalPath = candPath
			break
		}
	}
	if finalPath == "" {
		return FileInfo{}, errors.New("backup: unable to allocate unique backup filename")
	}

	if err := os.Rename(tmpGZ, finalPath); err != nil {
		return FileInfo{}, fmt.Errorf("backup: rename archive: %w", err)
	}
	cleanupTmp = false

	if err := syncDir(s.dir); err != nil {
		return FileInfo{}, fmt.Errorf("backup: sync dir: %w", err)
	}

	info, err := os.Lstat(finalPath)
	if err != nil {
		return FileInfo{}, fmt.Errorf("backup: stat created archive: %w", err)
	}
	uploadLimit := maxUploadSize
	if uploadLimit <= 0 {
		uploadLimit = MaxUploadSize
	}
	webUploadable := serverRestorable && info.Size() <= uploadLimit
	remoteRestorable := serverRestorable && info.Size() <= uploadLimit
	restorable := serverRestorable && webUploadable
	if serverRestorable && !webUploadable {
		restoreIssue = fmt.Sprintf("compressed backup size (%d bytes) exceeds web upload restore limit (%d bytes); use server-local or CLI restore", info.Size(), uploadLimit)
		s.log.Warn("backup: created backup exceeds web upload restore size limit",
			"compressed_size", info.Size(), "limit", uploadLimit)
	}
	meta := backupMeta{
		Version:          2,
		VerifyVersion:    currentBackupVerifyVersion,
		VerifyState:      VerifyStateVerified,
		SHA256:           archiveSHA256,
		FileModTime:      info.ModTime().UnixNano(),
		Name:             finalName,
		Size:             info.Size(),
		UncompressedSize: uncompressedSize,
		Verified:         verified,
		Restorable:       restorable,
		ServerRestorable: serverRestorable,
		WebUploadable:    webUploadable,
		RemoteRestorable: remoteRestorable,
		RestoreIssue:     restoreIssue,
		CreatedAt:        info.ModTime().Unix(),
	}
	if err := writeBackupMetaFn(s.dir, meta); err != nil {
		// I-05：元数据持久化失败时移除刚发布的归档文件，避免留下无 sidecar 的孤立备份。
		if rmErr := os.Remove(finalPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			s.log.Warn("backup: cleanup orphan archive after metadata write failure failed", "file", finalName, "err", rmErr)
		} else {
			_ = syncDir(s.dir)
		}
		return FileInfo{}, fmt.Errorf("backup: persist backup metadata for %s: %w", finalName, err)
	}
	typ := TypeAuto
	if kind != kindAuto {
		typ = TypeManual
	}
	fi := FileInfo{
		Name:      finalName,
		Size:      info.Size(),
		CreatedAt: info.ModTime().Unix(),
		Type:      typ,
	}
	applyBackupMeta(&fi, &meta)
	return fi, nil
}

func formatBackupName(t time.Time, kind backupKind) string {
	ts := t.Format(backupClockFormat)
	switch kind {
	case kindManual:
		return "zproxy-" + ts + "-manual.db.gz"
	case kindPreRestore:
		return "zproxy-" + ts + "-pre-restore.db.gz"
	default:
		return "zproxy-" + ts + ".db.gz"
	}
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("backup: random hex: %w", err)
	}
	return hex.EncodeToString(b), nil
}
