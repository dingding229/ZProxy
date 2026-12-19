package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"zproxy/internal/logx"
	"zproxy/internal/master/alerts"
	"zproxy/internal/safego"
)

func (s *Service) newRemoteStore(cfg RemoteSettings) (RemoteStore, error) {
	switch cfg.Type {
	case RemoteTypeS3:
		return newS3Client(cfg, s.now)
	case RemoteTypeWebDAV:
		return newWebDAVClient(cfg)
	default:
		return nil, fmt.Errorf("%w: unsupported remote type %q", ErrInvalidSettings, cfg.Type)
	}
}

// TestRemote 测试远程存储连接（写入并删除探测文件）。override 非空时测试该临时配置（*** 自动继承已保存值）。
func (s *Service) TestRemote(ctx context.Context, override *RemoteSettings) (int64, error) {
	saved, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return 0, err
	}
	cfg := saved
	if override != nil {
		cfg = mergeRemoteSecrets(*override, saved)
		if cfg.Keep == 0 {
			cfg.Keep = DefaultRemoteKeep
		}
		if cfg.Type == "" {
			cfg.Type = RemoteTypeS3
		}
	}
	if err := cfg.Validate(true); err != nil {
		return 0, err
	}
	rs, err := s.newRemoteStore(cfg)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if err := rs.Test(ctx); err != nil {
		return 0, err
	}
	return time.Since(start).Milliseconds(), nil
}

// ListRemote 列出远程存储中所有合法加密备份文件。
func (s *Service) ListRemote(ctx context.Context) ([]RemoteFile, error) {
	cfg, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled && strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, ErrRemoteNotConfigured
	}
	if err := cfg.Validate(true); err != nil {
		return nil, err
	}
	rs, err := s.newRemoteStore(cfg)
	if err != nil {
		return nil, err
	}
	return rs.List(ctx)
}

// UploadLocalToRemote 将指定本地备份加密并上传至远程存储（带指数退避重试 3 次与远程保留清理）。
func (s *Service) UploadLocalToRemote(ctx context.Context, localName string) (RemoteUploadResult, error) {
	if !ValidFilename(localName) {
		return RemoteUploadResult{}, ErrInvalidName
	}
	cfg, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return RemoteUploadResult{}, err
	}
	if strings.TrimSpace(cfg.Endpoint) == "" || len(cfg.Passphrase) < encMinPassphrase {
		return RemoteUploadResult{}, ErrRemoteNotConfigured
	}
	if err := cfg.Validate(true); err != nil {
		return RemoteUploadResult{}, err
	}
	return s.uploadWithConfig(ctx, localName, cfg, true)
}

func (s *Service) maybeAutoUpload(ctx context.Context, localName string, async bool) {
	cfg, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		s.log.Warn("load remote backup settings failed", "file", localName, "err", err)
		return
	}
	if !cfg.Enabled {
		return
	}
	if async {
		bgCtx := context.WithoutCancel(ctx)
		go func() {
			defer safego.Recover(s.log, "backup.auto_upload", "file", localName)
			upCtx, cancel := context.WithTimeout(bgCtx, 15*time.Minute)
			defer cancel()
			_, _ = s.uploadWithConfig(upCtx, localName, cfg, false)
		}()
		return
	}
	_, _ = s.uploadWithConfig(ctx, localName, cfg, false)
}

func (s *Service) uploadWithConfig(ctx context.Context, localName string, cfg RemoteSettings, nonBlocking bool) (RemoteUploadResult, error) {
	if nonBlocking {
		if !s.uploadMu.TryLock() {
			return RemoteUploadResult{}, ErrBusy
		}
	} else {
		s.uploadMu.Lock()
	}
	s.uploading.Store(true)
	defer func() {
		s.uploading.Store(false)
		s.uploadMu.Unlock()
	}()

	prev, _ := s.LoadLastRemoteUpload(ctx)
	var lastSuccessAt int64
	if prev != nil {
		lastSuccessAt = prev.LastSuccessAt
	}

	nowUnix := s.now().Unix()
	remoteName := localName + encSuffix

	res := RemoteUploadResult{
		Time:          nowUnix,
		File:          localName,
		RemoteName:    remoteName,
		LastSuccessAt: lastSuccessAt,
	}

	rs, err := s.newRemoteStore(cfg)
	if err != nil {
		return s.finishUploadResult(ctx, res, err, cfg.Type)
	}

	// 流式加密到临时文件，同时计算加密后 SHA-256 与文件大小，不把整个备份加载到内存。
	if err := s.ensureDir(); err != nil {
		return s.finishUploadResult(ctx, res, err, cfg.Type)
	}
	src, srcInfo, err := s.Open(localName)
	if err != nil {
		return s.finishUploadResult(ctx, res, err, cfg.Type)
	}
	defer src.Close()

	// R2-12/N16/I-03/H09/R5-17：校验本地备份摘要、解压尺寸与远程可恢复性；
	// 绑定调用方 ctx 执行 SHA-256 核验；若无有效 v2 sidecar 或摘要不匹配，先验证并补写再判断是否超限。
	// 若现场校验本身无法执行（inspected == nil）或结果非已验证状态，绝不跳过校验，直接报错中止上传（且不触发远端 prune）。
	meta, ok, rerr := readBackupMetaVerified(ctx, s.dir, localName, srcInfo.Size)
	if rerr != nil {
		return s.finishUploadResult(ctx, res, fmt.Errorf("backup: verify archive hash before remote upload: %w", rerr), cfg.Type)
	}
	if !ok {
		inspected, ierr := s.inspectLegacyMetaDedup(ctx, localName, srcInfo.Size, srcInfo.CreatedAt)
		if inspected == nil {
			if ierr == nil {
				ierr = errors.New("unable to inspect legacy backup metadata")
			}
			return s.finishUploadResult(ctx, res, fmt.Errorf("backup: inspect legacy backup before remote upload: %w", ierr), cfg.Type)
		}
		meta = inspected
		ok = true
	}
	if ok {
		uncompLimit := maxUncompressedSize
		if uncompLimit <= 0 {
			uncompLimit = MaxUncompressedSize
		}
		if meta.UncompressedSize > uncompLimit {
			return s.finishUploadResult(ctx, res, fmt.Errorf("%w: uncompressed size %d exceeds remote online restore limit %d", ErrBackupTooLarge, meta.UncompressedSize, uncompLimit), cfg.Type)
		}
		if meta.VerifyState != VerifyStateVerified || !meta.Verified {
			reason := meta.RestoreIssue
			if reason == "" {
				reason = "backup failed verification"
			}
			return s.finishUploadResult(ctx, res, fmt.Errorf("%w: %s", ErrInvalidBackup, reason), cfg.Type)
		}
		if !meta.RemoteRestorable {
			return s.finishUploadResult(ctx, res, fmt.Errorf("%w: backup exceeds remote online restore limit %d", ErrBackupTooLarge, uncompLimit), cfg.Type)
		}
	}

	tmpEnc, err := os.CreateTemp(s.dir, ".remote-upload-*.tmp")
	if err != nil {
		return s.finishUploadResult(ctx, res, fmt.Errorf("backup: create temp encrypted file: %w", err), cfg.Type)
	}
	tmpPath := tmpEnc.Name()
	defer os.Remove(tmpPath)
	defer tmpEnc.Close()
	_ = os.Chmod(tmpPath, 0o600)

	hasher := sha256.New()
	encLimit := maxRemoteEncryptedSize
	if encLimit <= 0 {
		encLimit = MaxRemoteEncryptedSize
	}
	limW := &limitedWriter{w: io.MultiWriter(tmpEnc, hasher), limit: encLimit}
	if err := EncryptStream(limW, src, cfg.Passphrase); err != nil {
		return s.finishUploadResult(ctx, res, err, cfg.Type)
	}
	info, err := tmpEnc.Stat()
	if err != nil {
		return s.finishUploadResult(ctx, res, err, cfg.Type)
	}
	encSize := info.Size()
	if encSize > encLimit {
		return s.finishUploadResult(ctx, res, fmt.Errorf("%w: encrypted size %d exceeds remote restore limit %d", ErrBackupTooLarge, encSize, encLimit), cfg.Type)
	}
	encHash := hex.EncodeToString(hasher.Sum(nil))

	// 上传并按指数退避重试 3 次（共最多 4 次尝试：首次 + 3 次重试）
	var uploadErr error
	baseDelay := s.retryBaseDelay
	if baseDelay <= 0 {
		baseDelay = 2 * time.Second
	}
	for attempt := 0; attempt <= remoteUploadMaxRetries; attempt++ {
		if attempt > 0 {
			backoff := baseDelay << (attempt - 1)
			select {
			case <-ctx.Done():
				uploadErr = ctx.Err()
				break
			case <-time.After(backoff):
			}
			if ctx.Err() != nil {
				break
			}
		}
		uploadErr = rs.Put(ctx, remoteName, tmpEnc, encSize, encHash)
		if uploadErr == nil {
			break
		}
		s.log.Warn("remote backup upload attempt failed",
			"remote_type", cfg.Type, "file", remoteName, "attempt", attempt+1, "err", uploadErr)
	}
	if uploadErr != nil {
		return s.finishUploadResult(ctx, res, uploadErr, cfg.Type)
	}

	// 按远程保留份数清理旧远程备份（列表不完整时严禁删除并告警；其他清理失败仅记录警告）
	if pruneErr := pruneRemoteFiles(ctx, rs, cfg.Keep, remoteName); pruneErr != nil {
		s.log.Warn("prune remote backups failed", "remote_type", cfg.Type, "keep", cfg.Keep, "err", pruneErr)
		if errors.Is(pruneErr, ErrRemoteListIncomplete) {
			alertCtx, alertCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			alerts.Emit(alertCtx, alerts.Event{
				Type:     alerts.EventBackupUploadFailed,
				Severity: alerts.SeverityWarning,
				Subject: alerts.Subject{
					Kind: "system",
					ID:   "backup-remote",
					Name: "远程备份",
				},
				Message: fmt.Sprintf("远程存储（%s）对象列表不完整，已跳过保留清理以避免误删备份：%v", cfg.Type, pruneErr),
				Fields: map[string]string{
					"remote_type": cfg.Type,
					"error":       pruneErr.Error(),
				},
				DedupKey: "backup_remote_list_incomplete:" + cfg.Type,
			})
			alertCancel()
		}
	}

	res.Success = true
	res.Size = encSize
	res.LastSuccessAt = nowUnix
	return s.finishUploadResult(ctx, res, nil, cfg.Type)
}

func (s *Service) finishUploadResult(ctx context.Context, res RemoteUploadResult, err error, remoteType string) (RemoteUploadResult, error) {
	metaCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if err != nil {
		safeErr := logx.SanitizeError("backup_remote", err.Error(), 512)
		res.Success = false
		res.Error = safeErr
		s.log.Error("remote backup upload failed", "remote_type", remoteType, "file", res.File, "err", err)
		alerts.Emit(metaCtx, alerts.Event{
			Type:     alerts.EventBackupUploadFailed,
			Severity: alerts.SeverityWarning,
			Subject: alerts.Subject{
				Kind: "system",
				ID:   "backup-remote",
				Name: "远程备份",
			},
			Message: fmt.Sprintf("备份 %s 上传至远程存储（%s）失败：%s", res.File, remoteType, safeErr),
			Fields: map[string]string{
				"file":        res.File,
				"remote_type": remoteType,
				"error":       safeErr,
			},
			DedupKey: "backup_upload_failed:" + remoteType,
		})
	} else {
		s.log.Info("remote backup uploaded", "remote_type", remoteType, "file", res.RemoteName, "size", res.Size)
	}

	if saveErr := s.saveLastRemoteUpload(metaCtx, res); saveErr != nil {
		s.log.Warn("save last remote upload result failed", "err", saveErr)
	}
	return res, err
}

func pruneRemoteFiles(ctx context.Context, rs RemoteStore, keep int, uploaded string) error {
	if keep < MinRemoteKeep {
		keep = MinRemoteKeep
	}
	files, err := rs.List(ctx)
	if err != nil {
		return err
	}
	if len(files) <= keep {
		return nil
	}
	// List 按修改时间（秒）、文件名降序。重传旧备份时，文件名不能反映上传顺序；
	// 仅在保留边界同秒时优先保留刚上传的对象，不挤掉修改时间更晚的对象。
	for i := keep; i < len(files) && files[i].UpdatedAt == files[keep-1].UpdatedAt; i++ {
		if files[i].Name == uploaded {
			files[keep-1], files[i] = files[i], files[keep-1]
			break
		}
	}
	var firstErr error
	for _, f := range files[keep:] {
		if err := rs.Delete(ctx, f.Name); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RestoreFromRemote 从远程存储下载加密备份、流式解密并走现有数据库恢复流程。
// passphraseOverride 为空时使用已保存的加密口令。
func (s *Service) RestoreFromRemote(ctx context.Context, remoteName, passphraseOverride string) (RestoreResult, error) {
	return s.RestoreFromRemoteWithInstance(ctx, remoteName, passphraseOverride, "")
}

// RestoreFromRemoteWithInstance 在下载前与取得恢复排他权后核对鉴权时的 db_instance_id（N06），
// 防止慢速下载期间另一次恢复完成后仍用旧库授权替换新库。
func (s *Service) RestoreFromRemoteWithInstance(ctx context.Context, remoteName, passphraseOverride, expectedDBInstanceID string) (RestoreResult, error) {
	if !ValidRemoteFilename(remoteName) {
		return RestoreResult{}, ErrInvalidName
	}
	if expectedDBInstanceID != "" && s.store.CurrentDBInstanceID() != expectedDBInstanceID {
		return RestoreResult{}, ErrStaleDBInstance
	}
	cfg, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return RestoreResult{}, err
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return RestoreResult{}, ErrRemoteNotConfigured
	}
	passphrase := passphraseOverride
	if passphrase == "" {
		passphrase = cfg.Passphrase
	}
	if passphrase == "" {
		return RestoreResult{}, ErrDecryptFailed
	}
	validateCfg := cfg
	validateCfg.Passphrase = passphrase
	if err := validateCfg.Validate(true); err != nil {
		return RestoreResult{}, err
	}
	rs, err := s.newRemoteStore(cfg)
	if err != nil {
		return RestoreResult{}, err
	}

	body, remoteSize, err := rs.Get(ctx, remoteName)
	if err != nil {
		return RestoreResult{}, err
	}
	defer body.Close()

	encLimit := maxRemoteEncryptedSize
	if encLimit <= 0 {
		encLimit = MaxRemoteEncryptedSize
	}
	if remoteSize > encLimit {
		return RestoreResult{}, fmt.Errorf("%w: remote encrypted backup size %d exceeds restore size limit %d", ErrBackupTooLarge, remoteSize, encLimit)
	}

	// 流式解密到临时文件（避免整包读入内存），再交由现有 RestoreFromReader 校验与原子替换
	if err := s.ensureDir(); err != nil {
		return RestoreResult{}, err
	}
	tmpDec, err := os.CreateTemp(s.dir, ".remote-restore-*.tmp")
	if err != nil {
		return RestoreResult{}, fmt.Errorf("backup: create temp decrypted file: %w", err)
	}
	tmpPath := tmpDec.Name()
	defer os.Remove(tmpPath)
	defer tmpDec.Close()
	_ = os.Chmod(tmpPath, 0o600)

	limR := &limitedReader{r: body, limit: encLimit}
	if err := DecryptStream(tmpDec, limR, passphrase); err != nil {
		if limR.exceeded {
			return RestoreResult{}, fmt.Errorf("%w: remote encrypted backup exceeds restore size limit %d", ErrBackupTooLarge, encLimit)
		}
		return RestoreResult{}, err
	}
	if limR.exceeded {
		return RestoreResult{}, fmt.Errorf("%w: remote encrypted backup exceeds restore size limit %d", ErrBackupTooLarge, encLimit)
	}
	if _, err := tmpDec.Seek(0, io.SeekStart); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: seek decrypted file: %w", err)
	}
	return s.RestoreFromReaderWithInstance(ctx, tmpDec, expectedDBInstanceID)
}

type limitedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.limit {
		return 0, fmt.Errorf("%w: encrypted backup exceeds remote restore size limit %d", ErrBackupTooLarge, l.limit)
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

type limitedReader struct {
	r        io.Reader
	limit    int64
	read     int64
	exceeded bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.read >= l.limit {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, fmt.Errorf("%w: remote encrypted backup exceeds restore size limit %d", ErrBackupTooLarge, l.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	remain := l.limit - l.read
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}
