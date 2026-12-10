// Package backup 实现 ZProxy SQLite 数据库的在线备份（VACUUM INTO + gzip）、
// 自动定时备份与保留清理、以及带校验和失败回滚的在线恢复。
package backup

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/master/store"
)

const (
	SettingEnabled    = "backup.enabled"
	SettingTime       = "backup.time"
	SettingKeep       = "backup.keep"
	SettingLastResult = "backup.last_result"

	DefaultEnabled = true
	DefaultTime    = "04:00"
	DefaultKeep    = 7
	MinKeep        = 1
	MaxKeep        = 90

	TypeAuto   = "auto"
	TypeManual = "manual"

	MaxUploadSize       = 512 << 20 // 512 MiB
	MaxUncompressedSize = 2 << 30   // 2 GiB（防 gzip 炸弹）

	backupClockFormat = "20060102-150405"
)

var (
	// ErrBusy 表示当前已有备份或恢复操作正在进行。
	ErrBusy = errors.New("backup: another backup or restore operation is in progress")
	// ErrInvalidName 表示备份文件名不合法（含路径穿越或不符合命名规范）。
	ErrInvalidName = errors.New("backup: invalid backup filename")
	// ErrNotFound 表示备份文件不存在。
	ErrNotFound = errors.New("backup: backup file not found")
	// ErrInvalidSettings 表示备份设置参数不合法。
	ErrInvalidSettings = errors.New("backup: invalid settings")
	// ErrInvalidBackup 表示待恢复的备份文件不合法或已损坏。
	ErrInvalidBackup = errors.New("backup: invalid backup file")
)

var (
	validFilenameRe = regexp.MustCompile(`^zproxy-([0-9]{8}-[0-9]{6})(?:-(manual|pre-restore))?\.db\.gz$`)
	validTimeRe     = regexp.MustCompile(`^(?:[01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// Settings 是自动备份配置。
type Settings struct {
	Enabled bool   `json:"enabled"`
	Time    string `json:"time"`
	Keep    int    `json:"keep"`
}

// DefaultSettings 返回默认自动备份设置。
func DefaultSettings() Settings {
	return Settings{
		Enabled: DefaultEnabled,
		Time:    DefaultTime,
		Keep:    DefaultKeep,
	}
}

// Validate 校验自动备份配置。
func (s Settings) Validate() error {
	if !validTimeRe.MatchString(s.Time) {
		return fmt.Errorf("%w: time must be in HH:MM (24-hour) format", ErrInvalidSettings)
	}
	if s.Keep < MinKeep || s.Keep > MaxKeep {
		return fmt.Errorf("%w: keep must be between %d and %d", ErrInvalidSettings, MinKeep, MaxKeep)
	}
	return nil
}

// FileInfo 描述单个备份文件。
type FileInfo struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	CreatedAt int64  `json:"created_at"`
	Type      string `json:"type"` // "auto" 或 "manual"
}

// LastResult 记录最近一次自动备份的结果。
type LastResult struct {
	Time          int64  `json:"time"`
	Success       bool   `json:"success"`
	File          string `json:"file,omitempty"`
	Size          int64  `json:"size,omitempty"`
	Error         string `json:"error,omitempty"`
	LastSuccessAt int64  `json:"last_success_at,omitempty"`
}

// Status 是 GET /api/backups 的聚合返回。
type Status struct {
	Files            []FileInfo          `json:"files"`
	Settings         Settings            `json:"settings"`
	LastResult       *LastResult         `json:"last_result"`
	NextScheduledAt  int64               `json:"next_scheduled_at"`
	Running          bool                `json:"running"`
	Timezone         string              `json:"timezone"`
	RemoteSettings   RemoteSettings      `json:"remote_settings"`
	LastRemoteUpload *RemoteUploadResult `json:"last_remote_upload"`
	RemoteUploading  bool                `json:"remote_uploading"`
}

// RestoreResult 是恢复操作的返回。
type RestoreResult struct {
	PreRestoreBackup string `json:"pre_restore_backup"`
}

type backupKind int

const (
	kindAuto backupKind = iota
	kindManual
	kindPreRestore
)

// ValidFilename 严格校验备份文件名，防止路径穿越。
func ValidFilename(name string) bool {
	_, ok := BackupType(name)
	return ok
}

// BackupType 校验文件名并返回其类型（"auto" 或 "manual"）。
func BackupType(name string) (string, bool) {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) || strings.Contains(name, "\x00") {
		return "", false
	}
	m := validFilenameRe.FindStringSubmatch(name)
	if len(m) != 3 {
		return "", false
	}
	if _, err := time.Parse(backupClockFormat, m[1]); err != nil {
		return "", false
	}
	if m[2] == "" {
		return TypeAuto, true
	}
	return TypeManual, true
}

// Option 配置 backup.Service。
type Option func(*Service)

// WithNow 注入时钟函数（用于测试）。
func WithNow(fn func() time.Time) Option {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithStartupDelay 注入启动补做延迟（默认 1 分钟，用于测试）。
func WithStartupDelay(d time.Duration) Option {
	return func(s *Service) {
		if d >= 0 {
			s.startupDelay = d
		}
	}
}

// WithTickInterval 注入调度检查间隔（默认 5 秒，用于测试）。
func WithTickInterval(d time.Duration) Option {
	return func(s *Service) {
		if d > 0 {
			s.tickInterval = d
		}
	}
}

// WithOnRestored 注入恢复完成后的回调（如断开所有 Agent 连接）。
func WithOnRestored(fn func()) Option {
	return func(s *Service) {
		if fn != nil {
			s.onRestored = append(s.onRestored, fn)
		}
	}
}

// AddOnRestored 追加一个数据库恢复完成后的回调（不覆盖已有回调）。
func (s *Service) AddOnRestored(fn func()) {
	if fn == nil {
		return
	}
	s.hooksMu.Lock()
	s.onRestored = append(s.onRestored, fn)
	s.hooksMu.Unlock()
}

// Service 管理备份、自动调度与恢复。
type Service struct {
	store          *store.Store
	dataDir        string
	dir            string
	log            *slog.Logger
	now            func() time.Time
	startupDelay   time.Duration
	tickInterval   time.Duration
	retryBaseDelay time.Duration

	hooksMu    sync.Mutex
	onRestored []func()

	opMu      sync.Mutex
	running   atomic.Bool
	notifyCh  chan struct{}
	keyMu     sync.Mutex
	remoteKey []byte
	uploadMu  sync.Mutex
	uploading atomic.Bool

	// 测试钩子：用于在 ReplaceDB 的 swap 之后注入失败以验证回滚。
	afterSwapHook func(dbPath string) error
}

// NewService 创建备份服务。dataDir 为主控数据目录，备份存放在 dataDir/backups。
func NewService(st *store.Store, dataDir string, log *slog.Logger, opts ...Option) *Service {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{
		store:          st,
		dataDir:        dataDir,
		dir:            filepath.Join(dataDir, "backups"),
		log:            log,
		now:            time.Now,
		startupDelay:   time.Minute,
		tickInterval:   5 * time.Second,
		retryBaseDelay: 2 * time.Second,
		notifyCh:       make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Dir 返回备份目录路径。
func (s *Service) Dir() string {
	return s.dir
}

// Running 返回当前是否有备份或恢复操作正在执行。
func (s *Service) Running() bool {
	return s.running.Load()
}

// NotifySettingsChanged 通知调度器重新读取备份设置。
func (s *Service) NotifySettingsChanged() {
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

// LoadSettings 从 settings 表读取备份配置（缺省返回默认值）。
func (s *Service) LoadSettings(ctx context.Context) (Settings, error) {
	cfg := DefaultSettings()
	if raw, err := s.store.GetSetting(ctx, SettingEnabled); err != nil {
		return cfg, fmt.Errorf("backup: load %s: %w", SettingEnabled, err)
	} else if raw != "" {
		if b, err := strconv.ParseBool(raw); err == nil {
			cfg.Enabled = b
		}
	}
	if raw, err := s.store.GetSetting(ctx, SettingTime); err != nil {
		return cfg, fmt.Errorf("backup: load %s: %w", SettingTime, err)
	} else if raw != "" && validTimeRe.MatchString(raw) {
		cfg.Time = raw
	}
	if raw, err := s.store.GetSetting(ctx, SettingKeep); err != nil {
		return cfg, fmt.Errorf("backup: load %s: %w", SettingKeep, err)
	} else if raw != "" {
		if k, err := strconv.Atoi(raw); err == nil && k >= MinKeep && k <= MaxKeep {
			cfg.Keep = k
		}
	}
	return cfg, nil
}

// SaveSettings 校验并保存备份配置。
func (s *Service) SaveSettings(ctx context.Context, cfg Settings) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := s.store.SetSetting(ctx, SettingEnabled, strconv.FormatBool(cfg.Enabled)); err != nil {
		return fmt.Errorf("backup: save %s: %w", SettingEnabled, err)
	}
	if err := s.store.SetSetting(ctx, SettingTime, cfg.Time); err != nil {
		return fmt.Errorf("backup: save %s: %w", SettingTime, err)
	}
	if err := s.store.SetSetting(ctx, SettingKeep, strconv.Itoa(cfg.Keep)); err != nil {
		return fmt.Errorf("backup: save %s: %w", SettingKeep, err)
	}
	s.NotifySettingsChanged()
	return nil
}

// LoadLastResult 从 settings 表读取最近一次自动备份结果。未执行过时返回 nil。
func (s *Service) LoadLastResult(ctx context.Context) (*LastResult, error) {
	raw, err := s.store.GetSetting(ctx, SettingLastResult)
	if err != nil {
		return nil, fmt.Errorf("backup: load %s: %w", SettingLastResult, err)
	}
	if raw == "" {
		return nil, nil
	}
	var res LastResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return nil, nil
	}
	if res.Time == 0 {
		return nil, nil
	}
	return &res, nil
}

func (s *Service) saveLastResult(ctx context.Context, res LastResult) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return s.store.SetSetting(ctx, SettingLastResult, string(b))
}

// Status 返回当前备份列表、配置、最近一次自动备份结果与下次计划时间。
func (s *Service) Status(ctx context.Context) (Status, error) {
	cfg, err := s.LoadSettings(ctx)
	if err != nil {
		return Status{}, err
	}
	last, err := s.LoadLastResult(ctx)
	if err != nil {
		return Status{}, err
	}
	files, err := s.List()
	if err != nil {
		return Status{}, err
	}
	remoteCfg, err := s.LoadRemoteSettings(ctx)
	if err != nil {
		return Status{}, err
	}
	lastRemote, err := s.LoadLastRemoteUpload(ctx)
	if err != nil {
		return Status{}, err
	}
	loc := s.store.LoadTimezone(ctx)
	var nextAt int64
	if cfg.Enabled {
		nextAt = NextScheduledSlot(s.now(), cfg.Time, loc).Unix()
	}
	return Status{
		Files:            files,
		Settings:         cfg,
		LastResult:       last,
		NextScheduledAt:  nextAt,
		Running:          s.Running(),
		Timezone:         loc.String(),
		RemoteSettings:   remoteCfg.Masked(),
		LastRemoteUpload: lastRemote,
		RemoteUploading:  s.uploading.Load(),
	}, nil
}

// List 列出备份目录中的所有合法备份文件，按创建时间倒序排列。
func (s *Service) List() ([]FileInfo, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return []FileInfo{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("backup: read dir: %w", err)
	}
	files := make([]FileInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		typ, ok := BackupType(name)
		if !ok {
			continue
		}
		info, err := os.Lstat(filepath.Join(s.dir, name))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, FileInfo{
			Name:      name,
			Size:      info.Size(),
			CreatedAt: info.ModTime().Unix(),
			Type:      typ,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].CreatedAt != files[j].CreatedAt {
			return files[i].CreatedAt > files[j].CreatedAt
		}
		return files[i].Name > files[j].Name
	})
	return files, nil
}

// Open 安全打开指定备份文件用于只读下载。
func (s *Service) Open(name string) (*os.File, FileInfo, error) {
	typ, ok := BackupType(name)
	if !ok {
		return nil, FileInfo{}, ErrInvalidName
	}
	fullPath := filepath.Join(s.dir, name)
	info, err := os.Lstat(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, FileInfo{}, ErrNotFound
	}
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("backup: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, FileInfo{}, ErrInvalidName
	}
	f, err := os.Open(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, FileInfo{}, ErrNotFound
	}
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("backup: open %s: %w", name, err)
	}
	return f, FileInfo{
		Name:      name,
		Size:      info.Size(),
		CreatedAt: info.ModTime().Unix(),
		Type:      typ,
	}, nil
}

// Delete 删除指定备份文件并 fsync 目录。
func (s *Service) Delete(name string) error {
	if !ValidFilename(name) {
		return ErrInvalidName
	}
	fullPath := filepath.Join(s.dir, name)
	info, err := os.Lstat(fullPath)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("backup: stat %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return ErrInvalidName
	}
	if err := os.Remove(fullPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("backup: remove %s: %w", name, err)
	}
	if err := syncDir(s.dir); err != nil {
		return fmt.Errorf("backup: sync dir after delete: %w", err)
	}
	return nil
}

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
	return fi, err
}

// RunAutoBackup 执行一次自动备份，清理超出 keep 的旧自动备份，记录最近结果与系统审计日志。
func (s *Service) RunAutoBackup(ctx context.Context) (FileInfo, error) {
	if !s.opMu.TryLock() {
		return FileInfo{}, ErrBusy
	}
	fi, runErr := func() (FileInfo, error) {
		s.running.Store(true)
		defer func() {
			s.running.Store(false)
			s.opMu.Unlock()
		}()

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
			if pruneErr := s.PruneAuto(cfg.Keep); pruneErr != nil {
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
			s.log.Info("auto backup completed", "file", fi.Name, "size", fi.Size)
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

	// 远程上传在释放 opMu / running 后进行，避免大文件慢网上传长期阻塞手动备份与恢复。
	if runErr == nil {
		s.maybeAutoUpload(ctx, fi.Name, false)
	}

	return fi, runErr
}

// PruneAuto 仅清理超出 keep 数量的自动备份（手动与 pre-restore 备份不计入也不删除）。
func (s *Service) PruneAuto(keep int) error {
	if keep < MinKeep {
		keep = MinKeep
	}
	files, err := s.List()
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
	for _, f := range autoFiles[keep:] {
		if err := os.Remove(filepath.Join(s.dir, f.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("backup: prune %s: %w", f.Name, err)
		}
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

	gz := gzip.NewWriter(dst)
	_, copyErr := io.Copy(gz, src)
	src.Close()
	gzErr := gz.Close()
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
	typ := TypeAuto
	if kind != kindAuto {
		typ = TypeManual
	}
	return FileInfo{
		Name:      finalName,
		Size:      info.Size(),
		CreatedAt: info.ModTime().Unix(),
		Type:      typ,
	}, nil
}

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

	if err := s.store.ReplaceDB(ctx, swap, rollback); err != nil {
		return RestoreResult{}, fmt.Errorf("backup: replace database: %w", err)
	}

	// 5. 清空所有管理员与用户门户会话，强制重新登录
	if err := s.store.DeleteAllSessions(ctx); err != nil {
		s.log.Warn("backup: clear sessions after restore failed", "err", err)
	}
	if err := s.store.DeleteExpiredUserSessions(ctx, math.MaxInt64); err != nil {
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

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("backup: random hex: %w", err)
	}
	return hex.EncodeToString(b), nil
}
