// Package backup 实现 ZProxy SQLite 数据库的在线备份（VACUUM INTO + gzip）、
// 自动定时备份与保留清理、以及带校验和失败回滚的在线恢复。
package backup

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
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

	MaxUploadSize          = 512 << 20                // 512 MiB
	MaxUncompressedSize    = 2 << 30                  // 2 GiB（防 gzip 炸弹）
	MaxRemoteEncryptedSize = MaxUploadSize + 64<<20   // 576 MiB（远程上传与远程恢复对称上限，M17）

	backupClockFormat = "20060102-150405"
)

var (
	// 包内可覆写上限与钩子（仅用于单元测试验证大文件与元数据写失败契约，生产默认与常量一致）。
	maxUploadSize          int64 = MaxUploadSize
	maxUncompressedSize    int64 = MaxUncompressedSize
	maxRemoteEncryptedSize int64 = MaxRemoteEncryptedSize
	writeBackupMetaFn            = writeBackupMeta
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
	// ErrBackupTooLarge 表示备份体积超过本产品在线/远程恢复契约上限（M17）。
	ErrBackupTooLarge = errors.New("backup: backup exceeds restore size limit")
	// ErrStaleDBInstance 表示发起恢复时的数据库实例已因另一次恢复而变更，拒绝用旧库授权覆盖新库（N06）。
	ErrStaleDBInstance = errors.New("backup: database instance changed since request was authenticated")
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

// FileInfo 描述单个备份文件及其持久化可恢复性元数据（R2-12）。
type FileInfo struct {
	Name             string `json:"name"`
	Size             int64  `json:"size"`
	UncompressedSize int64  `json:"uncompressed_size,omitempty"`
	CreatedAt        int64  `json:"created_at"`
	Type             string `json:"type"` // "auto" 或 "manual"
	Verified         *bool  `json:"verified,omitempty"`
	Restorable       *bool  `json:"restorable,omitempty"`
	ServerRestorable *bool  `json:"server_restorable,omitempty"`
	WebUploadable    *bool  `json:"web_uploadable,omitempty"`
	RemoteRestorable *bool  `json:"remote_restorable,omitempty"`
	RestoreIssue     string `json:"restore_issue,omitempty"`
}

type backupMeta struct {
	Version          int    `json:"version"`
	Name             string `json:"name"`
	Size             int64  `json:"size"`
	UncompressedSize int64  `json:"uncompressed_size"`
	Verified         bool   `json:"verified"`
	Restorable       bool   `json:"restorable"`
	ServerRestorable bool   `json:"server_restorable"`
	WebUploadable    bool   `json:"web_uploadable"`
	RemoteRestorable bool   `json:"remote_restorable"`
	RestoreIssue     string `json:"restore_issue,omitempty"`
	CreatedAt        int64  `json:"created_at"`
}

func backupMetaPath(dir, name string) string {
	return filepath.Join(dir, "."+name+".meta.json")
}

func writeBackupMeta(dir string, meta backupMeta) error {
	if meta.Version == 0 {
		meta.Version = 1
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("backup: marshal meta %s: %w", meta.Name, err)
	}
	dst := backupMetaPath(dir, meta.Name)
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("backup: open temp meta %s: %w", meta.Name, err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: write temp meta %s: %w", meta.Name, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: sync temp meta %s: %w", meta.Name, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: close temp meta %s: %w", meta.Name, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("backup: rename meta %s: %w", meta.Name, err)
	}
	return syncDir(dir)
}

func readBackupMeta(dir, name string, expectedSize int64) (*backupMeta, bool) {
	raw, err := os.ReadFile(backupMetaPath(dir, name))
	if err != nil {
		return nil, false
	}
	var meta backupMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, false
	}
	if meta.Name != name || meta.Size != expectedSize {
		return nil, false
	}
	return &meta, true
}

func applyBackupMeta(fi *FileInfo, meta *backupMeta) {
	if fi == nil || meta == nil {
		return
	}
	verified := meta.Verified
	restorable := meta.Restorable
	serverRestorable := meta.ServerRestorable
	webUploadable := meta.WebUploadable
	remoteRestorable := meta.RemoteRestorable
	fi.UncompressedSize = meta.UncompressedSize
	fi.Verified = &verified
	fi.Restorable = &restorable
	fi.ServerRestorable = &serverRestorable
	fi.WebUploadable = &webUploadable
	fi.RemoteRestorable = &remoteRestorable
	fi.RestoreIssue = meta.RestoreIssue
}

// inspectAndBackfillBackupMeta 对缺少 sidecar 元数据的旧备份执行一次受限解压尺寸与 SQLite 完整性验证，
// 并尝试持久化元数据文件（N16）。返回 (meta, writeErr)：若解压/检验完成但写元数据失败，meta 非空且 writeErr 非空。
func inspectAndBackfillBackupMeta(ctx context.Context, dir, name string, compressedSize, createdAt int64, log *slog.Logger) (*backupMeta, error) {
	fullPath := filepath.Join(dir, name)
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, fmt.Errorf("backup: open legacy backup %s: %w", name, err)
	}
	defer f.Close()

	uncompLimit := maxUncompressedSize
	if uncompLimit <= 0 {
		uncompLimit = MaxUncompressedSize
	}
	uploadLimit := maxUploadSize
	if uploadLimit <= 0 {
		uploadLimit = MaxUploadSize
	}

	tmpDB, err := os.CreateTemp(dir, ".inspect-meta-*.db")
	if err != nil {
		return nil, fmt.Errorf("backup: create temp inspect file for %s: %w", name, err)
	}
	tmpPath := tmpDB.Name()
	defer func() {
		_ = tmpDB.Close()
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
	}()
	_ = os.Chmod(tmpPath, 0o600)

	gz, err := gzip.NewReader(f)
	var (
		uncompressedSize int64
		verified         bool
		serverRestorable bool
		restoreIssue     string
	)
	if err != nil {
		restoreIssue = fmt.Sprintf("invalid gzip archive: %v", err)
	} else {
		n, copyErr := io.Copy(tmpDB, io.LimitReader(&ctxReader{ctx: ctx, r: gz}, uncompLimit+1))
		gzCloseErr := gz.Close()
		_ = tmpDB.Close()
		uncompressedSize = n
		switch {
		case copyErr != nil:
			restoreIssue = fmt.Sprintf("corrupt gzip stream: %v", copyErr)
		case n > uncompLimit:
			restoreIssue = fmt.Sprintf("uncompressed database size (>%d bytes) exceeds online restore limit (%d bytes); use offline/CLI restore", uncompLimit, uncompLimit)
		case gzCloseErr != nil:
			restoreIssue = fmt.Sprintf("corrupt gzip trailer: %v", gzCloseErr)
		default:
			if verr := store.ValidateSQLiteFile(ctx, tmpPath); verr != nil {
				restoreIssue = fmt.Sprintf("sqlite validation failed: %v", verr)
			} else {
				verified = true
				serverRestorable = true
			}
		}
	}

	webUploadable := serverRestorable && compressedSize <= uploadLimit
	remoteRestorable := serverRestorable && compressedSize <= uploadLimit
	restorable := serverRestorable && webUploadable
	if serverRestorable && !webUploadable && restoreIssue == "" {
		restoreIssue = fmt.Sprintf("compressed backup size (%d bytes) exceeds web upload restore limit (%d bytes); use server-local or CLI restore", compressedSize, uploadLimit)
	}

	meta := backupMeta{
		Version:          1,
		Name:             name,
		Size:             compressedSize,
		UncompressedSize: uncompressedSize,
		Verified:         verified,
		Restorable:       restorable,
		ServerRestorable: serverRestorable,
		WebUploadable:    webUploadable,
		RemoteRestorable: remoteRestorable,
		RestoreIssue:     restoreIssue,
		CreatedAt:        createdAt,
	}
	if werr := writeBackupMetaFn(dir, meta); werr != nil {
		if log != nil {
			log.Warn("backup: backfill metadata write failed", "file", name, "err", werr)
		}
		return &meta, werr
	}
	return &meta, nil
}

// LastResult 记录最近一次自动备份的结果。
type LastResult struct {
	Time          int64  `json:"time"`
	Success       bool   `json:"success"`
	File          string `json:"file,omitempty"`
	Size          int64  `json:"size,omitempty"`
	Error         string `json:"error,omitempty"`
	LastSuccessAt int64  `json:"last_success_at,omitempty"`
	Restorable    *bool  `json:"restorable,omitempty"`
	RestoreIssue  string `json:"restore_issue,omitempty"`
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

// WithRestorePause 注入恢复替换数据库前后的暂停/恢复钩子（例如暂停问题库后台刷盘）。
func WithRestorePause(pauseFn, resumeFn func()) Option {
	return func(s *Service) {
		s.onRestorePause = pauseFn
		s.onRestoreResume = resumeFn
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

// AddBeforeResume 注册在 ReplaceDB 开放新库连接池之前执行的内存清理回调（不访问数据库，H03）。
func (s *Service) AddBeforeResume(fn func()) {
	if fn == nil {
		return
	}
	s.hooksMu.Lock()
	s.beforeResumeHooks = append(s.beforeResumeHooks, fn)
	s.hooksMu.Unlock()
}

type restoreBarrier struct {
	enter func(context.Context) error
	exit  func()
}

// AddRestoreBarrier 注册数据库恢复维护屏障（H04：先禁止新批量任务并等待在途批次退出再换库）。
func (s *Service) AddRestoreBarrier(enter func(context.Context) error, exit func()) {
	if enter == nil && exit == nil {
		return
	}
	s.hooksMu.Lock()
	s.restoreBarriers = append(s.restoreBarriers, restoreBarrier{enter: enter, exit: exit})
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

	hooksMu           sync.Mutex
	onRestored        []func()
	beforeResumeHooks []func()
	restoreBarriers   []restoreBarrier
	onRestorePause    func()
	onRestoreResume   func()

	opMu      sync.Mutex
	running   atomic.Bool
	notifyCh  chan struct{}
	keyMu     sync.Mutex
	remoteKey []byte
	uploadMu  sync.Mutex
	uploading atomic.Bool

	// 测试钩子：用于在 ReplaceDB 的 swap 之后注入失败以验证回滚。
	afterSwapHook func(dbPath string) error
	// 测试钩子：允许对恢复文件操作逐一注入故障（H02/M31）。
	fsOps *restoreFSOps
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
	files, _, err := s.listWithMeta(context.Background())
	return files, err
}

func (s *Service) listWithMeta(ctx context.Context) ([]FileInfo, bool, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return []FileInfo{}, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("backup: read dir: %w", err)
	}
	files := make([]FileInfo, 0, len(entries))
	metaWriteFailed := false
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
		fi := FileInfo{
			Name:      name,
			Size:      info.Size(),
			CreatedAt: info.ModTime().Unix(),
			Type:      typ,
		}
		if meta, ok := readBackupMeta(s.dir, name, info.Size()); ok {
			applyBackupMeta(&fi, meta)
		} else {
			// N16：首次遇到缺少 sidecar 元数据的旧备份时，验证并补写持久化元数据。
			meta, merr := inspectAndBackfillBackupMeta(ctx, s.dir, name, info.Size(), info.ModTime().Unix(), s.log)
			if meta != nil {
				applyBackupMeta(&fi, meta)
			}
			if merr != nil {
				metaWriteFailed = true
			}
		}
		files = append(files, fi)
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].CreatedAt != files[j].CreatedAt {
			return files[i].CreatedAt > files[j].CreatedAt
		}
		return files[i].Name > files[j].Name
	})
	return files, metaWriteFailed, nil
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
	_ = os.Remove(backupMetaPath(s.dir, name))
	if err := syncDir(s.dir); err != nil {
		return fmt.Errorf("backup: sync dir after delete: %w", err)
	}
	return nil
}
