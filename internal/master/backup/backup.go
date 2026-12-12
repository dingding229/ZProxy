// Package backup 实现 ZProxy SQLite 数据库的在线备份（VACUUM INTO + gzip）、
// 自动定时备份与保留清理、以及带校验和失败回滚的在线恢复。
package backup

import (
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// 备份验证三态（H09）：已验证可恢复 / 确认无效 / 未知可重试。
const (
	VerifyStateVerified = "verified"
	VerifyStateInvalid  = "invalid"
	VerifyStateUnknown  = "unknown"

	// currentBackupVerifyVersion 绑定恢复契约版本；升级契约时递增以触发重新校验。
	currentBackupVerifyVersion = 2
	// defaultVerifyQueueLimit 限制后台旧备份校验队列长度，防止目录内存在大量未校验文件时队列无界增长（R5-17）。
	defaultVerifyQueueLimit = 128
)

// FileInfo 描述单个备份文件及其持久化可恢复性元数据（R2-12/H09）。
type FileInfo struct {
	Name             string `json:"name"`
	Size             int64  `json:"size"`
	UncompressedSize int64  `json:"uncompressed_size,omitempty"`
	CreatedAt        int64  `json:"created_at"`
	Type             string `json:"type"` // "auto" 或 "manual"
	VerifyState      string `json:"verify_state,omitempty"`
	Verified         *bool  `json:"verified,omitempty"`
	Restorable       *bool  `json:"restorable,omitempty"`
	ServerRestorable *bool  `json:"server_restorable,omitempty"`
	WebUploadable    *bool  `json:"web_uploadable,omitempty"`
	RemoteRestorable *bool  `json:"remote_restorable,omitempty"`
	RestoreIssue     string `json:"restore_issue,omitempty"`
}

type backupMeta struct {
	Version          int    `json:"version"`
	VerifyVersion    int    `json:"verify_version,omitempty"`
	VerifyState      string `json:"verify_state,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	FileModTime      int64  `json:"file_mod_time,omitempty"`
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

var (
	fileSHA256ContextFn = fileSHA256Context
	verifyQueueLimit    = defaultVerifyQueueLimit
)

func fileSHA256Context(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, &ctxReader{ctx: ctx, r: f}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readBackupMetaCached 仅读取 sidecar 元数据并核对文件名、大小、契约版本与 mtime（不读取归档正文，R5-17）。
// 适用于普通列表展示；昂贵的 SHA-256 核验移至受控后台 worker 及删除/上传/恢复前执行。
func readBackupMetaCached(dir, name string, expectedSize, expectedModTime int64) (*backupMeta, bool) {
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
	if meta.VerifyVersion != currentBackupVerifyVersion || meta.SHA256 == "" {
		return nil, false
	}
	if meta.VerifyState != VerifyStateVerified && meta.VerifyState != VerifyStateInvalid {
		return nil, false
	}
	if expectedModTime != 0 && meta.FileModTime != 0 && meta.FileModTime != expectedModTime {
		return nil, false
	}
	return &meta, true
}

// readBackupMetaVerified 读取 sidecar 元数据并绑定调用方 ctx 核验归档 SHA-256（H09/R5-17）。
// 返回 (meta, ok, err)：
// - err != nil 表示散列过程发生 ctx 取消或 I/O 失败（上层须按 unknown/取消处理，不得跳过核验）；
// - ok == false && err == nil 表示无有效 sidecar 或内容摘要不匹配（如离线篡改/同尺寸损坏），需重新验证。
func readBackupMetaVerified(ctx context.Context, dir, name string, expectedSize int64) (*backupMeta, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	meta, ok := readBackupMetaCached(dir, name, expectedSize, 0)
	if !ok {
		return nil, false, nil
	}
	gotHash, err := fileSHA256ContextFn(ctx, filepath.Join(dir, name))
	if err != nil {
		return nil, false, err
	}
	if gotHash != meta.SHA256 {
		return nil, false, nil
	}
	return meta, true, nil
}

func applyBackupMeta(fi *FileInfo, meta *backupMeta) {
	if fi == nil || meta == nil {
		return
	}
	state := meta.VerifyState
	if state == "" {
		if meta.Verified {
			state = VerifyStateVerified
		} else {
			state = VerifyStateInvalid
		}
	}
	fi.VerifyState = state
	verified := meta.Verified && state == VerifyStateVerified
	restorable := meta.Restorable && verified
	serverRestorable := meta.ServerRestorable && verified
	webUploadable := meta.WebUploadable && verified
	remoteRestorable := meta.RemoteRestorable && verified
	fi.UncompressedSize = meta.UncompressedSize
	fi.Verified = &verified
	fi.Restorable = &restorable
	fi.ServerRestorable = &serverRestorable
	fi.WebUploadable = &webUploadable
	fi.RemoteRestorable = &remoteRestorable
	fi.RestoreIssue = meta.RestoreIssue
}

var (
	inspectAndBackfillBackupMetaFn = inspectAndBackfillBackupMeta
	validateBackupSQLiteFn         = store.PrepareCandidateDB
)

type writeErrTracker struct {
	w   io.Writer
	err error
}

func (t *writeErrTracker) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if err != nil && t.err == nil {
		t.err = err
	}
	return n, err
}

func isDefinitiveGzipCorrupt(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gzip.ErrHeader) || errors.Is(err, gzip.ErrChecksum) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var corrupt flate.CorruptInputError
	if errors.As(err, &corrupt) {
		return true
	}
	var internal flate.InternalError
	return errors.As(err, &internal)
}

func isDefinitiveSQLiteInvalid(err error) bool {
	if err == nil || errors.Is(err, store.ErrBackupVerifyIncomplete) {
		return false
	}
	return errors.Is(err, store.ErrInvalidBackup) || errors.Is(err, store.ErrBackupVersionTooHigh)
}

// inspectAndBackfillBackupMeta 对缺少有效 v2 sidecar 元数据的备份执行一次受限解压尺寸与完整恢复契约验证（H09/N16）：
// - 确定性损坏/超限/版本过高/结构非法 -> 持久化 VerifyStateInvalid；
// - 临时 I/O、临时文件创建/写入失败、磁盘不足、ctx 取消或非确定性校验失败 -> 返回 (nil, err)，绝不持久化为永久无效；
// - 验证得出确定结论但写 sidecar 失败 -> 返回 (meta, writeErr)。
func inspectAndBackfillBackupMeta(ctx context.Context, dir, name string, compressedSize, createdAt int64, log *slog.Logger) (*backupMeta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fullPath := filepath.Join(dir, name)
	statInfo, err := os.Lstat(fullPath)
	if err != nil {
		return nil, fmt.Errorf("backup: stat legacy backup %s: %w", name, err)
	}
	fileModTime := statInfo.ModTime().UnixNano()
	digest, err := fileSHA256ContextFn(ctx, fullPath)
	if err != nil {
		return nil, fmt.Errorf("backup: hash backup %s: %w", name, err)
	}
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

	var (
		uncompressedSize int64
		verified         bool
		serverRestorable bool
		restoreIssue     string
	)
	gz, err := gzip.NewReader(&ctxReader{ctx: ctx, r: f})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !isDefinitiveGzipCorrupt(err) {
			return nil, fmt.Errorf("backup: read gzip header for %s: %w", name, err)
		}
		restoreIssue = fmt.Sprintf("invalid gzip archive: %v", err)
	} else {
		wt := &writeErrTracker{w: tmpDB}
		n, copyErr := io.Copy(wt, io.LimitReader(&ctxReader{ctx: ctx, r: gz}, uncompLimit+1))
		gzCloseErr := gz.Close()
		tmpCloseErr := tmpDB.Close()
		uncompressedSize = n
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if wt.err != nil {
			return nil, fmt.Errorf("backup: write temp inspect db for %s: %w", name, wt.err)
		}
		if tmpCloseErr != nil {
			return nil, fmt.Errorf("backup: close temp inspect db for %s: %w", name, tmpCloseErr)
		}
		switch {
		case copyErr != nil:
			if !isDefinitiveGzipCorrupt(copyErr) {
				return nil, fmt.Errorf("backup: read gzip stream for %s: %w", name, copyErr)
			}
			restoreIssue = fmt.Sprintf("corrupt gzip stream: %v", copyErr)
		case n > uncompLimit:
			restoreIssue = fmt.Sprintf("uncompressed database size (>%d bytes) exceeds online restore limit (%d bytes); use offline/CLI restore", uncompLimit, uncompLimit)
		case gzCloseErr != nil:
			if !isDefinitiveGzipCorrupt(gzCloseErr) {
				return nil, fmt.Errorf("backup: close gzip stream for %s: %w", name, gzCloseErr)
			}
			restoreIssue = fmt.Sprintf("corrupt gzip trailer: %v", gzCloseErr)
		default:
			if verr := validateBackupSQLiteFn(ctx, tmpPath); verr != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if !isDefinitiveSQLiteInvalid(verr) {
					return nil, fmt.Errorf("backup: transient sqlite validation error for %s: %w", name, verr)
				}
				restoreIssue = fmt.Sprintf("sqlite validation failed: %v", verr)
			} else {
				verified = true
				serverRestorable = true
			}
		}
	}

	verifyState := VerifyStateInvalid
	if verified {
		verifyState = VerifyStateVerified
	}
	webUploadable := serverRestorable && compressedSize <= uploadLimit
	remoteRestorable := serverRestorable && compressedSize <= uploadLimit
	restorable := serverRestorable && webUploadable
	if serverRestorable && !webUploadable && restoreIssue == "" {
		restoreIssue = fmt.Sprintf("compressed backup size (%d bytes) exceeds web upload restore limit (%d bytes); use server-local or CLI restore", compressedSize, uploadLimit)
	}

	meta := backupMeta{
		Version:          2,
		VerifyVersion:    currentBackupVerifyVersion,
		VerifyState:      verifyState,
		SHA256:           digest,
		FileModTime:      fileModTime,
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
	Files              []FileInfo          `json:"files"`
	Settings           Settings            `json:"settings"`
	LastResult         *LastResult         `json:"last_result"`
	NextScheduledAt    int64               `json:"next_scheduled_at"`
	Running            bool                `json:"running"`
	Timezone           string              `json:"timezone"`
	RemoteSettings     RemoteSettings      `json:"remote_settings"`
	LastRemoteUpload   *RemoteUploadResult `json:"last_remote_upload"`
	RemoteUploading    bool                `json:"remote_uploading"`
	PendingVerifyCount int                 `json:"pending_verify_count,omitempty"`
	LastVerifyStage    string              `json:"last_verify_stage,omitempty"`
	LastVerifyError    string              `json:"last_verify_error,omitempty"`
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

	// I-04/M08：按文件名合并并发的旧备份 sidecar 补写验证，并通过受限后台队列异步回填，避免列表请求阻塞或重复解压。
	inspectMu       sync.Mutex
	inspectInFlight map[string]*inspectCall

	verifyMu        sync.Mutex
	verifyPending   map[string]struct{}
	verifyQueue     []string
	verifyCh        chan struct{}
	lastVerifyStage string
	lastVerifyErr   string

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
		verifyPending:  make(map[string]struct{}),
		verifyCh:       make(chan struct{}, 1),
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

type inspectCall struct {
	done chan struct{}
	meta *backupMeta
	err  error
}

// inspectLegacyMetaDedup 按文件名合并并发的旧备份验证与 sidecar 补写，并尊重调用方 ctx 取消（I-04）。
func (s *Service) inspectLegacyMetaDedup(ctx context.Context, name string, compressedSize, createdAt int64) (*backupMeta, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	s.inspectMu.Lock()
	if s.inspectInFlight == nil {
		s.inspectInFlight = make(map[string]*inspectCall)
	}
	if call, ok := s.inspectInFlight[name]; ok {
		s.inspectMu.Unlock()
		select {
		case <-call.done:
			return call.meta, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &inspectCall{done: make(chan struct{})}
	s.inspectInFlight[name] = call
	s.inspectMu.Unlock()

	go func() {
		defer func() {
			s.inspectMu.Lock()
			delete(s.inspectInFlight, name)
			s.inspectMu.Unlock()
			close(call.done)
		}()
		call.meta, call.err = inspectAndBackfillBackupMetaFn(ctx, s.dir, name, compressedSize, createdAt, s.log)
	}()

	select {
	case <-call.done:
		return call.meta, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// CleanupStaleTempFiles 清理上次异常崩溃后残留在备份目录中的孤立临时文件（I-08）。
// 仅在能够非阻塞获取 opMu 与 uploadMu 时执行，避免误删进行中的备份/恢复/上传临时文件。
func (s *Service) CleanupStaleTempFiles() int {
	if !s.opMu.TryLock() {
		return 0
	}
	defer s.opMu.Unlock()
	if !s.uploadMu.TryLock() {
		return 0
	}
	defer s.uploadMu.Unlock()

	removed := 0
	removeMatching := func(dir string, match func(name string) bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !match(e.Name()) {
				continue
			}
			p := filepath.Join(dir, e.Name())
			if err := os.Remove(p); err == nil {
				removed++
			}
		}
	}

	removeMatching(s.dir, func(name string) bool {
		return (strings.HasPrefix(name, ".vacuum-") && strings.HasSuffix(name, ".db")) ||
			(strings.HasPrefix(name, ".backup-") && strings.HasSuffix(name, ".tmp")) ||
			(strings.HasPrefix(name, ".remote-upload-") && strings.HasSuffix(name, ".tmp")) ||
			(strings.HasPrefix(name, ".remote-restore-") && strings.HasSuffix(name, ".tmp")) ||
			(strings.HasPrefix(name, ".inspect-meta-") && strings.HasSuffix(name, ".db"))
	})
	removeMatching(filepath.Join(s.dir, ".tmp"), func(name string) bool {
		return strings.HasPrefix(name, "upload-") && strings.HasSuffix(name, ".tmp")
	})

	if removed > 0 && s.log != nil {
		s.log.Info("backup: cleaned up stale temp files on startup", "dir", s.dir, "removed", removed)
	}
	return removed
}

// SaveSettings 在单事务内原子校验并保存备份配置（I-06）。
func (s *Service) SaveSettings(ctx context.Context, cfg Settings) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := s.store.SetSettingsAtomic(ctx, map[string]string{
		SettingEnabled: strconv.FormatBool(cfg.Enabled),
		SettingTime:    cfg.Time,
		SettingKeep:    strconv.Itoa(cfg.Keep),
	}); err != nil {
		return fmt.Errorf("backup: save settings: %w", err)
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
	files, err := s.ListContext(ctx)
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
	pendingVerify, lastVerifyStage, lastVerifyErr := s.verifyStatus()
	return Status{
		Files:              files,
		Settings:           cfg,
		LastResult:         last,
		NextScheduledAt:    nextAt,
		Running:            s.Running(),
		Timezone:           loc.String(),
		RemoteSettings:     remoteCfg.Masked(),
		LastRemoteUpload:   lastRemote,
		RemoteUploading:    s.uploading.Load(),
		PendingVerifyCount: pendingVerify,
		LastVerifyStage:    lastVerifyStage,
		LastVerifyError:    lastVerifyErr,
	}, nil
}

func (s *Service) enqueueLegacyVerify(name string) {
	limit := verifyQueueLimit
	if limit <= 0 {
		limit = defaultVerifyQueueLimit
	}
	s.verifyMu.Lock()
	if s.verifyPending == nil {
		s.verifyPending = make(map[string]struct{})
	}
	if _, exists := s.verifyPending[name]; !exists && len(s.verifyPending) < limit {
		s.verifyPending[name] = struct{}{}
		s.verifyQueue = append(s.verifyQueue, name)
	}
	ch := s.verifyCh
	s.verifyMu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *Service) verifyStatus() (pending int, lastStage, lastErr string) {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	return len(s.verifyPending), s.lastVerifyStage, s.lastVerifyErr
}

func (s *Service) recordVerifyOutcome(stage string, err error) {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	if err == nil {
		s.lastVerifyStage = ""
		s.lastVerifyErr = ""
		return
	}
	s.lastVerifyStage = stage
	s.lastVerifyErr = err.Error()
}

// VerifyLegacyBackups 对当前目录中尚未有有效 v2 sidecar 元数据的备份执行一次受限串行校验与补写（M08/H09）。
// 尊重 ctx 取消信号，并发调用按文件名去重；临时错误不持久化为无效。
func (s *Service) VerifyLegacyBackups(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, _, err := s.listWithMeta(ctx, true)
	return err
}

func (s *Service) runVerifyWorker(ctx context.Context) {
	for {
		s.verifyMu.Lock()
		var name string
		if len(s.verifyQueue) > 0 {
			name = s.verifyQueue[0]
			s.verifyQueue = s.verifyQueue[1:]
		}
		s.verifyMu.Unlock()

		if name == "" {
			select {
			case <-ctx.Done():
				return
			case <-s.verifyCh:
				continue
			}
		}

		info, err := os.Lstat(filepath.Join(s.dir, name))
		if err == nil && info.Mode().IsRegular() {
			_, ok, rerr := readBackupMetaVerified(ctx, s.dir, name, info.Size())
			if ctx.Err() != nil {
				s.verifyMu.Lock()
				delete(s.verifyPending, name)
				s.verifyMu.Unlock()
				return
			}
			if rerr != nil {
				s.recordVerifyOutcome("hash", rerr)
			} else if !ok {
				meta, verr := s.inspectLegacyMetaDedup(ctx, name, info.Size(), info.ModTime().Unix())
				if ctx.Err() != nil {
					s.verifyMu.Lock()
					delete(s.verifyPending, name)
					s.verifyMu.Unlock()
					return
				}
				if verr != nil {
					stage := "inspect"
					if meta != nil {
						stage = "write_meta"
					}
					s.recordVerifyOutcome(stage, verr)
				} else {
					s.recordVerifyOutcome("", nil)
				}
			}
		}

		s.verifyMu.Lock()
		delete(s.verifyPending, name)
		s.verifyMu.Unlock()
	}
}

// List 列出备份目录中的所有合法备份文件，按创建时间倒序排列。
func (s *Service) List() ([]FileInfo, error) {
	return s.ListContext(context.Background())
}

// ListContext 支持透传 ctx 取消信号列出备份目录中的全部合法备份文件（I-04/M08）。
// 仅读取现有有效元数据，对缺少或过期元数据的备份返回 VerifyStateUnknown 并投递至受限后台校验队列，不阻塞列表请求。
func (s *Service) ListContext(ctx context.Context) ([]FileInfo, error) {
	files, _, err := s.listWithMeta(ctx, false)
	return files, err
}

func (s *Service) listWithMeta(ctx context.Context, syncVerify bool) ([]FileInfo, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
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
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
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
			Name:        name,
			Size:        info.Size(),
			CreatedAt:   info.ModTime().Unix(),
			Type:        typ,
			VerifyState: VerifyStateUnknown,
		}
		if !syncVerify {
			// M08/R5-17：普通列表仅读 sidecar 缓存（不重复散列大文件），未命中时返回 unknown 并入队受限后台校验。
			if meta, ok := readBackupMetaCached(s.dir, name, info.Size(), info.ModTime().UnixNano()); ok {
				applyBackupMeta(&fi, meta)
			} else {
				s.enqueueLegacyVerify(name)
			}
		} else {
			// N16/H09/R5-17：保留清理与显式校验路径绑定调用 ctx 执行完整 SHA-256 核验与按名去重补写。
			meta, ok, rerr := readBackupMetaVerified(ctx, s.dir, name, info.Size())
			if rerr != nil {
				if errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded) {
					return nil, false, rerr
				}
				s.recordVerifyOutcome("hash", rerr)
				metaWriteFailed = true
			} else if ok {
				applyBackupMeta(&fi, meta)
			} else {
				meta, merr := s.inspectLegacyMetaDedup(ctx, name, info.Size(), info.ModTime().Unix())
				if errors.Is(merr, context.Canceled) || errors.Is(merr, context.DeadlineExceeded) {
					return nil, false, merr
				}
				if meta != nil {
					applyBackupMeta(&fi, meta)
				}
				if merr != nil {
					stage := "inspect"
					if meta != nil {
						stage = "write_meta"
					}
					s.recordVerifyOutcome(stage, merr)
					metaWriteFailed = true
				}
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
