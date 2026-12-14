// Package accesslog 实现 Agent 侧按天轮转的连接级访问日志（access-YYYYMMDD.log）与过期清理。
package accesslog

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"zproxy/internal/core/tracker"
	"zproxy/internal/logx"
)

const (
	DefaultKeepDays      = 7
	DefaultStatsInterval = 10 * time.Minute
	filePrefix           = "access-"
	fileSuffix           = ".log"
	dateFormat           = "20060102"
)

// Record 是一条连接级访问日志记录。
type Record struct {
	Time        string `json:"time"`
	Inbound     string `json:"inbound"`
	UserID      int64  `json:"user_id"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	DestIP      string `json:"dest_ip,omitempty"`
	Network     string `json:"network"`
	Up          uint64 `json:"up"`
	Down        uint64 `json:"down"`
	DurationMs  int64  `json:"duration_ms"`
	RuleID      int64  `json:"rule_id,omitempty"`
	Action      string `json:"action,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
}

// Logger 按天写入 JSONL 格式的连接级访问日志，并按保留天数清理旧文件。
type Logger struct {
	dir    string
	now    func() time.Time
	log    *slog.Logger
	warnRL *logx.RateLimiter

	mu          sync.Mutex
	enabledTags map[string]bool
	keepDays    int
	curDate     string
	file        *os.File

	statsMu       sync.Mutex
	statsInterval time.Duration
	statsAt       time.Time
	cachedBytes   uint64
	cachedDays    int
}

// SetLogger 注入可选 slog.Logger，用于在写入/轮转失败时按 60s 限流输出警告（E-14）。
func (l *Logger) SetLogger(log *slog.Logger) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.log = log
	if l.warnRL == nil {
		l.warnRL = logx.NewRateLimiter(time.Minute, 16)
	}
	l.mu.Unlock()
}

func (l *Logger) warnIOErrorLocked(op, path string, err error) {
	if l.log == nil || err == nil {
		return
	}
	if l.warnRL == nil {
		l.warnRL = logx.NewRateLimiter(time.Minute, 16)
	}
	if allowed, sup := l.warnRL.Allow("accesslog:" + op); allowed {
		if sup > 0 {
			l.log.Warn("accesslog io error", "op", op, "path", path, "err", err, "suppressed", sup)
		} else {
			l.log.Warn("accesslog io error", "op", op, "path", path, "err", err)
		}
	}
}

// Option 配置 accesslog.Logger。
type Option func(*Logger)

// WithNow 注入时钟函数（用于测试）。
func WithNow(fn func() time.Time) Option {
	return func(l *Logger) {
		if fn != nil {
			l.now = fn
		}
	}
}

// WithStatsInterval 注入访问日志目录统计缓存周期（默认 10 分钟，测试可调短）。
func WithStatsInterval(d time.Duration) Option {
	return func(l *Logger) {
		if d > 0 {
			l.statsInterval = d
		}
	}
}

// New 创建访问日志记录器。dir 为日志目录，文件命名为 access-YYYYMMDD.log。
func New(dir string, opts ...Option) *Logger {
	l := &Logger{
		dir:           dir,
		now:           time.Now,
		enabledTags:   make(map[string]bool),
		keepDays:      DefaultKeepDays,
		statsInterval: DefaultStatsInterval,
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

// Dir 返回访问日志目录路径（只读）。
func (l *Logger) Dir() string {
	if l == nil {
		return ""
	}
	return l.dir
}

// KeepDays 返回当前配置的保留天数（只读）。
func (l *Logger) KeepDays() int {
	if l == nil {
		return DefaultKeepDays
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keepDays <= 0 {
		return DefaultKeepDays
	}
	return l.keepDays
}

// SetConfig 更新开启访问日志的入站 tag 集合与保留天数。
func (l *Logger) SetConfig(enabledTags map[string]bool, keepDays int) {
	cp := make(map[string]bool, len(enabledTags))
	for k, v := range enabledTags {
		if v {
			cp[k] = true
		}
	}
	if keepDays <= 0 {
		keepDays = DefaultKeepDays
	}
	l.mu.Lock()
	l.enabledTags = cp
	l.keepDays = keepDays
	l.mu.Unlock()
}

// Log 在连接关闭时调用：仅当该入站开启了 access_log 时写入记录。
func (l *Logger) Log(info tracker.Info) {
	if l == nil || l.dir == "" || info.InboundTag == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.enabledTags[info.InboundTag] && info.RuleID == 0 {
		return
	}

	now := l.now()
	dateStr := now.Format(dateFormat)
	if l.file == nil || l.curDate != dateStr {
		if err := l.rotateLocked(dateStr); err != nil {
			l.warnIOErrorLocked("rotate", l.dir, err)
			return
		}
	}

	durMs := now.UnixMilli() - info.Start*1000
	if durMs < 0 {
		durMs = 0
	}
	rec := Record{
		Time:        now.Format(time.RFC3339),
		Inbound:     info.InboundTag,
		UserID:      info.UserID,
		Source:      info.Source,
		Destination: info.Destination,
		DestIP:      info.DestIP,
		Network:     info.Network,
		Up:          info.Up,
		Down:        info.Down,
		DurationMs:  durMs,
		RuleID:      info.RuleID,
		Action:      info.Action,
	}
	l.writeRecordLocked(now, rec)
}

// LogRecord 直接写入一条预先构造好的访问日志记录（供 Snell conntrack 审计使用）。
// 仅当 rec.Inbound 已开启 access_log 时写入。
func (l *Logger) LogRecord(rec Record) {
	if l == nil || l.dir == "" || rec.Inbound == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.enabledTags[rec.Inbound] && rec.RuleID == 0 {
		return
	}
	ts := l.now()
	if rec.Time == "" {
		rec.Time = ts.Format(time.RFC3339)
	} else if parsed, err := time.Parse(time.RFC3339, rec.Time); err == nil {
		ts = parsed
	}
	l.writeRecordLocked(ts, rec)
}

func (l *Logger) writeRecordLocked(ts time.Time, rec Record) {
	now := l.now()
	todayStr := now.Format(dateFormat)
	dateStr := ts.Format(dateFormat)

	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	b = append(b, '\n')

	if dateStr == todayStr {
		if l.file == nil || l.curDate != dateStr {
			if err := l.rotateLocked(dateStr); err != nil {
				l.warnIOErrorLocked("rotate", l.dir, err)
				return
			}
		}
		if _, err := l.file.Write(b); err != nil {
			l.warnIOErrorLocked("write", l.file.Name(), err)
		}
		return
	}

	// 历史日期（如跨零点结束的 Snell 流）：仅在保留期内用临时 FD 追加，不切换 l.file/l.curDate 避免反复重开；
	// 超出保留期的超长连接记录落入当天文件，既不丢失事件也不创建过期历史文件。
	keepDays := l.keepDays
	if keepDays <= 0 {
		keepDays = DefaultKeepDays
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -keepDays)
	if dateStr < cutoff.Format(dateFormat) {
		if l.file == nil || l.curDate != todayStr {
			if err := l.rotateLocked(todayStr); err != nil {
				l.warnIOErrorLocked("rotate", l.dir, err)
				return
			}
		}
		if _, err := l.file.Write(b); err != nil {
			l.warnIOErrorLocked("write", l.file.Name(), err)
		}
		return
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		l.warnIOErrorLocked("mkdir", l.dir, err)
		return
	}
	path := filepath.Join(l.dir, filePrefix+dateStr+fileSuffix)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		l.warnIOErrorLocked("open", path, err)
		return
	}
	if _, err := f.Write(b); err != nil {
		l.warnIOErrorLocked("write", path, err)
	}
	_ = f.Close()
	l.invalidateStatsCache()
}

func (l *Logger) rotateLocked(dateStr string) error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(l.dir, filePrefix+dateStr+fileSuffix)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	l.file = f
	l.curDate = dateStr
	l.invalidateStatsCache()
	return nil
}

func (l *Logger) invalidateStatsCache() {
	l.statsMu.Lock()
	l.statsAt = time.Time{}
	l.statsMu.Unlock()
}

// DiskStats 返回访问日志目录总大小（byte）与包含的天数，按 statsInterval（默认 10 分钟）缓存，避免每次心跳扫目录。
func (l *Logger) DiskStats() (totalBytes uint64, days int) {
	if l == nil || l.dir == "" {
		return 0, 0
	}
	now := l.now()
	l.statsMu.Lock()
	interval := l.statsInterval
	if interval <= 0 {
		interval = DefaultStatsInterval
	}
	if !l.statsAt.IsZero() && now.Sub(l.statsAt) < interval {
		b, d := l.cachedBytes, l.cachedDays
		l.statsMu.Unlock()
		return b, d
	}
	l.statsMu.Unlock()

	b, d := DiskStatsDir(l.dir)

	l.statsMu.Lock()
	l.cachedBytes = b
	l.cachedDays = d
	l.statsAt = now
	l.statsMu.Unlock()
	return b, d
}

// DiskStatsDir 统计目录中所有 access-YYYYMMDD.log 文件的总字节数与去重天数。
func DiskStatsDir(dir string) (totalBytes uint64, days int) {
	if dir == "" {
		return 0, 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, 0
	}
	daySet := make(map[string]struct{})
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		datePart := strings.TrimSuffix(strings.TrimPrefix(name, filePrefix), fileSuffix)
		if len(datePart) != len(dateFormat) {
			continue
		}
		if _, err := time.Parse(dateFormat, datePart); err != nil {
			continue
		}
		if info, err := e.Info(); err == nil && info.Size() >= 0 {
			totalBytes += uint64(info.Size())
		}
		daySet[datePart] = struct{}{}
	}
	return totalBytes, len(daySet)
}

// Cleanup 删除早于 keepDays 天的 access-YYYYMMDD.log 文件，返回删除数量。
func (l *Logger) Cleanup() int {
	if l == nil || l.dir == "" {
		return 0
	}
	l.mu.Lock()
	keepDays := l.keepDays
	if keepDays <= 0 {
		keepDays = DefaultKeepDays
	}
	now := l.now()
	l.mu.Unlock()

	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).AddDate(0, 0, -keepDays)
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, filePrefix) || !strings.HasSuffix(name, fileSuffix) {
			continue
		}
		datePart := strings.TrimSuffix(strings.TrimPrefix(name, filePrefix), fileSuffix)
		t, err := time.ParseInLocation(dateFormat, datePart, now.Location())
		if err != nil {
			continue
		}
		if t.Before(cutoff) {
			if err := os.Remove(filepath.Join(l.dir, name)); err == nil {
				removed++
			}
		}
	}
	if removed > 0 {
		l.invalidateStatsCache()
	}
	return removed
}

// StartCleanup 启动每日清理协程，直到 ctx 取消退出。
func (l *Logger) StartCleanup(ctx context.Context) {
	if l == nil || l.dir == "" {
		return
	}
	go func() {
		l.Cleanup()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				l.Cleanup()
			}
		}
	}()
}

// LatestFile 返回目录中最新的访问日志文件路径；若尚无文件则返回当天的预期路径。
func (l *Logger) LatestFile() string {
	if l == nil || l.dir == "" {
		return ""
	}
	entries, err := os.ReadDir(l.dir)
	if err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), filePrefix) && strings.HasSuffix(e.Name(), fileSuffix) {
				names = append(names, e.Name())
			}
		}
		if len(names) > 0 {
			sort.Strings(names)
			return filepath.Join(l.dir, names[len(names)-1])
		}
	}
	return filepath.Join(l.dir, filePrefix+l.now().Format(dateFormat)+fileSuffix)
}

// Close 关闭当前打开的日志文件。
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}
