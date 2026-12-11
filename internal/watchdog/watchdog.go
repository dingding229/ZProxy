// Package watchdog 监控后台周期任务与关键异步操作：记录上次开始/完成/成功/错误/耗时，
// 并在单次执行超过阈值时记录 Error 日志、将全部协程堆栈落盘（最多保留 5 份）并触发回调。
package watchdog

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zproxy/internal/logx"
)

const (
	DefaultMinThreshold   = 2 * time.Minute
	DefaultCheckInterval  = 15 * time.Second
	MaxStallFiles         = 5
	maxStackDumpBytes     = 4 << 20 // 4 MiB
	maxStackInLogBytes    = 6144
)

// TaskStatus 表示单个受监控任务的当前状态快照。
type TaskStatus struct {
	Name           string `json:"name"`
	Label          string `json:"label"`
	IntervalSec    int64  `json:"interval_sec"`
	ThresholdSec   int64  `json:"threshold_sec"`
	Running        bool   `json:"running"`
	Stalled        bool   `json:"stalled"`
	LastStartAt    int64  `json:"last_start_at"`
	LastFinishAt   int64  `json:"last_finish_at"`
	LastSuccessAt  int64  `json:"last_success_at"`
	LastDurationMs int64  `json:"last_duration_ms"`
	LastError      string `json:"last_error,omitempty"`
	RunCount       int64  `json:"run_count"`
	ErrorCount     int64  `json:"error_count"`
	StallCount     int64  `json:"stall_count"`
}

type taskEntry struct {
	order         int
	name          string
	label         string
	interval      time.Duration
	threshold     time.Duration
	running       bool
	stalled       bool
	stallReported bool
	runSeq        uint64
	startTime     time.Time
	lastStartAt   int64
	lastFinishAt  int64
	lastSuccessAt int64
	lastDurMs     int64
	lastErr       string
	runCount      int64
	errorCount    int64
	stallCount    int64
}

// StallCallback 在任务首次判定卡死时调用（每次执行最多调用一次）。
type StallCallback func(status TaskStatus, stack string, stallFile string)

// Registry 维护受监控任务表与后台检测循环。
type Registry struct {
	logDir        string
	log           *slog.Logger
	onStall       StallCallback
	checkInterval time.Duration
	now           func() time.Time

	mu      sync.Mutex
	tasks   map[string]*taskEntry
	nextOrd int

	started atomic.Bool
	stopCh  chan struct{}
	doneCh  chan struct{}
	stopOne sync.Once
}

// Option 配置 Registry。
type Option func(*Registry)

func WithCheckInterval(d time.Duration) Option {
	return func(r *Registry) {
		if d > 0 {
			r.checkInterval = d
		}
	}
}

func WithNow(fn func() time.Time) Option {
	return func(r *Registry) {
		if fn != nil {
			r.now = fn
		}
	}
}

func WithOnStall(cb StallCallback) Option {
	return func(r *Registry) {
		r.onStall = cb
	}
}

// New 创建看门狗注册表。logDir 为堆栈文件存放目录（<data_dir>/logs），可为空表示不落盘。
func New(logDir string, log *slog.Logger, opts ...Option) *Registry {
	r := &Registry{
		logDir:        logDir,
		log:           log,
		checkInterval: DefaultCheckInterval,
		now:           time.Now,
		tasks:         make(map[string]*taskEntry),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Register 登记一个周期/关键任务。threshold <= 0 时按 max(3*interval, 2m) 计算。
func (r *Registry) Register(name, label string, interval, threshold time.Duration) {
	if r == nil || name == "" {
		return
	}
	if threshold <= 0 {
		threshold = 3 * interval
		if threshold < DefaultMinThreshold {
			threshold = DefaultMinThreshold
		}
	}
	if label == "" {
		label = name
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.tasks[name]; ok {
		cur.label = label
		cur.interval = interval
		cur.threshold = threshold
		return
	}
	r.nextOrd++
	r.tasks[name] = &taskEntry{
		order:     r.nextOrd,
		name:      name,
		label:     label,
		interval:  interval,
		threshold: threshold,
	}
}

// Begin 标记一次任务执行开始，返回幂等的结束函数 finish(err)。
func (r *Registry) Begin(name string) func(err error) {
	if r == nil || name == "" {
		return func(error) {}
	}
	now := r.now()
	r.mu.Lock()
	t, ok := r.tasks[name]
	if !ok {
		r.nextOrd++
		t = &taskEntry{
			order:     r.nextOrd,
			name:      name,
			label:     name,
			threshold: DefaultMinThreshold,
		}
		r.tasks[name] = t
	}
	t.runSeq++
	seq := t.runSeq
	t.running = true
	t.stalled = false
	t.stallReported = false
	t.startTime = now
	t.lastStartAt = now.Unix()
	t.runCount++
	r.mu.Unlock()

	var once sync.Once
	return func(err error) {
		once.Do(func() {
			end := r.now()
			dur := end.Sub(now)
			if dur < 0 {
				dur = 0
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			cur, ok := r.tasks[name]
			if !ok {
				return
			}
			cur.lastFinishAt = end.Unix()
			cur.lastDurMs = dur.Milliseconds()
			if err != nil {
				cur.errorCount++
				cur.lastErr = logx.TruncateUTF8(logx.RedactString(err.Error()), 512)
			} else {
				cur.lastSuccessAt = end.Unix()
				cur.lastErr = ""
			}
			if cur.runSeq == seq {
				cur.running = false
				cur.stalled = false
				cur.stallReported = false
			}
		})
	}
}

// Start 启动后台卡死巡检循环。
func (r *Registry) Start(ctx context.Context) {
	if r == nil || !r.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(r.doneCh)
		ticker := time.NewTicker(r.checkInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			case <-ticker.C:
				r.CheckOnce()
			}
		}
	}()
}

// Stop 停止巡检循环。
func (r *Registry) Stop() {
	if r == nil {
		return
	}
	r.stopOne.Do(func() {
		close(r.stopCh)
	})
	if r.started.Load() {
		<-r.doneCh
	}
}

// CheckOnce 执行一次卡死判定，可由测试直接调用。
func (r *Registry) CheckOnce() {
	if r == nil {
		return
	}
	now := r.now()
	type stalledItem struct {
		status  TaskStatus
		elapsed time.Duration
	}
	var newlyStalled []stalledItem

	r.mu.Lock()
	for _, t := range r.tasks {
		if !t.running || t.stallReported {
			continue
		}
		elapsed := now.Sub(t.startTime)
		if elapsed >= t.threshold {
			t.stalled = true
			t.stallReported = true
			t.stallCount++
			newlyStalled = append(newlyStalled, stalledItem{
				status:  toStatus(t),
				elapsed: elapsed,
			})
		}
	}
	r.mu.Unlock()

	if len(newlyStalled) == 0 {
		return
	}

	fullStack := CaptureAllStacks()
	stallFile := r.writeStallFile(now, newlyStalled[0].status.Name, fullStack)
	shortStack := logx.TruncateUTF8(fullStack, maxStackInLogBytes)

	for _, item := range newlyStalled {
		if r.log != nil {
			r.log.Error("background task stalled",
				"component", "watchdog",
				"task", item.status.Name,
				"label", item.status.Label,
				"elapsed_ms", item.elapsed.Milliseconds(),
				"threshold_sec", item.status.ThresholdSec,
				"stall_file", stallFile,
				"stack", shortStack,
			)
		}
		if r.onStall != nil {
			r.onStall(item.status, shortStack, stallFile)
		}
	}
}

// Snapshot 返回所有已登记任务的状态列表（按登记顺序排列）。
func (r *Registry) Snapshot() []TaskStatus {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	entries := make([]*taskEntry, 0, len(r.tasks))
	for _, t := range r.tasks {
		entries = append(entries, t)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].order < entries[j].order
	})
	out := make([]TaskStatus, len(entries))
	for i, t := range entries {
		out[i] = toStatus(t)
	}
	r.mu.Unlock()
	return out
}

func toStatus(t *taskEntry) TaskStatus {
	return TaskStatus{
		Name:           t.name,
		Label:          t.label,
		IntervalSec:    int64(t.interval / time.Second),
		ThresholdSec:   int64(t.threshold / time.Second),
		Running:        t.running,
		Stalled:        t.stalled,
		LastStartAt:    t.lastStartAt,
		LastFinishAt:   t.lastFinishAt,
		LastSuccessAt:  t.lastSuccessAt,
		LastDurationMs: t.lastDurMs,
		LastError:      t.lastErr,
		RunCount:       t.runCount,
		ErrorCount:     t.errorCount,
		StallCount:     t.stallCount,
	}
}

// CaptureAllStacks 抓取当前进程全部 goroutine 的调用栈。
func CaptureAllStacks() string {
	size := 64 << 10
	for {
		buf := make([]byte, size)
		n := runtime.Stack(buf, true)
		if n < size || size >= maxStackDumpBytes {
			return string(buf[:n])
		}
		size *= 2
	}
}

func (r *Registry) writeStallFile(now time.Time, taskName, stack string) string {
	if strings.TrimSpace(r.logDir) == "" {
		return ""
	}
	if err := os.MkdirAll(r.logDir, 0o700); err != nil {
		return ""
	}
	name := fmt.Sprintf("stall-%s.txt", now.Format("20060102-150405.000"))
	path := filepath.Join(r.logDir, name)
	header := fmt.Sprintf("time: %s\ntask: %s\ngoroutines: %d\n\n", now.Format(time.RFC3339), taskName, runtime.NumGoroutine())
	if err := os.WriteFile(path, []byte(header+stack), 0o600); err != nil {
		return ""
	}
	pruneStallFiles(r.logDir, MaxStallFiles)
	return path
}

func pruneStallFiles(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "stall-") && strings.HasSuffix(e.Name(), ".txt") {
			names = append(names, e.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	sort.Strings(names)
	for _, old := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(dir, old))
	}
}

// ---------- 全局默认实例（便于各子包轻量接入） ----------

var defaultReg atomic.Pointer[Registry]

// SetDefault 设置全局默认看门狗注册表（传 nil 清空）。
func SetDefault(r *Registry) {
	defaultReg.Store(r)
}

// Default 返回全局默认看门狗注册表（可能为 nil）。
func Default() *Registry {
	return defaultReg.Load()
}

// Begin 在全局默认看门狗上登记一次任务执行。
func Begin(name string) func(err error) {
	r := defaultReg.Load()
	if r == nil {
		return func(error) {}
	}
	return r.Begin(name)
}
