// Package bindlog 统一判断出站本地源地址绑定失败并按 local_ip 限流输出 WARN 日志（EGRESSIP）。
package bindlog

import (
	"errors"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"
)

// DefaultWarnInterval 为同一 local_ip 的最小 WARN 输出间隔。
const DefaultWarnInterval = 5 * time.Minute

const maxTrackedIPs = 1024

// IsLocalBindError 判断错误是否由本机源地址绑定失败引起（而非远端拒绝/超时/不可达等常规拨号错误）。
func IsLocalBindError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	var se *os.SyscallError
	if errors.As(err, &se) && se.Syscall == "bind" {
		if errors.Is(se.Err, syscall.EADDRNOTAVAIL) ||
			errors.Is(se.Err, syscall.EINVAL) ||
			errors.Is(se.Err, syscall.EADDRINUSE) {
			return true
		}
	}
	return false
}

type ipEntry struct {
	lastWarn   time.Time
	total      uint64
	suppressed uint64
}

// Limiter 按 local_ip 对本地源地址绑定失败 WARN 进行限流并统计累计次数。
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	nowFn    func() time.Time
	entries  map[string]*ipEntry
}

// NewLimiter 创建限流器；interval <= 0 时回落到 DefaultWarnInterval。
func NewLimiter(interval time.Duration) *Limiter {
	if interval <= 0 {
		interval = DefaultWarnInterval
	}
	return &Limiter{
		interval: interval,
		nowFn:    time.Now,
		entries:  make(map[string]*ipEntry),
	}
}

func (l *Limiter) nowLocked() time.Time {
	if l.nowFn != nil {
		return l.nowFn()
	}
	return time.Now()
}

// Allow 判断本次 local_ip 失败是否应输出 WARN，同时返回累计失败次数与自上次 WARN 以来被限流次数。
func (l *Limiter) Allow(localIP string) (emit bool, total uint64, suppressed uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowLocked()

	if l.entries == nil {
		l.entries = make(map[string]*ipEntry)
	}
	ent, ok := l.entries[localIP]
	if !ok {
		if len(l.entries) >= maxTrackedIPs {
			l.evictLocked(now)
		}
		l.entries[localIP] = &ipEntry{
			lastWarn: now,
			total:    1,
		}
		return true, 1, 0
	}

	ent.total++
	if now.Sub(ent.lastWarn) >= l.interval {
		sup := ent.suppressed
		ent.suppressed = 0
		ent.lastWarn = now
		return true, ent.total, sup
	}
	ent.suppressed++
	return false, ent.total, ent.suppressed
}

func (l *Limiter) evictLocked(now time.Time) {
	cutoff := now.Add(-2 * l.interval)
	for k, v := range l.entries {
		if v.lastWarn.Before(cutoff) {
			delete(l.entries, k)
		}
	}
	if len(l.entries) >= maxTrackedIPs {
		clear(l.entries)
	}
}

// Reset 清空限流状态（仅测试使用）。
func (l *Limiter) Reset() {
	l.mu.Lock()
	clear(l.entries)
	l.mu.Unlock()
}

// SetNow 设置自定义时钟（仅测试使用）。
func (l *Limiter) SetNow(fn func() time.Time) {
	l.mu.Lock()
	l.nowFn = fn
	l.mu.Unlock()
}

// Default 为全局共享的本地源地址绑定告警限流器。
var Default = NewLimiter(DefaultWarnInterval)

// WarnIfLocalBindError 仅在 err 为本机源地址绑定失败时按 local_ip 限流输出 slog.Warn（带累计次数）；
// 其他常规拨号错误不打 Warn（仅 Debug）。返回是否触发了 Warn。
func WarnIfLocalBindError(msg, localIP string, err error, extraAttrs ...any) bool {
	return WarnIfLocalBindErrorWith(Default, msg, localIP, err, extraAttrs...)
}

// WarnIfLocalBindErrorWith 使用指定 Limiter 执行本地源地址绑定错误判定与限流日志输出。
func WarnIfLocalBindErrorWith(l *Limiter, msg, localIP string, err error, extraAttrs ...any) bool {
	if err == nil {
		return false
	}
	if !IsLocalBindError(err) {
		attrs := make([]any, 0, len(extraAttrs)+4)
		attrs = append(attrs, extraAttrs...)
		attrs = append(attrs, "local_ip", localIP, "err", err)
		slog.Debug(msg, attrs...)
		return false
	}
	emit, total, suppressed := l.Allow(localIP)
	if !emit {
		return false
	}
	attrs := make([]any, 0, len(extraAttrs)+8)
	attrs = append(attrs, extraAttrs...)
	attrs = append(attrs, "local_ip", localIP, "count", total)
	if suppressed > 0 {
		attrs = append(attrs, "suppressed", suppressed)
	}
	attrs = append(attrs, "err", err)
	slog.Warn(msg, attrs...)
	return true
}
