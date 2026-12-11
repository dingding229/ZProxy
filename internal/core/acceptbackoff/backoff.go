// Package acceptbackoff 提供 TCP Accept 连续失败（如 EMFILE）时的指数退避与日志限频。
package acceptbackoff

import (
	"context"
	"log/slog"
	"time"
)

const (
	DefaultInitial = 5 * time.Millisecond
	DefaultMax     = 1 * time.Second
	DefaultLogMin  = 10 * time.Second
)

// Backoff 在 Accept 出错后按 5ms 起翻倍至 1s 退避，成功后归零，可被 ctx 取消打断，
// 并将 Warn 日志限频为每 10s 一条。
type Backoff struct {
	Initial     time.Duration
	Max         time.Duration
	LogInterval time.Duration

	delay   time.Duration
	lastLog time.Time
	now     func() time.Time
}

// Reset 在一次成功的 Accept 后调用，将退避间隔归零。
func (b *Backoff) Reset() {
	b.delay = 0
}

// Wait 输出限频 Warn 日志并退避等待；若等待期间 ctx 取消则返回 false。
func (b *Backoff) Wait(ctx context.Context, log *slog.Logger, msg string, attrs ...any) bool {
	nowFn := b.now
	if nowFn == nil {
		nowFn = time.Now
	}
	initial := b.Initial
	if initial <= 0 {
		initial = DefaultInitial
	}
	maxDelay := b.Max
	if maxDelay <= 0 {
		maxDelay = DefaultMax
	}
	logInt := b.LogInterval
	if logInt <= 0 {
		logInt = DefaultLogMin
	}

	now := nowFn()
	if log != nil && (b.lastLog.IsZero() || now.Sub(b.lastLog) >= logInt) {
		b.lastLog = now
		log.Warn(msg, attrs...)
	}

	if b.delay == 0 {
		b.delay = initial
	} else {
		b.delay *= 2
		if b.delay > maxDelay {
			b.delay = maxDelay
		}
	}

	timer := time.NewTimer(b.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
