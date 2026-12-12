package logx

import (
	"sync"
	"time"
)

const (
	defaultRateLimitWindow  = time.Minute
	defaultRateLimitMaxKeys = 256
)

type rateLimitEntry struct {
	lastAllowed time.Time
	suppressed  int64
}

// RateLimiter 按键限流日志输出：每个窗口内每键首条放行，后续抑制并累计计数，
// 下个窗口首条放行时返回期间被抑制的条数。键数量受 maxKeys 严格限制，防止内存无界增长。
type RateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxKeys int
	now     func() time.Time
	entries map[string]*rateLimitEntry
}

// NewRateLimiter 创建一个有界按键日志限流器。
func NewRateLimiter(window time.Duration, maxKeys int) *RateLimiter {
	if window <= 0 {
		window = defaultRateLimitWindow
	}
	if maxKeys <= 0 {
		maxKeys = defaultRateLimitMaxKeys
	}
	return &RateLimiter{
		window:  window,
		maxKeys: maxKeys,
		now:     time.Now,
		entries: make(map[string]*rateLimitEntry),
	}
}

// Allow 判断指定 key 当前是否允许输出日志，并返回上一窗口内被抑制的条数。
func (r *RateLimiter) Allow(key string) (allowed bool, suppressed int64) {
	if r == nil {
		return true, 0
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if e, ok := r.entries[key]; ok {
		if now.Sub(e.lastAllowed) < r.window {
			e.suppressed++
			return false, 0
		}
		sup := e.suppressed
		e.suppressed = 0
		e.lastAllowed = now
		return true, sup
	}

	if len(r.entries) >= r.maxKeys {
		for k, e := range r.entries {
			if now.Sub(e.lastAllowed) >= r.window {
				delete(r.entries, k)
			}
		}
		if len(r.entries) >= r.maxKeys {
			const overflowKey = "_overflow"
			if e, ok := r.entries[overflowKey]; ok {
				if now.Sub(e.lastAllowed) < r.window {
					e.suppressed++
					return false, 0
				}
				sup := e.suppressed
				e.suppressed = 0
				e.lastAllowed = now
				return true, sup
			}
			r.entries[overflowKey] = &rateLimitEntry{lastAllowed: now}
			return true, 0
		}
	}

	r.entries[key] = &rateLimitEntry{lastAllowed: now}
	return true, 0
}
