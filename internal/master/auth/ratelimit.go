package auth

import (
	"sync"
	"time"
)

// RateLimiter 限制单个 IP 在给定时间窗口内的登录失败次数。
type RateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	now         func() time.Time
	failures    map[string][]time.Time
}

func NewRateLimiter(maxFailures int, window time.Duration, now func() time.Time) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{
		maxFailures: maxFailures,
		window:      window,
		now:         now,
		failures:    make(map[string][]time.Time),
	}
}

// Allow 判断 key 当前是否允许尝试登录。
func (rl *RateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	valid := rl.pruneLocked(key, rl.now())
	return len(valid) < rl.maxFailures
}

// RecordFailure 记录一次登录失败。
func (rl *RateLimiter) RecordFailure(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	valid := rl.pruneLocked(key, now)
	rl.failures[key] = append(valid, now)
	if len(rl.failures) > 4096 {
		rl.gcLocked(now)
	}
}

func (rl *RateLimiter) pruneLocked(key string, now time.Time) []time.Time {
	cutoff := now.Add(-rl.window)
	list := rl.failures[key]
	if len(list) == 0 {
		return nil
	}
	i := 0
	for i < len(list) && !list[i].After(cutoff) {
		i++
	}
	if i == len(list) {
		delete(rl.failures, key)
		return nil
	}
	if i > 0 {
		trimmed := make([]time.Time, len(list)-i)
		copy(trimmed, list[i:])
		rl.failures[key] = trimmed
		return trimmed
	}
	return list
}

func (rl *RateLimiter) gcLocked(now time.Time) {
	for k := range rl.failures {
		rl.pruneLocked(k, now)
	}
}
