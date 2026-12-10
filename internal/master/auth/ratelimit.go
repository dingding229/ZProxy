package auth

import (
	"sync"
	"time"
)

const (
	rateLimiterGCThreshold = 4096
	rateLimiterMaxEntries  = 16384
)

// RateLimiter 限制单个 IP 在给定时间窗口内的登录失败次数。
type RateLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	now         func() time.Time
	failures    map[string][]time.Time
	lastGC      time.Time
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

// AllowAndRecord 原子地判断 key 是否允许并记录一次尝试；超限时返回 false 且不追加记录。
func (rl *RateLimiter) AllowAndRecord(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	valid := rl.pruneLocked(key, now)
	if len(valid) >= rl.maxFailures {
		return false
	}
	rl.maybeEvictLocked(now, key)
	rl.failures[key] = append(valid, now)
	return true
}

// RecordFailure 记录一次登录失败。
func (rl *RateLimiter) RecordFailure(key string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := rl.now()
	valid := rl.pruneLocked(key, now)
	rl.maybeEvictLocked(now, key)
	rl.failures[key] = append(valid, now)
}

func (rl *RateLimiter) maybeEvictLocked(now time.Time, keepKey string) {
	if len(rl.failures) < rateLimiterGCThreshold {
		return
	}
	minInterval := rl.window / 4
	if minInterval <= 0 {
		minInterval = time.Second
	}
	if len(rl.failures) >= rateLimiterMaxEntries || rl.lastGC.IsZero() || now.Sub(rl.lastGC) >= minInterval {
		rl.gcLocked(now)
		rl.lastGC = now
	}
	if len(rl.failures) >= rateLimiterMaxEntries {
		// 仍超过上限时驱逐一批旧键，防止随机 key 攻击导致内存无限增长。
		target := rateLimiterMaxEntries / 2
		for k := range rl.failures {
			if len(rl.failures) <= target {
				break
			}
			if k == keepKey {
				continue
			}
			delete(rl.failures, k)
		}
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
