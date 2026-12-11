package server

import (
	"context"
	"sync"
	"time"

	"zproxy/internal/master/store"
)

const (
	loginAuditThrottleWindow  = 5 * time.Minute
	loginAuditThrottleStale   = 30 * time.Minute
	loginAuditThrottleMaxKeys = 4096
	loginAuditMaxActorRunes   = 64
	loginAuditMaxUARunes      = 256
)

type loginAuditThrottleEntry struct {
	lastEmitted time.Time
	lastSeen    time.Time
	suppressed  int
}

// loginAuditThrottler 对登录 429（rate_limited / account_locked）审计按「动作+IP+原因」限频去重：
// 同一键在 window（默认 5 分钟）内最多写 1 条审计，期间被合并的次数在下次写入时通过 suppressed 带出。
type loginAuditThrottler struct {
	mu        sync.Mutex
	window    time.Duration
	staleTTL  time.Duration
	maxKeys   int
	lastPrune time.Time
	entries   map[string]*loginAuditThrottleEntry
}

func newLoginAuditThrottler(window time.Duration, maxKeys int) *loginAuditThrottler {
	if window <= 0 {
		window = loginAuditThrottleWindow
	}
	if maxKeys <= 0 {
		maxKeys = loginAuditThrottleMaxKeys
	}
	stale := loginAuditThrottleStale
	if stale < 2*window {
		stale = 2 * window
	}
	return &loginAuditThrottler{
		window:   window,
		staleTTL: stale,
		maxKeys:  maxKeys,
		entries:  make(map[string]*loginAuditThrottleEntry),
	}
}

// Allow 判断本次 429 是否应写入审计日志。
// 若返回 emit=true，则 suppressed 表示自上次写入以来被合并的次数（首次为 0）。
func (t *loginAuditThrottler) Allow(key string, now time.Time) (emit bool, suppressed int) {
	if t == nil {
		return true, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.entries == nil {
		t.entries = make(map[string]*loginAuditThrottleEntry)
	}
	if len(t.entries) >= t.maxKeys || (!t.lastPrune.IsZero() && now.Sub(t.lastPrune) >= t.window) {
		t.pruneLocked(now)
	} else if t.lastPrune.IsZero() {
		t.lastPrune = now
	}

	if e, ok := t.entries[key]; ok {
		e.lastSeen = now
		if now.Sub(e.lastEmitted) < t.window {
			e.suppressed++
			return false, 0
		}
		sup := e.suppressed
		e.lastEmitted = now
		e.suppressed = 0
		return true, sup
	}

	if len(t.entries) >= t.maxKeys {
		t.evictOldestLocked()
	}
	t.entries[key] = &loginAuditThrottleEntry{
		lastEmitted: now,
		lastSeen:    now,
	}
	return true, 0
}

// Reset 清空去重状态（数据库恢复后调用）。
func (t *loginAuditThrottler) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	clear(t.entries)
	t.lastPrune = time.Time{}
	t.mu.Unlock()
}

func (t *loginAuditThrottler) pruneLocked(now time.Time) {
	t.lastPrune = now
	for k, e := range t.entries {
		if now.Sub(e.lastSeen) >= t.staleTTL || (e.suppressed == 0 && now.Sub(e.lastEmitted) >= t.window) {
			delete(t.entries, k)
		}
	}
}

func (t *loginAuditThrottler) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range t.entries {
		if first || e.lastSeen.Before(oldestTime) {
			first = false
			oldestKey = k
			oldestTime = e.lastSeen
		}
	}
	if !first {
		delete(t.entries, oldestKey)
	}
}

func truncateAuditRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

func (s *Server) auditLogin429(ctx context.Context, actorPrefix, username, action, reason, ua, ip string) {
	now := time.Unix(store.Now(), 0)
	key := action + "|" + ip + "|" + reason
	emit, suppressed := s.loginAudit.Allow(key, now)
	if !emit {
		return
	}
	safeUser := truncateAuditRunes(username, loginAuditMaxActorRunes)
	actor := safeUser
	if actorPrefix != "" {
		actor = actorPrefix + safeUser
	}
	detail := map[string]any{
		"reason":     reason,
		"user_agent": truncateAuditRunes(ua, loginAuditMaxUARunes),
	}
	if suppressed > 0 {
		detail["suppressed"] = suppressed
	}
	s.audit(ctx, actor, action, safeUser, detail, ip)
}
